// SPDX-FileCopyrightText: Copyright 2025 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

//go:generate go run github.com/maxbrunsfeld/counterfeiter/v6 -generate

package sourcetool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/envelope"
	cgithub "github.com/policylabs/collector/repository/github"
	"github.com/policylabs/collector/repository/note"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/slsa-framework/source-tool/pkg/attest"
	"github.com/slsa-framework/source-tool/pkg/auth"
	"github.com/slsa-framework/source-tool/pkg/policy"
	"github.com/slsa-framework/source-tool/pkg/provenance"
	"github.com/slsa-framework/source-tool/pkg/slsa"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/backends/vcs/github"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/options"
)

var ControlConfigurations = []models.ControlConfiguration{
	models.CONFIG_POLICY, models.CONFIG_GEN_PROVENANCE, models.CONFIG_BRANCH_RULES, models.CONFIG_TAG_RULES,
}

// githubHostname is the hostname of the VCS system sourcetool supports (for now)
const githubHostname = "github.com"

// New initializes a new source tool instance.
func New(funcs ...ConfigFn) (*Tool, error) {
	t := &Tool{
		Options: options.Default,
		impl:    &defaultToolImplementation{},
	}

	for _, f := range funcs {
		if err := f(t); err != nil {
			return nil, err
		}
	}

	// Build the attestation verifier, honoring any identity overrides
	verifierOptions := attest.DefaultVerifierOptions
	if t.Options.ExpectedIssuer != "" {
		verifierOptions.ExpectedIssuer = t.Options.ExpectedIssuer
	}
	if t.Options.ExpectedSan != "" {
		// When pinning a custom identity, don't accept the default
		// workflow identity prefix or the migration alternates.
		verifierOptions.ExpectedSan = t.Options.ExpectedSan
		verifierOptions.ExpectedSanPrefix = ""
		verifierOptions.AlternateSans = nil
	}
	verifier := attest.NewBndVerifier(verifierOptions)

	t.backend = github.New(
		&t.Options.BackendOptions,
		github.WithVerifier(verifier),
	)

	// Create the tool's attester
	attester, err := attest.NewAttester(
		attest.WithVerifier(verifier),
		attest.WithBackend(t.backend),
		attest.WithGithubCollector(t.Options.InitGHCollector),
		attest.WithNotesCollector(t.Options.InitNotesCollector),
		attest.WithAuthenticator(t.Authenticator),
	)
	if err != nil {
		return nil, fmt.Errorf("creating attester: %w", err)
	}

	t.attester = attester

	return t, nil
}

// Tool is the main object intended to expose sourcetool's functionality as a
// public API. Some of the logic is still implemented on the CLI commands but
// we want to slowly move it to public function under this struct.
type Tool struct {
	Authenticator *auth.Authenticator
	attester      *attest.Attester
	backend       models.VcsBackend
	Options       options.Options
	impl          toolImplementation
}

// GetRepoControls returns the controls that are enabled in a repository branch.
func (t *Tool) GetBranchControls(ctx context.Context, branch *models.Branch) (*slsa.ControlSet, error) {
	if branch.Repository == nil {
		return nil, fmt.Errorf("repositoryu not specified in branch")
	}

	// Get the control status in the branch. Backends are expected to
	// return the full SLSA Source control catalog
	controls, err := t.impl.GetBranchControls(ctx, t.backend, branch)
	if err != nil {
		return nil, fmt.Errorf("getting branch controls: %w", err)
	}

	// We also abstract the repository policy as a control to report its status
	status, err := t.impl.GetPolicyStatus(ctx, t.Authenticator, &t.Options, branch.Repository)
	if err != nil {
		return nil, fmt.Errorf("reading policy status: %w", err)
	}

	controls.Controls = append(controls.Controls, status)

	return controls, err
}

// GetRepoControls returns the controls that are enabled in a repository branch.
func (t *Tool) GetBranchControlsAtCommit(ctx context.Context, branch *models.Branch, commit *models.Commit) (*slsa.ControlSet, error) {
	if branch.Repository == nil {
		return nil, fmt.Errorf("repositoryu not specified in branch")
	}

	// Get the control status in the branch. Backends are expected to
	// return the full SLSA Source control catalog
	controls, err := t.impl.GetBranchControlsAtCommit(ctx, t.backend, branch, commit)
	if err != nil {
		return nil, fmt.Errorf("getting branch controls: %w", err)
	}

	// We also abstract the repository policy as a control to report its status
	status, err := t.impl.GetPolicyStatus(ctx, t.Authenticator, &t.Options, branch.Repository)
	if err != nil {
		return nil, fmt.Errorf("reading policy status: %w", err)
	}

	controls.Controls = append(controls.Controls, status)

	return controls, err
}

// OnboardRepository configures a repository to set up the required controls
// to meet SLSA Source L3.
func (t *Tool) OnboardRepository(ctx context.Context, repo *models.Repository, branches []*models.Branch) error {
	_, err := t.OnboardRepositoryWithResults(ctx, repo, branches)
	return err
}

// OnboardRepositoryWithResults configures a repository just as
// OnboardRepository does, but it also returns a result for each control it
// configured, reporting what was done. Backends that don't report their
// actions produce no results.
func (t *Tool) OnboardRepositoryWithResults(_ context.Context, repo *models.Repository, branches []*models.Branch) ([]*models.ControlConfigurationResult, error) {
	if err := t.impl.VerifyOptionsForFullOnboard(t.Authenticator, &t.Options); err != nil {
		return nil, fmt.Errorf("verifying options: %w", err)
	}

	results, err := configureBackendControls(
		t.backend, repo, branches, []models.ControlConfiguration{
			models.CONFIG_BRANCH_RULES, models.CONFIG_GEN_PROVENANCE, models.CONFIG_TAG_RULES,
		},
	)
	if err != nil {
		return results, fmt.Errorf("configuring controls: %w", err)
	}

	return results, nil
}

// ConfigureControls sets up the controls in the repo
func (t *Tool) ConfigureControls(ctx context.Context, repo *models.Repository, branches []*models.Branch, configs []models.ControlConfiguration) error {
	_, err := t.ConfigureControlsWithResults(ctx, repo, branches, configs)
	return err
}

// ConfigureControlsWithResults sets up the controls in the repo just as
// ConfigureControls does, but it also returns a result for each control it
// configured, reporting what was done. Backends that don't report their
// actions produce no results.
func (t *Tool) ConfigureControlsWithResults(ctx context.Context, repo *models.Repository, branches []*models.Branch, configs []models.ControlConfiguration) ([]*models.ControlConfigurationResult, error) {
	results := []*models.ControlConfigurationResult{}

	// The policy configuration is not handled by the backend
	if slices.Contains(configs, models.CONFIG_POLICY) {
		if err := t.impl.CheckPolicyFork(&t.Options); err != nil {
			return nil, fmt.Errorf("checking policy repo fork: %w", err)
		}

		// Build the policy here:
		pcy, err := t.CreateBranchPolicy(ctx, repo, branches)
		if err != nil {
			return nil, fmt.Errorf("creating policy for: %w", err)
		}

		pr, err := t.impl.CreatePolicyPR(t.Authenticator, &t.Options, repo, pcy)
		if err != nil {
			return nil, fmt.Errorf("opening the policy pull request: %w", err)
		}

		msg := fmt.Sprintf("Opened a pull request to check-in the %s SLSA source policy", repo.Path)
		if pr != nil {
			msg = fmt.Sprintf("Opened pull request %s to check-in the %s SLSA source policy", pr.Reference(), repo.Path)
		}
		results = append(results, &models.ControlConfigurationResult{
			Config:      models.CONFIG_POLICY,
			Changed:     true,
			Message:     msg,
			PullRequest: pr,
		})
	}

	backendResults, err := t.impl.ConfigureControls(t.backend, repo, branches, configs)
	results = append(results, backendResults...)
	return results, err
}

// ControlConfigurationDescr returns a description of the controls
func (t *Tool) ControlConfigurationDescr(branch *models.Branch, config models.ControlConfiguration) string {
	return t.backend.ControlConfigurationDescr(branch, config)
}

func (t *Tool) FindPolicyPR(ctx context.Context, repo *models.Repository) (*models.PullRequest, error) {
	policyRepoOwner := policy.SourcePolicyRepoOwner
	policyRepoRepo := policy.SourcePolicyRepo
	o, r, ok := strings.Cut(t.Options.PolicyRepo, "/")
	if ok {
		policyRepoOwner = o
		policyRepoRepo = r
	}

	pr, err := t.impl.SearchPullRequest(ctx, t.Authenticator, &models.Repository{
		Hostname: githubHostname,
		Path:     fmt.Sprintf("%s/%s", policyRepoOwner, policyRepoRepo),
	}, fmt.Sprintf("Add %s SLSA Source policy file", repo.Path))
	if err != nil {
		return nil, fmt.Errorf("searching for policy pull request: %w", err)
	}

	return pr, nil
}

// CheckPolicyRepoFork checks that the logged in user has a fork
// of the configured policy repo.
func (t *Tool) CheckPolicyRepoFork(_ context.Context) (bool, error) {
	if err := t.impl.CheckPolicyFork(&t.Options); err != nil {
		if strings.Contains(err.Error(), "404 Not Found") {
			return false, nil
		}
		if strings.Contains(err.Error(), "oes not have a fork of") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// CreateBranchPolicy creates a repository policy
func (t *Tool) CreateBranchPolicy(ctx context.Context, r *models.Repository, branches []*models.Branch) (*policy.RepoPolicy, error) {
	if len(branches) > 1 {
		// Change this once we support merging policies
		return nil, fmt.Errorf("only one branch is supported at a time")
	}
	if branches == nil {
		return nil, errors.New("no branches defined")
	}

	controls, err := t.impl.GetBranchControls(ctx, t.backend, branches[0])
	if err != nil {
		return nil, fmt.Errorf("getting branch controls: %w", err)
	}

	return t.createPolicy(r, branches[0], controls)
}

// This function will be moved to the policy package once we start integrating
// it with the global data models (if we do).
func (t *Tool) createPolicy(r *models.Repository, branch *models.Branch, controls *slsa.ControlSet) (*policy.RepoPolicy, error) {
	// Default to SLSA1 since unset date
	eligibleSince := &time.Time{}
	eligibleLevel := slsa.SlsaSourceLevel1

	var err error
	// Unless there is previous provenance metadata, then we can compute
	// a higher level
	if controls != nil {
		eligibleLevel = policy.ComputeEligibleSlsaLevel(controls.GetActiveControls())
		eligibleSince, err = policy.ComputeEligibleSince(controls.GetActiveControls(), eligibleLevel)
		if err != nil {
			return nil, fmt.Errorf("could not compute eligible_since: %w", err)
		}
		// ComputeEligibleSince returns nil when the branch is missing some
		// of the controls required for the level. This happens on the
		// level 1 fallback, in that case we leave the date unset.
		if eligibleSince == nil {
			eligibleSince = &time.Time{}
		}
	}

	p := &policy.RepoPolicy{
		CanonicalRepo: r.GetHttpURL(),
		ProtectedBranches: []*policy.ProtectedBranch{
			{
				Name:                  branch.Name,
				Since:                 timestamppb.New(*eligibleSince),
				TargetSlsaSourceLevel: string(eligibleLevel),
			},
		},
	}

	// If the controls returned
	tagHygiene := controls.GetActiveControls().GetControl(slsa.SLSA_SOURCE_SCS_PROTECTED_REFS)
	if tagHygiene != nil {
		p.ProtectedTag = &policy.ProtectedTag{
			TagHygiene: true,
		}
		if since := tagHygiene.GetSince(); since != nil {
			p.ProtectedTag.Since = timestamppb.New(*since)
		}
	}
	return p, nil
}

// GetRepositoryPolicy retrieves the policy of repo from the community
func (t *Tool) GetRepositoryPolicy(ctx context.Context, r *models.Repository) (*policy.RepoPolicy, error) {
	pe := policy.NewPolicyEvaluator()
	p, _, err := pe.GetPolicy(ctx, r)
	if err != nil {
		return nil, fmt.Errorf("getting repository policy: %w", err)
	}

	return p, nil
}

// CreateRepositoryPolicy creates a policy for a repository
func (t *Tool) CreateRepositoryPolicy(ctx context.Context, r *models.Repository, branches []*models.Branch) (*policy.RepoPolicy, *models.PullRequest, error) {
	pcy, err := t.CreateBranchPolicy(ctx, r, branches)
	if err != nil {
		return nil, nil, fmt.Errorf("creating policy for: %w", err)
	}

	var pr *models.PullRequest

	// If the option is set, open the pull request
	if t.Options.CreatePolicyPR {
		pr, err = t.impl.CreatePolicyPR(t.Authenticator, &t.Options, r, pcy)
		if err != nil {
			return nil, nil, fmt.Errorf("opening the policy pull request: %w", err)
		}
	}
	return pcy, pr, nil
}

// CreatePolicyRepoFork creates a fork of the policy repository in the user's GitHub org
func (t *Tool) CreatePolicyRepoFork(ctx context.Context) error {
	err := t.impl.CreateRepositoryFork(ctx, t.Authenticator, &models.Repository{
		Path: t.Options.PolicyRepo,
	}, "")
	if err != nil {
		return fmt.Errorf("creating policy repo fork: %w", err)
	}
	return nil
}

// ControlPrecheck performs a prerequisite check before enabling a contrlol
// Backend may optionally return a remediation function to correct the
// prerequisite which the CLI can before attempting to enable the control.
func (t *Tool) ControlPrecheck(
	_ context.Context, r *models.Repository, branches []*models.Branch, config models.ControlConfiguration,
) (ok bool, remediationMessage string, remediateFn models.ControlPreRemediationFn, err error) {
	return t.backend.ControlPrecheck(r, branches, config)
}

// FindProvenanceWorkflows returns the workflows in the branch that call the
// SLSA source actions to generate provenance. Workflows still calling the
// actions from a legacy repository are flagged so they can be updated.
func (t *Tool) FindProvenanceWorkflows(ctx context.Context, branch *models.Branch) ([]*models.ProvenanceWorkflow, error) {
	if branch == nil || branch.Repository == nil {
		return nil, errors.New("repository not specified in branch")
	}
	return t.backend.FindProvenanceWorkflows(ctx, branch)
}

// Attester returns an attester object with the tool configuration
func (t *Tool) Attester() *attest.Attester {
	return t.attester
}

// Backend returns the VCS backend
func (t *Tool) Backend() models.VcsBackend {
	return t.backend
}

// GetPreviousCommit returns the previous commit of the passed commit
func (t *Tool) GetPreviousCommit(ctx context.Context, branch *models.Branch, commit *models.Commit) (*models.Commit, error) {
	return t.backend.GetPreviousCommit(ctx, branch, commit)
}

type AttestOptions struct {
	LocalPolicy string
	Sign        bool
	OutputPath  string
	UseStdOut   bool
	Push        bool

	// Provenance and VSA select which attestations are written to the output.
	// VSA also gates policy evaluation: when false, the policy is not consulted
	// and only the provenance is produced.
	Provenance bool
	VSA        bool
}

type AttOpFn func(*AttestOptions) error

func WithProvenance(s bool) AttOpFn {
	return func(ao *AttestOptions) error {
		ao.Provenance = s
		return nil
	}
}

func WithVSA(s bool) AttOpFn {
	return func(ao *AttestOptions) error {
		ao.VSA = s
		return nil
	}
}

func WithLocalPolicy(p string) AttOpFn {
	return func(ao *AttestOptions) error {
		ao.LocalPolicy = p
		return nil
	}
}

func WithSign(s bool) AttOpFn {
	return func(ao *AttestOptions) error {
		ao.Sign = s
		return nil
	}
}

func WithOutputPath(p string) AttOpFn {
	return func(ao *AttestOptions) error {
		ao.OutputPath = p
		return nil
	}
}

func WithUseStdout(s bool) AttOpFn {
	return func(ao *AttestOptions) error {
		ao.UseStdOut = s
		return nil
	}
}

func WithPush(s bool) AttOpFn {
	return func(ao *AttestOptions) error {
		ao.Push = s
		return nil
	}
}

var defaultAttestOptions = AttestOptions{
	Sign:       true,
	UseStdOut:  true,
	Provenance: true,
	VSA:        true,
}

// AttestationResult is the outcome of attesting a revision.
// Both attestations are always produced (and optionally pushed) regardless of
// whether the policy's target level was achieved. Shortfall will be not nil
// when the achieved SLSA level is below the policy's target.
type AttestationResult struct {
	// Commit is the commit the attestations are about. For a tag, the commit
	// it points to.
	Commit *models.Commit

	// AlreadyAttested is true when AttestCommitRange found the commit
	// attested and generated nothing for it. The levels and the shortfall are
	// then those of evaluating the stored provenance.
	AlreadyAttested bool

	VerifiedLevels slsa.SourceVerifiedLevels
	Shortfall      *policy.PolicyShortfall
}

// revisionAttestations are the attestations generated for one revision.
type revisionAttestations struct {
	result *AttestationResult

	// provenance is the source provenance of the revision when it is a
	// commit. It is set even when the provenance is not written out.
	provenance *intoto.Statement

	// data has the attestations selected in the options, signed when the
	// options ask for it.
	data [][]byte
}

// bundle returns the attestations as JSONL (one attestation per line).
func (ra *revisionAttestations) bundle() []byte {
	var bundle []byte
	for _, data := range ra.data {
		bundle = append(bundle, data...)
		bundle = append(bundle, '\n')
	}
	return bundle
}

// parseAttestOptions applies the option functions to the defaults.
func parseAttestOptions(funcs []AttOpFn) (*AttestOptions, error) {
	opts := defaultAttestOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, err
		}
	}

	// At least one attestation kind must be selected.
	if !opts.Provenance && !opts.VSA {
		return nil, errors.New("nothing to generate: enable provenance and/or the VSA")
	}
	return &opts, nil
}

// AttestRevision checks the source control system status, the repository policy
// and generates the repository attestations (provenance & VSA) for a revision
func (t *Tool) AttestRevision(
	ctx context.Context, branch *models.Branch, rev models.Revision, funcs ...AttOpFn,
) (*AttestationResult, error) {
	var agent *collector.Agent

	opts, err := parseAttestOptions(funcs)
	if err != nil {
		return nil, err
	}

	// Create the agent if we are pushing
	if opts.Push {
		agent, err = t.getAttestationStore(branch)
		if err != nil {
			return nil, fmt.Errorf("unable to intitializer storate agent: %w", err)
		}
	}

	atts, err := t.generateAttestations(ctx, branch, rev, opts)
	if err != nil {
		return nil, err
	}

	if err := writeAttestations(opts, atts.bundle()); err != nil {
		return nil, err
	}

	if opts.Push {
		if err := pushRevisionAttestations(ctx, agent, atts); err != nil {
			return nil, err
		}
	}

	return atts.result, nil
}

// maxRangeCommits is the most commits AttestCommitRange attests in one call.
const maxRangeCommits = 100

// AttestCommitRange attests every commit a branch gained when it moved from
// one commit to another, as it happens when several commits land in a single
// push (a fast-forward or a rebase merge).
//
// The commits are those in the first-parent history of tip, down to but not
// including since, which has to be the commit the branch pointed to before.
// They are attested oldest first, so each provenance continues from the one
// of the commit before it. The commits a merge commit brings in are covered by
// the merge commit, as they are when it is attested on its own.
//
// All the commits are attested with the controls that are active when the
// function runs, the same way AttestRevision does for one.
//
// Commits that already have the attestations for the branch are left as they
// are, which lets a call that failed halfway be run again: it resumes where
// it stopped instead of publishing the same attestations twice. Their result
// has AlreadyAttested set.
//
// One result is returned per commit, in the order they were attested. When a
// commit fails, the results of those attested before it are returned together
// with the error: when pushing, their attestations are already published.
//
// When the commits of the range cannot be listed, only tip is attested, as
// AttestRevision would, and a warning is printed. This happens when since is
// not found in the first-parent history of tip, when it is more than
// maxRangeCommits back, or when the history between them cannot be walked.
func (t *Tool) AttestCommitRange(
	ctx context.Context, branch *models.Branch, since, tip *models.Commit, funcs ...AttOpFn,
) ([]*AttestationResult, error) {
	var agent *collector.Agent

	opts, err := parseAttestOptions(funcs)
	if err != nil {
		return nil, err
	}

	commits, err := t.listCommitsToAttest(ctx, branch, since, tip)
	if err != nil {
		return nil, err
	}

	if opts.Push {
		agent, err = t.getAttestationStore(branch)
		if err != nil {
			return nil, fmt.Errorf("unable to intitializer storate agent: %w", err)
		}
	}

	var (
		results  []*AttestationResult
		bundle   []byte
		prevProv *provenance.SourceProvenancePred
		rangeErr error
	)
	for _, commit := range commits {
		// Leave alone the commits attested in a previous run.
		atts, err := t.storedAttestations(ctx, branch, commit, opts)
		if err != nil {
			rangeErr = fmt.Errorf("checking the attestations of commit %s: %w", commit.SHA, err)
			break
		}

		// The first commit continues from the provenance in the attestation
		// stores. The rest continue from the provenance of the commit before
		// them as it was handled here: a store may not return what was just
		// pushed to it, and has nothing when the attestations are not pushed.
		if atts == nil {
			atts, err = t.generateAttestations(
				ctx, branch, commit, opts, attest.WithPreviousProvenance(prevProv),
			)
			if err != nil {
				rangeErr = fmt.Errorf("attesting commit %s: %w", commit.SHA, err)
				break
			}
		} else {
			fmt.Fprintf(os.Stderr, "commit %s is already attested, skipping it\n", commit.SHA)
		}

		prevProv, err = attest.GetSourceProvPred(atts.provenance)
		if err != nil {
			rangeErr = fmt.Errorf("reading the provenance generated for %s: %w", commit.SHA, err)
			break
		}

		// Each commit is published before the next one is generated, a
		// failure never leaves a published commit without its predecessors.
		if opts.Push && !atts.result.AlreadyAttested {
			if err := pushRevisionAttestations(ctx, agent, atts); err != nil {
				rangeErr = fmt.Errorf("attesting commit %s: %w", commit.SHA, err)
				break
			}
		}

		bundle = append(bundle, atts.bundle()...)
		results = append(results, atts.result)
	}

	// Write what was generated even after a failure: when pushing, it is
	// already published.
	if len(results) > 0 {
		if err := writeAttestations(opts, bundle); err != nil {
			return results, errors.Join(rangeErr, err)
		}
	}

	return results, rangeErr
}

// storedAttestations looks in the attestation stores for the attestations of a
// commit. When the commit has all those the options ask for it returns them
// as generateAttestations would, without any data to write or push. It
// returns nil when the commit still needs to be attested.
func (t *Tool) storedAttestations(
	ctx context.Context, branch *models.Branch, commit *models.Commit, opts *AttestOptions,
) (*revisionAttestations, error) {
	pred, err := t.Attester().GetRevisionProvenance(ctx, branch, commit)
	if err != nil {
		return nil, err
	}

	hasVSA := false
	// The VSA is only looked up when it can make a difference
	if pred != nil && opts.VSA {
		_, vsaPred, err := t.Attester().GetRevisionVSA(ctx, branch, commit)
		if err != nil {
			return nil, err
		}
		hasVSA = vsaPred != nil
	}

	if !isAttested(branch, pred, hasVSA, opts) {
		return nil, nil
	}

	prov, err := attest.SourceProvenanceStatement(pred, commit)
	if err != nil {
		return nil, err
	}

	result := &AttestationResult{Commit: commit, AlreadyAttested: true}

	// Report the same policy outcome the commit gets when it is attested, so
	// running again does not hide a shortfall.
	if opts.VSA {
		pe := policy.NewPolicyEvaluator()
		pe.UseLocalPolicy = opts.LocalPolicy
		eval, err := pe.EvaluateSourceProv(ctx, branch.Repository, branch, prov)
		if err != nil {
			return nil, fmt.Errorf("evaluating provenance with policy: %w", err)
		}
		result.VerifiedLevels, result.Shortfall = eval.VerifiedLevels, eval.Shortfall
	}

	return &revisionAttestations{result: result, provenance: prov}, nil
}

// isAttested tells if what the attestation stores have for a commit is all
// that attesting it with the options would generate: its provenance for the
// branch and, when the VSA is on, its VSA.
//
// The provenance is required even when it is not written out: the next commit
// continues from it. A commit with only some of its attestations is attested
// again in full.
func isAttested(branch *models.Branch, pred *provenance.SourceProvenancePred, hasVSA bool, opts *AttestOptions) bool {
	if pred == nil || pred.GetBranch() != branch.FullRef() {
		return false
	}
	return hasVSA || !opts.VSA
}

// errInvalidRange is returned when the ends of a commit range are not usable.
var errInvalidRange = errors.New("invalid commit range")

// listCommitsToAttest returns the commits of a range as listRangeCommits
// does. When they cannot be listed it returns only tip, after printing a
// warning: the push is then attested as it was before ranges were supported,
// instead of not being attested at all.
func (t *Tool) listCommitsToAttest(ctx context.Context, branch *models.Branch, since, tip *models.Commit) ([]*models.Commit, error) {
	commits, err := t.listRangeCommits(ctx, branch, since, tip)
	if err == nil {
		return commits, nil
	}

	// A range that makes no sense is a mistake of the caller, and there is
	// no point in going on when the context is done.
	if errors.Is(err, errInvalidRange) || ctx.Err() != nil {
		return nil, err
	}

	fmt.Fprintf(
		os.Stderr,
		"Warning: unable to list the commits from %s to %s, attesting only %s: %v\n",
		since.SHA, tip.SHA, tip.SHA, err,
	)
	return []*models.Commit{tip}, nil
}

// listRangeCommits returns, oldest first, the commits in the first-parent
// history of tip down to (and not including) since.
func (t *Tool) listRangeCommits(ctx context.Context, branch *models.Branch, since, tip *models.Commit) ([]*models.Commit, error) {
	if since == nil || since.SHA == "" || tip == nil || tip.SHA == "" {
		return nil, fmt.Errorf("%w: attesting a commit range requires both of its ends", errInvalidRange)
	}
	if since.SHA == tip.SHA {
		return nil, fmt.Errorf("%w: no commits to attest, the range starts and ends at %s", errInvalidRange, tip.SHA)
	}

	commits := []*models.Commit{}
	for cur := tip; cur.SHA != since.SHA; {
		if len(commits) == maxRangeCommits {
			return nil, fmt.Errorf(
				"commit %s was not found in the last %d commits of the history of %s",
				since.SHA, maxRangeCommits, tip.SHA,
			)
		}
		commits = append(commits, cur)

		prev, err := t.backend.GetPreviousCommit(ctx, branch, cur)
		if err != nil {
			return nil, fmt.Errorf("looking for commit %s in the history of %s: %w", since.SHA, tip.SHA, err)
		}
		if prev == nil || prev.SHA == "" {
			return nil, fmt.Errorf("commit %s is not in the history of %s", since.SHA, tip.SHA)
		}
		cur = prev
	}

	slices.Reverse(commits)
	return commits, nil
}

// generateAttestations creates the attestations of a revision (provenance and
// VSA, as selected in the options) and signs them when the options say so.
// Nothing is written or pushed.
func (t *Tool) generateAttestations(
	ctx context.Context, branch *models.Branch, rev models.Revision, opts *AttestOptions,
	provOpts ...attest.ProvenanceOption,
) (*revisionAttestations, error) {
	var err error
	var vsaData string
	var provenanceData []byte
	var verifiedLevels slsa.SourceVerifiedLevels
	var policyPath string
	var shortfall *policy.PolicyShortfall
	var commitProv *intoto.Statement

	_, isCommit := rev.(*models.Commit)
	tag, isTag := rev.(*models.Tag)

	if isCommit {
		// Create the provenance attestation. It is always built: it is emitted
		// when requested and it is the basis for the policy evaluation below.
		// When the VSA is issued in this same run, the provenance records
		// the VSA control as active.
		prov, err := t.Attester().CreateSourceProvenance(
			ctx, branch, rev.GetCommit(),
			append([]attest.ProvenanceOption{attest.WithVSAIssued(opts.VSA)}, provOpts...)...,
		)
		if err != nil {
			return nil, err
		}
		commitProv = prov

		if opts.Provenance {
			provenanceData, err = protojson.Marshal(prov)
			if err != nil {
				return nil, fmt.Errorf("generating provenance attestation: %w", err)
			}
		}

		// The VSA is the only policy-dependent output. Run the provenance
		// against the policy only when a VSA is requested. Any level below the
		// policy target is reported as a shortfall, not an error.
		if opts.VSA {
			pe := policy.NewPolicyEvaluator()
			pe.UseLocalPolicy = opts.LocalPolicy
			result, err := pe.EvaluateSourceProv(ctx, branch.Repository, branch, prov)
			if err != nil {
				return nil, fmt.Errorf("evaluating provenance with policy: %w", err)
			}
			verifiedLevels, policyPath, shortfall = result.VerifiedLevels, result.PolicyPath, result.Shortfall
		}
	}

	if isTag {
		// Create the tag provenance attestation.
		prov, err := t.Attester().CreateTagProvenance(ctx, branch, tag, "")
		if err != nil {
			return nil, err
		}

		// Tag provenance is built from the VSA of the tagged commit. If that
		// commit has no VSA, CreateTagProvenance returns a nil statement and here
		// we fail with a clear message instead of a downstream "nil statement" error.
		if prov == nil {
			return nil, fmt.Errorf(
				"no VSA found for tagged commit %s; ensure its source provenance was generated before tagging",
				rev.GetCommit().SHA,
			)
		}

		if opts.Provenance {
			provenanceData, err = protojson.Marshal(prov)
			if err != nil {
				return nil, fmt.Errorf("generating tag provenance attestation: %w", err)
			}
		}

		// Run the provenance against the policy only when a VSA is requested.
		if opts.VSA {
			pe := policy.NewPolicyEvaluator()
			pe.UseLocalPolicy = opts.LocalPolicy
			result, err := pe.EvaluateTagProv(ctx, branch.Repository, prov)
			if err != nil {
				return nil, fmt.Errorf("evaluating provenance with policy: %w", err)
			}
			verifiedLevels, policyPath, shortfall = result.VerifiedLevels, result.PolicyPath, result.Shortfall
		}
	}

	if opts.VSA {
		vsaData, err = attest.CreateUnsignedSourceVsa(
			branch, rev.GetCommit(), verifiedLevels, policyPath,
		)
		if err != nil {
			return nil, fmt.Errorf("creating VSA: %w", err)
		}
	}

	// Assemble the selected attestations.
	var attestations [][]byte
	if opts.Provenance {
		attestations = append(attestations, provenanceData)
	}
	if opts.VSA {
		attestations = append(attestations, []byte(vsaData))
	}

	if opts.Sign {
		for i, data := range attestations {
			signed, err := attest.Sign(string(data))
			if err != nil {
				return nil, err
			}
			attestations[i] = []byte(signed)
		}
	}

	return &revisionAttestations{
		result: &AttestationResult{
			Commit:         rev.GetCommit(),
			VerifiedLevels: verifiedLevels,
			Shortfall:      shortfall,
		},
		provenance: commitProv,
		data:       attestations,
	}, nil
}

// writeAttestations writes a JSONL bundle of attestations to the outputs
// selected in the options.
func writeAttestations(opts *AttestOptions, bundle []byte) error {
	if opts.UseStdOut {
		fmt.Printf("%s", string(bundle))
	}

	// Write the bundle to disk only when an output path was requested. Pushing
	// works from memory, so there is no need for a temp file.
	if opts.OutputPath != "" {
		if err := os.WriteFile(opts.OutputPath, bundle, os.FileMode(0o600)); err != nil {
			return fmt.Errorf("writing attestations: %w", err)
		}
	}
	return nil
}

// pushRevisionAttestations publishes the attestations of a revision to the
// stores of the agent.
func pushRevisionAttestations(ctx context.Context, agent *collector.Agent, atts *revisionAttestations) error {
	// Push the attestations from memory rather than re-reading the bundle
	// file: the bundle holds the records as JSONL, which the storer's
	// single-document parser can't ingest. Parse each signed bundle
	// individually and store the envelopes directly.
	var envelopes []attestation.Envelope
	for _, data := range atts.data {
		parsed, err := envelope.Parsers.Parse(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("parsing attestation to push: %w", err)
		}
		envelopes = append(envelopes, parsed...)
	}

	if err := pushAttestations(ctx, agent, envelopes); err != nil {
		return fmt.Errorf("pushing attestations: %w", err)
	}
	return nil
}

// GetRevisionAttestations fetches the stored attestations for a revision. The
// includeProvenance and includeVSA flags select which predicate types are
// requested. The returned envelopes carry their verification result and are not
// filtered by it, so callers can print or inspect attestations that fail to
// verify.
func (t *Tool) GetRevisionAttestations(ctx context.Context, branch *models.Branch, rev models.Revision, includeProvenance, includeVSA bool) ([]attest.FetchedEnvelope, error) {
	var types []attestation.PredicateType
	if includeProvenance {
		types = append(types, attest.ProvenancePredicateTypes...)
	}
	if includeVSA {
		types = append(types, attest.VSAPredicateTypes...)
	}
	return t.Attester().FetchRevisionAttestations(ctx, branch, rev.GetCommit(), types...)
}

// getAttestationStore returns a collector with storer reposistories to push
// the generated attestations.
func (t *Tool) getAttestationStore(branch *models.Branch) (*collector.Agent, error) {
	if len(t.Options.StorageLocations) == 0 && !t.Options.InitGHStorer && !t.Options.InitNotesStorer {
		return nil, errors.New("no storage locations defined")
	}

	if t.Authenticator == nil {
		return nil, errors.New("tool has no authenticator configured")
	}

	token, err := t.Authenticator.ReadToken()
	if err != nil {
		return nil, fmt.Errorf("unable to read auth token: %w", err)
	}
	copts := []collector.InitFunction{}
	// Init GitHub storer
	if t.Options.InitGHStorer {
		ghrepo, err := cgithub.New(
			cgithub.WithRepo(branch.Repository.GetHttpURL()),
			cgithub.WithToken(token),
		)
		if err != nil {
			return nil, fmt.Errorf("initializing gitrhub repo: %w", err)
		}
		copts = append(copts, collector.WithRepository(ghrepo))
	}

	// Init commit notes storer
	if t.Options.InitNotesStorer {
		notesrepo, err := note.NewDynamic(
			note.DynamicRepoURL(branch.Repository.GetHttpURL()),
			note.WithHttpAuth("github", token),
			note.WithPush(true),
		)
		if err != nil {
			return nil, fmt.Errorf("initializing notes collector: %w", err)
		}
		copts = append(copts, collector.WithRepository(notesrepo))
	}

	// Retrurn the agent with the configured storers
	c, err := collector.New(copts...)
	if err != nil {
		return nil, fmt.Errorf("initializing storage agent: %w", err)
	}

	// Add any additional storage locations
	for _, str := range t.Options.StorageLocations {
		if err := c.AddRepositoryFromString(str); err != nil {
			return nil, fmt.Errorf("initializing repo %q: %w", str, err)
		}
	}
	return c, nil
}
