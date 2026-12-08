// SPDX-FileCopyrightText: Copyright 2025 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/collector"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/slsa-framework/source-tool/pkg/auth"
	"github.com/slsa-framework/source-tool/pkg/provenance"
	"github.com/slsa-framework/source-tool/pkg/slsa"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models"
)

type AttesterOptions struct {
	// Initialize dynamic notes fetcher and storer
	InitNotesCollector bool

	// Initialize attestations store collector and storer
	InitGHCollector bool

	// Additional read repositories
	Repos []string

	// Times to retry fetching attestations
	Retries uint8

	// PreviousProvenanceWait is how long to wait for the provenance of the
	// previous commit to show up when a commit is attested and the branch
	// already has a provenance chain. See CreateSourceProvenance.
	PreviousProvenanceWait time.Duration

	// TaggedCommitVSAWait is how long to wait for the VSA of a tagged commit
	// to show up when its tag is attested. See CreateTagProvenance.
	TaggedCommitVSAWait time.Duration
}

const (
	// DefaultPreviousProvenanceWait is how long the provenance of the
	// previous commit is waited for by default.
	DefaultPreviousProvenanceWait = 5 * time.Minute

	// DefaultTaggedCommitVSAWait is how long the VSA of a tagged commit is
	// waited for by default.
	DefaultTaggedCommitVSAWait = 5 * time.Minute
)

var defaultAttesterOptions = AttesterOptions{
	InitNotesCollector:     true,
	Retries:                3,
	PreviousProvenanceWait: DefaultPreviousProvenanceWait,
	TaggedCommitVSAWait:    DefaultTaggedCommitVSAWait,
}

type Attester struct {
	verifier      Verifier
	backend       models.VcsBackend
	Options       AttesterOptions
	authenticator *auth.Authenticator

	// collectorMtx guards the memoized collector agents.
	collectorMtx sync.Mutex
	// collectors memoizes one collector agent per repository (keyed by its
	// HTTP URL). Reusing the agent shares its attestation cache across the
	// multiple reads done for a revision (e.g. provenance and VSA, which query
	// the same subject), so the underlying git-notes data is fetched once.
	collectors map[string]*collector.Agent
}

type optFn func(*Attester) error

func WithRepository(repos ...string) optFn {
	return func(a *Attester) error {
		// TODO(puerco): Validate the repository strings
		for _, s := range repos {
			if !slices.Contains(a.Options.Repos, s) {
				a.Options.Repos = append(a.Options.Repos, s)
			}
		}
		return nil
	}
}

func WithRetries(r uint8) optFn {
	return func(a *Attester) error {
		a.Options.Retries = r
		return nil
	}
}

// WithPreviousProvenanceWait sets how long the provenance of the previous
// commit is waited for. With zero there is no wait: a missing provenance in a
// branch that has a provenance chain fails right away.
func WithPreviousProvenanceWait(d time.Duration) optFn {
	return func(a *Attester) error {
		a.Options.PreviousProvenanceWait = d
		return nil
	}
}

// WithTaggedCommitVSAWait sets how long the VSA of a tagged commit is waited
// for when attesting its tag. With zero there is no wait.
func WithTaggedCommitVSAWait(d time.Duration) optFn {
	return func(a *Attester) error {
		a.Options.TaggedCommitVSAWait = d
		return nil
	}
}

func WithAuthenticator(athn *auth.Authenticator) optFn {
	return func(a *Attester) error {
		a.authenticator = athn
		return nil
	}
}

func WithBackend(b models.VcsBackend) optFn {
	return func(a *Attester) error {
		a.backend = b
		return nil
	}
}

func WithVerifier(vf Verifier) optFn {
	return func(a *Attester) error {
		a.verifier = vf
		return nil
	}
}

func WithGithubCollector(yesno bool) optFn {
	return func(a *Attester) error {
		a.Options.InitGHCollector = yesno
		return nil
	}
}

func WithNotesCollector(yesno bool) optFn {
	return func(a *Attester) error {
		a.Options.InitNotesCollector = yesno
		return nil
	}
}

// Validate checks that the attester configuration is complete
func (a *Attester) Validate() error {
	errs := []error{}

	// Check a backend is configured
	if a.backend == nil {
		errs = append(errs, errors.New("attester has no backend defined"))
	}

	// Check we have attestation repos to read
	if len(a.Options.Repos) == 0 && !a.Options.InitGHCollector && !a.Options.InitNotesCollector {
		errs = append(errs, errors.New("no attestation repository configured"))
	}

	// Check we have a signature verifier
	if a.verifier == nil {
		errs = append(errs, errors.New("attester has no verifier"))
	}

	return errors.Join(errs...)
}

// NewAttester creates a new attester
func NewAttester(fn ...optFn) (*Attester, error) {
	attester := &Attester{
		Options: defaultAttesterOptions,
	}

	for _, f := range fn {
		if err := f(attester); err != nil {
			return nil, err
		}
	}

	// Check attester configuration
	if err := attester.Validate(); err != nil {
		return nil, err
	}

	return attester, nil
}

// createCurrentProvenance creates the provenance statement for the specified commit
// without any context from the previous provenance (if any).
func (a *Attester) createCurrentProvenance(ctx context.Context, branch *models.Branch, commit, prevCommit *models.Commit, opts *provenanceOptions) (*intoto.Statement, error) {
	// Get the active controls
	controlStatus, err := a.backend.GetBranchControlsAtCommit(ctx, branch, commit)
	if err != nil {
		return nil, err
	}

	if controlStatus == nil {
		return nil, errors.New("VCS backend returned a nil controlset")
	}

	// Build the provenance predicate
	curProvPred := provenance.SourceProvenancePred{
		PrevCommit:   prevCommit.SHA,
		RepoUri:      branch.Repository.GetHttpURL(),
		ActivityType: controlStatus.ActivityType,
		Actor:        controlStatus.ActorLogin,
		Branch:       branch.FullRef(),
		CreatedOn:    timestamppb.New(time.Now()),
		Controls:     controlStatus.ToProvenanceControls(),
	}

	addAttestationControls(&curProvPred, opts)

	return addPredToStatement(&curProvPred, provenance.SourceProvPredicateType, commit.SHA)
}

// provenanceOptions tunes how the source provenance of a commit is built.
type provenanceOptions struct {
	// vsaIssued is true when a VSA for the commit is generated together
	// with the provenance.
	vsaIssued bool

	// prevProvenance is the provenance of the previous commit. When set it
	// is used as is, the attestation stores are not queried for it.
	prevProvenance *provenance.SourceProvenancePred
}

// ProvenanceOption is a functional option for CreateSourceProvenance.
type ProvenanceOption func(*provenanceOptions)

// WithVSAIssued tells the attester that a VSA for the commit is being issued
// together with the provenance, which makes SLSA_SOURCE_SCS_VSA an active
// control of the revision.
func WithVSAIssued(yesno bool) ProvenanceOption {
	return func(o *provenanceOptions) {
		o.vsaIssued = yesno
	}
}

// WithPreviousProvenance hands the attester the provenance of the previous
// commit, instead of having it read from the attestation stores. Use it when
// attesting several commits in a row: the provenance of each one was just
// generated and the stores may not return it yet, or may never have it when
// the attestations are not pushed.
func WithPreviousProvenance(pred *provenance.SourceProvenancePred) ProvenanceOption {
	return func(o *provenanceOptions) {
		o.prevProvenance = pred
	}
}

// addAttestationControls adds to the predicate the controls that are satisfied
// by the attestations being generated for the commit. The VCS backend can only
// report them when the commit already has attestations, which is never the case
// the first time a revision is attested.
func addAttestationControls(pred *provenance.SourceProvenancePred, opts *provenanceOptions) {
	// At the very least provenance is available starting now. :)
	// ... indeed, but don't set the `since`` date because doing so breaks
	// checking against policies.
	// See https://github.com/slsa-framework/source-tool/issues/272
	if provenance.GetControl(pred, slsa.SLSA_SOURCE_SCS_PROVENANCE.String()) == nil {
		provenance.AddControl(pred,
			&provenance.Control{
				Name: slsa.SLSA_SOURCE_SCS_PROVENANCE.String(),
			},
		)
	}

	// Same for the VSA: every level requires it, but the commit cannot have
	// one before we attest it. Mark the control as active when the VSA is
	// about to be issued, otherwise no revision could ever go above the
	// level 1 fallback.
	if opts != nil && opts.vsaIssued &&
		provenance.GetControl(pred, slsa.SLSA_SOURCE_SCS_VSA.String()) == nil {
		provenance.AddControl(pred,
			&provenance.Control{
				Name: slsa.SLSA_SOURCE_SCS_VSA.String(),
			},
		)
	}
}

// SourceProvenanceStatement returns the statement that carries a source
// provenance predicate for a commit. Use it to handle provenance read from
// the attestation stores, which return the predicate, as provenance that was
// just created.
func SourceProvenanceStatement(pred *provenance.SourceProvenancePred, commit *models.Commit) (*intoto.Statement, error) {
	if pred == nil || commit == nil {
		return nil, errors.New("a predicate and a commit are required to build the statement")
	}
	return addPredToStatement(pred, provenance.SourceProvPredicateType, commit.SHA)
}

// addPredToStatement generates a new statement and adds the provenance predicate
func addPredToStatement(provPred proto.Message, predicateType, commit string) (*intoto.Statement, error) {
	predJson, err := protojson.MarshalOptions{
		Multiline: true,
		Indent:    "  ",
	}.Marshal(provPred)
	if err != nil {
		return nil, fmt.Errorf("marshaling predicate proto: %w", err)
	}

	sub := []*intoto.ResourceDescriptor{{
		Digest: map[string]string{models.DigestTypeGitCommit: commit},
	}}

	var predPb structpb.Struct
	err = protojson.Unmarshal(predJson, &predPb)
	if err != nil {
		return nil, err
	}

	statementPb := &intoto.Statement{
		Type:          intoto.StatementTypeUri,
		Subject:       sub,
		PredicateType: predicateType,
		Predicate:     &predPb,
	}

	return statementPb, nil
}
