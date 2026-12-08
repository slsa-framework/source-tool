// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	vsa "github.com/in-toto/attestation/go/predicates/vsa/v1"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	"github.com/policylabs/collector/filters"
	"github.com/policylabs/collector/repository/github"
	"github.com/policylabs/collector/repository/note"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/slsa-framework/source-tool/pkg/provenance"
	"github.com/slsa-framework/source-tool/pkg/slsa"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models"
)

func GetSourceProvPred(statement *intoto.Statement) (*provenance.SourceProvenancePred, error) {
	if statement == nil {
		return nil, errors.New("nil statement")
	}
	if !provenance.IsSourceProvPredicateType(statement.GetPredicateType()) {
		return nil, fmt.Errorf("unsupported predicate type: %s", statement.GetPredicateType())
	}
	if statement.GetPredicate() == nil {
		return nil, errors.New("nil predicate in statement")
	}
	predJson, err := protojson.Marshal(statement.GetPredicate())
	if err != nil {
		return nil, fmt.Errorf("cannot marshal predicate to JSON: %w", err)
	}

	var predStruct provenance.SourceProvenancePred
	// Using regular json.Unmarshal because this is just a regular struct.
	err = protojson.Unmarshal(predJson, &predStruct)
	if err != nil {
		return nil, fmt.Errorf("unmarshaling predicate: %w", err)
	}
	// It's valid for Controls to be empty if no controls are reported.
	// The policy evaluation logic will determine if this is acceptable.
	// For example, a policy might only require SLSA Level 1, which has no specific control requirements from this predicate.
	return &predStruct, nil
}

func GetTagProvPred(statement *intoto.Statement) (*provenance.TagProvenancePred, error) {
	if statement == nil {
		return nil, errors.New("nil statement")
	}
	if !provenance.IsTagProvPredicateType(statement.GetPredicateType()) {
		return nil, fmt.Errorf("unsupported predicate type: %s", statement.GetPredicateType())
	}
	if statement.GetPredicate() == nil {
		return nil, errors.New("nil predicate in statement")
	}
	predJson, err := protojson.Marshal(statement.GetPredicate())
	if err != nil {
		return nil, fmt.Errorf("cannot marshal predicate to JSON: %w", err)
	}

	var predStruct provenance.TagProvenancePred
	// Using regular json.Unmarshal because this is just a regular struct.
	err = protojson.Unmarshal(predJson, &predStruct)
	if err != nil {
		return nil, fmt.Errorf("unmarshaling predicate: %w", err)
	}
	// It's valid for Controls to be empty if no controls are reported.
	// The policy evaluation logic will determine if this is acceptable.
	// For example, a policy might only require SLSA Level 1, which has no specific control requirements from this predicate.
	return &predStruct, nil
}

func (a *Attester) getCollector(branch *models.Branch) (*collector.Agent, error) {
	// Reuse a single agent per repository so its attestation cache is shared
	// across the several reads we do for a revision (provenance, VSA, parent
	// commit). Without this, each read builds a fresh agent with an empty cache
	// and re-fetches the same git-notes data.
	key := branch.Repository.GetHttpURL()

	a.collectorMtx.Lock()
	defer a.collectorMtx.Unlock()

	if cached, ok := a.collectors[key]; ok {
		return cached, nil
	}

	if err := collector.LoadDefaultRepositoryTypes(); err != nil {
		return nil, err
	}
	agent, err := collector.New()
	if err != nil {
		return nil, err
	}

	var token string
	if a.Options.InitNotesCollector || a.Options.InitGHCollector {
		token, err = a.authenticator.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("fetching token from authenticator: %w", err)
		}
	}

	// These two require the authenticator token
	if a.Options.InitNotesCollector {
		repo, err := note.NewDynamic(
			note.DynamicRepoURL(branch.Repository.GetHttpURL()),
			note.WithHttpAuth("github", token),
		)
		if err != nil {
			return nil, fmt.Errorf("creating notes collector: %w", err)
		}

		if err := agent.AddRepository(repo); err != nil {
			return nil, err
		}
	}

	if a.Options.InitGHCollector {
		repo, err := github.New(
			github.WithRepo(branch.Repository.Path),
			github.WithToken(token),
		)
		if err != nil {
			return nil, fmt.Errorf("creating github collector: %w", err)
		}
		if err := agent.AddRepository(repo); err != nil {
			return nil, err
		}
	}

	for _, initString := range a.Options.Repos {
		if err := agent.AddRepositoryFromString(initString); err != nil {
			return nil, err
		}
	}

	if a.collectors == nil {
		a.collectors = map[string]*collector.Agent{}
	}
	a.collectors[key] = agent

	return agent, nil
}

// forgetCollector drops the collector agent memoized for the repository of the
// branch, and with it its cache. The cache keeps all the attestations it read
// for a commit: once a commit has any, new ones do not show up in later reads.
// Call it before reading again a commit whose attestations are being waited
// for.
func (a *Attester) forgetCollector(branch *models.Branch) {
	a.collectorMtx.Lock()
	defer a.collectorMtx.Unlock()
	delete(a.collectors, branch.Repository.GetHttpURL())
}

// attestationPoll is the time between two looks at the attestation stores
// while waiting for an attestation. A variable so tests do not wait.
var attestationPoll = 10 * time.Second

// waitForAttestation calls check every attestationPoll until it reports the
// attestation was found, it fails, or the wait is over. Each call to check
// reads the stores anew. It returns false when the wait ends without the
// attestation.
func (a *Attester) waitForAttestation(
	ctx context.Context, branch *models.Branch, wait time.Duration, check func() (bool, error),
) (bool, error) {
	deadline := time.Now().Add(wait)
	for time.Now().Add(attestationPoll).Before(deadline) {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(attestationPoll):
		}

		a.forgetCollector(branch)
		found, err := check()
		if err != nil || found {
			return found, err
		}
	}
	return false, nil
}

// GetRevisionVSA returns a revision's VSA attestation
func (a *Attester) GetRevisionVSA(ctx context.Context, branch *models.Branch, revision models.Revision) (attestation.Envelope, *vsa.VerificationSummary, error) {
	if revision.GetCommit() == nil {
		return nil, nil, errors.New("commit is nil")
	}
	c, err := a.getCollector(branch)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to get collector: %w", err)
	}

	// Configure the matcher to filter all the predicate types of the provenance
	matcher := &filters.PredicateTypeMatcher{
		PredicateTypes: map[attestation.PredicateType]struct{}{
			attestation.PredicateType("https://slsa.dev/verification_summary/v1"): {},
		},
	}

	var attErr error
	var atts []attestation.Envelope
	for i := 0; i <= int(a.Options.Retries); i++ {
		// Fetch the attestations from the configured repos
		atts, attErr = c.FetchAttestationsBySubject(
			ctx, []attestation.Subject{revision.GetCommit().ToResourceDescriptor()},
			collector.WithQuery(attestation.NewQuery().WithFilter(matcher)),
		)
		if attErr == nil {
			break
		}
		time.Sleep(time.Duration(i*5) * time.Second)
	}
	if attErr != nil {
		return nil, nil, fmt.Errorf("fetching attestations: %w", attErr)
	}

	if len(atts) == 0 {
		Debugf("no attestations returned from collector")
		return nil, nil, nil
	}

	// Range the attestations and find and validate that it matches our repo
	// and expected resources
	for _, att := range atts {
		// Verify the envelope signature and the signer identity. Any
		// attestations not signed by the expected workflow are discarded.
		if err := a.verifier.VerifyEnvelope(att); err != nil {
			Debugf("discarding VSA attestation: %v", err)
			continue
		}

		predicate := att.GetPredicate().GetParsed()
		vsaPred, ok := predicate.(*vsa.VerificationSummary)
		if !ok {
			// This should not happen
			continue
		}

		// Check the verifier ID is one we accept
		if !IsAcceptedVsaVerifierId(vsaPred.GetVerifier().GetId()) {
			Debugf("VSA verifier ID %q is not one of %v", vsaPred.GetVerifier().GetId(), AcceptedVsaVerifierIds)
			continue
		}

		// Check the VSA resource to ensure it is our repo
		cleanResourceUri := strings.TrimPrefix(vsaPred.GetResourceUri(), "git+")
		if branch.Repository.GetHttpURL() != "" && cleanResourceUri != branch.Repository.GetHttpURL() {
			Debugf("ResourceUri is %s but we want %s", cleanResourceUri, branch.Repository.GetHttpURL())
			continue
		}

		// And the verification is passed
		// 	// Is the result PASSED?
		if vsaPred.GetVerificationResult() != "PASSED" {
			Debugf("verificationResult is %s but must be 'PASSED'", vsaPred.GetVerificationResult())
			continue
		}

		return att, vsaPred, nil
	}

	// None of the collected attestations are valid
	return nil, nil, nil
}

// GetRevisionProvenance returns the provenance attestation for a commit by querying
// the configured collectors.
func (a *Attester) GetRevisionProvenance(ctx context.Context, branch *models.Branch, commit *models.Commit) (*provenance.SourceProvenancePred, error) {
	c, err := a.getCollector(branch)
	if err != nil {
		return nil, fmt.Errorf("unable to get collector: %w", err)
	}

	// Configure the matcher to filter all the predicate types of the provenance
	matcher := &filters.PredicateTypeMatcher{
		PredicateTypes: map[attestation.PredicateType]struct{}{
			attestation.PredicateType(provenance.SourceProvPredicateType):      {},
			attestation.PredicateType(provenance.SourceProvPredicateTypeDraft): {},
		},
	}

	var attErr error
	var atts []attestation.Envelope
	for i := 0; i <= int(a.Options.Retries); i++ {
		// Fetch the attestations from the configured repos
		atts, attErr = c.FetchAttestationsBySubject(
			ctx, []attestation.Subject{commit.ToResourceDescriptor()},
			collector.WithQuery(attestation.NewQuery().WithFilter(matcher)),
		)
		if attErr == nil {
			break
		}
		time.Sleep(time.Duration(i*5) * time.Second)
	}
	if attErr != nil {
		return nil, fmt.Errorf("fetching attestations: %w", attErr)
	}

	if len(atts) == 0 {
		Debugf("no attestations returned from collector")
		return nil, nil
	}

	// Now extract the provenance
	for _, att := range atts {
		// Verify the envelope signature and the signer identity. Any
		// attestations not signed by the expected workflow are discarded.
		if err := a.verifier.VerifyEnvelope(att); err != nil {
			Debugf("discarding provenance attestation: %v", err)
			continue
		}

		pred := &provenance.SourceProvenancePred{}
		if err = protojson.Unmarshal(att.GetPredicate().GetData(), pred); err == nil {
			return pred, nil
		}
	}
	if err == nil {
		// All fetched attestations failed signature/identity verification.
		return nil, nil
	}
	return nil, fmt.Errorf("unable to parse predicate: %w", err)
}

// earliestSince returns the earliest of the since dates of a control in the
// current and the previous provenance.
//
// A control may have no since date, as we don't always know when it was
// enabled. A missing date is not a date: it never wins over a known one and,
// when both are missing, the result has no date either. The Unix epoch counts
// as missing because earlier versions wrote it in place of a missing date.
func earliestSince(cur, prev *timestamppb.Timestamp) *timestamppb.Timestamp {
	curSet := cur != nil && cur.AsTime().Unix() != 0
	prevSet := prev != nil && prev.AsTime().Unix() != 0
	switch {
	case curSet && prevSet:
		return timestamppb.New(slsa.EarlierTime(cur.AsTime(), prev.AsTime()))
	case curSet:
		return cur
	case prevSet:
		return prev
	default:
		return nil
	}
}

// provenanceLookup returns the provenance of a commit, nil when it has none.
type provenanceLookup func(context.Context, *models.Commit) (*provenance.SourceProvenancePred, error)

// previousProvenance returns the provenance of prevCommit, the commit before
// the one being attested, to continue the provenance chain from it.
//
// When prevCommit has no provenance there are two cases, told apart by the
// commit before it:
//
//   - That commit has no provenance either (or there is no such commit): the
//     branch has no provenance chain yet. nil is returned and the caller
//     starts one.
//   - That commit has provenance: the branch has a chain and prevCommit is
//     missing from it. Most likely it is being attested right now by another
//     run, as when two pushes follow each other closely, so its provenance is
//     waited for. When it does not show up in time an error is returned:
//     going on would silently start the chain over and lose the dates the
//     controls have been in place since.
func (a *Attester) previousProvenance(
	ctx context.Context, branch *models.Branch, prevCommit *models.Commit, lookup provenanceLookup,
) (*provenance.SourceProvenancePred, error) {
	pred, err := lookup(ctx, prevCommit)
	if err != nil || pred != nil {
		return pred, err
	}

	// Is there a chain prevCommit should be part of?
	beforePrev, err := a.backend.GetPreviousCommit(ctx, branch, prevCommit)
	if err != nil || beforePrev == nil || beforePrev.SHA == "" {
		// There is no commit before it, or it is one we cannot tell the
		// previous commit of (a merge we do not attest, for example). Either
		// way no chain leads here.
		Debugf("no commit to look for a provenance chain before %s: %v", prevCommit.SHA, err)
		return nil, nil
	}
	chain, err := lookup(ctx, beforePrev)
	if err != nil {
		return nil, err
	}
	if chain == nil {
		return nil, nil
	}

	log.Printf(
		"Commit %s has no provenance yet but the one before it (%s) does, waiting up to %s for it",
		prevCommit.SHA, beforePrev.SHA, a.Options.PreviousProvenanceWait,
	)

	found, err := a.waitForAttestation(ctx, branch, a.Options.PreviousProvenanceWait, func() (bool, error) {
		var err error
		pred, err = lookup(ctx, prevCommit)
		return pred != nil, err
	})
	if err != nil || found {
		return pred, err
	}

	return nil, fmt.Errorf(
		"previous commit %s has no provenance after waiting %s, but the commit before it (%s) does: "+
			"attest it first, or attest it together with this one as a commit range starting at %s",
		prevCommit.SHA, a.Options.PreviousProvenanceWait, beforePrev.SHA, beforePrev.SHA,
	)
}

// CreateSourceProvenance creates the provenance statement of a commit. The
// since dates of its controls are carried over from the provenance of the
// previous commit, when it has one. That provenance is read from the
// attestation stores unless it is passed with WithPreviousProvenance.
//
// When the previous commit has no provenance but the branch has a provenance
// chain, its provenance is waited for (see AttesterOptions) and the call fails
// when it does not show up. See previousProvenance.
func (a *Attester) CreateSourceProvenance(ctx context.Context, branch *models.Branch, commit *models.Commit, fn ...ProvenanceOption) (*intoto.Statement, error) {
	opts := &provenanceOptions{}
	for _, f := range fn {
		f(opts)
	}

	// Get the previous commit
	prevCommit, err := a.backend.GetPreviousCommit(ctx, branch, commit)
	if err != nil {
		return nil, fmt.Errorf("getting previous commit: %w", err)
	}

	// Source provenance is based on
	// 1. The current control situation (we assume 'commit' has _just_ occurred).
	// 2. How long the properties have been enforced according to the previous provenance.
	curProv, err := a.createCurrentProvenance(ctx, branch, commit, prevCommit, opts)
	if err != nil {
		return nil, fmt.Errorf("creating provenance predicate: %w", err)
	}

	// The caller may already have the provenance of the previous commit,
	// otherwise look for it in the attestation stores.
	prevProvPred := opts.prevProvenance
	if prevProvPred == nil {
		prevProvPred, err = a.previousProvenance(
			ctx, branch, prevCommit,
			func(ctx context.Context, c *models.Commit) (*provenance.SourceProvenancePred, error) {
				return a.GetRevisionProvenance(ctx, branch, c)
			},
		)
		if err != nil {
			return nil, err
		}
	}

	// No prior provenance found, so we just go with current.
	// if prevProvStmt == nil || prevProvPred == nil {
	if prevProvPred == nil {
		// This is the first commit attested in the branch, or the first one
		// after commits that were not attested.
		log.Printf(
			"No provenance found on previous commit %s, starting a new provenance chain at %s",
			prevCommit.SHA, commit.SHA,
		)
		return curProv, nil
	}

	curProvPred, err := GetSourceProvPred(curProv)
	if err != nil {
		return nil, err
	}

	// There was prior provenance, so update the Since field for each property
	// to the oldest encountered.
	for i, curControl := range curProvPred.GetControls() {
		prevControl := provenance.GetControl(prevProvPred, curControl.GetName())
		// No prior version of this control
		if prevControl == nil {
			continue
		}
		curControl.Since = earliestSince(curControl.GetSince(), prevControl.GetSince())
		// Update the value.
		curProvPred.Controls[i] = curControl
	}

	return addPredToStatement(curProvPred, provenance.SourceProvPredicateType, commit.SHA)
}

// CreateTagProvenance creates a provenance statement for a tag.
func (a *Attester) CreateTagProvenance(ctx context.Context, branch *models.Branch, tag *models.Tag, actor string) (*intoto.Statement, error) {
	if tag.Commit == nil {
		return nil, fmt.Errorf("tag does not have its commit set")
	}

	// 1. Check that the tag hygiene control is still enabled and how long it's been enabled, store it in the prov.
	// 2. Get a VSA associated with this commit, if any.
	// 3. Record the levels and branches covered by that VSA in the provenance.
	controls, err := a.backend.GetTagControls(ctx, branch, tag)
	if err != nil {
		return nil, fmt.Errorf("getting tag controls: %w", err)
	}

	// Find the most recent VSA for this commit. Any reference is OK.
	// TODO: in the future get all of them.
	// TODO: we should actually verify this vsa: https://github.com/slsa-framework/source-tool/issues/148
	vsaAtt, vsaPred, err := a.GetRevisionVSA(ctx, branch, tag.Commit) // Aqui antes era: ghcontrol.AnyReference
	if err != nil {
		return nil, fmt.Errorf("error fetching VSA when creating tag provenance %w", err)
	}

	// When a tag is pushed together with its commit, the commit may still be
	// in the process of being attested: give its VSA some time to show up.
	if vsaAtt == nil && a.Options.TaggedCommitVSAWait > 0 {
		log.Printf(
			"Tagged commit %s has no VSA yet, waiting up to %s for it",
			tag.Commit.SHA, a.Options.TaggedCommitVSAWait,
		)
		_, err = a.waitForAttestation(ctx, branch, a.Options.TaggedCommitVSAWait, func() (bool, error) {
			var err error
			vsaAtt, vsaPred, err = a.GetRevisionVSA(ctx, branch, tag.Commit)
			return vsaAtt != nil, err
		})
		if err != nil {
			return nil, fmt.Errorf("error waiting for the VSA of the tagged commit: %w", err)
		}
	}

	if vsaAtt == nil {
		// TODO: If there's not a VSA, should we still issue provenance?
		// No VSA for the tagged commit, even after waiting for it: return a
		// nil statement so the caller can report it. This usually means the
		// commit's source provenance was never generated (or could not be
		// read).
		Debugf("no VSA found for tagged commit %s, cannot build tag provenance", tag.Commit.SHA)
		return nil, nil
	}

	vsaRefs, err := GetSourceRefsForCommit(vsaAtt, tag.Commit)
	if err != nil {
		return nil, fmt.Errorf("error getting source refs from vsa %w", err)
	}

	curProvPred := provenance.TagProvenancePred{
		RepoUri:   branch.Repository.GetHttpURL(),
		Actor:     actor,
		Tag:       tag.Name,
		CreatedOn: timestamppb.Now(),
		Controls:  controls.ToProvenanceControls(),
		VsaSummaries: []*provenance.VsaSummary{
			{
				SourceRefs:     vsaRefs,
				VerifiedLevels: vsaPred.GetVerifiedLevels(),
			},
		},
	}

	return addPredToStatement(&curProvPred, provenance.TagProvPredicateType, tag.Commit.SHA)
}

// FetchedEnvelope carries an attestation fetched for a revision together with
// its predicate type, its serialized predicate data, the envelope as stored in
// the backing system, and the result of verifying its signature and signer
// identity.
type FetchedEnvelope struct {
	PredicateType string
	Data          []byte
	Raw           []byte
	VerifyErr     error
}

// Predicate type sets used when fetching attestations for a revision.
var (
	ProvenancePredicateTypes = []attestation.PredicateType{
		attestation.PredicateType(provenance.SourceProvPredicateType),
		attestation.PredicateType(provenance.TagProvPredicateType),
		attestation.PredicateType(provenance.SourceProvPredicateTypeDraft),
		attestation.PredicateType(provenance.TagProvPredicateTypeDraft),
	}
	VSAPredicateTypes = []attestation.PredicateType{
		attestation.PredicateType(VsaPredicateType),
	}
)

// FetchRevisionAttestations returns the attestations stored for a commit that
// match any of the given predicate types. Unlike GetRevisionVSA and
// GetRevisionProvenance it does not discard envelopes that fail verification.
// Each returned entry carries the result of verifying it so callers can decide
// what to do with an attestation that fails.
func (a *Attester) FetchRevisionAttestations(ctx context.Context, branch *models.Branch, commit *models.Commit, predicateTypes ...attestation.PredicateType) ([]FetchedEnvelope, error) {
	if commit == nil {
		return nil, errors.New("commit is nil")
	}
	c, err := a.getCollector(branch)
	if err != nil {
		return nil, fmt.Errorf("unable to get collector: %w", err)
	}

	types := map[attestation.PredicateType]struct{}{}
	for _, pt := range predicateTypes {
		types[pt] = struct{}{}
	}
	matcher := &filters.PredicateTypeMatcher{PredicateTypes: types}

	atts, err := c.FetchAttestationsBySubject(
		ctx, []attestation.Subject{commit.ToResourceDescriptor()},
		collector.WithQuery(attestation.NewQuery().WithFilter(matcher)),
	)
	if err != nil {
		return nil, fmt.Errorf("fetching attestations: %w", err)
	}

	result := make([]FetchedEnvelope, 0, len(atts))
	for _, att := range atts {
		pred := att.GetPredicate()
		if pred == nil {
			continue
		}
		// Serializing the envelope reproduces its stored form: the storers
		// write envelopes with json.Marshal too.
		raw, err := json.Marshal(att)
		if err != nil {
			return nil, fmt.Errorf("serializing envelope: %w", err)
		}
		result = append(result, FetchedEnvelope{
			PredicateType: string(pred.GetType()),
			Data:          pred.GetData(),
			Raw:           raw,
			VerifyErr:     a.verifier.VerifyEnvelope(att),
		})
	}
	return result, nil
}
