// SPDX-FileCopyrightText: Copyright 2025 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/policylabs/collector"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/slsa-framework/source-tool/pkg/provenance"
	"github.com/slsa-framework/source-tool/pkg/slsa"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models/modelsfakes"
)

// The predicate getters must read statements issued under the current v1
// predicate types as well as under the draft types source-tool used before
// the promotion, since attestations already stored under them remain valid.
func TestGetSourceProvPredPredicateTypes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		predicateType string
		wantErr       bool
	}{
		{"v1", provenance.SourceProvPredicateType, false},
		{"draft", provenance.SourceProvPredicateTypeDraft, false},
		{"tag type", provenance.TagProvPredicateType, true},
		{"unknown", "https://example.com/other/v1", true},
		{"empty", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pred := &provenance.SourceProvenancePred{
				PrevCommit: "abc",
				RepoUri:    "https://github.com/example/repo",
				Controls:   []*provenance.Control{{Name: "TEST_CONTROL"}},
			}
			stmt, err := addPredToStatement(pred, tc.predicateType, "deadbeef")
			require.NoError(t, err)

			got, err := GetSourceProvPred(stmt)
			if tc.wantErr {
				require.Error(t, err)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, pred.GetPrevCommit(), got.GetPrevCommit())
			require.Equal(t, pred.GetRepoUri(), got.GetRepoUri())
			require.Len(t, got.GetControls(), 1)
			require.Equal(t, "TEST_CONTROL", got.GetControls()[0].GetName())
		})
	}
}

func TestGetTagProvPredPredicateTypes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		predicateType string
		wantErr       bool
	}{
		{"v1", provenance.TagProvPredicateType, false},
		{"draft", provenance.TagProvPredicateTypeDraft, false},
		{"source type", provenance.SourceProvPredicateType, true},
		{"unknown", "https://example.com/other/v1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pred := &provenance.TagProvenancePred{
				RepoUri: "https://github.com/example/repo",
				Tag:     "refs/tags/v1.0.0",
			}
			stmt, err := addPredToStatement(pred, tc.predicateType, "deadbeef")
			require.NoError(t, err)

			got, err := GetTagProvPred(stmt)
			if tc.wantErr {
				require.Error(t, err)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, pred.GetTag(), got.GetTag())
			require.Equal(t, pred.GetRepoUri(), got.GetRepoUri())
		})
	}
}

// New statements are always issued under the v1 predicate types.
func TestWritersEmitV1PredicateTypes(t *testing.T) {
	t.Parallel()
	require.Equal(t, "https://github.com/slsa-framework/source-tool/source-provenance/v1", provenance.SourceProvPredicateType)
	require.Equal(t, "https://github.com/slsa-framework/source-tool/tag-provenance/v1", provenance.TagProvPredicateType)
	require.True(t, provenance.IsSourceProvPredicateType(provenance.SourceProvPredicateTypeDraft))
	require.True(t, provenance.IsTagProvPredicateType(provenance.TagProvPredicateTypeDraft))
	require.False(t, provenance.IsSourceProvPredicateType(provenance.TagProvPredicateType))
}

func TestEarliestSince(t *testing.T) {
	t.Parallel()
	older := timestamppb.New(time.Date(2025, 1, 26, 2, 23, 18, 0, time.UTC))
	newer := timestamppb.New(time.Date(2026, 11, 22, 16, 25, 6, 0, time.UTC))
	epoch := timestamppb.New(time.Unix(0, 0))

	for _, tc := range []struct {
		name      string
		cur, prev *timestamppb.Timestamp
		expect    *timestamppb.Timestamp
	}{
		{name: "previous-is-older", cur: newer, prev: older, expect: older},
		{name: "current-is-older", cur: older, prev: newer, expect: older},
		{name: "no-current-date", cur: nil, prev: older, expect: older},
		{name: "no-previous-date", cur: newer, prev: nil, expect: newer},
		{name: "no-dates", cur: nil, prev: nil, expect: nil},
		// Provenance issued by earlier versions has the epoch where a
		// date was missing. It must not be carried over.
		{name: "epoch-in-previous", cur: newer, prev: epoch, expect: newer},
		{name: "epoch-in-current", cur: epoch, prev: older, expect: older},
		{name: "epoch-in-both", cur: epoch, prev: epoch, expect: nil},
		{name: "epoch-and-no-date", cur: nil, prev: epoch, expect: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := earliestSince(tc.cur, tc.prev)
			if tc.expect == nil {
				require.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			require.True(t, tc.expect.AsTime().Equal(got.AsTime()), "got %v", got.AsTime())
		})
	}
}

// When several commits are attested in a row, the provenance of each one is
// handed over to the next: it must be used instead of what the stores have.
func TestCreateSourceProvenanceWithPreviousProvenance(t *testing.T) {
	t.Parallel()

	now := time.Now()
	earlier := now.Add(-48 * time.Hour)

	backend := &modelsfakes.FakeVcsBackend{}
	backend.GetPreviousCommitReturns(&models.Commit{SHA: "parent"}, nil)
	backend.GetBranchControlsAtCommitReturns(&slsa.ControlSet{
		Controls: []*slsa.Control{
			{Name: slsa.SLSA_SOURCE_SCS_CONTINUITY, State: slsa.StateActive, Since: &now},
			{Name: slsa.SLSA_SOURCE_SCS_PROTECTED_REFS, State: slsa.StateActive, Since: &now},
		},
	}, nil)

	// No stores are configured: the previous provenance can only come from
	// the option.
	attester := &Attester{backend: backend}
	branch := &models.Branch{
		Name:       "main",
		Repository: &models.Repository{Hostname: "github.com", Path: "org/repo"},
	}

	prev := &provenance.SourceProvenancePred{}
	provenance.AddControl(prev, &provenance.Control{
		Name:  slsa.SLSA_SOURCE_SCS_CONTINUITY.String(),
		Since: timestamppb.New(earlier),
	})

	stmt, err := attester.CreateSourceProvenance(
		t.Context(), branch, &models.Commit{SHA: "child"}, WithPreviousProvenance(prev),
	)
	require.NoError(t, err)

	pred, err := GetSourceProvPred(stmt)
	require.NoError(t, err)
	require.Equal(t, "parent", pred.GetPrevCommit())

	// The control in the previous provenance keeps its date
	continuity := provenance.GetControl(pred, slsa.SLSA_SOURCE_SCS_CONTINUITY.String())
	require.NotNil(t, continuity)
	require.Equal(t, earlier.Unix(), continuity.GetSince().AsTime().Unix())

	// ... the one it does not have starts now.
	protected := provenance.GetControl(pred, slsa.SLSA_SOURCE_SCS_PROTECTED_REFS.String())
	require.NotNil(t, protected)
	require.Equal(t, now.Unix(), protected.GetSince().AsTime().Unix())
}

func TestPreviousProvenance(t *testing.T) {
	// Not parallel: it shortens the package's poll interval.
	origPoll := attestationPoll
	attestationPoll = time.Millisecond
	t.Cleanup(func() { attestationPoll = origPoll })

	branch := &models.Branch{Name: "main", Repository: &models.Repository{}}
	prov := &provenance.SourceProvenancePred{Branch: "refs/heads/main"}

	// The poll itself, as the wait for the VSA of a tagged commit uses it.
	t.Run("wait-for-attestation", func(t *testing.T) {
		attester := &Attester{}

		calls := 0
		found, err := attester.waitForAttestation(t.Context(), branch, time.Second, func() (bool, error) {
			calls++
			return calls == 3, nil
		})
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, 3, calls)

		// The wait ends without it
		found, err = attester.waitForAttestation(t.Context(), branch, 20*time.Millisecond, func() (bool, error) {
			return false, nil
		})
		require.NoError(t, err)
		require.False(t, found)

		// No wait, no reads
		calls = 0
		found, err = attester.waitForAttestation(t.Context(), branch, 0, func() (bool, error) {
			calls++
			return true, nil
		})
		require.NoError(t, err)
		require.False(t, found)
		require.Equal(t, 0, calls)

		_, err = attester.waitForAttestation(t.Context(), branch, time.Second, func() (bool, error) {
			return false, errors.New("store is down")
		})
		require.ErrorContains(t, err, "store is down")
	})

	// Every read of a wait has to reach the stores: the cached agent is gone.
	t.Run("wait-drops-the-cached-collector", func(t *testing.T) {
		repo := &models.Repository{Hostname: "github.com", Path: "org/repo"}
		cached := &models.Branch{Name: "main", Repository: repo}
		attester := &Attester{collectors: map[string]*collector.Agent{repo.GetHttpURL(): {}}}

		_, err := attester.waitForAttestation(t.Context(), cached, time.Second, func() (bool, error) {
			return true, nil
		})
		require.NoError(t, err)
		require.Empty(t, attester.collectors)
	})

	// root <- before <- prev <- (the commit being attested)
	history := func(_ context.Context, _ *models.Branch, c *models.Commit) (*models.Commit, error) {
		switch c.SHA {
		case "prev":
			return &models.Commit{SHA: "before"}, nil
		case "before":
			return &models.Commit{SHA: "root"}, nil
		default:
			return nil, errors.New("there is no commit earlier")
		}
	}

	// lookupOf returns a lookup that serves the provenance of the commits in
	// attested. A commit mapped to n > 0 only has it from its nth lookup on.
	lookupOf := func(attested map[string]int) (provenanceLookup, map[string]int) {
		calls := map[string]int{}
		return func(_ context.Context, c *models.Commit) (*provenance.SourceProvenancePred, error) {
			calls[c.SHA]++
			after, ok := attested[c.SHA]
			if !ok || calls[c.SHA] < after {
				return nil, nil
			}
			return prov, nil
		}, calls
	}

	newAttester := func(wait time.Duration) (*Attester, *modelsfakes.FakeVcsBackend) {
		backend := &modelsfakes.FakeVcsBackend{}
		backend.GetPreviousCommitStub = history
		return &Attester{
			backend: backend,
			Options: AttesterOptions{PreviousProvenanceWait: wait},
		}, backend
	}

	t.Run("previous-attested", func(t *testing.T) {
		attester, backend := newAttester(time.Second)
		lookup, calls := lookupOf(map[string]int{"prev": 1})
		pred, err := attester.previousProvenance(t.Context(), branch, &models.Commit{SHA: "prev"}, lookup)
		require.NoError(t, err)
		require.NotNil(t, pred)
		// Nothing else is looked at
		require.Equal(t, 1, calls["prev"])
		require.Equal(t, 0, backend.GetPreviousCommitCallCount())
	})

	t.Run("no-chain-yet", func(t *testing.T) {
		attester, _ := newAttester(time.Second)
		lookup, calls := lookupOf(map[string]int{})
		pred, err := attester.previousProvenance(t.Context(), branch, &models.Commit{SHA: "prev"}, lookup)
		require.NoError(t, err)
		require.Nil(t, pred)
		// A new chain starts without waiting
		require.Equal(t, 1, calls["prev"])
	})

	t.Run("previous-is-first-commit", func(t *testing.T) {
		attester, _ := newAttester(time.Second)
		lookup, _ := lookupOf(map[string]int{})
		pred, err := attester.previousProvenance(t.Context(), branch, &models.Commit{SHA: "root"}, lookup)
		require.NoError(t, err)
		require.Nil(t, pred)
	})

	t.Run("previous-shows-up", func(t *testing.T) {
		attester, _ := newAttester(time.Second)
		// The provenance of prev is there the third time it is looked for
		lookup, calls := lookupOf(map[string]int{"before": 1, "prev": 3})
		pred, err := attester.previousProvenance(t.Context(), branch, &models.Commit{SHA: "prev"}, lookup)
		require.NoError(t, err)
		require.NotNil(t, pred)
		require.Equal(t, 3, calls["prev"])
	})

	t.Run("previous-never-shows-up", func(t *testing.T) {
		attester, _ := newAttester(20 * time.Millisecond)
		lookup, calls := lookupOf(map[string]int{"before": 1})
		pred, err := attester.previousProvenance(t.Context(), branch, &models.Commit{SHA: "prev"}, lookup)
		require.ErrorContains(t, err, "previous commit prev has no provenance")
		require.Nil(t, pred)
		require.Greater(t, calls["prev"], 1)
	})

	t.Run("no-wait", func(t *testing.T) {
		attester, _ := newAttester(0)
		lookup, calls := lookupOf(map[string]int{"before": 1})
		_, err := attester.previousProvenance(t.Context(), branch, &models.Commit{SHA: "prev"}, lookup)
		require.Error(t, err)
		require.Equal(t, 1, calls["prev"])
	})

	t.Run("context-done", func(t *testing.T) {
		attester, _ := newAttester(time.Minute)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		lookup, _ := lookupOf(map[string]int{"before": 1})
		_, err := attester.previousProvenance(ctx, branch, &models.Commit{SHA: "prev"}, lookup)
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("lookup-fails", func(t *testing.T) {
		attester, _ := newAttester(time.Second)
		_, err := attester.previousProvenance(
			t.Context(), branch, &models.Commit{SHA: "prev"},
			func(context.Context, *models.Commit) (*provenance.SourceProvenancePred, error) {
				return nil, errors.New("store is down")
			},
		)
		require.ErrorContains(t, err, "store is down")
	})
}
