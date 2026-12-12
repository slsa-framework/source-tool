// SPDX-FileCopyrightText: Copyright 2025 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package sourcetool

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/slsa-framework/source-tool/pkg/provenance"
	"github.com/slsa-framework/source-tool/pkg/slsa"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models/modelsfakes"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/sourcetoolfakes"
)

func TestFindProvenanceWorkflows(t *testing.T) {
	t.Parallel()
	t.Run("success", func(t *testing.T) {
		t.Parallel()
		backend := &modelsfakes.FakeVcsBackend{}
		backend.FindProvenanceWorkflowsReturns([]*models.ProvenanceWorkflow{
			{Path: ".github/workflows/slsa.yml", LegacyActionsRepos: []string{"slsa-framework/source-actions"}},
		}, nil)
		tool := &Tool{backend: backend}
		res, err := tool.FindProvenanceWorkflows(t.Context(), &models.Branch{Name: "main", Repository: &models.Repository{}})
		require.NoError(t, err)
		require.Len(t, res, 1)
		require.True(t, res[0].IsLegacy())
		require.Equal(t, 1, backend.FindProvenanceWorkflowsCallCount())
	})
	t.Run("no-repository", func(t *testing.T) {
		t.Parallel()
		backend := &modelsfakes.FakeVcsBackend{}
		tool := &Tool{backend: backend}
		_, err := tool.FindProvenanceWorkflows(t.Context(), &models.Branch{Name: "main"})
		require.Error(t, err)
		require.Equal(t, 0, backend.FindProvenanceWorkflowsCallCount())
	})
	t.Run("backend-fails", func(t *testing.T) {
		t.Parallel()
		backend := &modelsfakes.FakeVcsBackend{}
		backend.FindProvenanceWorkflowsReturns(nil, errors.New("failed badly"))
		tool := &Tool{backend: backend}
		_, err := tool.FindProvenanceWorkflows(t.Context(), &models.Branch{Name: "main", Repository: &models.Repository{}})
		require.Error(t, err)
	})
}

func TestGetBranchControls(t *testing.T) {
	t.Parallel()
	t.Run("GetActiveControls-success", func(t *testing.T) {
		t.Parallel()
		i := &sourcetoolfakes.FakeToolImplementation{}
		i.GetPolicyStatusReturns(&slsa.Control{}, nil)
		i.GetBranchControlsReturns(&slsa.ControlSet{
			RepoUri: "github.com/ok/repo",
			Branch:  "main",
			Controls: []*slsa.Control{
				{
					Name:    slsa.SLSA_SOURCE_SCS_CONTINUITY,
					State:   slsa.StateNotEnabled,
					Message: "Continuity enforced",
				},
			},
		}, nil)
		tool := &Tool{
			impl: i,
		}
		res, err := tool.GetBranchControls(t.Context(), &models.Branch{Repository: &models.Repository{}})
		require.NoError(t, err)
		require.NotNil(t, res)
		// This always has one more as we add the synyhetic policy check
		require.Len(t, res.Controls, 2)
	})
	t.Run("GetActiveControls-fails", func(t *testing.T) {
		t.Parallel()
		i := &sourcetoolfakes.FakeToolImplementation{}
		i.GetBranchControlsReturns(nil, errors.New("failed badly"))
		tool := &Tool{
			impl: i,
		}
		_, err := tool.GetBranchControls(t.Context(), &models.Branch{})
		require.Error(t, err)
	})
}

func TestConfigureControls(t *testing.T) {
	t.Parallel()
	syntErr := errors.New("synthetic error")
	for _, tc := range []struct {
		name     string
		mustErr  bool
		controls []models.ControlConfiguration
		prepare  func(t *testing.T) toolImplementation
	}{
		{
			name: "success", mustErr: false,
			controls: []models.ControlConfiguration{models.CONFIG_BRANCH_RULES},
			prepare: func(t *testing.T) toolImplementation {
				t.Helper()
				i := &sourcetoolfakes.FakeToolImplementation{}
				return i
			},
		},
		{
			name: "CheckPolicyFork-fails", mustErr: true,
			controls: []models.ControlConfiguration{models.CONFIG_POLICY},
			prepare: func(t *testing.T) toolImplementation {
				t.Helper()
				i := &sourcetoolfakes.FakeToolImplementation{}
				i.CheckPolicyForkReturns(syntErr)
				return i
			},
		},
		{
			name: "CreatePolicyPR-fails", mustErr: true,
			controls: []models.ControlConfiguration{models.CONFIG_POLICY},
			prepare: func(t *testing.T) toolImplementation {
				t.Helper()
				i := &sourcetoolfakes.FakeToolImplementation{}
				i.CreatePolicyPRReturns(nil, syntErr)
				return i
			},
		},
		{
			name: "ConfigureControls-fails", mustErr: true,
			controls: []models.ControlConfiguration{models.CONFIG_GEN_PROVENANCE},
			prepare: func(t *testing.T) toolImplementation {
				t.Helper()
				i := &sourcetoolfakes.FakeToolImplementation{}
				i.ConfigureControlsReturns(nil, syntErr)
				return i
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			i := tc.prepare(t)
			tool := Tool{
				impl: i,
			}

			err := tool.ConfigureControls(t.Context(), &models.Repository{}, []*models.Branch{{}}, tc.controls)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestFindPolicyPR(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		mustErr bool
		expect  *models.PullRequest
		prepare func(t *testing.T) toolImplementation
	}{
		{
			"normal", false, nil, func(t *testing.T) toolImplementation {
				t.Helper()
				i := sourcetoolfakes.FakeToolImplementation{}
				return &i
			},
		},
		{
			"search-pr-fails", true, nil, func(t *testing.T) toolImplementation {
				t.Helper()
				i := sourcetoolfakes.FakeToolImplementation{}
				i.SearchPullRequestReturns(nil, errors.New("failed"))
				return &i
			},
		},
		{
			"pr-is-zero", false, nil, func(t *testing.T) toolImplementation {
				t.Helper()
				i := sourcetoolfakes.FakeToolImplementation{}
				i.SearchPullRequestReturns(nil, nil)
				return &i
			},
		},
		{
			"pr-is-found", false, &models.PullRequest{
				Repo: &models.Repository{
					Hostname:      "github.com",
					Path:          "slsa-framework/source-tool",
					DefaultBranch: "",
				},
				Number: 10,
				Title:  "Pull Request",
				Body:   "Here",
			}, func(t *testing.T) toolImplementation {
				t.Helper()
				i := sourcetoolfakes.FakeToolImplementation{}
				i.SearchPullRequestReturns(&models.PullRequest{
					Repo: &models.Repository{
						Hostname:      "github.com",
						Path:          "slsa-framework/source-tool",
						DefaultBranch: "",
					},
					Number: 10,
					Title:  "Pull Request",
					Body:   "Here",
				}, nil)
				return &i
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tool := Tool{
				impl: tc.prepare(t),
			}

			prd, err := tool.FindPolicyPR(t.Context(), &models.Repository{})
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, prd)
		})
	}
}

func TestCheckPolicyFork(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		mustErr bool
		expect  bool
		prepare func(t *testing.T) toolImplementation
	}{
		{
			"normal", false, true, func(t *testing.T) toolImplementation {
				t.Helper()
				i := sourcetoolfakes.FakeToolImplementation{}
				return &i
			},
		},
		{
			"call-fails", true, true, func(t *testing.T) toolImplementation {
				t.Helper()
				i := sourcetoolfakes.FakeToolImplementation{}
				i.CheckPolicyForkReturns(errors.New("some error"))
				return &i
			},
		},
		{
			"not-found", false, false, func(t *testing.T) toolImplementation {
				t.Helper()
				i := sourcetoolfakes.FakeToolImplementation{}
				i.CheckPolicyForkReturns(errors.New("404 Not Found"))
				return &i
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tool := Tool{impl: tc.prepare(t)}
			found, err := tool.CheckPolicyRepoFork(t.Context())
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, found)
		})
	}
}

func TestCreatePolicyRepoFork(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		getSut  func(t *testing.T) toolImplementation
		mustErr bool
	}{
		{"normal", func(t *testing.T) toolImplementation {
			t.Helper()
			timp := &sourcetoolfakes.FakeToolImplementation{}
			timp.CreateRepositoryForkReturns(nil)
			return timp
		}, false},
		{"create-fork-fails", func(t *testing.T) toolImplementation {
			t.Helper()
			timp := &sourcetoolfakes.FakeToolImplementation{}
			timp.CreateRepositoryForkReturns(errors.New("error"))
			return timp
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			impl := tt.getSut(t)
			tool, err := New()
			require.NoError(t, err)
			tool.impl = impl
			err = tool.CreatePolicyRepoFork(t.Context())
			if tt.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestOnboardRepository(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		impl    func(t *testing.T) toolImplementation
		backend func(t *testing.T) models.VcsBackend
		mustErr bool
	}{
		{
			name: "normal",
			impl: func(t *testing.T) toolImplementation {
				t.Helper()
				timp := &sourcetoolfakes.FakeToolImplementation{}
				timp.VerifyOptionsForFullOnboardReturns(nil)
				return timp
			},
			backend: func(t *testing.T) models.VcsBackend {
				t.Helper()
				return &modelsfakes.FakeVcsBackend{}
			},
			mustErr: false,
		},
		{
			name: "get-verifyoptions-fails",
			impl: func(t *testing.T) toolImplementation {
				t.Helper()
				timp := &sourcetoolfakes.FakeToolImplementation{}
				timp.VerifyOptionsForFullOnboardReturns(errors.New("onboarderr"))
				return timp
			},
			backend: func(t *testing.T) models.VcsBackend {
				t.Helper()
				return &modelsfakes.FakeVcsBackend{}
			},
			mustErr: true,
		},
		{
			name: "backend-configure-controls-fails",
			impl: func(t *testing.T) toolImplementation {
				t.Helper()
				timp := &sourcetoolfakes.FakeToolImplementation{}
				timp.VerifyOptionsForFullOnboardReturns(nil)
				return timp
			},
			backend: func(t *testing.T) models.VcsBackend {
				t.Helper()
				bend := &modelsfakes.FakeVcsBackend{}
				bend.ConfigureControlsReturns(errors.New("configure-error"))
				return bend
			},
			mustErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tool := &Tool{
				impl:    tt.impl(t),
				backend: tt.backend(t),
			}
			err := tool.OnboardRepository(t.Context(), &models.Repository{Path: "example/repo"}, []*models.Branch{{Name: "main"}})
			if tt.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// reportingBackend is a VCS backend that reports what it did when configuring
// the controls.
type reportingBackend struct {
	modelsfakes.FakeVcsBackend
	results []*models.ControlConfigurationResult
}

func (rb *reportingBackend) ConfigureControlsWithResults(
	*models.Repository, []*models.Branch, []models.ControlConfiguration,
) ([]*models.ControlConfigurationResult, error) {
	return rb.results, nil
}

func TestConfigureControlsWithResults(t *testing.T) {
	t.Parallel()
	repo := &models.Repository{Hostname: "github.com", Path: "example/repo"}
	branches := []*models.Branch{{Name: "main", Repository: repo}}

	t.Run("reporting-backend", func(t *testing.T) {
		t.Parallel()
		backend := &reportingBackend{
			results: []*models.ControlConfigurationResult{
				{Config: models.CONFIG_GEN_PROVENANCE, Message: "nothing to do"},
			},
		}
		tool := Tool{impl: &defaultToolImplementation{}, backend: backend}

		results, err := tool.ConfigureControlsWithResults(
			t.Context(), repo, branches, []models.ControlConfiguration{models.CONFIG_GEN_PROVENANCE},
		)
		require.NoError(t, err)
		require.Equal(t, backend.results, results)
		require.Zero(t, backend.ConfigureControlsCallCount())
	})

	t.Run("non-reporting-backend", func(t *testing.T) {
		t.Parallel()
		backend := &modelsfakes.FakeVcsBackend{}
		tool := Tool{impl: &defaultToolImplementation{}, backend: backend}

		results, err := tool.ConfigureControlsWithResults(
			t.Context(), repo, branches, []models.ControlConfiguration{models.CONFIG_BRANCH_RULES},
		)
		require.NoError(t, err)
		require.Empty(t, results)
		require.Equal(t, 1, backend.ConfigureControlsCallCount())
	})

	t.Run("policy-pull-request", func(t *testing.T) {
		t.Parallel()
		pr := &models.PullRequest{
			Number: 12,
			Repo:   &models.Repository{Hostname: "github.com", Path: "example/policy"},
		}
		impl := &sourcetoolfakes.FakeToolImplementation{}
		impl.CreatePolicyPRReturns(pr, nil)
		tool := Tool{impl: impl, backend: &modelsfakes.FakeVcsBackend{}}

		results, err := tool.ConfigureControlsWithResults(
			t.Context(), repo, branches, []models.ControlConfiguration{models.CONFIG_POLICY},
		)
		require.NoError(t, err)
		require.Len(t, results, 1)
		require.Equal(t, models.CONFIG_POLICY, results[0].Config)
		require.True(t, results[0].Changed)
		require.Equal(t, pr, results[0].PullRequest)
		require.Contains(t, results[0].Message, "https://github.com/example/policy/pull/12")
	})
}

func TestOnboardRepositoryWithResults(t *testing.T) {
	t.Parallel()
	repo := &models.Repository{Hostname: "github.com", Path: "example/repo"}
	branches := []*models.Branch{{Name: "main", Repository: repo}}

	t.Run("reporting-backend", func(t *testing.T) {
		t.Parallel()
		backend := &reportingBackend{
			results: []*models.ControlConfigurationResult{
				{Config: models.CONFIG_BRANCH_RULES, Changed: true, Message: "enabled"},
				{Config: models.CONFIG_GEN_PROVENANCE, Message: "nothing to do"},
			},
		}
		tool := Tool{impl: &sourcetoolfakes.FakeToolImplementation{}, backend: backend}

		results, err := tool.OnboardRepositoryWithResults(t.Context(), repo, branches)
		require.NoError(t, err)
		require.Equal(t, backend.results, results)
		require.Zero(t, backend.ConfigureControlsCallCount())
	})

	t.Run("non-reporting-backend", func(t *testing.T) {
		t.Parallel()
		backend := &modelsfakes.FakeVcsBackend{}
		tool := Tool{impl: &sourcetoolfakes.FakeToolImplementation{}, backend: backend}

		results, err := tool.OnboardRepositoryWithResults(t.Context(), repo, branches)
		require.NoError(t, err)
		require.Empty(t, results)
		require.Equal(t, 1, backend.ConfigureControlsCallCount())
	})
}

func TestListRangeCommits(t *testing.T) {
	t.Parallel()

	branch := &models.Branch{Name: "main", Repository: &models.Repository{}}

	// historyBackend returns a backend serving a first-parent history, given
	// as a map of each commit to the one before it.
	historyBackend := func(history map[string]string) *modelsfakes.FakeVcsBackend {
		backend := &modelsfakes.FakeVcsBackend{}
		backend.GetPreviousCommitStub = func(_ context.Context, _ *models.Branch, c *models.Commit) (*models.Commit, error) {
			prev, ok := history[c.SHA]
			if !ok {
				return nil, fmt.Errorf("there is no commit earlier than %s", c.SHA)
			}
			return &models.Commit{SHA: prev}, nil
		}
		return backend
	}

	shas := func(commits []*models.Commit) []string {
		ret := make([]string, 0, len(commits))
		for _, c := range commits {
			ret = append(ret, c.SHA)
		}
		return ret
	}

	// root <- p <- a <- b <- c
	history := map[string]string{"c": "b", "b": "a", "a": "p", "p": "root"}

	t.Run("oldest-first", func(t *testing.T) {
		t.Parallel()
		tool := &Tool{backend: historyBackend(history)}
		commits, err := tool.listRangeCommits(
			t.Context(), branch, &models.Commit{SHA: "p"}, &models.Commit{SHA: "c"},
		)
		require.NoError(t, err)
		require.Equal(t, []string{"a", "b", "c"}, shas(commits))
	})

	t.Run("single-commit", func(t *testing.T) {
		t.Parallel()
		tool := &Tool{backend: historyBackend(history)}
		commits, err := tool.listRangeCommits(
			t.Context(), branch, &models.Commit{SHA: "b"}, &models.Commit{SHA: "c"},
		)
		require.NoError(t, err)
		require.Equal(t, []string{"c"}, shas(commits))
	})

	t.Run("since-not-in-history", func(t *testing.T) {
		t.Parallel()
		tool := &Tool{backend: historyBackend(history)}
		_, err := tool.listRangeCommits(
			t.Context(), branch, &models.Commit{SHA: "elsewhere"}, &models.Commit{SHA: "c"},
		)
		require.Error(t, err)
	})

	t.Run("too-many-commits", func(t *testing.T) {
		t.Parallel()
		long := map[string]string{}
		for i := range maxRangeCommits + 1 {
			long[fmt.Sprintf("c%d", i+1)] = fmt.Sprintf("c%d", i)
		}
		backend := historyBackend(long)
		tool := &Tool{backend: backend}

		// The whole range fits
		commits, err := tool.listRangeCommits(
			t.Context(), branch, &models.Commit{SHA: "c1"}, &models.Commit{SHA: fmt.Sprintf("c%d", maxRangeCommits+1)},
		)
		require.NoError(t, err)
		require.Len(t, commits, maxRangeCommits)

		// One more does not
		_, err = tool.listRangeCommits(
			t.Context(), branch, &models.Commit{SHA: "c0"}, &models.Commit{SHA: fmt.Sprintf("c%d", maxRangeCommits+1)},
		)
		require.ErrorContains(t, err, "was not found in the last")
	})

	t.Run("empty-range", func(t *testing.T) {
		t.Parallel()
		backend := historyBackend(history)
		tool := &Tool{backend: backend}
		_, err := tool.listRangeCommits(
			t.Context(), branch, &models.Commit{SHA: "c"}, &models.Commit{SHA: "c"},
		)
		require.Error(t, err)
		require.Equal(t, 0, backend.GetPreviousCommitCallCount())
	})

	t.Run("missing-ends", func(t *testing.T) {
		t.Parallel()
		tool := &Tool{backend: historyBackend(history)}
		for _, tc := range []struct{ since, tip *models.Commit }{
			{nil, &models.Commit{SHA: "c"}},
			{&models.Commit{SHA: "p"}, nil},
			{&models.Commit{}, &models.Commit{SHA: "c"}},
			{&models.Commit{SHA: "p"}, &models.Commit{}},
		} {
			_, err := tool.listRangeCommits(t.Context(), branch, tc.since, tc.tip)
			require.Error(t, err)
		}
	})
}

func TestListCommitsToAttest(t *testing.T) {
	t.Parallel()

	branch := &models.Branch{Name: "main", Repository: &models.Repository{}}

	// root <- p <- a <- b <- c
	history := map[string]string{"c": "b", "b": "a", "a": "p", "p": "root"}
	newTool := func() *Tool {
		backend := &modelsfakes.FakeVcsBackend{}
		backend.GetPreviousCommitStub = func(_ context.Context, _ *models.Branch, c *models.Commit) (*models.Commit, error) {
			prev, ok := history[c.SHA]
			if !ok {
				return nil, fmt.Errorf("there is no commit earlier than %s", c.SHA)
			}
			return &models.Commit{SHA: prev}, nil
		}
		return &Tool{backend: backend}
	}

	shas := func(commits []*models.Commit) []string {
		ret := make([]string, 0, len(commits))
		for _, c := range commits {
			ret = append(ret, c.SHA)
		}
		return ret
	}

	t.Run("range", func(t *testing.T) {
		t.Parallel()
		commits, err := newTool().listCommitsToAttest(
			t.Context(), branch, &models.Commit{SHA: "p"}, &models.Commit{SHA: "c"},
		)
		require.NoError(t, err)
		require.Equal(t, []string{"a", "b", "c"}, shas(commits))
	})

	// The walk reaches the first commit without finding the start
	t.Run("since-not-in-history", func(t *testing.T) {
		t.Parallel()
		commits, err := newTool().listCommitsToAttest(
			t.Context(), branch, &models.Commit{SHA: "elsewhere"}, &models.Commit{SHA: "c"},
		)
		require.NoError(t, err)
		require.Equal(t, []string{"c"}, shas(commits))
	})

	t.Run("too-many-commits", func(t *testing.T) {
		t.Parallel()
		backend := &modelsfakes.FakeVcsBackend{}
		backend.GetPreviousCommitStub = func(_ context.Context, _ *models.Branch, c *models.Commit) (*models.Commit, error) {
			return &models.Commit{SHA: c.SHA + "~"}, nil
		}
		tool := &Tool{backend: backend}
		commits, err := tool.listCommitsToAttest(
			t.Context(), branch, &models.Commit{SHA: "far"}, &models.Commit{SHA: "c"},
		)
		require.NoError(t, err)
		require.Equal(t, []string{"c"}, shas(commits))
	})

	t.Run("invalid-range", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct{ since, tip *models.Commit }{
			{&models.Commit{SHA: "c"}, &models.Commit{SHA: "c"}},
			{nil, &models.Commit{SHA: "c"}},
			{&models.Commit{SHA: "p"}, &models.Commit{}},
		} {
			_, err := newTool().listCommitsToAttest(t.Context(), branch, tc.since, tc.tip)
			require.ErrorIs(t, err, errInvalidRange)
		}
	})

	t.Run("context-done", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := newTool().listCommitsToAttest(
			ctx, branch, &models.Commit{SHA: "elsewhere"}, &models.Commit{SHA: "c"},
		)
		require.Error(t, err)
	})
}

// Invalid options must fail before the history is walked.
func TestAttestCommitRangeNothingToGenerate(t *testing.T) {
	t.Parallel()
	backend := &modelsfakes.FakeVcsBackend{}
	tool := &Tool{backend: backend}
	_, err := tool.AttestCommitRange(
		t.Context(), &models.Branch{Name: "main", Repository: &models.Repository{}},
		&models.Commit{SHA: "p"}, &models.Commit{SHA: "c"},
		WithProvenance(false), WithVSA(false),
	)
	require.Error(t, err)
	require.Equal(t, 0, backend.GetPreviousCommitCallCount())
}

func TestIsAttested(t *testing.T) {
	t.Parallel()

	branch := &models.Branch{Name: "main", Repository: &models.Repository{}}
	onBranch := &provenance.SourceProvenancePred{Branch: branch.FullRef()}
	otherBranch := &provenance.SourceProvenancePred{Branch: "refs/heads/release"}

	for _, tc := range []struct {
		name   string
		pred   *provenance.SourceProvenancePred
		hasVSA bool
		vsa    bool
		expect bool
	}{
		{name: "provenance-and-vsa", pred: onBranch, hasVSA: true, vsa: true, expect: true},
		{name: "no-attestations", pred: nil, hasVSA: false, vsa: true, expect: false},
		// The run stopped between the two attestations
		{name: "missing-vsa", pred: onBranch, hasVSA: false, vsa: true, expect: false},
		{name: "missing-provenance", pred: nil, hasVSA: true, vsa: true, expect: false},
		// The VSA is not asked for, the provenance is all there is to generate
		{name: "vsa-off", pred: onBranch, hasVSA: false, vsa: false, expect: true},
		{name: "vsa-off-no-provenance", pred: nil, hasVSA: false, vsa: false, expect: false},
		// Attested, but as a commit of another branch
		{name: "other-branch", pred: otherBranch, hasVSA: true, vsa: true, expect: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, isAttested(branch, tc.pred, tc.hasVSA, &AttestOptions{VSA: tc.vsa}))
		})
	}
}

// A branch that falls back to level 1 without all of the level 1 controls
// has no eligible since date. This used to panic.
func TestCreatePolicyMissingControls(t *testing.T) {
	t.Parallel()
	repo := &models.Repository{Hostname: "github.com", Path: "example/repo"}
	branch := &models.Branch{Name: "main", Repository: repo}

	for _, tc := range []struct {
		name     string
		controls *slsa.ControlSet
		tags     bool
	}{
		{"nil-controls", nil, false},
		{"no-controls", &slsa.ControlSet{}, false},
		{"tag-hygiene-without-since", &slsa.ControlSet{Controls: []*slsa.Control{
			{Name: slsa.SLSA_SOURCE_SCS_PROTECTED_REFS, State: slsa.StateActive},
		}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := (&Tool{}).createPolicy(repo, branch, tc.controls)
			require.NoError(t, err)
			require.Len(t, p.GetProtectedBranches(), 1)
			require.Equal(t, string(slsa.SlsaSourceLevel1), p.GetProtectedBranches()[0].GetTargetSlsaSourceLevel())
			require.Equal(t, tc.tags, p.GetProtectedTag().GetTagHygiene())
		})
	}
}
