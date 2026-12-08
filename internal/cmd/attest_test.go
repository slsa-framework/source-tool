// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/slsa-framework/source-tool/pkg/policy"
	"github.com/slsa-framework/source-tool/pkg/slsa"
	"github.com/slsa-framework/source-tool/pkg/sourcetool"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models"
)

func TestShortfallError(t *testing.T) {
	t.Parallel()

	met := func(sha string) *sourcetool.AttestationResult {
		return &sourcetool.AttestationResult{Commit: &models.Commit{SHA: sha}}
	}
	short := func(sha string) *sourcetool.AttestationResult {
		return &sourcetool.AttestationResult{
			Commit: &models.Commit{SHA: sha},
			Shortfall: &policy.PolicyShortfall{
				TargetLevel:   slsa.SlsaSourceLevel3,
				AchievedLevel: slsa.SlsaSourceLevel1,
				Reason:        "missing controls",
			},
		}
	}

	for _, tc := range []struct {
		name     string
		results  []*sourcetool.AttestationResult
		silent   bool
		wantErr  bool
		contains []string
		excludes []string
	}{
		{name: "all-met", results: []*sourcetool.AttestationResult{met("aaa"), met("bbb")}},
		{
			// A single commit reads as it always did, without its sha.
			name: "single-shortfall", results: []*sourcetool.AttestationResult{short("aaa")},
			wantErr: true, contains: []string{"policy target level"}, excludes: []string{"aaa"},
		},
		{
			// Any commit of a range below the target fails the run and is named.
			name:    "range-shortfall",
			results: []*sourcetool.AttestationResult{short("aaa"), met("bbb"), short("ccc")},
			wantErr: true, contains: []string{"commit aaa", "commit ccc"}, excludes: []string{"bbb"},
		},
		{
			name: "silent", results: []*sourcetool.AttestationResult{short("aaa"), met("bbb")},
			silent: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := shortfallError(tc.results, tc.silent)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("shortfallError() = %v, want nil", err)
				}
				return
			}

			var ee *exitError
			if !errors.As(err, &ee) || ee.code != 2 {
				t.Fatalf("shortfallError() = %v, want an exitError with code 2", err)
			}
			for _, want := range tc.contains {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			for _, not := range tc.excludes {
				if strings.Contains(err.Error(), not) {
					t.Errorf("error %q should not contain %q", err, not)
				}
			}
		})
	}
}
