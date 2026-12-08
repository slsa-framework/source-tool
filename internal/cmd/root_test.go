// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestTokenFlags(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		args     []string
		mustWarn string
	}{
		{"no-flag", []string{"noop"}, ""},
		{"kebab", []string{"--github-token", "abc", "noop"}, "--github-token is deprecated"},
		{"snake", []string{"--github_token", "abc", "noop"}, "--github_token is deprecated"},
		{"after-subcommand", []string{"noop", "--github_token=abc"}, "--github_token is deprecated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			root := buildRootCommand()
			root.AddCommand(&cobra.Command{
				Use: "noop",
				Run: func(*cobra.Command, []string) {},
			})

			var stderr bytes.Buffer
			root.SetErr(&stderr)
			root.SetOut(&bytes.Buffer{})
			root.SetArgs(tc.args)

			if err := root.Execute(); err != nil {
				t.Fatalf("running command: %v", err)
			}

			if tc.mustWarn == "" {
				if stderr.Len() != 0 {
					t.Errorf("unexpected warning: %q", stderr.String())
				}
				return
			}
			if !strings.Contains(stderr.String(), tc.mustWarn) {
				t.Errorf("warning %q not found in %q", tc.mustWarn, stderr.String())
			}
			// The token value must never be printed back.
			if strings.Contains(stderr.String(), "abc") {
				t.Errorf("warning leaks the token: %q", stderr.String())
			}
		})
	}

	// The flags are still accepted but no longer shown in the help.
	root := buildRootCommand()
	for _, name := range tokenFlags {
		f := root.PersistentFlags().Lookup(name)
		if f == nil {
			t.Fatalf("flag --%s is not registered", name)
		}
		if !f.Hidden {
			t.Errorf("flag --%s is not hidden", name)
		}
	}
}
