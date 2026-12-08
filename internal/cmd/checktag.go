// SPDX-FileCopyrightText: Copyright 2025 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/slsa-framework/source-tool/pkg/sourcetool"
	"github.com/slsa-framework/source-tool/pkg/sourcetool/models"
)

type checkTagOptions struct {
	verifierOptions
	revisionOpts
	pushOptions
	allowMergeCommitsOptions
	actor                string
	outputSignedBundle   string
	outputUnsignedBundle string
	useLocalPolicy       string
}

func (cto *checkTagOptions) Validate() error {
	errs := []error{
		cto.revisionOpts.Validate(),
		cto.verifierOptions.Validate(),
		cto.pushOptions.Validate(),
	}
	return errors.Join(errs...)
}

func (cto *checkTagOptions) AddFlags(cmd *cobra.Command) {
	cto.revisionOpts.AddFlags(cmd)
	cto.verifierOptions.AddFlags(cmd)
	cto.pushOptions.AddFlags(cmd)
	cto.allowMergeCommitsOptions.AddFlags(cmd)
	cmd.PersistentFlags().StringVar(&cto.actor, "actor", "", "The username of the actor that pushed the tag.")
	cmd.PersistentFlags().StringVar(&cto.outputSignedBundle, "output_signed_bundle", "", "The path to write a bundle of signed attestations.")
	cmd.PersistentFlags().StringVar(&cto.outputUnsignedBundle, "output_unsigned_bundle", "", "The path to write a bundle of unsigned attestations.")
	cmd.PersistentFlags().StringVar(&cto.useLocalPolicy, "use_local_policy", "", "UNSAFE: Use the policy at this local path instead of the official one.")

	// The flag never had an effect. It is still accepted to not break the
	// callers that set it.
	cmd.PersistentFlags().Uint8("retries", 3, "")
	cmd.PersistentFlags().MarkDeprecated( //nolint:errcheck,gosec
		"retries", "it has no effect: sourcetool waits for the VSA of the tagged commit on its own",
	)

	// Hidden alias for backwards compatibility with the old --tag_name flag.
	cmd.PersistentFlags().StringVar(&cto.tag, "tag_name", "", "Git tag within the repository")
	cmd.PersistentFlags().MarkHidden("tag_name") //nolint:errcheck,gosec
}

func addCheckTag(parentCmd *cobra.Command) {
	opts := &checkTagOptions{}

	checktagCmd := &cobra.Command{
		Use:        "checktag",
		Hidden:     true,
		Deprecated: `use "sourcetool attest --tag <name>" instead`,
		Short:      "Checks to see if the tag operation should be allowed and issues a VSA",
		PreRunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if err := opts.ParseLocator(args[0]); err != nil {
					return err
				}
			}

			if err := opts.repoOptions.Validate(); err != nil {
				return err
			}

			if err := opts.EnsureDefaults(); err != nil {
				return err
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return fmt.Errorf("validating options: %w", err)
			}

			// Here we need to translate the CLI options to the sourcetool
			// options. Some of these will be deprecated as some point for
			// a more concise options set.
			signAttestation := false
			outputPath := ""

			switch {
			case opts.outputSignedBundle != "":
				outputPath = opts.outputSignedBundle
				signAttestation = true
			case opts.outputUnsignedBundle != "":
				outputPath = opts.outputUnsignedBundle
			}

			var githubStorer, notesStorer, pushAttestations bool
			if slices.Contains(opts.pushLocation, pushRepoGithub) {
				pushAttestations = true
				githubStorer = true
			}
			if slices.Contains(opts.pushLocation, pushRepoNote) {
				pushAttestations = true
				notesStorer = true
			}
			if len(opts.pushRepositories) > 0 {
				pushAttestations = true
			}

			rev := opts.GetRevision()
			if rev == nil {
				return errors.New("unable to get revision from configured options")
			}
			if _, ok := rev.(*models.Tag); !ok {
				return errors.New("revision is not a tag")
			}

			// Create the authenticator
			authenticator, err := CheckAuth()
			if err != nil {
				return err
			}

			// Initialize sourcetool
			srctool, err := sourcetool.New(
				sourcetool.WithAuthenticator(authenticator),
				sourcetool.WithExpectedIdentity(opts.expectedIssuer, opts.expectedSan),
				sourcetool.WithAllowMergeCommits(opts.allowMergeCommits),
				sourcetool.WithNotesStorer(notesStorer),
				sourcetool.WithGithubStorer(githubStorer),
			)
			if err != nil {
				return fmt.Errorf("creating sourcetool: %w", err)
			}

			// Attest the commit passing the options
			result, err := srctool.AttestRevision(
				cmd.Context(), opts.GetBranch(), opts.GetRevision(),
				sourcetool.WithLocalPolicy(opts.useLocalPolicy),
				sourcetool.WithOutputPath(outputPath),
				sourcetool.WithSign(signAttestation),
				sourcetool.WithUseStdout(true),
				sourcetool.WithPush(pushAttestations),
			)
			if err != nil {
				return fmt.Errorf("attesting commit: %w", err)
			}

			fmt.Print(result.VerifiedLevels.Levels())
			return nil
		},
	}

	opts.AddFlags(checktagCmd)
	parentCmd.AddCommand(checktagCmd)
}
