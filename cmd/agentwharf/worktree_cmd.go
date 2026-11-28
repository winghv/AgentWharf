package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/winghv/agentwharf/internal/worktree"
)

func runWorktreeCommand(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: wharf worktree <create|diff|merge|cleanup> [options]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "create":
		var dir, name, branch, baseRef string
		flags := flag.NewFlagSet("worktree create", flag.ContinueOnError)
		flags.SetOutput(stderr)
		flags.StringVar(&dir, "dir", ".", "git repository working directory")
		flags.StringVar(&name, "name", "", "worktree name")
		flags.StringVar(&branch, "branch", "", "worktree branch name")
		flags.StringVar(&baseRef, "base-ref", worktree.DefaultBaseRef, "base commit or ref")
		if err := flags.Parse(rest); err != nil {
			return err
		}
		res, err := worktree.EnsureWorktree(ctx, worktree.EnsureRequest{
			Dir:            dir,
			WorktreeName:   name,
			WorktreeBranch: branch,
			BaseRef:        baseRef,
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(res)
	case "diff":
		var repoRoot, wtPath, branch, baseRef string
		var maxFiles int
		flags := flag.NewFlagSet("worktree diff", flag.ContinueOnError)
		flags.SetOutput(stderr)
		flags.StringVar(&repoRoot, "repo-root", "", "git repository root")
		flags.StringVar(&wtPath, "worktree-path", "", "isolated worktree path")
		flags.StringVar(&branch, "branch", "", "expected worktree branch")
		flags.StringVar(&baseRef, "base-ref", worktree.DefaultBaseRef, "base commit or ref")
		flags.IntVar(&maxFiles, "max-files", worktree.DefaultMaxFiles, "maximum file entries")
		if err := flags.Parse(rest); err != nil {
			return err
		}
		summary, err := worktree.CollectDiffSummary(ctx, worktree.DiffRequest{
			RepoRoot:       repoRoot,
			WorktreePath:   wtPath,
			WorktreeBranch: branch,
			BaseRef:        baseRef,
			MaxFiles:       maxFiles,
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(summary)
	case "merge":
		var dir, name, branch, targetRef string
		var cleanupAfter, deleteBranch bool
		flags := flag.NewFlagSet("worktree merge", flag.ContinueOnError)
		flags.SetOutput(stderr)
		flags.StringVar(&dir, "dir", ".", "git repository working directory")
		flags.StringVar(&name, "name", "", "worktree name")
		flags.StringVar(&branch, "branch", "", "worktree branch name")
		flags.StringVar(&targetRef, "target-ref", worktree.DefaultBaseRef, "target branch or ref")
		flags.BoolVar(&cleanupAfter, "cleanup", false, "clean up worktree after merge")
		flags.BoolVar(&deleteBranch, "delete-branch", false, "delete branch when cleaning up")
		if err := flags.Parse(rest); err != nil {
			return err
		}
		res, err := worktree.MergeWorktree(ctx, worktree.MergeRequest{
			Dir:               dir,
			WorktreeName:      name,
			WorktreeBranch:    branch,
			TargetRef:         targetRef,
			CleanupAfterMerge: cleanupAfter,
			DeleteBranch:      deleteBranch,
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(res)
	case "cleanup":
		var dir, name, branch string
		var deleteBranch bool
		flags := flag.NewFlagSet("worktree cleanup", flag.ContinueOnError)
		flags.SetOutput(stderr)
		flags.StringVar(&dir, "dir", ".", "git repository working directory")
		flags.StringVar(&name, "name", "", "worktree name")
		flags.StringVar(&branch, "branch", "", "worktree branch name")
		flags.BoolVar(&deleteBranch, "delete-branch", false, "delete worktree branch")
		if err := flags.Parse(rest); err != nil {
			return err
		}
		return worktree.CleanupWorktree(ctx, worktree.CleanupRequest{
			Dir:            dir,
			WorktreeName:   name,
			WorktreeBranch: branch,
			DeleteBranch:   deleteBranch,
		})
	default:
		return fmt.Errorf("unknown worktree subcommand %q (expected create, diff, or cleanup)", sub)
	}
}
