package worktree

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runGitForMergeTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

func TestMergeWorktreeCleanAndConflictAbort(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)

	// Clean merge with cleanup + branch deletion.
	ens, err := EnsureWorktree(ctx, EnsureRequest{
		Dir:            repoDir,
		WorktreeName:   "wi_merge_clean",
		WorktreeBranch: "swhv/wi_merge_clean",
		BaseRef:        "HEAD",
	})
	if err != nil {
		t.Fatalf("EnsureWorktree: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ens.WorktreePath, "feature.txt"), []byte("clean feature\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitForMergeTest(t, ens.WorktreePath, "add", "feature.txt")
	runGitForMergeTest(t, ens.WorktreePath, "commit", "-m", "add feature")

	res, err := MergeWorktree(ctx, MergeRequest{
		Dir:               repoDir,
		WorktreeName:      "wi_merge_clean",
		WorktreeBranch:    "swhv/wi_merge_clean",
		TargetRef:         "HEAD",
		CleanupAfterMerge: true,
		DeleteBranch:      true,
	})
	if err != nil {
		t.Fatalf("MergeWorktree(clean): %v", err)
	}
	if !res.Merged || !res.CleanedUp || res.MergeCommitOID == "" {
		t.Fatalf("unexpected clean merge result: %+v", res)
	}
	if data, err := os.ReadFile(filepath.Join(repoDir, "feature.txt")); err != nil || string(data) != "clean feature\n" {
		t.Fatalf("merged file missing or mismatch: data=%q err=%v", string(data), err)
	}
	if _, err := os.Stat(ens.WorktreePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected worktree directory removed after CleanupAfterMerge, stat err=%v", err)
	}

	// Conflicting merge must return ErrMergeConflict and abort cleanly without leaving MERGE_HEAD.
	if err := os.WriteFile(filepath.Join(repoDir, "shared.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitForMergeTest(t, repoDir, "add", "shared.txt")
	runGitForMergeTest(t, repoDir, "commit", "-m", "seed shared")

	ensConflict, err := EnsureWorktree(ctx, EnsureRequest{
		Dir:            repoDir,
		WorktreeName:   "wi_merge_conflict",
		WorktreeBranch: "swhv/wi_merge_conflict",
		BaseRef:        "HEAD",
	})
	if err != nil {
		t.Fatalf("EnsureWorktree(conflict): %v", err)
	}
	if err := os.WriteFile(filepath.Join(ensConflict.WorktreePath, "shared.txt"), []byte("branch version\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitForMergeTest(t, ensConflict.WorktreePath, "add", "shared.txt")
	runGitForMergeTest(t, ensConflict.WorktreePath, "commit", "-m", "branch edit")

	if err := os.WriteFile(filepath.Join(repoDir, "shared.txt"), []byte("main version\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitForMergeTest(t, repoDir, "add", "shared.txt")
	runGitForMergeTest(t, repoDir, "commit", "-m", "main edit")

	_, err = MergeWorktree(ctx, MergeRequest{
		Dir:            repoDir,
		WorktreeName:   "wi_merge_conflict",
		WorktreeBranch: "swhv/wi_merge_conflict",
		TargetRef:      "HEAD",
	})
	if !errors.Is(err, ErrMergeConflict) {
		t.Fatalf("expected ErrMergeConflict, got %v", err)
	}
	// Verify base branch stayed clean (no unmerged files / no MERGE_HEAD).
	statusOut, _, stErr := runGit(ctx, repoDir, "status", "--porcelain", "--untracked-files=no")
	if stErr != nil || strings.TrimSpace(string(statusOut)) != "" {
		t.Fatalf("expected clean tracked working tree after conflict abort, status=%q err=%v", string(statusOut), stErr)
	}
	if _, _, mhErr := runGit(ctx, repoDir, "rev-parse", "-q", "--verify", "MERGE_HEAD"); mhErr == nil {
		t.Fatalf("expected MERGE_HEAD absent after conflict abort")
	}
	if data, err := os.ReadFile(filepath.Join(repoDir, "shared.txt")); err != nil || string(data) != "main version\n" {
		t.Fatalf("expected base branch content preserved, got %q err=%v", string(data), err)
	}
}
