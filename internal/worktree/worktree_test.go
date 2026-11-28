package worktree

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/winghv/agentwharf/masking"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\nworld\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	run("add", "README.md")
	run("commit", "-m", "initial")
	return dir
}

func TestValidateNamesAndBranches(t *testing.T) {
	validNames := []string{"wi_123", "item-1.a", "A0"}
	for _, name := range validNames {
		if err := ValidateWorktreeName(name); err != nil {
			t.Fatalf("ValidateWorktreeName(%q) unexpected error: %v", name, err)
		}
	}
	invalidNames := []string{"", ".", "..", "../escape", "a/b", `a\b`, "-flag", "x\x00y", strings.Repeat("a", 129)}
	for _, name := range invalidNames {
		if err := ValidateWorktreeName(name); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("ValidateWorktreeName(%q) = %v, want ErrInvalidName", name, err)
		}
	}

	validBranches := []string{"swhv/wi_123", "swhv/item-1.a", "feature/foo_bar"}
	for _, br := range validBranches {
		if err := ValidateBranchName(br); err != nil {
			t.Fatalf("ValidateBranchName(%q) unexpected error: %v", br, err)
		}
	}
	invalidBranches := []string{"", "-flag", "swhv/../bad", "swhv//bad", "swhv/@{1}", "swhv/a.lock", "swhv/", "/swhv", "swhv/a b", "swhv/.hidden"}
	for _, br := range invalidBranches {
		if err := ValidateBranchName(br); !errors.Is(err, ErrInvalidBranch) {
			t.Fatalf("ValidateBranchName(%q) = %v, want ErrInvalidBranch", br, err)
		}
	}
}

func TestEnsureDiffAndCleanupWorktree(t *testing.T) {
	ctx := context.Background()
	repo := initTestRepo(t)
	canonRepo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatalf("eval symlinks: %v", err)
	}

	// Leave a dirty untracked/modified file in main repo; EnsureWorktree must NOT touch or mutate it.
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("dirty main\n"), 0o644); err != nil {
		t.Fatalf("write dirty main: %v", err)
	}

	res, err := EnsureWorktree(ctx, EnsureRequest{
		Dir:            repo,
		WorktreeName:   "wi_1",
		WorktreeBranch: "swhv/wi_1",
		BaseRef:        "HEAD",
	})
	if err != nil {
		t.Fatalf("EnsureWorktree() error = %v", err)
	}
	if res.Reused {
		t.Fatal("expected initial EnsureWorktree Reused=false")
	}
	wantPath := filepath.Join(canonRepo, WorktreesDirName, "wi_1")
	if res.WorktreePath != wantPath || res.WorktreeBranch != "swhv/wi_1" {
		t.Fatalf("EnsureWorktree() = %+v, want path %q", res, wantPath)
	}

	// Main repo dirty state remains untouched.
	mainContent, err := os.ReadFile(filepath.Join(repo, "README.md"))
	if err != nil || string(mainContent) != "dirty main\n" {
		t.Fatalf("main repo file was mutated: %q, err=%v", string(mainContent), err)
	}

	// Idempotent reuse when called again.
	res2, err := EnsureWorktree(ctx, EnsureRequest{
		Dir:            repo,
		WorktreeName:   "wi_1",
		WorktreeBranch: "swhv/wi_1",
		BaseRef:        "HEAD",
	})
	if err != nil || !res2.Reused || res2.WorktreePath != wantPath {
		t.Fatalf("EnsureWorktree(reuse) = %+v, err=%v", res2, err)
	}

	// Make changes inside the isolated worktree (modified + untracked + secret in filename).
	if err := os.WriteFile(filepath.Join(res.WorktreePath, "README.md"), []byte("hello\nupdated\nline3\n"), 0o644); err != nil {
		t.Fatalf("write worktree README: %v", err)
	}
	if err := os.WriteFile(filepath.Join(res.WorktreePath, "secret_token_12345.txt"), []byte("untracked\n"), 0o644); err != nil {
		t.Fatalf("write untracked file: %v", err)
	}

	masker := masking.New([]string{"secret_token_12345"})
	summary, err := CollectDiffSummary(ctx, DiffRequest{
		RepoRoot:       res.RepoRoot,
		WorktreePath:   res.WorktreePath,
		WorktreeBranch: "swhv/wi_1",
		BaseRef:        "HEAD",
		Masker:         masker,
	})
	if err != nil {
		t.Fatalf("CollectDiffSummary() error = %v", err)
	}
	if summary.Branch != "swhv/wi_1" || summary.FilesChanged != 2 || summary.Insertions != 2 || summary.Deletions != 1 || summary.UntrackedFiles != 1 {
		t.Fatalf("unexpected diff summary: %+v", summary)
	}
	foundMasked := false
	for _, f := range summary.Files {
		if strings.Contains(f.Path, "secret_token_12345") {
			t.Fatalf("unmasked secret leaked in path: %q", f.Path)
		}
		if strings.Contains(f.Path, masking.DefaultReplacement) {
			foundMasked = true
		}
	}
	if !foundMasked {
		t.Fatalf("expected masked path in summary files: %+v", summary.Files)
	}

	// Cleanup twice -> idempotent success.
	if err := CleanupWorktree(ctx, CleanupRequest{Dir: repo, WorktreeName: "wi_1", WorktreeBranch: "swhv/wi_1", DeleteBranch: true}); err != nil {
		t.Fatalf("CleanupWorktree(1) error = %v", err)
	}
	if err := CleanupWorktree(ctx, CleanupRequest{Dir: repo, WorktreeName: "wi_1", WorktreeBranch: "swhv/wi_1", DeleteBranch: true}); err != nil {
		t.Fatalf("CleanupWorktree(2) error = %v", err)
	}
	if _, statErr := os.Stat(wantPath); !os.IsNotExist(statErr) {
		t.Fatalf("worktree path still exists after cleanup: %v", statErr)
	}
}

func TestWorktreeFailClosedCases(t *testing.T) {
	ctx := context.Background()

	// Non-git directory fails with ErrNotGitRepo.
	nonGit := t.TempDir()
	if _, err := EnsureWorktree(ctx, EnsureRequest{Dir: nonGit, WorktreeName: "wi_1"}); !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("non-git EnsureWorktree() = %v, want ErrNotGitRepo", err)
	}

	repo := initTestRepo(t)
	// Invalid base_ref / flag injection.
	for _, badRef := range []string{"--exec=evil", "refs/heads/does-not-exist", "HEAD..main"} {
		if _, err := EnsureWorktree(ctx, EnsureRequest{Dir: repo, WorktreeName: "wi_1", BaseRef: badRef}); !errors.Is(err, ErrInvalidBaseRef) {
			t.Fatalf("EnsureWorktree(baseRef=%q) = %v, want ErrInvalidBaseRef", badRef, err)
		}
	}

	// Symlink escape inside .swhv-worktrees rejected.
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, WorktreesDirName), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, WorktreesDirName, "wi_sym")); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureWorktree(ctx, EnsureRequest{Dir: repo, WorktreeName: "wi_sym"}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("symlink EnsureWorktree() = %v, want ErrPathEscape", err)
	}

	// Conflicting branch/worktree rejected.
	if _, err := EnsureWorktree(ctx, EnsureRequest{Dir: repo, WorktreeName: "wi_a", WorktreeBranch: "swhv/shared"}); err != nil {
		t.Fatalf("first EnsureWorktree() error = %v", err)
	}
	if _, err := EnsureWorktree(ctx, EnsureRequest{Dir: repo, WorktreeName: "wi_b", WorktreeBranch: "swhv/shared"}); !errors.Is(err, ErrWorktreeConflict) {
		t.Fatalf("branch conflict EnsureWorktree() = %v, want ErrWorktreeConflict", err)
	}
	if _, err := EnsureWorktree(ctx, EnsureRequest{Dir: repo, WorktreeName: "wi_a", WorktreeBranch: "swhv/other"}); !errors.Is(err, ErrWorktreeConflict) {
		t.Fatalf("path conflict EnsureWorktree() = %v, want ErrWorktreeConflict", err)
	}
}
