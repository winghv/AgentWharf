package worktree

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrMergeConflict indicates a git merge could not complete cleanly and was aborted.
var ErrMergeConflict = errors.New("worktree merge conflict")

// MergeRequest describes a local git merge of an isolated worktree branch into a target branch/ref.
type MergeRequest struct {
	Dir               string
	WorktreeName      string
	WorktreeBranch    string
	TargetRef         string
	CleanupAfterMerge bool
	DeleteBranch      bool
}

// MergeResult describes the outcome of a clean local merge.
type MergeResult struct {
	RepoRoot       string `json:"repo_root"`
	WorktreeBranch string `json:"worktree_branch"`
	TargetRef      string `json:"target_ref"`
	MergeCommitOID string `json:"merge_commit_oid"`
	Merged         bool   `json:"merged"`
	CleanedUp      bool   `json:"cleaned_up"`
}

// MergeWorktree merges WorktreeBranch into TargetRef inside the repository containing Dir.
// If git reports a merge conflict, the merge is aborted immediately so the target branch
// remains clean and uncorrupted, and ErrMergeConflict is returned.
func MergeWorktree(ctx context.Context, req MergeRequest) (MergeResult, error) {
	if err := ValidateBranchName(req.WorktreeBranch); err != nil {
		return MergeResult{}, err
	}
	targetRef, err := validateBaseRefSyntax(req.TargetRef)
	if err != nil {
		return MergeResult{}, err
	}
	repoRoot, err := ResolveRepoRoot(ctx, req.Dir)
	if err != nil {
		return MergeResult{}, err
	}

	// Verify the worktree branch exists.
	if _, _, err := runGit(ctx, repoRoot, "show-ref", "--verify", "--quiet", "refs/heads/"+req.WorktreeBranch); err != nil {
		return MergeResult{}, fmt.Errorf("%w: branch %q does not exist", ErrWorktreeNotFound, req.WorktreeBranch)
	}

	// Resolve current branch on repoRoot; if targetRef is a named branch and differs, check it out.
	curOut, _, curErr := runGit(ctx, repoRoot, "symbolic-ref", "--quiet", "--short", "HEAD")
	currentBranch := ""
	if curErr == nil {
		currentBranch = strings.TrimSpace(string(curOut))
	}
	if targetRef == DefaultBaseRef || targetRef == "" {
		if currentBranch != "" {
			targetRef = currentBranch
		} else {
			targetRef = DefaultBaseRef
		}
	} else if targetRef != currentBranch {
		// Only switch when targetRef is a local branch.
		if _, _, brErr := runGit(ctx, repoRoot, "show-ref", "--verify", "--quiet", "refs/heads/"+targetRef); brErr == nil {
			if _, stderr, coErr := runGit(ctx, repoRoot, "checkout", "--", targetRef); coErr != nil {
				return MergeResult{}, fmt.Errorf("%w: checkout %s: %s", ErrWorktreeConflict, targetRef, strings.TrimSpace(string(stderr)))
			}
		}
	}

	// Execute merge with deterministic author identity and no hooks.
	mergeMsg := fmt.Sprintf("Merge branch %q into %s", req.WorktreeBranch, targetRef)
	stdout, stderr, mergeErr := runGit(
		ctx, repoRoot,
		"-c", "user.name=SuperWHV",
		"-c", "user.email=orchestration@superwhv.local",
		"merge", "--no-ff", "--no-edit", "-m", mergeMsg, "--", req.WorktreeBranch,
	)
	if mergeErr != nil {
		// Always abort any in-progress merge so the target branch stays clean.
		_, _, _ = runGit(ctx, repoRoot, "merge", "--abort")
		combined := strings.ToLower(string(stdout) + " " + string(stderr))
		if strings.Contains(combined, "conflict") || strings.Contains(combined, "automatic merge failed") || strings.Contains(combined, "fix conflicts") {
			return MergeResult{}, fmt.Errorf("%w: %s", ErrMergeConflict, strings.TrimSpace(string(stdout)+" "+string(stderr)))
		}
		return MergeResult{}, fmt.Errorf("%w: %s", ErrWorktreeConflict, strings.TrimSpace(string(stderr)))
	}

	oidOut, _, oidErr := runGit(ctx, repoRoot, "rev-parse", "HEAD")
	if oidErr != nil {
		return MergeResult{}, fmt.Errorf("resolve merge commit oid: %w", oidErr)
	}
	res := MergeResult{
		RepoRoot:       repoRoot,
		WorktreeBranch: req.WorktreeBranch,
		TargetRef:      targetRef,
		MergeCommitOID: strings.TrimSpace(string(oidOut)),
		Merged:         true,
	}
	if req.CleanupAfterMerge && req.WorktreeName != "" {
		if cleanErr := CleanupWorktree(ctx, CleanupRequest{
			Dir:            repoRoot,
			WorktreeName:   req.WorktreeName,
			WorktreeBranch: req.WorktreeBranch,
			DeleteBranch:   req.DeleteBranch,
		}); cleanErr == nil {
			res.CleanedUp = true
		}
	}
	return res, nil
}
