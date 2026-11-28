package worktree

import (
	"context"

	internalwt "github.com/winghv/agentwharf/internal/worktree"
)

const (
	WorktreesDirName = internalwt.WorktreesDirName
	DefaultBaseRef   = internalwt.DefaultBaseRef
	DefaultMaxFiles  = internalwt.DefaultMaxFiles
)

var (
	ErrInvalidName      = internalwt.ErrInvalidName
	ErrInvalidBranch    = internalwt.ErrInvalidBranch
	ErrInvalidBaseRef   = internalwt.ErrInvalidBaseRef
	ErrNotGitRepo       = internalwt.ErrNotGitRepo
	ErrPathEscape       = internalwt.ErrPathEscape
	ErrWorktreeConflict = internalwt.ErrWorktreeConflict
	ErrWorktreeNotFound = internalwt.ErrWorktreeNotFound
	ErrMergeConflict    = internalwt.ErrMergeConflict
)

type (
	EnsureRequest  = internalwt.EnsureRequest
	EnsureResult   = internalwt.EnsureResult
	DiffRequest    = internalwt.DiffRequest
	DiffFile       = internalwt.DiffFile
	DiffSummary    = internalwt.DiffSummary
	CleanupRequest = internalwt.CleanupRequest
	MergeRequest   = internalwt.MergeRequest
	MergeResult    = internalwt.MergeResult
)

func ValidateWorktreeName(name string) error {
	return internalwt.ValidateWorktreeName(name)
}

func ValidateBranchName(branch string) error {
	return internalwt.ValidateBranchName(branch)
}

func ResolveRepoRoot(ctx context.Context, dir string) (string, error) {
	return internalwt.ResolveRepoRoot(ctx, dir)
}

func ResolveWorktreePath(repoRoot, name string) (string, error) {
	return internalwt.ResolveWorktreePath(repoRoot, name)
}

func EnsureWorktree(ctx context.Context, req EnsureRequest) (EnsureResult, error) {
	return internalwt.EnsureWorktree(ctx, req)
}

func CollectDiffSummary(ctx context.Context, req DiffRequest) (DiffSummary, error) {
	return internalwt.CollectDiffSummary(ctx, req)
}

func CleanupWorktree(ctx context.Context, req CleanupRequest) error {
	return internalwt.CleanupWorktree(ctx, req)
}

func MergeWorktree(ctx context.Context, req MergeRequest) (MergeResult, error) {
	return internalwt.MergeWorktree(ctx, req)
}
