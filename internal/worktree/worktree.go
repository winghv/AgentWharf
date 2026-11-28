package worktree

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/winghv/agentwharf/masking"
)

const (
	WorktreesDirName   = ".swhv-worktrees"
	DefaultBaseRef     = "HEAD"
	DefaultMaxFiles    = 256
	defaultGitTimeout  = 15 * time.Second
	maxGitStdoutBytes  = 2 << 20
	maxGitStderrBytes  = 16 << 10
	maxBaseRefBytes    = 256
	maxBranchNameBytes = 256
)

var (
	ErrInvalidName      = errors.New("invalid worktree name")
	ErrInvalidBranch    = errors.New("invalid worktree branch name")
	ErrInvalidBaseRef   = errors.New("invalid base ref")
	ErrNotGitRepo       = errors.New("working directory is not a git repository")
	ErrPathEscape       = errors.New("worktree path escapes repository root")
	ErrWorktreeConflict = errors.New("worktree or branch conflict")
	ErrWorktreeNotFound = errors.New("worktree not found")
)

var validWorktreeNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// EnsureRequest describes an isolated git worktree to prepare under <repoRoot>/.swhv-worktrees/<WorktreeName>.
type EnsureRequest struct {
	Dir            string
	WorktreeName   string
	WorktreeBranch string
	BaseRef        string
}

// EnsureResult describes the resolved repository root, isolated worktree path, and branch.
type EnsureResult struct {
	RepoRoot       string `json:"repo_root"`
	WorktreePath   string `json:"worktree_path"`
	WorktreeBranch string `json:"worktree_branch"`
	BaseRef        string `json:"base_ref"`
	BaseOID        string `json:"base_oid"`
	Reused         bool   `json:"reused"`
}

// DiffRequest describes a bounded diff summary request for an isolated worktree.
type DiffRequest struct {
	RepoRoot       string
	WorktreePath   string
	WorktreeBranch string
	BaseRef        string
	MaxFiles       int
	Masker         *masking.Masker
}

// DiffFile summarizes one changed or untracked path without raw file contents.
type DiffFile struct {
	Path       string `json:"path"`
	Status     string `json:"status"`
	Insertions int    `json:"insertions"`
	Deletions  int    `json:"deletions"`
	Binary     bool   `json:"binary"`
}

// DiffSummary is a bounded, masked summary of changes inside an isolated worktree.
type DiffSummary struct {
	Branch         string     `json:"branch"`
	BaseRef        string     `json:"base_ref"`
	BaseOID        string     `json:"base_oid"`
	HeadOID        string     `json:"head_oid"`
	FilesChanged   int        `json:"files_changed"`
	Insertions     int        `json:"insertions"`
	Deletions      int        `json:"deletions"`
	BinaryFiles    int        `json:"binary_files"`
	UntrackedFiles int        `json:"untracked_files"`
	Truncated      bool       `json:"truncated"`
	Files          []DiffFile `json:"files"`
}

// CleanupRequest describes an idempotent worktree removal request.
type CleanupRequest struct {
	Dir            string
	WorktreeName   string
	WorktreeBranch string
	DeleteBranch   bool
}

// ValidateWorktreeName validates an opaque single-segment worktree identifier.
func ValidateWorktreeName(name string) error {
	if name == "" || name == "." || name == ".." {
		return ErrInvalidName
	}
	if strings.ContainsAny(name, "/\\\x00") || !validWorktreeNamePattern.MatchString(name) {
		return ErrInvalidName
	}
	return nil
}

// ValidateBranchName validates a git branch name safely without invoking shell expansion.
func ValidateBranchName(branch string) error {
	if branch == "" || len(branch) > maxBranchNameBytes {
		return ErrInvalidBranch
	}
	if strings.HasPrefix(branch, "-") || strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".") {
		return ErrInvalidBranch
	}
	if strings.Contains(branch, "..") || strings.Contains(branch, "//") || strings.Contains(branch, "@{") || strings.Contains(branch, "\\") {
		return ErrInvalidBranch
	}
	for i := 0; i < len(branch); i++ {
		b := branch[i]
		if b <= 0x20 || b == 0x7f || strings.ContainsRune("~^:?*[", rune(b)) {
			return ErrInvalidBranch
		}
	}
	if strings.HasSuffix(branch, ".lock") {
		return ErrInvalidBranch
	}
	for _, seg := range strings.Split(branch, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return ErrInvalidBranch
		}
	}
	return nil
}

func validateBaseRefSyntax(ref string) (string, error) {
	if strings.TrimSpace(ref) == "" {
		return DefaultBaseRef, nil
	}
	if len(ref) > maxBaseRefBytes || strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") || strings.Contains(ref, "@{") {
		return "", ErrInvalidBaseRef
	}
	for i := 0; i < len(ref); i++ {
		b := ref[i]
		if b <= 0x20 || b == 0x7f || b == '\\' || strings.ContainsRune("~^:?*[", rune(b)) {
			return "", ErrInvalidBaseRef
		}
	}
	return ref, nil
}

// ValidateBaseRef verifies that baseRef resolves to a valid commit inside repoRoot.
func ValidateBaseRef(ctx context.Context, repoRoot, baseRef string) (string, error) {
	cleanRef, err := validateBaseRefSyntax(baseRef)
	if err != nil {
		return "", err
	}
	out, _, err := runGit(ctx, repoRoot, "rev-parse", "--verify", "--end-of-options", cleanRef+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrInvalidBaseRef, cleanRef)
	}
	oid := strings.TrimSpace(string(out))
	if !isHexOID(oid) {
		return "", fmt.Errorf("%w: unexpected oid", ErrInvalidBaseRef)
	}
	return oid, nil
}

func isHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ResolveRepoRoot resolves the canonical git top-level directory for dir.
func ResolveRepoRoot(ctx context.Context, dir string) (string, error) {
	if strings.TrimSpace(dir) == "" || strings.ContainsRune(dir, '\x00') {
		return "", ErrNotGitRepo
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", ErrNotGitRepo
	}
	canonDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", ErrNotGitRepo
	}
	out, _, err := runGit(ctx, canonDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", ErrNotGitRepo
	}
	rawRoot := strings.TrimSpace(string(out))
	if rawRoot == "" {
		return "", ErrNotGitRepo
	}
	canonRoot, err := filepath.EvalSymlinks(rawRoot)
	if err != nil {
		return "", ErrNotGitRepo
	}
	return filepath.Clean(canonRoot), nil
}

// ResolveWorktreePath verifies and returns <repoRoot>/.swhv-worktrees/<name>, rejecting traversal and symlink escapes.
func ResolveWorktreePath(repoRoot, name string) (string, error) {
	if err := ValidateWorktreeName(name); err != nil {
		return "", err
	}
	if strings.TrimSpace(repoRoot) == "" || strings.ContainsRune(repoRoot, '\x00') {
		return "", ErrPathEscape
	}
	canonRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		return "", ErrPathEscape
	}
	baseDir := filepath.Join(canonRoot, WorktreesDirName)
	if info, lstatErr := os.Lstat(baseDir); lstatErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", ErrPathEscape
		}
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return "", ErrPathEscape
	}
	target := filepath.Join(baseDir, name)
	rel, err := filepath.Rel(baseDir, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.ContainsAny(rel, "/\\") {
		return "", ErrPathEscape
	}
	if info, lstatErr := os.Lstat(target); lstatErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", ErrPathEscape
		}
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return "", ErrPathEscape
	}
	return target, nil
}

// EnsureWorktree creates or idempotently reuses an isolated git worktree under <repoRoot>/.swhv-worktrees/<WorktreeName>.
func EnsureWorktree(ctx context.Context, req EnsureRequest) (EnsureResult, error) {
	if err := ValidateWorktreeName(req.WorktreeName); err != nil {
		return EnsureResult{}, err
	}
	branch := req.WorktreeBranch
	if strings.TrimSpace(branch) == "" {
		branch = "swhv/" + req.WorktreeName
	}
	if err := ValidateBranchName(branch); err != nil {
		return EnsureResult{}, err
	}
	repoRoot, err := ResolveRepoRoot(ctx, req.Dir)
	if err != nil {
		return EnsureResult{}, err
	}
	wtPath, err := ResolveWorktreePath(repoRoot, req.WorktreeName)
	if err != nil {
		return EnsureResult{}, err
	}
	baseRef, err := validateBaseRefSyntax(req.BaseRef)
	if err != nil {
		return EnsureResult{}, err
	}
	baseOID, err := ValidateBaseRef(ctx, repoRoot, baseRef)
	if err != nil {
		return EnsureResult{}, err
	}

	if _, _, pruneErr := runGit(ctx, repoRoot, "worktree", "prune"); pruneErr != nil {
		return EnsureResult{}, fmt.Errorf("prune worktrees: %w", pruneErr)
	}

	entries, err := listWorktrees(ctx, repoRoot)
	if err != nil {
		return EnsureResult{}, err
	}
	wantBranchRef := "refs/heads/" + branch
	for _, entry := range entries {
		entryPath := canonicalOrClean(entry.Path)
		if entryPath == wtPath {
			if entry.BranchRef == wantBranchRef {
				if info, statErr := os.Stat(wtPath); statErr == nil && info.IsDir() {
					return EnsureResult{
						RepoRoot:       repoRoot,
						WorktreePath:   wtPath,
						WorktreeBranch: branch,
						BaseRef:        baseRef,
						BaseOID:        baseOID,
						Reused:         true,
					}, nil
				}
			}
			return EnsureResult{}, fmt.Errorf("%w: path %s already registered to %s", ErrWorktreeConflict, wtPath, entry.BranchRef)
		}
		if entry.BranchRef == wantBranchRef {
			return EnsureResult{}, fmt.Errorf("%w: branch %s already checked out at %s", ErrWorktreeConflict, branch, entry.Path)
		}
	}

	if _, statErr := os.Lstat(wtPath); statErr == nil {
		return EnsureResult{}, fmt.Errorf("%w: unregistered path %s already exists", ErrWorktreeConflict, wtPath)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return EnsureResult{}, ErrPathEscape
	}

	baseDir := filepath.Dir(wtPath)
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return EnsureResult{}, fmt.Errorf("create worktrees directory: %w", err)
	}

	_, _, refErr := runGit(ctx, repoRoot, "show-ref", "--verify", "--quiet", wantBranchRef)
	if refErr == nil {
		if _, stderr, addErr := runGit(ctx, repoRoot, "worktree", "add", "--", wtPath, branch); addErr != nil {
			return EnsureResult{}, fmt.Errorf("%w: %s", ErrWorktreeConflict, strings.TrimSpace(string(stderr)))
		}
	} else {
		if _, stderr, addErr := runGit(ctx, repoRoot, "worktree", "add", "-b", branch, "--", wtPath, baseOID); addErr != nil {
			return EnsureResult{}, fmt.Errorf("%w: %s", ErrWorktreeConflict, strings.TrimSpace(string(stderr)))
		}
	}

	return EnsureResult{
		RepoRoot:       repoRoot,
		WorktreePath:   wtPath,
		WorktreeBranch: branch,
		BaseRef:        baseRef,
		BaseOID:        baseOID,
		Reused:         false,
	}, nil
}

// CollectDiffSummary computes a bounded, secret-masked diff summary inside the isolated worktree without raw patch contents.
func CollectDiffSummary(ctx context.Context, req DiffRequest) (DiffSummary, error) {
	if strings.TrimSpace(req.WorktreePath) == "" {
		return DiffSummary{}, ErrWorktreeNotFound
	}
	info, err := os.Stat(req.WorktreePath)
	if err != nil || !info.IsDir() {
		return DiffSummary{}, ErrWorktreeNotFound
	}
	wtRoot, err := filepath.EvalSymlinks(req.WorktreePath)
	if err != nil {
		return DiffSummary{}, ErrWorktreeNotFound
	}

	baseRef, err := validateBaseRefSyntax(req.BaseRef)
	if err != nil {
		return DiffSummary{}, err
	}
	baseDir := wtRoot
	if strings.TrimSpace(req.RepoRoot) != "" {
		baseDir = req.RepoRoot
	}
	baseOID, err := ValidateBaseRef(ctx, baseDir, baseRef)
	if err != nil {
		return DiffSummary{}, err
	}

	headOut, _, err := runGit(ctx, wtRoot, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return DiffSummary{}, fmt.Errorf("resolve worktree head: %w", err)
	}
	headOID := strings.TrimSpace(string(headOut))

	branchOut, _, err := runGit(ctx, wtRoot, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return DiffSummary{}, fmt.Errorf("resolve worktree branch: %w", err)
	}
	branch := strings.TrimSpace(string(branchOut))
	if req.WorktreeBranch != "" && branch != req.WorktreeBranch {
		return DiffSummary{}, fmt.Errorf("%w: expected branch %s, got %s", ErrWorktreeConflict, req.WorktreeBranch, branch)
	}

	numstatOut, _, err := runGit(ctx, wtRoot, "diff", "--numstat", "-z", baseOID)
	if err != nil {
		return DiffSummary{}, fmt.Errorf("collect git numstat: %w", err)
	}
	statusOut, _, err := runGit(ctx, wtRoot, "status", "--porcelain=v2", "-z", "--untracked-files=all")
	if err != nil {
		return DiffSummary{}, fmt.Errorf("collect git status: %w", err)
	}

	maxFiles := req.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}

	filesByPath := make(map[string]*DiffFile)
	var ordered []string
	upsert := func(p string) *DiffFile {
		if f, ok := filesByPath[p]; ok {
			return f
		}
		f := &DiffFile{Path: p, Status: "modified"}
		filesByPath[p] = f
		ordered = append(ordered, p)
		return f
	}

	var totalIns, totalDel, binaryCount, untrackedCount int
	if err := parseNumstatZ(numstatOut, func(path string, ins, del int, binary bool) {
		f := upsert(path)
		f.Insertions += ins
		f.Deletions += del
		f.Binary = f.Binary || binary
		totalIns += ins
		totalDel += del
		if binary {
			binaryCount++
		}
	}); err != nil {
		return DiffSummary{}, err
	}

	if err := parsePorcelainV2Z(statusOut, func(path, status string) {
		f := upsert(path)
		f.Status = status
		if status == "untracked" {
			untrackedCount++
		}
	}); err != nil {
		return DiffSummary{}, err
	}

	summary := DiffSummary{
		Branch:         maskValue(req.Masker, branch),
		BaseRef:        maskValue(req.Masker, baseRef),
		BaseOID:        baseOID,
		HeadOID:        headOID,
		FilesChanged:   len(ordered),
		Insertions:     totalIns,
		Deletions:      totalDel,
		BinaryFiles:    binaryCount,
		UntrackedFiles: untrackedCount,
		Truncated:      len(ordered) > maxFiles,
	}
	limit := len(ordered)
	if limit > maxFiles {
		limit = maxFiles
	}
	summary.Files = make([]DiffFile, 0, limit)
	for _, p := range ordered[:limit] {
		f := filesByPath[p]
		summary.Files = append(summary.Files, DiffFile{
			Path:       maskValue(req.Masker, f.Path),
			Status:     f.Status,
			Insertions: f.Insertions,
			Deletions:  f.Deletions,
			Binary:     f.Binary,
		})
	}
	return summary, nil
}

// CleanupWorktree removes an isolated worktree and prunes git worktree metadata idempotently.
func CleanupWorktree(ctx context.Context, req CleanupRequest) error {
	if err := ValidateWorktreeName(req.WorktreeName); err != nil {
		return err
	}
	if req.DeleteBranch && strings.TrimSpace(req.WorktreeBranch) != "" {
		if err := ValidateBranchName(req.WorktreeBranch); err != nil {
			return err
		}
	}
	repoRoot, err := ResolveRepoRoot(ctx, req.Dir)
	if err != nil {
		return err
	}
	wtPath, err := ResolveWorktreePath(repoRoot, req.WorktreeName)
	if err != nil {
		return err
	}

	entries, err := listWorktrees(ctx, repoRoot)
	if err == nil {
		for _, entry := range entries {
			if canonicalOrClean(entry.Path) == wtPath {
				_, _, _ = runGit(ctx, repoRoot, "worktree", "remove", "--force", "--", wtPath)
				break
			}
		}
	}
	if _, statErr := os.Lstat(wtPath); statErr == nil {
		if rmErr := os.RemoveAll(wtPath); rmErr != nil {
			return fmt.Errorf("remove worktree directory: %w", rmErr)
		}
	}
	if _, _, pruneErr := runGit(ctx, repoRoot, "worktree", "prune"); pruneErr != nil {
		return fmt.Errorf("prune worktrees: %w", pruneErr)
	}
	if req.DeleteBranch && strings.TrimSpace(req.WorktreeBranch) != "" {
		ref := "refs/heads/" + req.WorktreeBranch
		if _, _, refErr := runGit(ctx, repoRoot, "show-ref", "--verify", "--quiet", ref); refErr == nil {
			if _, stderr, brErr := runGit(ctx, repoRoot, "branch", "-D", "--", req.WorktreeBranch); brErr != nil {
				return fmt.Errorf("delete worktree branch: %s", strings.TrimSpace(string(stderr)))
			}
		}
	}
	return nil
}

type worktreeEntry struct {
	Path      string
	BranchRef string
}

func listWorktrees(ctx context.Context, repoRoot string) ([]worktreeEntry, error) {
	out, _, err := runGit(ctx, repoRoot, "worktree", "list", "--porcelain", "-z")
	if err != nil {
		return nil, fmt.Errorf("list git worktrees: %w", err)
	}
	var entries []worktreeEntry
	var cur *worktreeEntry
	for _, token := range bytes.Split(out, []byte{0}) {
		if len(token) == 0 {
			if cur != nil {
				entries = append(entries, *cur)
				cur = nil
			}
			continue
		}
		line := string(token)
		switch {
		case strings.HasPrefix(line, "worktree "):
			cur = &worktreeEntry{Path: strings.TrimPrefix(line, "worktree ")}
		case cur != nil && strings.HasPrefix(line, "branch "):
			cur.BranchRef = strings.TrimPrefix(line, "branch ")
		}
	}
	if cur != nil {
		entries = append(entries, *cur)
	}
	return entries, nil
}

func parseNumstatZ(raw []byte, emit func(path string, ins, del int, binary bool)) error {
	tokens := bytes.Split(raw, []byte{0})
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) == 0 {
			continue
		}
		parts := bytes.SplitN(tok, []byte{'\t'}, 3)
		if len(parts) != 3 {
			continue
		}
		insRaw, delRaw, pathBytes := string(parts[0]), string(parts[1]), parts[2]
		if len(pathBytes) == 0 {
			// Rename/copy entry in -z format: path1\0path2\0
			if i+2 >= len(tokens) {
				break
			}
			pathBytes = tokens[i+2]
			i += 2
		}
		relPath, ok := validateGitRelPath(string(pathBytes))
		if !ok {
			return fmt.Errorf("%w: unsafe git diff path", ErrPathEscape)
		}
		if insRaw == "-" && delRaw == "-" {
			emit(relPath, 0, 0, true)
			continue
		}
		ins, err1 := strconv.Atoi(insRaw)
		del, err2 := strconv.Atoi(delRaw)
		if err1 != nil || err2 != nil || ins < 0 || del < 0 {
			continue
		}
		emit(relPath, ins, del, false)
	}
	return nil
}

func parsePorcelainV2Z(raw []byte, emit func(path, status string)) error {
	tokens := bytes.Split(raw, []byte{0})
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) == 0 {
			continue
		}
		line := string(tok)
		switch {
		case strings.HasPrefix(line, "? "):
			p, ok := validateGitRelPath(strings.TrimPrefix(line, "? "))
			if !ok {
				return fmt.Errorf("%w: unsafe git status path", ErrPathEscape)
			}
			emit(p, "untracked")
		case strings.HasPrefix(line, "1 "):
			fields := strings.SplitN(line, " ", 9)
			if len(fields) == 9 {
				p, ok := validateGitRelPath(fields[8])
				if !ok {
					return fmt.Errorf("%w: unsafe git status path", ErrPathEscape)
				}
				emit(p, statusFromXY(fields[1]))
			}
		case strings.HasPrefix(line, "2 "):
			fields := strings.SplitN(line, " ", 10)
			if len(fields) == 10 {
				p, ok := validateGitRelPath(fields[9])
				if !ok {
					return fmt.Errorf("%w: unsafe git status path", ErrPathEscape)
				}
				emit(p, "renamed")
			}
			if i+1 < len(tokens) {
				i++ // skip origPath
			}
		case strings.HasPrefix(line, "u "):
			fields := strings.SplitN(line, " ", 11)
			if len(fields) == 11 {
				p, ok := validateGitRelPath(fields[10])
				if !ok {
					return fmt.Errorf("%w: unsafe git status path", ErrPathEscape)
				}
				emit(p, "unmerged")
			}
		}
	}
	return nil
}

func statusFromXY(xy string) string {
	if strings.Contains(xy, "D") {
		return "deleted"
	}
	if strings.Contains(xy, "A") {
		return "added"
	}
	if strings.Contains(xy, "R") {
		return "renamed"
	}
	return "modified"
}

func validateGitRelPath(raw string) (string, bool) {
	if raw == "" || !utf8.ValidString(raw) || strings.ContainsRune(raw, '\x00') || strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") {
		return "", false
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return raw, true
}

func maskValue(m *masking.Masker, v string) string {
	if m == nil || v == "" {
		return v
	}
	return m.MaskString(v)
}

func canonicalOrClean(p string) string {
	if canon, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(canon)
	}
	return filepath.Clean(p)
}

func runGit(ctx context.Context, dir string, args ...string) ([]byte, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultGitTimeout)
		defer cancel()
	}
	fullArgs := make([]string, 0, len(args)+10)
	fullArgs = append(fullArgs,
		"-C", dir,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "protocol.file.allow=never",
		"-c", "gc.auto=0",
	)
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = cleanGitEnv()
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	stdoutBytes, _ := io.ReadAll(io.LimitReader(stdoutPipe, maxGitStdoutBytes))
	stderrBytes, _ := io.ReadAll(io.LimitReader(stderrPipe, maxGitStderrBytes))
	err = cmd.Wait()
	return stdoutBytes, stderrBytes, err
}

func cleanGitEnv() []string {
	env := []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"LC_ALL=C",
	}
	for _, key := range []string{"PATH", "HOME", "TMPDIR"} {
		if val := os.Getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	return env
}
