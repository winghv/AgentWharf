package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/winghv/agentwharf/adapter/core"
	"github.com/winghv/agentwharf/internal/worktree"
	"github.com/winghv/agentwharf/protocol"
	"github.com/winghv/agentwharf/store"
	"nhooyr.io/websocket"
)

const (
	defaultTargetJoinMaxWorkers = 64
	targetJoinDialTimeout       = 10 * time.Second
)

type targetMultiWorkerActivation struct{}

func (targetMultiWorkerActivation) AllowMultiWorker(context.Context) error {
	return nil
}

type localTargetLeaseStore struct {
	mu     sync.Mutex
	leases map[store.WorkspaceLeaseKey]store.WorkspaceLease
}

func newLocalTargetLeaseStore() *localTargetLeaseStore {
	return &localTargetLeaseStore{
		leases: make(map[store.WorkspaceLeaseKey]store.WorkspaceLease),
	}
}

func (s *localTargetLeaseStore) ReserveWorkspaceLease(_ context.Context, reserve store.WorkspaceLeaseReserve) (store.WorkspaceLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.leases[reserve.Key]; ok && existing.Status != store.WorkspaceLeaseReleased {
		if existing.Owner == reserve.Owner {
			return existing, nil
		}
		return store.WorkspaceLease{}, core.ErrWorkspaceWriterExists
	}
	lease := store.WorkspaceLease{
		Key:       reserve.Key,
		Owner:     reserve.Owner,
		Status:    store.WorkspaceLeaseReserved,
		Version:   1,
		ExpiresAt: reserve.ExpiresAt,
	}
	s.leases[reserve.Key] = lease
	return lease, nil
}

type targetSessionWorkerRunner struct {
	mu     sync.Mutex
	cfg    wrapConfig
	cancel context.CancelFunc
	runFn  func(context.Context, wrapConfig) error
}

func (r *targetSessionWorkerRunner) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.cancel = cancel
	r.mu.Unlock()
	defer cancel()
	if r.runFn != nil {
		return r.runFn(runCtx, r.cfg)
	}
	_, err := runWrap(runCtx, r.cfg, strings.NewReader(""), r.cfg.Stderr)
	return err
}

func (r *targetSessionWorkerRunner) Stop(_ context.Context) error {
	r.mu.Lock()
	cancel := r.cancel
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

type targetJoinCoordinator struct {
	parentCtx context.Context
	baseCfg   wrapConfig
	group     *core.GroupSupervisor
	runMu     sync.Mutex
	pending   map[string]wrapConfig
	wg        sync.WaitGroup
}

func newTargetJoinCoordinator(parentCtx context.Context, baseCfg wrapConfig, runWorker func(context.Context, wrapConfig) error) (*targetJoinCoordinator, error) {
	maxWorkers := baseCfg.MaxWorkers
	if maxWorkers <= 0 {
		maxWorkers = defaultTargetJoinMaxWorkers
	}
	coord := &targetJoinCoordinator{
		parentCtx: parentCtx,
		baseCfg:   baseCfg,
		pending:   make(map[string]wrapConfig),
	}
	group, err := core.NewGroupSupervisor(core.GroupSupervisorConfig{
		MaxWorkers:                 maxWorkers,
		AllowReferenceOnlyRecovery: true,
		Activation:                 targetMultiWorkerActivation{},
		Leases:                     newLocalTargetLeaseStore(),
		NewWorker: func(workerCfg core.SessionWorkerConfig) (core.SessionWorkerRunner, error) {
			coord.runMu.Lock()
			cfg, ok := coord.pending[workerCfg.SessionID]
			delete(coord.pending, workerCfg.SessionID)
			coord.runMu.Unlock()
			if !ok {
				return nil, fmt.Errorf("missing target worker configuration for %s", workerCfg.SessionID)
			}
			return &targetSessionWorkerRunner{cfg: cfg, runFn: runWorker}, nil
		},
	})
	if err != nil {
		return nil, err
	}
	coord.group = group
	return coord, nil
}

func (c *targetJoinCoordinator) HandleChallenge(ctx context.Context, challenge *protocol.TargetJoinChallenge) error {
	if c == nil || challenge == nil || challenge.TargetSessionID == "" || challenge.JoinNonce == "" {
		return errors.New("target join challenge is invalid")
	}
	if challenge.ExpiresAt > 0 && time.Now().UnixMilli() > challenge.ExpiresAt {
		return errors.New("target join challenge is expired")
	}
	cred, err := exchangeTargetJoinCredential(ctx, c.baseCfg.HubURL, challenge.JoinNonce)
	if err != nil {
		return err
	}
	if cred.TargetSessionID != challenge.TargetSessionID || cred.Credential == "" {
		return errors.New("target join credential mismatch")
	}
	targetDir, err := resolveTargetSessionWorkingDir(c.baseCfg, cred.TargetSessionID)
	if err != nil {
		return err
	}
	targetCfg := c.baseCfg
	targetCfg.SessionID = cred.TargetSessionID
	targetCfg.AdapterToken = cred.Credential
	targetCfg.WorkingDirectory = targetDir
	targetCfg.WorkspaceMode = ""
	targetCfg.WorktreeName = ""
	targetCfg.WorktreeBranch = ""
	targetCfg.BaseRef = ""
	targetCfg.HealthMarker = ""
	targetCfg.ProtocolVersion = protocol.ProtocolVersionV2
	if targetCfg.ContentMode == "" {
		targetCfg.ContentMode = protocol.ContentModeLegacy
	}
	targetCfg.targetCoordinator = nil

	leaseKey := targetWorkspaceLeaseKey(cred.TargetSessionID, targetDir)
	leaseExpiresAt := time.Now().Add(time.Hour)
	if cred.ExpiresAt > 0 {
		if exp := time.UnixMilli(cred.ExpiresAt); exp.After(time.Now()) {
			leaseExpiresAt = exp
		}
	}
	gen := cred.Generation
	if gen < 1 {
		gen = 1
	}

	c.runMu.Lock()
	c.pending[cred.TargetSessionID] = targetCfg
	c.runMu.Unlock()

	err = c.group.Admit(ctx, core.GroupWorkerAdmission{
		WorkerID:  "target:" + cred.TargetSessionID,
		SessionID: cred.TargetSessionID,
		Worker: core.SessionWorkerConfig{
			SessionID: cred.TargetSessionID,
		},
		Lease: store.WorkspaceLeaseReserve{
			Key: leaseKey,
			Owner: store.WorkspaceLeaseOwner{
				WorkerID:             "target:" + cred.TargetSessionID,
				SessionID:            cred.TargetSessionID,
				ConnectionEpoch:      1,
				CredentialGeneration: gen,
				LeaseID:              "join:" + cred.TargetSessionID,
			},
			ExpiresAt: leaseExpiresAt,
		},
	})
	if err != nil {
		c.runMu.Lock()
		delete(c.pending, cred.TargetSessionID)
		c.runMu.Unlock()
		return err
	}

	c.wg.Add(1)
	go func(sessionID string) {
		defer c.wg.Done()
		if runErr := c.group.Run(c.parentCtx, sessionID); runErr != nil && c.baseCfg.Stderr != nil && !errors.Is(runErr, context.Canceled) {
			_, _ = fmt.Fprintf(c.baseCfg.Stderr, "wharf target worker %s exited: %v\n", sessionID, runErr)
		}
	}(cred.TargetSessionID)
	return nil
}

func (c *targetJoinCoordinator) Wait() {
	if c == nil {
		return
	}
	c.wg.Wait()
}

func targetWorkspaceLeaseKey(sessionID, workingDir string) store.WorkspaceLeaseKey {
	sum := sha256.Sum256([]byte("target-workspace-v1\x00" + sessionID + "\x00" + workingDir))
	return store.WorkspaceLeaseKey(sum)
}

func exchangeTargetJoinCredential(ctx context.Context, hubURL, joinNonce string) (*protocol.TargetJoinCredential, error) {
	dialCtx, cancel := context.WithTimeout(ctx, targetJoinDialTimeout)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, hubURL, nil)
	if err != nil {
		return nil, fmt.Errorf("dial target join hub: %w", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	if err := writeCLIProtocolFrame(dialCtx, conn, &protocol.TargetJoin{
		ProtocolVersion: protocol.ProtocolVersionV2,
		JoinNonce:       joinNonce,
	}); err != nil {
		return nil, fmt.Errorf("send target join: %w", err)
	}
	frame, err := readCLIProtocolFrame(dialCtx, conn)
	if err != nil {
		return nil, fmt.Errorf("read target join credential: %w", err)
	}
	cred, ok := frame.(*protocol.TargetJoinCredential)
	if !ok {
		if protoErr, isErr := frame.(*protocol.Error); isErr {
			return nil, fmt.Errorf("target join rejected: %s: %s", protoErr.Code, protoErr.Message)
		}
		return nil, fmt.Errorf("unexpected target join frame %T", frame)
	}
	return cred, nil
}

func resolveTargetSessionWorkingDir(baseCfg wrapConfig, targetSessionID string) (string, error) {
	if err := worktree.ValidateWorktreeName(targetSessionID); err != nil {
		return "", fmt.Errorf("invalid target session id %q: %w", targetSessionID, err)
	}
	workspaceRoot := strings.TrimSpace(baseCfg.WorkingDirectory)
	if workspaceRoot == "" || workspaceRoot == "." {
		if info, err := os.Stat("/workspace"); err == nil && info.IsDir() {
			workspaceRoot = "/workspace"
		} else if cwd, err := os.Getwd(); err == nil && cwd != "" {
			workspaceRoot = cwd
		}
	}

	var candidateMappingFiles []string
	if stateDir := strings.TrimSpace(os.Getenv("AGENTWHARF_TARGET_STATE_DIR")); stateDir != "" {
		candidateMappingFiles = append(candidateMappingFiles, filepath.Join(stateDir, "session-targets", targetSessionID))
	}
	if baseCfg.HealthMarker != "" {
		candidateMappingFiles = append(candidateMappingFiles, filepath.Join(filepath.Dir(baseCfg.HealthMarker), "session-targets", targetSessionID))
	}
	if workspaceRoot != "" {
		candidateMappingFiles = append(candidateMappingFiles, filepath.Join(workspaceRoot, worktree.WorktreesDirName, ".session-targets", targetSessionID))
	}

	for _, mappingPath := range candidateMappingFiles {
		raw, err := os.ReadFile(mappingPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", fmt.Errorf("read target worktree mapping: %w", err)
		}
		wtName := strings.TrimSpace(string(raw))
		if err := worktree.ValidateWorktreeName(wtName); err != nil {
			return "", fmt.Errorf("invalid target worktree name: %w", err)
		}
		if workspaceRoot == "" {
			return "", errors.New("target worktree requires workspace root")
		}
		wtPath, err := worktree.ResolveWorktreePath(workspaceRoot, wtName)
		if err != nil {
			return "", err
		}
		info, statErr := os.Stat(wtPath)
		if statErr != nil || !info.IsDir() {
			return "", fmt.Errorf("target worktree directory %s is unavailable", wtPath)
		}
		return wtPath, nil
	}

	return baseCfg.WorkingDirectory, nil
}
