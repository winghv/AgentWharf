package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/winghv/agentwharf/internal/worktree"
	"github.com/winghv/agentwharf/protocol"
	"nhooyr.io/websocket"
)

func TestTargetJoinCoordinatorSpawnsMultiWorkerInIsolatedWorktrees(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	workspace := t.TempDir()
	wt1 := filepath.Join(workspace, worktree.WorktreesDirName, "item_1")
	wt2 := filepath.Join(workspace, worktree.WorktreesDirName, "item_2")
	stateDir := t.TempDir()
	if err := os.MkdirAll(wt1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(wt2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "session-targets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "session-targets", "ses_target_1"), []byte("item_1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "session-targets", "ses_target_2"), []byte("item_2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTWHARF_TARGET_STATE_DIR", stateDir)

	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		frame, err := readCLIProtocolFrame(ctx, conn)
		if err != nil {
			return
		}
		join, ok := frame.(*protocol.TargetJoin)
		if !ok {
			t.Errorf("got %T, want *protocol.TargetJoin", frame)
			return
		}
		targetSession := strings.TrimPrefix(join.JoinNonce, "nonce_0000000000000000000000000001_")
		if strings.HasPrefix(join.JoinNonce, "nonce_0000000000000000000000000002_") {
			targetSession = strings.TrimPrefix(join.JoinNonce, "nonce_0000000000000000000000000002_")
		}
		_ = writeCLIProtocolFrame(ctx, conn, &protocol.TargetJoinCredential{
			Credential:                 "cred_" + targetSession,
			TargetSessionID:            targetSession,
			TargetCredentialLineageRef: "lineage_" + targetSession,
			Generation:                 1,
			ExpiresAt:                  time.Now().Add(time.Minute).UnixMilli(),
		})
	}))
	defer hubSrv.Close()

	var mu sync.Mutex
	observed := make(map[string]wrapConfig)
	coord, err := newTargetJoinCoordinator(ctx, wrapConfig{
		HubURL:           "ws" + strings.TrimPrefix(hubSrv.URL, "http"),
		WorkingDirectory: workspace,
		Provider:         "claude-code",
		ProtocolVersion:  protocol.ProtocolVersionV2,
		ContentMode:      protocol.ContentModeLegacy,
		MaxWorkers:       4,
	}, func(_ context.Context, workerCfg wrapConfig) error {
		mu.Lock()
		observed[workerCfg.SessionID] = workerCfg
		mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatalf("newTargetJoinCoordinator: %v", err)
	}

	if err := coord.HandleChallenge(ctx, &protocol.TargetJoinChallenge{
		TargetSessionID: "ses_target_1",
		JoinNonce:       "nonce_0000000000000000000000000001_ses_target_1",
		ExpiresAt:       time.Now().Add(time.Minute).UnixMilli(),
	}); err != nil {
		t.Fatalf("HandleChallenge(1): %v", err)
	}
	if err := coord.HandleChallenge(ctx, &protocol.TargetJoinChallenge{
		TargetSessionID: "ses_target_2",
		JoinNonce:       "nonce_0000000000000000000000000002_ses_target_2",
		ExpiresAt:       time.Now().Add(time.Minute).UnixMilli(),
	}); err != nil {
		t.Fatalf("HandleChallenge(2): %v", err)
	}
	coord.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(observed) != 2 {
		t.Fatalf("spawned %d workers, want 2", len(observed))
	}
	canon1, _ := filepath.EvalSymlinks(wt1)
	canon2, _ := filepath.EvalSymlinks(wt2)
	if observed["ses_target_1"].WorkingDirectory != canon1 || observed["ses_target_1"].AdapterToken != "cred_ses_target_1" {
		t.Fatalf("worker 1 = %+v, want wd %q", observed["ses_target_1"], canon1)
	}
	if observed["ses_target_2"].WorkingDirectory != canon2 || observed["ses_target_2"].AdapterToken != "cred_ses_target_2" {
		t.Fatalf("worker 2 = %+v, want wd %q", observed["ses_target_2"], canon2)
	}
}

func TestResolveTargetSessionWorkingDirRejectsTraversalMapping(t *testing.T) {
	workspace := t.TempDir()
	stateDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stateDir, "session-targets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "session-targets", "ses_bad"), []byte("../escape\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENTWHARF_TARGET_STATE_DIR", stateDir)

	if _, err := resolveTargetSessionWorkingDir(wrapConfig{WorkingDirectory: workspace}, "ses_bad"); err == nil {
		t.Fatal("expected traversal mapping to fail closed")
	}
}
