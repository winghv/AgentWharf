package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/winghv/agentwharf/internal/worktree"
	"github.com/winghv/agentwharf/protocol"
	"nhooyr.io/websocket"
)

func initServeTestGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(dir, "app.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "app.txt")
	run("commit", "-m", "init")
	return dir
}

func TestExchangeAutoMachineClaimWorktreeFields(t *testing.T) {
	now := time.Now().UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeTestJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"session_id":         "ses_wt_1",
				"provider":           "claude-code",
				"hub_ws_url":         "wss://hub.example/ws",
				"adapter_token":      "adapter",
				"client_token":       "client",
				"encryption_mode":    "legacy",
				"first_instruction":  "do isolated work",
				"delivery":           "auto",
				"working_directory":  "/tmp/repo",
				"workspace_mode":     "worktree_isolated",
				"worktree_name":      "wi_1",
				"worktree_branch":    "swhv/wi_1",
				"base_ref":           "HEAD",
				"worktree_path":      "/tmp/repo/.swhv-worktrees/wi_1",
				"adapter_expires_at": now.Add(time.Hour).Format(time.RFC3339Nano),
				"client_expires_at":  now.Add(15 * time.Minute).Format(time.RFC3339Nano),
			},
		})
	}))
	defer srv.Close()

	cred := machineCredential{CloudAPIURL: srv.URL, MachineToken: "tok", MachineID: "m1"}
	got, err := exchangeAutoMachineClaim(context.Background(), srv.Client(), cred, machinePendingClaim{
		ClaimID: "c1", TaskID: "t1", RunID: "r1", SessionID: "ses_wt_1", Provider: "claude-code",
	})
	if err != nil {
		t.Fatalf("exchangeAutoMachineClaim() error = %v", err)
	}
	if got.WorkspaceMode != "worktree_isolated" || got.WorktreeName != "wi_1" || got.WorktreeBranch != "swhv/wi_1" || got.BaseRef != "HEAD" {
		t.Fatalf("unexpected worktree fields: %+v", got)
	}
}

func TestMachineServeWorktreeIsolatedLifecycleAndFailureNoFallback(t *testing.T) {
	setupServeTestEnv(t)
	repo := initServeTestGitRepo(t)
	canonRepo, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}

	// Failure case: non-git directory MUST fail with worktree_creation_failed and NOT fall back.
	nonGit := t.TempDir()
	var failReason string
	var reports []machineWorktreeReportPayload
	failHandoff := &machineServeDispatch{
		ClaimID:                   "claim_wt_fail",
		SessionID:                 "ses_wt_fail",
		Provider:                  "claude-code",
		HubWSURL:                  "ws://127.0.0.1:1/ws",
		AdapterToken:              "a",
		ClientToken:               "c",
		EncryptionMode:            protocol.ContentModeLegacy,
		PlaintextFirstInstruction: "run",
		WorkingDirectory:          nonGit,
		WorkspaceMode:             "worktree_isolated",
		WorktreeName:              "wi_fail",
		WorktreeBranch:            "swhv/wi_fail",
		BaseRef:                   "HEAD",
		AdapterExpiresAt:          time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		reportWorktree: func(_ context.Context, _ string, payload machineWorktreeReportPayload) error {
			reports = append(reports, payload)
			return nil
		},
	}
	var buf bytes.Buffer
	err = keepAdapterAlive(context.Background(), machineServeConfig{}, failHandoff, &buf, &buf, nil, func(_ context.Context, _ string, reason string) error {
		failReason = reason
		return nil
	}, nil)
	if err == nil || failReason != "worktree_creation_failed" {
		t.Fatalf("err=%v failReason=%q, want worktree_creation_failed", err, failReason)
	}
	if len(reports) != 1 || reports[0].Status != "failed" || reports[0].ErrorCode != "not_git_repo" {
		t.Fatalf("unexpected worktree failure reports: %+v", reports)
	}

	// Success case: creates isolated worktree, runs ACP inside worktree, reports ready + completed diff summary, and preserves worktree for PR 5 merge.
	binDir := t.TempDir()
	cwdRecord := filepath.Join(t.TempDir(), "wt_cwd.txt")
	acpScript := filepath.Join(binDir, "claude-agent-acp")
	scriptBody := `#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' "$line" > "` + cwdRecord + `"
      SESSION_CWD=$(printf '%s' "$line" | sed -n 's/.*"cwd":"\([^"]*\)".*/\1/p')
      printf '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_wt_1"}}\n'
      ;;
    *'"method":"session/prompt"'*)
      printf 'v2\nadded\n' > "$SESSION_CWD/app.txt"
      printf '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}\n'
      exit 0
      ;;
  esac
done
`
	if err := os.WriteFile(acpScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	readyCh := make(chan struct{})
	var readyOnce sync.Once
	var adapterConnMu sync.Mutex
	var adapterConn *websocket.Conn
	var adapterWriteMu sync.Mutex
	writeAdapter := func(frame protocol.Frame) error {
		adapterConnMu.Lock()
		c := adapterConn
		adapterConnMu.Unlock()
		if c == nil {
			return nil
		}
		adapterWriteMu.Lock()
		defer adapterWriteMu.Unlock()
		return writeFrameToConn(ctx, c, frame)
	}
	hubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		first, err := readFrameFromConn(ctx, conn)
		if err != nil {
			return
		}
		hello, ok := first.(*protocol.Hello)
		if !ok {
			return
		}
		if hello.Role == protocol.RoleAdapter {
			adapterConnMu.Lock()
			adapterConn = conn
			adapterConnMu.Unlock()
			_ = writeAdapter(&protocol.HelloAck{
				ProtocolVersion: protocol.ProtocolVersionV2,
				ContentMode:     hello.ContentMode,
				Sessions:        []protocol.SessionSummary{{SessionID: hello.SessionID, Provider: hello.Provider}},
				ConnectionAuthority: &protocol.ConnectionAuthorityReceipt{
					SessionID: hello.SessionID, ConnectionEpoch: 1, CredentialGeneration: 1, AcceptedFence: 1, WriterLeaseID: "lease_wt",
					ExpiresAt: time.Now().Add(time.Minute).UnixMilli(),
				},
			})
			for {
				f, err := readFrameFromConn(ctx, conn)
				if err != nil {
					return
				}
				switch typed := f.(type) {
				case *protocol.ProviderStart:
					_ = writeAdapter(&protocol.ProviderStartPrepare{Attempt: typed.Attempt})
					_, _ = readFrameFromConn(ctx, conn)
					_ = writeAdapter(&protocol.ProviderStartAck{
						Attempt: typed.Attempt, Status: protocol.ProviderStartAdmitted, RecoveryHandle: "aabbccddeeff00112233445566778899",
					})
				case *protocol.Event:
					if typed.ProposalID != "" {
						_ = writeAdapter(&protocol.EventReceipt{ProposalID: typed.ProposalID, Seq: 1, Status: protocol.EventReceiptAccepted})
					}
					if typed.Type == "session.state" && strings.Contains(string(typed.Payload), `"ready"`) {
						readyOnce.Do(func() { close(readyCh) })
					}
				}
			}
		} else if hello.Role == protocol.RoleClient {
			<-readyCh
			sessionID := ""
			if len(hello.Subscriptions) > 0 {
				sessionID = hello.Subscriptions[0].SessionID
			}
			_ = writeFrameToConn(ctx, conn, &protocol.HelloAck{
				ProtocolVersion: protocol.ProtocolVersionV2,
				ContentMode:     hello.ContentMode,
				Sessions:        []protocol.SessionSummary{{SessionID: sessionID, State: "ready", Provider: "claude-code"}},
			})
			f, err := readFrameFromConn(ctx, conn)
			if err != nil {
				return
			}
			cmd := f.(*protocol.Command)
			_ = writeAdapter(cmd)
			_ = writeFrameToConn(ctx, conn, &protocol.CommandAck{CommandID: cmd.CommandID, Status: protocol.AckAccepted})
		}
	}))
	defer hubSrv.Close()

	var okReports []machineWorktreeReportPayload
	var repMu sync.Mutex
	okHandoff := &machineServeDispatch{
		ClaimID:                   "claim_wt_ok",
		TaskID:                    "t1",
		RunID:                     "r1",
		SessionID:                 "ses_wt_ok",
		Provider:                  "claude-code",
		HubWSURL:                  "ws" + strings.TrimPrefix(hubSrv.URL, "http"),
		AdapterToken:              "adapter-tok",
		ClientToken:               "client-tok",
		EncryptionMode:            protocol.ContentModeLegacy,
		PlaintextFirstInstruction: "edit app.txt",
		WorkingDirectory:          repo,
		WorkspaceMode:             "worktree_isolated",
		WorktreeName:              "wi_ok",
		WorktreeBranch:            "swhv/wi_ok",
		BaseRef:                   "HEAD",
		AdapterExpiresAt:          time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		ClientExpiresAt:           time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339Nano),
		reportWorktree: func(_ context.Context, _ string, payload machineWorktreeReportPayload) error {
			repMu.Lock()
			okReports = append(okReports, payload)
			repMu.Unlock()
			return nil
		},
	}

	var stdout, stderr bytes.Buffer
	var adapters sync.WaitGroup
	dispatchOutcome(ctx, machineServeConfig{}, okHandoff, &machineServeLockedWriter{Writer: &stdout}, &machineServeLockedWriter{Writer: &stderr}, &adapters, nil, nil, nil)
	adapters.Wait()

	wantWTPath := filepath.Join(canonRepo, worktree.WorktreesDirName, "wi_ok")
	if _, statErr := os.Stat(wantWTPath); statErr != nil {
		t.Fatalf("worktree path %q missing after run (must remain for PR 5 merge): %v", wantWTPath, statErr)
	}
	// Main repo app.txt must remain untouched ("v1\n").
	mainApp, err := os.ReadFile(filepath.Join(repo, "app.txt"))
	if err != nil || string(mainApp) != "v1\n" {
		t.Fatalf("main repo app.txt was mutated: %q, err=%v", string(mainApp), err)
	}
	cwdBytes, err := os.ReadFile(cwdRecord)
	if err != nil || !strings.Contains(string(cwdBytes), wantWTPath) {
		t.Fatalf("provider session/new did not run inside worktree %q: %s (err=%v)", wantWTPath, string(cwdBytes), err)
	}
	repMu.Lock()
	defer repMu.Unlock()
	if len(okReports) != 2 || okReports[0].Status != "ready" || okReports[1].Status != "completed" || okReports[1].DiffSummary == nil {
		t.Fatalf("unexpected worktree reports: %+v", okReports)
	}
	if okReports[1].DiffSummary.FilesChanged != 1 || okReports[1].DiffSummary.Insertions != 2 || okReports[1].DiffSummary.Deletions != 1 {
		encoded, _ := json.Marshal(okReports[1].DiffSummary)
		t.Fatalf("unexpected diff summary: %s", encoded)
	}
}
