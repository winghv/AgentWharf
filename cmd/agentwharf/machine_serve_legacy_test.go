package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/winghv/agentwharf/protocol"
	"nhooyr.io/websocket"
)

func TestExchangeAutoMachineClaimLegacyValidation(t *testing.T) {
	now := time.Now().UTC()
	basePayload := func() map[string]any {
		return map[string]any{
			"session_id":         "ses_legacy_1",
			"provider":           "codex",
			"hub_ws_url":         "wss://hub.example/ws",
			"adapter_token":      "adapter_tok",
			"client_token":       "client_tok",
			"delivery":           "auto",
			"adapter_expires_at": now.Add(time.Hour).Format(time.RFC3339Nano),
			"client_expires_at":  now.Add(15 * time.Minute).Format(time.RFC3339Nano),
		}
	}

	cases := []struct {
		name      string
		mutate    func(map[string]any)
		wantErr   string
		wantMode  string
		wantPlain string
		wantWD    string
	}{
		{
			name:    "rejects empty encryption_mode",
			mutate:  func(m map[string]any) { m["first_instruction"] = "hi" },
			wantErr: "encryption_mode is unsupported",
		},
		{
			name:    "rejects unknown encryption_mode",
			mutate:  func(m map[string]any) { m["encryption_mode"] = "bogus"; m["first_instruction"] = "hi" },
			wantErr: "encryption_mode is unsupported",
		},
		{
			name: "rejects legacy with empty first_instruction",
			mutate: func(m map[string]any) {
				m["encryption_mode"] = "legacy"
			},
			wantErr: "incomplete",
		},
		{
			name: "rejects legacy with encrypted_first_instruction",
			mutate: func(m map[string]any) {
				m["encryption_mode"] = "legacy"
				m["first_instruction"] = "hello"
				m["encrypted_first_instruction"] = "cipher"
			},
			wantErr: "incomplete",
		},
		{
			name: "rejects required with plaintext first_instruction",
			mutate: func(m map[string]any) {
				m["encryption_mode"] = "required"
				m["first_instruction"] = "hello"
			},
			wantErr: "incomplete",
		},
		{
			name: "accepts legacy with plaintext instruction and launch settings",
			mutate: func(m map[string]any) {
				m["encryption_mode"] = "legacy"
				m["first_instruction"] = "implement legacy dispatch"
				m["working_directory"] = "/tmp/my-repo/"
				m["model_id"] = "gpt-5"
				m["reasoning_effort_id"] = "high"
				m["permission_mode_id"] = "acceptEdits"
			},
			wantMode:  protocol.ContentModeLegacy,
			wantPlain: "implement legacy dispatch",
			wantWD:    "/tmp/my-repo",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := basePayload()
			tc.mutate(data)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeTestJSON(w, http.StatusOK, map[string]any{"data": data})
			}))
			defer srv.Close()

			cred := machineCredential{CloudAPIURL: srv.URL, MachineToken: "tok", MachineID: "m1"}
			got, err := exchangeAutoMachineClaim(context.Background(), srv.Client(), cred, machinePendingClaim{
				ClaimID: "claim_1", TaskID: "task_1", RunID: "run_1", SessionID: "ses_legacy_1", Provider: "codex",
			})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got.EncryptionMode != tc.wantMode || got.PlaintextFirstInstruction != tc.wantPlain || got.WorkingDirectory != tc.wantWD {
				t.Fatalf("got = %+v", got)
			}
			if got.ModelID != "gpt-5" || got.ReasoningEffortID != "high" || got.PermissionModeID != "acceptEdits" {
				t.Fatalf("launch settings = %+v", got)
			}
		})
	}
}

func TestLegacyFirstInstructionDeliveryAndEndToEndAdapter(t *testing.T) {
	setupServeTestEnv(t)

	workDir := t.TempDir()
	binDir := t.TempDir()
	cwdRecord := filepath.Join(t.TempDir(), "observed_cwd.txt")
	acpScript := filepath.Join(binDir, "claude-agent-acp")
	scriptBody := `#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n'
      ;;
    *'"method":"session/new"'*)
      printf '%s\n' "$line" > "` + cwdRecord + `"
      printf '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_legacy_1"}}\n'
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}\n'
      exit 0
      ;;
  esac
done
`
	if err := os.WriteFile(acpScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("write fake acp script: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var adapterMode, clientMode, receivedPayload string
	var mu sync.Mutex
	readyCh := make(chan struct{})
	var readyOnce sync.Once
	promptAcked := make(chan struct{})
	var promptOnce sync.Once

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
		switch hello.Role {
		case protocol.RoleAdapter:
			adapterConnMu.Lock()
			adapterConn = conn
			adapterConnMu.Unlock()
			mu.Lock()
			adapterMode = hello.ContentMode
			mu.Unlock()
			_ = writeAdapter(&protocol.HelloAck{
				ProtocolVersion: protocol.ProtocolVersionV2,
				ContentMode:     hello.ContentMode,
				Sessions:        []protocol.SessionSummary{{SessionID: hello.SessionID, Provider: hello.Provider}},
				ConnectionAuthority: &protocol.ConnectionAuthorityReceipt{
					SessionID: hello.SessionID, ConnectionEpoch: 1, CredentialGeneration: 1, AcceptedFence: 1, WriterLeaseID: "lease_1",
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
						Attempt: typed.Attempt, Status: protocol.ProviderStartAdmitted, RecoveryHandle: "11223344556677889900aabbccddeeff",
					})
				case *protocol.Event:
					if typed.ProposalID != "" {
						_ = writeAdapter(&protocol.EventReceipt{ProposalID: typed.ProposalID, Seq: 1, Status: protocol.EventReceiptAccepted})
					}
					if typed.Type == "session.state" && strings.Contains(string(typed.Payload), `"ready"`) {
						readyOnce.Do(func() { close(readyCh) })
					}
				case *protocol.CommandAck:
					if typed.Status == protocol.AckAccepted {
						promptOnce.Do(func() { close(promptAcked) })
					}
				}
			}
		case protocol.RoleClient:
			mu.Lock()
			clientMode = hello.ContentMode
			mu.Unlock()
			select {
			case <-readyCh:
			case <-ctx.Done():
				return
			}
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
			cmd, ok := f.(*protocol.Command)
			if !ok {
				return
			}
			mu.Lock()
			receivedPayload = string(cmd.Payload)
			mu.Unlock()
			_ = writeAdapter(cmd)
			_ = writeFrameToConn(ctx, conn, &protocol.CommandAck{CommandID: cmd.CommandID, Status: protocol.AckAccepted})
		}
	}))
	defer hubSrv.Close()

	handoff := &machineServeDispatch{
		ClaimID:                   "claim_legacy_e2e",
		TaskID:                    "task_1",
		RunID:                     "run_1",
		SessionID:                 "ses_legacy_e2e",
		Provider:                  "claude-code",
		HubWSURL:                  "ws" + strings.TrimPrefix(hubSrv.URL, "http"),
		AdapterToken:              "adapter-tok",
		ClientToken:               "client-tok",
		EncryptionMode:            protocol.ContentModeLegacy,
		PlaintextFirstInstruction: "run legacy hello world",
		WorkingDirectory:          workDir,
		AdapterExpiresAt:          time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		ClientExpiresAt:           time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339Nano),
	}
	if err := saveMachineDispatch(*handoff); err != nil {
		t.Fatalf("saveMachineDispatch: %v", err)
	}

	var stdout, stderr bytes.Buffer
	var adapters sync.WaitGroup
	var doneCount atomic.Int32
	dispatchOutcome(ctx, machineServeConfig{}, handoff, &machineServeLockedWriter{Writer: &stdout}, &machineServeLockedWriter{Writer: &stderr}, &adapters, func() {
		doneCount.Add(1)
	}, nil, nil)
	adapters.Wait()

	if !strings.Contains(stdout.String(), "auto_dispatch_ok:") {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if adapterMode != protocol.ContentModeLegacy || clientMode != protocol.ContentModeLegacy {
		t.Fatalf("negotiated modes adapter=%q client=%q, want legacy", adapterMode, clientMode)
	}
	var parsed map[string][]map[string]string
	if err := json.Unmarshal([]byte(receivedPayload), &parsed); err != nil || len(parsed["content"]) != 1 || parsed["content"][0]["text"] != "run legacy hello world" {
		t.Fatalf("received command payload = %q, err=%v", receivedPayload, err)
	}
	cwdBytes, err := os.ReadFile(cwdRecord)
	if err != nil {
		t.Fatalf("read observed session/new: %v", err)
	}
	canonWorkDir, _ := filepath.EvalSymlinks(workDir)
	if !strings.Contains(string(cwdBytes), workDir) && (canonWorkDir == "" || !strings.Contains(string(cwdBytes), canonWorkDir)) {
		t.Fatalf("ACP session/new did not use working_directory %q: %s", workDir, string(cwdBytes))
	}
}

func TestLegacyInvalidWorkingDirReportsFailureWithoutFallback(t *testing.T) {
	setupServeTestEnv(t)
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	var reportedReason string
	reportFailure := func(_ context.Context, _ string, reason string) error {
		reportedReason = reason
		return nil
	}
	handoff := &machineServeDispatch{
		ClaimID:                   "claim_bad_wd",
		SessionID:                 "ses_bad_wd",
		Provider:                  "claude-code",
		HubWSURL:                  "ws://127.0.0.1:1/ws",
		AdapterToken:              "adapter-tok",
		ClientToken:               "client-tok",
		EncryptionMode:            protocol.ContentModeLegacy,
		PlaintextFirstInstruction: "hello",
		WorkingDirectory:          missingDir,
		AdapterExpiresAt:          time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	}
	var out bytes.Buffer
	err := keepAdapterAlive(context.Background(), machineServeConfig{}, handoff, &out, &out, nil, reportFailure, nil)
	if err == nil || reportedReason != "working_directory_unavailable" {
		t.Fatalf("err=%v reportedReason=%q, want working_directory_unavailable", err, reportedReason)
	}
}

func TestLegacyRecoveryAndDowngradeRejection(t *testing.T) {
	setupServeTestEnv(t)
	if err := saveMachineCredential(machineCredential{
		MachineID: "m1", MachineToken: "mtok", CloudAPIURL: "http://127.0.0.1", HubWSURL: "wss://hub.example/ws",
	}); err != nil {
		t.Fatal(err)
	}
	// Save a required dispatch with a provider session id; recovery returning legacy MUST fail closed.
	reqDispatch := machineServeDispatch{
		ClaimID:           "claim_req",
		SessionID:         "ses_req_1",
		Provider:          "claude-code",
		HubWSURL:          "wss://hub.example/ws",
		AdapterToken:      "a",
		ClientToken:       "c",
		EncryptionMode:    protocol.ContentModeRequired,
		ProviderSessionID: "acp_1",
		AdapterExpiresAt:  time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		ClientExpiresAt:   time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if err := saveMachineDispatch(reqDispatch); err != nil {
		t.Fatal(err)
	}
	// Save a legacy dispatch with a provider session id; machineSessionHasLaunchEvidence must recognize it without endpoint.db.
	legDispatch := machineServeDispatch{
		ClaimID:                   "claim_leg",
		SessionID:                 "ses_leg_1",
		Provider:                  "claude-code",
		HubWSURL:                  "wss://hub.example/ws",
		AdapterToken:              "a",
		ClientToken:               "c",
		EncryptionMode:            protocol.ContentModeLegacy,
		PlaintextFirstInstruction: "hi",
		WorkingDirectory:          "/tmp",
		ProviderSessionID:         "acp_leg_1",
		AdapterExpiresAt:          time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
		ClientExpiresAt:           time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	}
	if err := saveMachineDispatch(legDispatch); err != nil {
		t.Fatal(err)
	}

	cred, _ := loadMachineCredential()
	if !machineSessionHasLaunchEvidence(context.Background(), cred, "ses_leg_1") {
		t.Fatal("expected machineSessionHasLaunchEvidence=true for persisted legacy dispatch")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeTestJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"session":         map[string]any{"id": strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/machine-sessions/"), "/recover"), "provider": "claude-code"},
				"hub_ws_url":      "wss://hub.example/ws",
				"adapter_token":   "new_adapter_tok",
				"encryption_mode": "legacy",
				"expires_at":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
			},
		})
	}))
	defer srv.Close()
	cred.CloudAPIURL = srv.URL

	// Required -> legacy downgrade MUST be rejected.
	if _, err := recoverMachineSession(context.Background(), srv.Client(), cred, machineRecoverableSession{
		SessionID: "ses_req_1", Provider: "claude-code",
	}); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected downgrade rejection, got %v", err)
	}

	// Legacy -> legacy recovery succeeds and preserves WorkingDirectory.
	recovered, err := recoverMachineSession(context.Background(), srv.Client(), cred, machineRecoverableSession{
		SessionID: "ses_leg_1", Provider: "claude-code",
	})
	if err != nil {
		t.Fatalf("recoverMachineSession(legacy) error = %v", err)
	}
	if recovered.EncryptionMode != protocol.ContentModeLegacy || recovered.WorkingDirectory != "/tmp" || recovered.ProviderSessionID != "acp_leg_1" {
		t.Fatalf("unexpected recovered dispatch: %+v", recovered)
	}
}

func TestLegacyOversizedInstructionRejectedBeforeSend(t *testing.T) {
	oversized := strings.Repeat("a", protocol.MaxWebSocketFrameBytes)
	err := sendClientCommandForMode(context.Background(), nil, "ses_big", protocol.ContentModeLegacy, oversized, "cmd_1")
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected frame size error, got %v", err)
	}
}
