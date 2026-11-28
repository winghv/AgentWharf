package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/winghv/agentwharf/internal/worktree"
	"github.com/winghv/agentwharf/masking"
	"github.com/winghv/agentwharf/protocol"
	_ "modernc.org/sqlite"
	"nhooyr.io/websocket"
)

const machineServeUsage = "usage: wharf serve --foreground [--poll-interval SECONDS] [--claim-poll-interval SECONDS] [--max-concurrent N] [--startup-smoke]"

const (
	machineServeDefaultPollInterval = 10 * time.Second
	machineServeMinPollInterval     = time.Second
	// Claim pickup runs on its own cadence because it is the only part of the
	// poll loop a Task actually waits on. Everything else in the loop is
	// maintenance an owner never blocks on, and running claims behind it added
	// every one of those round trips to Task start latency.
	machineServeDefaultClaimPollInterval = 2 * time.Second
	machineServeMinClaimPollInterval     = time.Second
	machineServeDefaultMaxConcurrent     = 2
	machineServeSenderRetryInitial       = 2 * time.Second
	machineServeSenderRetryMax           = 30 * time.Second
	machineServeSenderAttemptWindow      = 10 * time.Second
	machineServeAdapterRestartInitial    = 2 * time.Second
	machineServeAdapterRestartMax        = 30 * time.Second
	machineServeAdapterRestartLimit      = 5
	machineCredentialRefreshLeadTime     = 12 * time.Hour
)

var errNoInteractiveState = errors.New("session never reached an interactive state")

// errProviderSessionNotResumable reports a resumed Session whose provider could
// not come back. The Session is already live again on the platform, so leaving
// it in 'recovering' would advertise a conversation that will never answer;
// the recovery path ends it with the same reason the platform reports.
var errProviderSessionNotResumable = errors.New("provider_session_resume_failed")

type machineServeConfig struct {
	PollInterval      time.Duration
	ClaimPollInterval time.Duration
	MaxConcurrent     int
	StartupSmoke      bool
}

type machineServeLockedWriter struct {
	mu sync.Mutex
	io.Writer
}

func (w *machineServeLockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Writer.Write(p)
}

type machineRecoveryGuard struct {
	mu     sync.Mutex
	active map[string]bool
}

func newMachineRecoveryGuard() *machineRecoveryGuard {
	return &machineRecoveryGuard{active: make(map[string]bool)}
}

func (g *machineRecoveryGuard) claim(sessionID string) bool {
	if g == nil || sessionID == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active[sessionID] {
		return false
	}
	g.active[sessionID] = true
	return true
}

func (g *machineRecoveryGuard) release(sessionID string) {
	if g == nil || sessionID == "" {
		return
	}
	g.mu.Lock()
	delete(g.active, sessionID)
	g.mu.Unlock()
}

// machineServeDispatch is the crash-resume handoff persisted locally after a
// claim exchange. It carries only this machine's own session credentials and
// the instruction; it is never logged and never leaves the machine.
type machineServeDispatch struct {
	ClaimID                   string `json:"claim_id"`
	TaskID                    string `json:"task_id"`
	RunID                     string `json:"run_id"`
	SessionID                 string `json:"session_id"`
	Provider                  string `json:"provider"`
	HubWSURL                  string `json:"hub_ws_url"`
	AdapterToken              string `json:"adapter_token"`
	ClientToken               string `json:"client_token"`
	EncryptionMode            string `json:"encryption_mode,omitempty"`
	EncryptedFirstInstruction string `json:"first_instruction"`
	PlaintextFirstInstruction string `json:"plaintext_first_instruction,omitempty"`
	WorkingDirectory          string `json:"working_directory"`
	WorkspaceMode             string `json:"workspace_mode,omitempty"`
	WorktreeName              string `json:"worktree_name,omitempty"`
	WorktreeBranch            string `json:"worktree_branch,omitempty"`
	BaseRef                   string `json:"base_ref,omitempty"`
	WorktreePath              string `json:"worktree_path,omitempty"`
	RepoRoot                  string `json:"repo_root,omitempty"`
	BaseOID                   string `json:"base_oid,omitempty"`
	ModelID                   string `json:"model_id"`
	ReasoningEffortID         string `json:"reasoning_effort_id"`
	PermissionModeID          string `json:"permission_mode_id"`
	ProviderSessionID         string `json:"provider_session_id,omitempty"`
	AdapterExpiresAt          string `json:"adapter_expires_at"`
	ClientExpiresAt           string                  `json:"client_expires_at"`
	reportWorktree            machineWorktreeReporter `json:"-"`
}

type machinePendingClaim struct {
	ClaimID   string `json:"claim_id"`
	TaskID    string `json:"task_id"`
	RunID     string `json:"run_id"`
	SessionID string `json:"session_id"`
	Provider  string `json:"provider"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

type machinePendingClaimsResponse struct {
	Data []machinePendingClaim `json:"data"`
}

type machineRecoverableSession struct {
	SessionID string `json:"session_id"`
	Provider  string `json:"provider"`
	Status    string `json:"status"`
}

type machineRecoverableSessionsResponse struct {
	Data []machineRecoverableSession `json:"data"`
}

type machineSessionRecoveryResponse struct {
	Data struct {
		Session struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
		} `json:"session"`
		HubWSURL       string `json:"hub_ws_url"`
		AdapterToken   string `json:"adapter_token"`
		EncryptionMode string `json:"encryption_mode"`
		ExpiresAt      string `json:"expires_at"`
	} `json:"data"`
}

type machineAutoExchangeResponse struct {
	Data struct {
		SessionID                 string `json:"session_id"`
		Provider                  string `json:"provider"`
		HubWSURL                  string `json:"hub_ws_url"`
		AdapterToken              string `json:"adapter_token"`
		ClientToken               string `json:"client_token"`
		FirstInstruction          string `json:"first_instruction"`
		EncryptedFirstInstruction string `json:"encrypted_first_instruction"`
		WorkingDirectory          string `json:"working_directory"`
		WorkspaceMode             string `json:"workspace_mode"`
		WorktreeName              string `json:"worktree_name"`
		WorktreeBranch            string `json:"worktree_branch"`
		BaseRef                   string `json:"base_ref"`
		WorktreePath              string `json:"worktree_path"`
		ModelID                   string `json:"model_id"`
		ReasoningEffortID         string `json:"reasoning_effort_id"`
		PermissionModeID          string `json:"permission_mode_id"`
		EncryptionMode            string `json:"encryption_mode"`
		Delivery                  string `json:"delivery"`
		AdapterExpiresAt          string `json:"adapter_expires_at"`
		ClientExpiresAt           string `json:"client_expires_at"`
	} `json:"data"`
}

type machineWorktreeReportPayload struct {
	Status         string                `json:"status"`
	ErrorCode      string                `json:"error_code,omitempty"`
	WorktreeBranch string                `json:"worktree_branch,omitempty"`
	WorktreePath   string                `json:"worktree_path,omitempty"`
	DiffSummary    *worktree.DiffSummary `json:"diff_summary,omitempty"`
}

type machineSessionFailureReporter func(context.Context, string, string) error
type machineWorktreeReporter func(context.Context, string, machineWorktreeReportPayload) error

type machineTokenRefreshEnvelope struct {
	Data struct {
		Machine struct {
			ID string `json:"id"`
		} `json:"machine"`
		MachineToken string `json:"machine_token"`
		ExpiresAt    string `json:"expires_at"`
	} `json:"data"`
}

func parseMachineServeConfig(args []string, stderr io.Writer) (machineServeConfig, error) {
	cfg := machineServeConfig{
		PollInterval:      machineServeDefaultPollInterval,
		ClaimPollInterval: machineServeDefaultClaimPollInterval,
		MaxConcurrent:     machineServeDefaultMaxConcurrent,
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--poll-interval":
			i++
			if i >= len(args) {
				return machineServeConfig{}, errors.New(machineServeUsage)
			}
			seconds, err := strconv.Atoi(args[i])
			if err != nil || seconds <= 0 {
				return machineServeConfig{}, errors.New(machineServeUsage)
			}
			cfg.PollInterval = time.Duration(seconds) * time.Second
		case "--claim-poll-interval":
			i++
			if i >= len(args) {
				return machineServeConfig{}, errors.New(machineServeUsage)
			}
			seconds, err := strconv.Atoi(args[i])
			if err != nil || seconds <= 0 {
				return machineServeConfig{}, errors.New(machineServeUsage)
			}
			cfg.ClaimPollInterval = time.Duration(seconds) * time.Second
		case "--max-concurrent":
			i++
			if i >= len(args) {
				return machineServeConfig{}, errors.New(machineServeUsage)
			}
			concurrent, err := strconv.Atoi(args[i])
			if err != nil || concurrent < 1 {
				return machineServeConfig{}, errors.New(machineServeUsage)
			}
			cfg.MaxConcurrent = concurrent
		case "--startup-smoke":
			cfg.StartupSmoke = true
		case "-h", "--help":
			_, _ = fmt.Fprintln(stderr, machineServeUsage)
			return machineServeConfig{}, errors.New("help requested")
		default:
			return machineServeConfig{}, errors.New(machineServeUsage)
		}
	}
	if cfg.PollInterval < machineServeMinPollInterval {
		return machineServeConfig{}, fmt.Errorf("--poll-interval must be at least %s", machineServeMinPollInterval)
	}
	if cfg.ClaimPollInterval < machineServeMinClaimPollInterval {
		return machineServeConfig{}, fmt.Errorf("--claim-poll-interval must be at least %s", machineServeMinClaimPollInterval)
	}
	return cfg, nil
}

func runMachineServe(ctx context.Context, cfg machineServeConfig, stdout, stderr io.Writer) error {
	// Polling and adapter workers report concurrently; serialize each stream so
	// callers can safely provide ordinary writers such as bytes.Buffer.
	stdout = &machineServeLockedWriter{Writer: stdout}
	stderr = &machineServeLockedWriter{Writer: stderr}
	credential, err := loadMachineCredential()
	if err != nil {
		return fmt.Errorf("load machine credential: %w", err)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	if refreshed, err := maybeRefreshMachineCredential(ctx, client, credential, machineCredentialRefreshLeadTime); err != nil {
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: initial credential refresh failed (%v); retrying in %s\n", err, cfg.PollInterval)
	} else if refreshed {
		credential, err = loadMachineCredential()
		if err != nil {
			return fmt.Errorf("reload machine credential: %w", err)
		}
	}

	// One reporter for the whole daemon: every loop and per-Session worker below
	// reports through it, so the platform sees a single deduplicated ledger
	// instead of one row per poll.
	diagnostics := newMachineClientDiagnostics(client, credential)

	sem := make(chan struct{}, cfg.MaxConcurrent)
	var workers sync.WaitGroup
	var adapters sync.WaitGroup
	recoveryGuard := newMachineRecoveryGuard()
	serveCtx, cancel := context.WithCancel(ctx)
	// Shutdown order: let the dispatch goroutines finish first (they deliver the
	// first instruction), then cancel to stop the keep-alive goroutines, then wait
	// for those keep-alive goroutines to exit.
	defer adapters.Wait()
	defer cancel()
	defer workers.Wait()

	// Recover locally authorized session initialization before starting any
	// persisted handoff. Relay failure never supplies fallback key authority.
	if err := pollSessionInitializations(ctx, client, credential, false, diagnostics); err != nil {
		_, _ = fmt.Fprintln(stderr, "wharf machine serve: encrypted initialization poll unavailable")
	}
	if err := reportTrustedDevicesWithRuntime(ctx, client, credential); err != nil {
		_, _ = fmt.Fprintln(stderr, "wharf machine serve: trusted device report unavailable")
	}

	// Crash-resume: re-run each persisted handoff with the stored credentials
	// instead of re-exchanging. The deterministic command ID makes the resend
	// safe; the Hub acknowledges a duplicate without a second delivery.
	handoffs, err := loadMachineDispatches()
	if err != nil {
		return err
	}
	for _, handoff := range handoffs {
		if !dispatchCredentialAlive(handoff) {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: retaining expired handoff for recovery of claim %s\n", handoff.ClaimID)
			continue
		}
		if !recoveryGuard.claim(handoff.SessionID) {
			continue
		}
		reportFailure := machineSessionFailureReporter(func(reportCtx context.Context, sessionID, reason string) error {
			return reportMachineSessionStartFailure(reportCtx, client, credential, sessionID, reason)
		})
		handoff.reportWorktree = func(reportCtx context.Context, sessionID string, payload machineWorktreeReportPayload) error {
			return reportMachineSessionWorktree(reportCtx, client, credential, sessionID, payload)
		}
		workers.Add(1)
		go func(handoff machineServeDispatch, reportFailure machineSessionFailureReporter) {
			defer workers.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if isMachineRecoveryDispatch(handoff) {
				onDone := func() {
					recoveryGuard.release(handoff.SessionID)
				}
				startBackgroundAdapter(&adapters, func() {
					keepAdapterAlive(serveCtx, cfg, &handoff, stdout, stderr, onDone, reportFailure, diagnostics)
				})
				return
			}
			dispatchOutcome(serveCtx, cfg, &handoff, stdout, stderr, &adapters, func() {
				recoveryGuard.release(handoff.SessionID)
			}, reportFailure, diagnostics)
		}(handoff, reportFailure)
	}

	// Claim pickup gets its own fast loop. A Task waits on exactly this, and
	// measured production pickup was 4.7s to 21.0s because the claim fetch sat
	// behind the initialization, trust, credential and recovery round trips that
	// fill a maintenance tick. The dedup guards below already make concurrent
	// pickup safe, so this loop only removes waiting; it does not change what
	// runs.
	pickup := func() {
		// This closure runs on the claim loop, concurrently with the poll loop
		// that refreshes the shared credential. Read the credential from its
		// owner (the credential file) instead of the shared variable; a stale
		// in-memory value is not needed for pickup and racing on it is not safe.
		cred, loadErr := loadMachineCredential()
		if loadErr != nil {
			reportMachineClaimPickup(ctx, diagnostics, "credential_unavailable")
			return
		}
		claims, _, err := listPendingMachineClaims(ctx, client, cred)
		if err != nil {
			// A stale or expired credential is refreshed by the maintenance
			// loop; pickup simply waits for the next fast tick. The platform is
			// told anyway, because "the machine is online but cannot see its
			// work" is the failure support could not previously distinguish from
			// an idle machine.
			reportMachineClaimPickup(ctx, diagnostics, "list_unavailable")
			return
		}
		for _, claim := range claims {
			if claim.ClaimID == "" || !claimActiveNow(claim) || !recoveryGuard.claim(claim.SessionID) {
				continue
			}
			workers.Add(1)
			go func(claim machinePendingClaim, machineCred machineCredential) {
				defer workers.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				dispatchClaim(serveCtx, cfg, client, machineCred, claim, stdout, stderr, &adapters, recoveryGuard, diagnostics)
			}(claim, cred)
		}
	}
	claimLoop := time.NewTicker(cfg.ClaimPollInterval)
	defer claimLoop.Stop()
	workers.Add(1)
	go func() {
		defer workers.Done()
		pickup()
		for {
			select {
			case <-serveCtx.Done():
				return
			case <-claimLoop.C:
				pickup()
			}
		}
	}()

	poll := time.NewTicker(cfg.PollInterval)
	defer poll.Stop()
	trustedKnown := false
	trustedTerminals := false
	// Sessions without local launch evidence are skipped once, not retried every
	// poll: recovering one would fence a live adapter with a recovery this daemon
	// can never finish.
	skippedRecovery := make(map[string]bool)
	for {
		// Use the last known trust value so initialization polling stays ahead of
		// every other machine request; this iteration refreshes it below.
		if err := pollSessionInitializations(ctx, client, credential, trustedTerminals, diagnostics); err != nil {
			_, _ = fmt.Fprintln(stderr, "wharf machine serve: encrypted initialization poll unavailable")
		}
		trustedNow, trustErr := fetchTrustAccountTerminals(ctx, client, credential)
		if trustErr == nil {
			// Turning trust off revokes the auto-enrolled terminals and rotates
			// active session keys. An unreachable platform keeps the last known
			// value instead of falsely reporting a transition.
			if trustedKnown && trustedTerminals && !trustedNow {
				if revoked, revokeErr := revokeTrustedTerminalsWithRuntime(ctx, client, credential); revokeErr != nil {
					_, _ = fmt.Fprintln(stderr, "wharf machine serve: trusted terminal revocation unavailable")
				} else if len(revoked) > 0 {
					_, _ = fmt.Fprintf(stderr, "wharf machine serve: revoked %d trusted terminals and rotated session keys\n", len(revoked))
				}
			}
			trustedKnown = true
			trustedTerminals = trustedNow
		}
		if err := pollSessionKeyRequests(ctx, client, credential, trustedTerminals); err != nil {
			_, _ = fmt.Fprintln(stderr, "wharf machine serve: encrypted key request poll unavailable")
		}
		workers.Add(1)
		go func(machineCred machineCredential) {
			defer workers.Done()
			if err := pollMachineProviderSettingsProbe(serveCtx, client, machineCred, stderr); err != nil && serveCtx.Err() == nil {
				_, _ = fmt.Fprintln(stderr, "wharf machine serve: provider settings probe poll unavailable")
			}
		}(credential)
		claims, retry, err := listPendingMachineClaims(ctx, client, credential)
		if err != nil {
			if retry {
				refreshed, refreshErr := maybeRefreshMachineCredential(ctx, client, credential, 0)
				if refreshErr != nil {
					_, _ = fmt.Fprintf(stderr, "wharf machine serve: credential refresh failed (%v); retrying in %s\n", refreshErr, cfg.PollInterval)
				} else if refreshed {
					credential, err = loadMachineCredential()
					if err != nil {
						return fmt.Errorf("reload machine credential: %w", err)
					}
					claims, _, err = listPendingMachineClaims(ctx, client, credential)
				}
			}
			if err != nil {
				_, _ = fmt.Fprintln(stderr, machineServePollRetryMessage(err, cfg.PollInterval))
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-poll.C:
				}
				continue
			}
		}
		if refreshed, refreshErr := maybeRefreshMachineCredential(ctx, client, credential, machineCredentialRefreshLeadTime); refreshErr != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: credential refresh failed (%v); retrying in %s\n", refreshErr, cfg.PollInterval)
		} else if refreshed {
			credential, err = loadMachineCredential()
			if err != nil {
				return fmt.Errorf("reload machine credential: %w", err)
			}
		}
		if daemonReadyPath() != "" {
			if err := markDaemonConnected(os.Getpid()); err != nil {
				return fmt.Errorf("mark wharf serve connected: %w", err)
			}
		}
		for _, claim := range claims {
			if claim.ClaimID == "" || !claimActiveNow(claim) || !recoveryGuard.claim(claim.SessionID) {
				continue
			}
			workers.Add(1)
			go func(claim machinePendingClaim, machineCred machineCredential) {
				defer workers.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				dispatchClaim(serveCtx, cfg, client, machineCred, claim, stdout, stderr, &adapters, recoveryGuard, diagnostics)
			}(claim, credential)
		}
		// Recover Sessions created by an older local `wharf claude` invocation or
		// whose persisted handoff expired. The Hub remains authoritative: it only
		// lists a Session after its adapter heartbeat has gone stale.
		recoverable, recoverErr := listRecoverableMachineSessions(ctx, client, credential)
		if recoverErr != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: session recovery poll failed (%v); retrying in %s\n", recoverErr, cfg.PollInterval)
		} else {
			for _, session := range recoverable {
				if session.SessionID == "" {
					continue
				}
				if !machineSessionHasLaunchEvidence(ctx, credential, session.SessionID) {
					if !skippedRecovery[session.SessionID] {
						skippedRecovery[session.SessionID] = true
						_, _ = fmt.Fprintf(stderr, "wharf machine serve: not recovering %s: no local launch evidence\n", session.SessionID)
					}
					continue
				}
				if !recoveryGuard.claim(session.SessionID) {
					continue
				}
				workers.Add(1)
				go func(session machineRecoverableSession, machineCred machineCredential) {
					defer workers.Done()
					reportFailure := machineSessionFailureReporter(func(reportCtx context.Context, sessionID, reason string) error {
						return reportMachineSessionStartFailure(reportCtx, client, machineCred, sessionID, reason)
					})
					dispatchRecovery(serveCtx, cfg, client, machineCred, session, stdout, stderr, &adapters, func() {
						recoveryGuard.release(session.SessionID)
					}, reportFailure, diagnostics)
				}(session, credential)
			}
		}
		if cfg.StartupSmoke {
			// One dispatch is enough for the smoke; the caller times the run.
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}

// isCloudTransportError reports a poll failure caused by the network rather
// than an application-level (auth/status/decode) rejection.
func isCloudTransportError(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return strings.Contains(text, "get cloud api request:") ||
		strings.Contains(text, "read cloud api response:") ||
		strings.Contains(text, "close cloud api response:")
}

// machineServePollRetryMessage renders a non-fatal poll failure with the retry
// interval, so a transient network error (e.g. unexpected EOF) reads as
// "cloud unreachable, will retry" rather than a daemon crash.
func machineServePollRetryMessage(err error, interval time.Duration) string {
	if isCloudTransportError(err) {
		return fmt.Sprintf("wharf machine serve: cloud unreachable (%s); retrying in %s", err, interval)
	}
	return fmt.Sprintf("wharf machine serve: %s; retrying in %s", err, interval)
}

// dispatchClaim exchanges one pending auto claim and runs the dispatch.
func dispatchClaim(ctx context.Context, cfg machineServeConfig, client *http.Client, credential machineCredential, claim machinePendingClaim, stdout, stderr io.Writer, adapters *sync.WaitGroup, recoveryGuard *machineRecoveryGuard, diagnostics *machineClientDiagnostics) {
	handoff, err := exchangeAutoMachineClaimReporting(ctx, client, credential, claim, diagnostics)
	if err != nil {
		recoveryGuard.release(claim.SessionID)
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: exchange claim %s: %v\n", claim.ClaimID, err)
		return
	}
	if err := saveMachineDispatch(*handoff); err != nil {
		recoveryGuard.release(claim.SessionID)
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: persist dispatch %s: %v\n", claim.ClaimID, err)
		return
	}
	reportFailure := func(reportCtx context.Context, sessionID, reason string) error {
		return reportMachineSessionStartFailure(reportCtx, client, credential, sessionID, reason)
	}
	handoff.reportWorktree = func(reportCtx context.Context, sessionID string, payload machineWorktreeReportPayload) error {
		return reportMachineSessionWorktree(reportCtx, client, credential, sessionID, payload)
	}
	dispatchOutcome(ctx, cfg, handoff, stdout, stderr, adapters, func() {
		recoveryGuard.release(claim.SessionID)
	}, reportFailure, diagnostics)
}

func dispatchOutcome(ctx context.Context, cfg machineServeConfig, handoff *machineServeDispatch, stdout, stderr io.Writer, adapters *sync.WaitGroup, onAdapterDone func(), reportFailure machineSessionFailureReporter, diagnostics *machineClientDiagnostics) {
	// Validate before starting the adapter so a missing local bridge can close
	// the exchanged Session immediately instead of leaving it in `starting`.
	if err := validateProviderCommand(serveWrapConfig(*handoff, cfg.StartupSmoke)); err != nil {
		if (errors.Is(err, errProviderCommandNotFound) || errors.Is(err, errProviderConfigNotFound) || errors.Is(err, errProviderCredentialMissing)) && reportFailure != nil {
			if reportErr := reportFailure(ctx, handoff.SessionID, providerStartFailureReason(err)); reportErr != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: report provider start failure for %s: %v\n", handoff.SessionID, reportErr)
			}
		}
		_ = removeMachineDispatch(handoff.ClaimID)
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: dispatch %s: %v\n", handoff.ClaimID, err)
		if onAdapterDone != nil {
			onAdapterDone()
		}
		return
	}

	// Start the adapter keep-alive first so the Session can reach an interactive
	// state; the first-instruction sender retries until it does. The keep-alive
	// runs in the background so the semaphore only bounds the dispatch phase, not
	// the session lifetime.
	senderCtx, cancelSender := context.WithCancel(ctx)
	defer cancelSender()
	adapters.Add(1)
	go func() {
		defer adapters.Done()
		if err := keepAdapterAlive(ctx, cfg, handoff, stdout, stderr, onAdapterDone, reportFailure, diagnostics); err != nil {
			cancelSender()
		}
	}()

	sendErr := sendFirstInstructionWithRetry(senderCtx, *handoff)
	switch {
	case sendErr == nil:
		_, _ = fmt.Fprintf(stdout, "auto_dispatch_ok: claim_id=%s session_id=%s\n", handoff.ClaimID, handoff.SessionID)
		if cfg.StartupSmoke {
			// Smoke is one-shot: the dispatch must not survive a daemon restart.
			_ = removeMachineDispatch(handoff.ClaimID)
		}
	case errors.Is(sendErr, context.Canceled):
		return
	default:
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: dispatch %s: %v\n", handoff.ClaimID, sendErr)
		return
	}
}

// keepAdapterAlive re-runs the adapter until the daemon stops, the adapter
// credential expires, a bounded number of restarts is exhausted, or the launch
// fails in a way no retry can fix. A crash (for example the machine slept and
// the provider or its Hub socket died) is restarted with backoff; the first
// instruction is not re-sent.
func keepAdapterAlive(ctx context.Context, cfg machineServeConfig, handoff *machineServeDispatch, stdout, stderr io.Writer, onDone func(), reportFailure machineSessionFailureReporter, diagnostics *machineClientDiagnostics) (result error) {
	result = errors.New("machine adapter unavailable")
	if onDone != nil {
		defer onDone()
	}
	if isMachineRecoveryDispatch(*handoff) && handoff.ProviderSessionID == "" {
		_, _ = fmt.Fprintln(stderr, "wharf machine serve: provider_session_resume_failed: original provider session id is missing")
		if reportFailure != nil {
			// The Session is live on the platform, so nothing else will end it.
			if err := reportFailure(ctx, handoff.SessionID, errProviderSessionNotResumable.Error()); err != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: report resume failure for %s: %v\n", handoff.SessionID, err)
			}
		}
		return errProviderSessionNotResumable
	}
	adapterCfg := serveWrapConfig(*handoff, cfg.StartupSmoke)
	mode, modeErr := effectiveDispatchEncryptionMode(*handoff)
	if modeErr != nil {
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: invalid dispatch mode for %s: %v\n", handoff.SessionID, modeErr)
		return modeErr
	}
	var endpointRuntime *machineE2EERuntime
	if mode == protocol.ContentModeRequired {
		credential, err := loadMachineCredential()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: load machine credential for encrypted endpoint: %v\n", err)
			return
		}
		accountBinding := machineLocalAccountBinding(credential)
		if accountBinding == "" {
			_, _ = fmt.Fprintln(stderr, "wharf machine serve: encrypted Own Machine dispatch requires a paired machine; run wharf pair")
			return
		}
		directory, err := machineEndpointDirectory(credential, accountBinding)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "wharf machine serve: encrypted endpoint location unavailable")
			return
		}
		endpointRuntime, err = openMachineE2EERuntime(ctx, directory, credential.MachineID, accountBinding)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: open encrypted endpoint runtime: %v\n", err)
			return
		}
		defer endpointRuntime.database.Close()
		if err := endpointRuntime.ensureSession(ctx, handoff.SessionID); err != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: encrypted session initialization failed: %v\n", err)
			return err
		}
		launchHandoff, resolveErr := resolveEncryptedLaunch(ctx, endpointRuntime, *handoff, &adapterCfg, stderr)
		if resolveErr != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: launch configuration for %s unavailable: %v\n", handoff.SessionID, resolveErr)
			if reportFailure == nil {
				return resolveErr
			}
			if reportErr := reportFailure(ctx, handoff.SessionID, providerStartFailureReason(resolveErr)); reportErr != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: report launch failure for %s: %v\n", handoff.SessionID, reportErr)
				return resolveErr
			}
			_ = removeMachineDispatch(handoff.ClaimID)
			return resolveErr
		}
		{
			commandID, err := decodeEncryptedLaunchCarrier(launchHandoff.EncryptedFirstInstruction)
			if err != nil {
				return err
			}
			launchSession, launchWire := launchHandoff.SessionID, []byte(launchHandoff.EncryptedFirstInstruction)
			adapterCfg.guardLocalProcessStart = func(startCtx context.Context, start func() error) error {
				return endpointRuntime.executor.WithProcessStart(startCtx, launchSession, commandID, launchWire, start)
			}
			adapterCfg.verifyLocalProcessStart = func(startCtx context.Context) error {
				return endpointRuntime.executor.VerifyWire(startCtx, launchSession, commandID, "session.send", launchWire)
			}
			if err := adapterCfg.verifyLocalProcessStart(ctx); err != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: process-start authorization for %s rejected\n", handoff.SessionID)
				return errors.New("encrypted launch signature or local grant rejected")
			}
		}
		adapterCfg.ContentMode = protocol.ContentModeRequired
		adapterCfg.e2eeRuntime = endpointRuntime
	} else {
		adapterCfg.ContentMode = protocol.ContentModeLegacy
		if strings.TrimSpace(adapterCfg.WorkingDirectory) != "" {
			info, statErr := os.Stat(adapterCfg.WorkingDirectory)
			if statErr != nil || !info.IsDir() {
				wdErr := fmt.Errorf("working directory %q is unavailable", adapterCfg.WorkingDirectory)
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: %v\n", wdErr)
				if reportFailure != nil {
					_ = reportFailure(ctx, handoff.SessionID, "working_directory_unavailable")
				}
				_ = removeMachineDispatch(handoff.ClaimID)
				return wdErr
			}
		}
		if handoff.WorkspaceMode == "worktree_isolated" {
			wtName := handoff.WorktreeName
			if wtName == "" && handoff.WorktreePath != "" {
				wtName = filepath.Base(handoff.WorktreePath)
			}
			wtRes, wtErr := worktree.EnsureWorktree(ctx, worktree.EnsureRequest{
				Dir:            adapterCfg.WorkingDirectory,
				WorktreeName:   wtName,
				WorktreeBranch: handoff.WorktreeBranch,
				BaseRef:        handoff.BaseRef,
			})
			if wtErr != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: worktree setup for %s failed: %v\n", handoff.SessionID, wtErr)
				if handoff.reportWorktree != nil {
					_ = handoff.reportWorktree(ctx, handoff.SessionID, machineWorktreeReportPayload{
						Status:         "failed",
						ErrorCode:      classifyWorktreeErrorCode(wtErr),
						WorktreeBranch: handoff.WorktreeBranch,
						WorktreePath:   handoff.WorktreePath,
					})
				}
				if reportFailure != nil {
					_ = reportFailure(ctx, handoff.SessionID, "worktree_creation_failed")
				}
				_ = removeMachineDispatch(handoff.ClaimID)
				return wtErr
			}
			handoff.RepoRoot = wtRes.RepoRoot
			handoff.BaseOID = wtRes.BaseOID
			handoff.WorktreePath = wtRes.WorktreePath
			handoff.WorktreeBranch = wtRes.WorktreeBranch
			handoff.BaseRef = wtRes.BaseRef
			adapterCfg.WorkingDirectory = wtRes.WorktreePath
			_ = saveMachineDispatch(*handoff)
			if handoff.reportWorktree != nil {
				_ = handoff.reportWorktree(ctx, handoff.SessionID, machineWorktreeReportPayload{
					Status:         "ready",
					WorktreeBranch: wtRes.WorktreeBranch,
					WorktreePath:   wtRes.WorktreePath,
				})
			}
		}
	}
	adapterCfg.Stderr = stderr
	handoffMu := &sync.Mutex{}
	adapterCfg.OnProviderSession = rememberProviderSession(handoff, &adapterCfg, stderr, handoffMu)
	adapterCfg.OnAdapterCredential = rememberAdapterCredential(handoff, stderr, handoffMu)
	restarts := 0
	delay := machineServeAdapterRestartInitial
	for {
		adapterCfg.AdapterToken = handoff.AdapterToken
		adapterCfg.ProviderSessionID = handoff.ProviderSessionID
		done := runAdapter(ctx, adapterCfg, stderr)
		select {
		case <-ctx.Done():
			// runWrap owns Provider shutdown and may still use the vault while
			// draining output. Its bounded cleanup must finish before DB close.
			<-done
			return ctx.Err()
		case err := <-done:
			if ctx.Err() != nil {
				return
			}
			outcome, restart := classifyAdapterFailure(ctx, handoff, err, restarts, stderr, reportFailure, diagnostics, cfg.StartupSmoke)
			if outcome != nil {
				return outcome
			}
			if !restart {
				return nil
			}
			restarts++
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: adapter for %s ended (%v); restarting in %s\n", handoff.SessionID, err, delay)
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			if delay < machineServeAdapterRestartMax {
				delay *= 2
			}
		}
	}
}

// classifyAdapterFailure decides what an adapter failure means for the
// Session it belonged to.
//
// The returned error is non-nil when the adapter loop must stop. The boolean
// says whether the adapter may be restarted; a false one means the loop
// returned normally.
//
// Every branch that ends the Session reports it to the platform first. The
// machine is the only party that can end a Session the platform considers
// live, because the machine holds the provider: the platform's own lifecycle
// never touches a Session it believes is running. A branch that ended the
// adapter without reporting left the Session in a live state with nothing
// behind it, which is how a Session whose provider could not be resumed stayed
// in 'recovering' forever.
func classifyAdapterFailure(ctx context.Context, handoff *machineServeDispatch, err error, restarts int, stderr io.Writer, reportFailure machineSessionFailureReporter, diagnostics *machineClientDiagnostics, startupSmoke bool) (error, bool) {
	// A provider that will not honour the required launch settings cannot be
	// fixed by reconnecting. Retrying it left the Session in `starting` for as
	// long as the adapter credential lived -- and a fresh adapter heartbeat
	// kept the archive path from ever treating it as stranded. End it once,
	// with the bounded reason, and stop re-dispatching.
	if reason, terminal := launchSettingsFailureReason(err); terminal {
		reportMachineAdapterLaunch(ctx, diagnostics, handoff.SessionID, reason)
		if reportFailure != nil {
			if reportErr := reportFailure(ctx, handoff.SessionID, "provider_start_failed"); reportErr != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: report launch failure for %s: %v\n", handoff.SessionID, reportErr)
			}
		}
		_ = removeMachineDispatch(handoff.ClaimID)
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: adapter for %s cannot honour the requested launch settings (%s); not retrying\n", handoff.SessionID, reason)
		return err, false
	}
	if errors.Is(err, errProviderCommandNotFound) || errors.Is(err, errProviderConfigNotFound) || errors.Is(err, errProviderCredentialMissing) {
		if reportFailure != nil {
			if reportErr := reportFailure(ctx, handoff.SessionID, providerStartFailureReason(err)); reportErr != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: report provider start failure for %s: %v\n", handoff.SessionID, reportErr)
			}
		}
		if handoff.ProviderSessionID == "" {
			_ = removeMachineDispatch(handoff.ClaimID)
		}
		return nil, false
	}
	// A provider that cannot load its native transcript cannot be fixed by
	// reconnecting: the transcript either exists on disk or it does not, and a
	// new connection does not change that. Retrying it burned the whole
	// restart budget on a Session that could never answer. Report it once,
	// with the reason the platform understands, and stop.
	if errors.Is(err, errProviderSessionNotResumable) {
		if reportFailure != nil {
			if reportErr := reportFailure(ctx, handoff.SessionID, errProviderSessionNotResumable.Error()); reportErr != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: report resume failure for %s: %v\n", handoff.SessionID, reportErr)
			}
		}
		_ = removeMachineDispatch(handoff.ClaimID)
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: adapter for %s could not load its provider transcript (%v); not retrying\n", handoff.SessionID, err)
		return err, false
	}
	if startupSmoke {
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: adapter for %s ended: %v\n", handoff.SessionID, err)
		return err, false
	}
	credentialAlive := dispatchCredentialAlive(*handoff)
	if !machineServeAdapterShouldRestart(err, credentialAlive, restarts) {
		if err == nil {
			reportCompletedWorktreeSummary(ctx, handoff, stderr)
			_ = removeMachineDispatch(handoff.ClaimID)
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: adapter for %s ended normally; not restarting\n", handoff.SessionID)
			return nil, false
		}
		reportExhaustedAdapter(ctx, handoff, err, restarts, stderr, reportFailure)
		return nil, false
	}
	return nil, true
}

func machineServeAdapterShouldRestart(err error, credentialAlive bool, restarts int) bool {
	return err != nil && credentialAlive && restarts < machineServeAdapterRestartLimit
}

// reportExhaustedAdapter tells the platform that an adapter will not come
// back.
//
// The adapter is not coming back. The machine is the only party that knows
// this, and the machine is the only party that can end a Session the platform
// considers live: the platform's own lifecycle never touches a Session it
// believes is running, because the machine holds the provider.
//
// Reporting was missing here, so a Session whose provider could not be
// resumed stayed in 'recovering' forever. The console showed a conversation
// that was reconnecting and would never answer, and the Continue button
// reopened it into the same state, because the report that should have ended
// it was never sent.
//
// The report has to carry a reason the platform accepts, so a resume failure
// keeps its own and anything else is a provider that did not come up.
//
// The dispatch file is kept. It holds the provider's opaque native session id,
// which is the only pointer to a transcript that is still on disk, and the
// reason the adapter ran out of restarts is often transient -- a Hub that
// could not be reached, a credential the platform had already rotated. Deleting
// the file would turn a Session that can still be resumed into one that cannot,
// which is the opposite of what this branch is for. Only a failure that proves
// the transcript is unreachable removes it, and that is decided by its own
// branch above.
func reportExhaustedAdapter(ctx context.Context, handoff *machineServeDispatch, err error, restarts int, stderr io.Writer, reportFailure machineSessionFailureReporter) {
	if reportFailure != nil {
		if reportErr := reportFailure(ctx, handoff.SessionID, machineAdapterFailureReason(err)); reportErr != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: report adapter failure for %s: %v\n", handoff.SessionID, reportErr)
		}
	}
	_, _ = fmt.Fprintf(stderr, "wharf machine serve: adapter for %s ended (%v); giving up (restarts=%d)\n", handoff.SessionID, err, restarts)
}

// machineAdapterFailureReason maps an adapter failure to a reason the platform
// accepts on the machine-failure endpoint.
//
// A provider that cannot load its native transcript keeps its own reason,
// because that is the one the platform and the console already understand.
// Every other failure is a provider that did not come up, which is what
// 'provider_start_failed' means.
func machineAdapterFailureReason(err error) string {
	if errors.Is(err, errProviderSessionNotResumable) {
		return errProviderSessionNotResumable.Error()
	}
	return "provider_start_failed"
}

type encryptedAdapterError struct{ cause error }

func (e encryptedAdapterError) Error() string {
	if e.cause != nil {
		return "encrypted adapter failed: " + e.cause.Error()
	}
	return "encrypted adapter failed"
}
func (e encryptedAdapterError) Unwrap() error { return e.cause }

func runAdapter(ctx context.Context, cfg wrapConfig, stderr io.Writer) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := runWrap(ctx, cfg, strings.NewReader(""), stderr)
		if err != nil && cfg.ContentMode == protocol.ContentModeRequired {
			err = encryptedAdapterError{err}
		}
		done <- err
	}()
	return done
}

func reportMachineSessionStartFailure(ctx context.Context, client *http.Client, credential machineCredential, sessionID, reason string) error {
	if client == nil || strings.TrimSpace(sessionID) == "" {
		return errors.New("machine session failure report is incomplete")
	}
	endpoint, err := cloudAPIEndpoint(credential.CloudAPIURL, "/machine-sessions/"+url.PathEscape(sessionID)+"/end")
	if err != nil {
		return err
	}
	status, body, err := postCloudAPIJSON(ctx, client, endpoint, credential.MachineToken, map[string]string{"reason": reason})
	if err != nil {
		return err
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return newCloudStatusError("report machine session start failure", status, body)
	}
	return nil
}

func reportMachineSessionWorktree(ctx context.Context, client *http.Client, credential machineCredential, sessionID string, payload machineWorktreeReportPayload) error {
	if client == nil || strings.TrimSpace(sessionID) == "" {
		return errors.New("machine worktree report is incomplete")
	}
	endpoint, err := cloudAPIEndpoint(credential.CloudAPIURL, "/machine-sessions/"+url.PathEscape(sessionID)+"/worktree-report")
	if err != nil {
		return err
	}
	status, body, err := postCloudAPIJSON(ctx, client, endpoint, credential.MachineToken, payload)
	if err != nil {
		return err
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return newCloudStatusError("report machine session worktree", status, body)
	}
	return nil
}

func classifyWorktreeErrorCode(err error) string {
	switch {
	case errors.Is(err, worktree.ErrNotGitRepo):
		return "not_git_repo"
	case errors.Is(err, worktree.ErrInvalidBaseRef):
		return "invalid_base_ref"
	case errors.Is(err, worktree.ErrPathEscape), errors.Is(err, worktree.ErrInvalidName):
		return "unsafe_worktree_path"
	case errors.Is(err, worktree.ErrInvalidBranch):
		return "invalid_worktree_branch"
	case errors.Is(err, worktree.ErrWorktreeConflict):
		return "worktree_conflict"
	default:
		return "worktree_creation_failed"
	}
}

func reportCompletedWorktreeSummary(ctx context.Context, handoff *machineServeDispatch, stderr io.Writer) {
	if handoff == nil || handoff.WorkspaceMode != "worktree_isolated" || handoff.reportWorktree == nil || handoff.WorktreePath == "" {
		return
	}
	var secrets []string
	for _, entry := range os.Environ() {
		if _, val, ok := strings.Cut(entry, "="); ok && val != "" {
			secrets = append(secrets, val)
		}
	}
	summary, err := worktree.CollectDiffSummary(ctx, worktree.DiffRequest{
		RepoRoot:       handoff.RepoRoot,
		WorktreePath:   handoff.WorktreePath,
		WorktreeBranch: handoff.WorktreeBranch,
		BaseRef:        handoff.BaseRef,
		Masker:         masking.New(secrets),
	})
	if err != nil {
		if stderr != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: collect worktree diff summary for %s: %v\n", handoff.SessionID, err)
		}
		return
	}
	if reportErr := handoff.reportWorktree(ctx, handoff.SessionID, machineWorktreeReportPayload{
		Status:         "completed",
		WorktreeBranch: handoff.WorktreeBranch,
		WorktreePath:   handoff.WorktreePath,
		DiffSummary:    &summary,
	}); reportErr != nil && stderr != nil {
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: report worktree summary for %s: %v\n", handoff.SessionID, reportErr)
	}
}

func effectiveDispatchEncryptionMode(d machineServeDispatch) (string, error) {
	switch d.EncryptionMode {
	case "", protocol.ContentModeRequired:
		return protocol.ContentModeRequired, nil
	case protocol.ContentModeLegacy:
		return protocol.ContentModeLegacy, nil
	default:
		return "", fmt.Errorf("unsupported encryption_mode %q", d.EncryptionMode)
	}
}

// exchangeAutoMachineClaim consumes the claim with the machine bearer alone and
// returns the session-scoped credentials plus the first instruction.
func exchangeAutoMachineClaim(ctx context.Context, client *http.Client, credential machineCredential, claim machinePendingClaim) (*machineServeDispatch, error) {
	return exchangeAutoMachineClaimReporting(ctx, client, credential, claim, nil)
}

// exchangeAutoMachineClaimReporting reports which half of the exchange failed.
// A claim the machine was offered and could not take is a different incident
// from a claim it never saw, and support could not tell them apart before.
func exchangeAutoMachineClaimReporting(ctx context.Context, client *http.Client, credential machineCredential, claim machinePendingClaim, diagnostics *machineClientDiagnostics) (*machineServeDispatch, error) {
	report := func(reason string) { reportMachineClaimExchange(ctx, diagnostics, claim.SessionID, reason) }
	endpoint, err := cloudAPIEndpoint(credential.CloudAPIURL, "/machine-task-claims/"+url.PathEscape(claim.ClaimID)+"/exchange")
	if err != nil {
		report("claim_unavailable")
		return nil, errors.New("claim unavailable")
	}
	status, body, err := postCloudAPIJSON(ctx, client, endpoint, credential.MachineToken, struct{}{})
	if err != nil || status < http.StatusOK || status >= http.StatusMultipleChoices {
		report("claim_unavailable")
		return nil, errors.New("claim unavailable")
	}
	var response machineAutoExchangeResponse
	if err := decodeCloudAPIJSON(body, &response); err != nil {
		report("exchange_response_incomplete")
		return nil, errors.New("claim unavailable")
	}
	data := response.Data
	if data.SessionID == "" || data.HubWSURL == "" || data.AdapterToken == "" || data.ClientToken == "" ||
		data.Delivery != "auto" || data.AdapterExpiresAt == "" || data.ClientExpiresAt == "" {
		return nil, errors.New("claim exchange response is incomplete")
	}
	adapterExpiresAt := data.AdapterExpiresAt
	clientExpiresAt := data.ClientExpiresAt

	switch data.EncryptionMode {
	case protocol.ContentModeRequired:
		if data.EncryptedFirstInstruction == "" || data.FirstInstruction != "" {
			return nil, errors.New("claim exchange response is incomplete")
		}
		if data.WorkingDirectory != "" || data.ModelID != "" || data.ReasoningEffortID != "" || data.PermissionModeID != "" ||
			data.WorkspaceMode != "" || data.WorktreeName != "" || data.WorktreeBranch != "" || data.BaseRef != "" || data.WorktreePath != "" {
			report("exchange_settings_unauthenticated")
			return nil, errors.New("claim exchange contains unauthenticated launch settings")
		}
		if _, err := decodeEncryptedLaunchCarrier(data.EncryptedFirstInstruction); err != nil {
			return nil, err
		}
		return &machineServeDispatch{
			ClaimID:                   claim.ClaimID,
			TaskID:                    claim.TaskID,
			RunID:                     claim.RunID,
			SessionID:                 data.SessionID,
			Provider:                  data.Provider,
			HubWSURL:                  data.HubWSURL,
			AdapterToken:              data.AdapterToken,
			ClientToken:               data.ClientToken,
			EncryptionMode:            protocol.ContentModeRequired,
			EncryptedFirstInstruction: data.EncryptedFirstInstruction,
			AdapterExpiresAt:          adapterExpiresAt,
			ClientExpiresAt:           clientExpiresAt,
		}, nil
	case protocol.ContentModeLegacy:
		if data.FirstInstruction == "" || data.EncryptedFirstInstruction != "" {
			return nil, errors.New("claim exchange response is incomplete")
		}
		workingDir := data.WorkingDirectory
		if strings.ContainsAny(workingDir, "\x00\r\n") {
			return nil, errors.New("claim exchange working_directory is invalid")
		}
		if workingDir != "" {
			workingDir = filepath.Clean(workingDir)
		}
		switch data.WorkspaceMode {
		case "", "direct_lock", "worktree_isolated", "readonly":
		default:
			return nil, errors.New("claim exchange workspace_mode is unsupported")
		}
		worktreeName := strings.TrimSpace(data.WorktreeName)
		if data.WorkspaceMode == "worktree_isolated" {
			if workingDir == "" {
				return nil, errors.New("worktree_isolated claim requires working_directory")
			}
			if worktreeName == "" && data.WorktreePath != "" {
				worktreeName = filepath.Base(filepath.Clean(data.WorktreePath))
			}
			if err := worktree.ValidateWorktreeName(worktreeName); err != nil {
				return nil, err
			}
			if data.WorktreeBranch != "" {
				if err := worktree.ValidateBranchName(data.WorktreeBranch); err != nil {
					return nil, err
				}
			}
			if data.BaseRef != "" && (strings.HasPrefix(data.BaseRef, "-") || strings.Contains(data.BaseRef, "..") || strings.ContainsAny(data.BaseRef, " \t\r\n\x00")) {
				return nil, worktree.ErrInvalidBaseRef
			}
		}
		return &machineServeDispatch{
			ClaimID:                   claim.ClaimID,
			TaskID:                    claim.TaskID,
			RunID:                     claim.RunID,
			SessionID:                 data.SessionID,
			Provider:                  data.Provider,
			HubWSURL:                  data.HubWSURL,
			AdapterToken:              data.AdapterToken,
			ClientToken:               data.ClientToken,
			EncryptionMode:            protocol.ContentModeLegacy,
			PlaintextFirstInstruction: data.FirstInstruction,
			WorkingDirectory:          workingDir,
			WorkspaceMode:             data.WorkspaceMode,
			WorktreeName:              worktreeName,
			WorktreeBranch:            data.WorktreeBranch,
			BaseRef:                   data.BaseRef,
			WorktreePath:              data.WorktreePath,
			ModelID:                   data.ModelID,
			ReasoningEffortID:         data.ReasoningEffortID,
			PermissionModeID:          data.PermissionModeID,
			AdapterExpiresAt:          adapterExpiresAt,
			ClientExpiresAt:           clientExpiresAt,
		}, nil
	default:
		report("exchange_response_incomplete")
		return nil, errors.New("claim exchange encryption_mode is unsupported")
	}
}

// listPendingMachineClaims polls the platform for this machine's active
// auto-delivery claims. A non-2xx response that indicates an invalid machine
// credential returns retry=true so the caller can refresh once.
func listPendingMachineClaims(ctx context.Context, client *http.Client, credential machineCredential) ([]machinePendingClaim, bool, error) {
	endpoint, err := cloudAPIEndpoint(credential.CloudAPIURL, "/machine-task-claims/pending")
	if err != nil {
		return nil, false, err
	}
	status, body, err := getCloudAPIJSON(ctx, client, endpoint, credential.MachineToken)
	if err != nil {
		return nil, false, err
	}
	if status == http.StatusUnauthorized {
		return nil, true, errors.New("machine credential rejected; refreshing once")
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return nil, false, newCloudStatusError("list machine task claims", status, body)
	}
	var response machinePendingClaimsResponse
	if err := decodeCloudAPIJSON(body, &response); err != nil {
		return nil, false, fmt.Errorf("decode pending claims: %w", err)
	}
	return response.Data, false, nil
}

func listRecoverableMachineSessions(ctx context.Context, client *http.Client, credential machineCredential) ([]machineRecoverableSession, error) {
	endpoint, err := cloudAPIEndpoint(credential.CloudAPIURL, "/machine-sessions/recoverable")
	if err != nil {
		return nil, err
	}
	status, body, err := getCloudAPIJSON(ctx, client, endpoint, credential.MachineToken)
	if err != nil {
		return nil, err
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		return nil, newCloudStatusError("list recoverable machine sessions", status, body)
	}
	var response machineRecoverableSessionsResponse
	if err := decodeCloudAPIJSON(body, &response); err != nil {
		return nil, fmt.Errorf("decode recoverable machine sessions: %w", err)
	}
	return response.Data, nil
}

func recoverMachineSession(ctx context.Context, client *http.Client, credential machineCredential, session machineRecoverableSession) (*machineServeDispatch, error) {
	// Credentials may expire, but native history identity must survive. Read it
	// before refreshing authority so missing history cannot fence a live peer.
	dispatches, err := loadMachineDispatches()
	if err != nil {
		return nil, err
	}
	providerSessionID := ""
	var matchedPrior *machineServeDispatch
	for i := range dispatches {
		prior := dispatches[i]
		if prior.SessionID != session.SessionID || prior.Provider != session.Provider || prior.HubWSURL != credential.HubWSURL || prior.ProviderSessionID == "" {
			continue
		}
		if providerSessionID != "" && providerSessionID != prior.ProviderSessionID {
			return nil, fmt.Errorf("%w: conflicting native session identities", errProviderSessionNotResumable)
		}
		providerSessionID = prior.ProviderSessionID
		matchedPrior = &dispatches[i]
	}
	if providerSessionID == "" || matchedPrior == nil {
		return nil, fmt.Errorf("%w: original provider session id is missing", errProviderSessionNotResumable)
	}
	priorMode, modeErr := effectiveDispatchEncryptionMode(*matchedPrior)
	if modeErr != nil {
		return nil, modeErr
	}
	endpoint, err := cloudAPIEndpoint(credential.CloudAPIURL, "/machine-sessions/"+url.PathEscape(session.SessionID)+"/recover")
	if err != nil {
		return nil, err
	}
	status, body, err := postCloudAPIJSON(ctx, client, endpoint, credential.MachineToken, struct{}{})
	if err != nil || status < http.StatusOK || status >= http.StatusMultipleChoices {
		return nil, errors.New("session recovery unavailable")
	}
	var response machineSessionRecoveryResponse
	if err := decodeCloudAPIJSON(body, &response); err != nil {
		return nil, fmt.Errorf("decode session recovery: %w", err)
	}
	recoveryMode := response.Data.EncryptionMode
	if (recoveryMode != protocol.ContentModeRequired && recoveryMode != protocol.ContentModeLegacy) ||
		response.Data.Session.ID != session.SessionID || response.Data.Session.Provider != session.Provider ||
		response.Data.HubWSURL != credential.HubWSURL || response.Data.AdapterToken == "" || response.Data.ExpiresAt == "" {
		return nil, errors.New("session recovery response is incomplete")
	}
	if recoveryMode != priorMode {
		return nil, errors.New("session recovery encryption_mode mismatch")
	}
	recovered := &machineServeDispatch{
		ClaimID:           "recovery:" + response.Data.Session.ID,
		SessionID:         response.Data.Session.ID,
		Provider:          response.Data.Session.Provider,
		HubWSURL:          response.Data.HubWSURL,
		AdapterToken:      response.Data.AdapterToken,
		EncryptionMode:    recoveryMode,
		AdapterExpiresAt:  response.Data.ExpiresAt,
		ProviderSessionID: providerSessionID,
	}
	if recoveryMode == protocol.ContentModeLegacy {
		recovered.WorkingDirectory = matchedPrior.WorkingDirectory
		recovered.WorkspaceMode = matchedPrior.WorkspaceMode
		recovered.WorktreeName = matchedPrior.WorktreeName
		recovered.WorktreeBranch = matchedPrior.WorktreeBranch
		recovered.BaseRef = matchedPrior.BaseRef
		recovered.WorktreePath = matchedPrior.WorktreePath
		recovered.RepoRoot = matchedPrior.RepoRoot
		recovered.BaseOID = matchedPrior.BaseOID
		recovered.ModelID = matchedPrior.ModelID
		recovered.ReasoningEffortID = matchedPrior.ReasoningEffortID
		recovered.PermissionModeID = matchedPrior.PermissionModeID
	}
	return recovered, nil
}

// machineSessionHasLaunchEvidence reports whether this daemon can start an
// adapter for the Session: it needs a retained signed launch or a recorded
// launch configuration it can re-seal under the machine's control grant. An
// empty result skips recovery so the daemon does not fence a live adapter with a
// recovery it can never complete. The check reads the endpoint database
// read-only: opening the full runtime here would write to the same SQLite file
// the running adapter uses and could deadlock it.
func machineSessionHasLaunchEvidence(ctx context.Context, credential machineCredential, sessionID string) bool {
	if dispatches, err := loadMachineDispatches(); err == nil {
		for _, d := range dispatches {
			if d.SessionID == sessionID && d.EncryptionMode == protocol.ContentModeLegacy && d.ProviderSessionID != "" {
				return true
			}
		}
	}
	account := machineLocalAccountBinding(credential)
	if account == "" {
		return false
	}
	directory, err := machineEndpointDirectory(credential, account)
	if err != nil {
		return false
	}
	databasePath := filepath.Join(directory, "endpoint.db")
	if _, err := os.Stat(databasePath); err != nil {
		return false
	}
	// A plain path keeps a Windows drive letter out of SQLite's URI parser while
	// query_only still makes the probing connection read-only.
	query := url.Values{"_pragma": {"busy_timeout(3000)", "query_only(1)"}}.Encode()
	database, err := sql.Open("sqlite", databasePath+"?"+query)
	if err != nil {
		return true // Unknown: do not suppress a legitimate recovery.
	}
	defer database.Close()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var found int
	if err := database.QueryRowContext(ctx, `SELECT 1 FROM e2ee_local_launches WHERE session=? LIMIT 1`, sessionID).Scan(&found); err == nil {
		return true
	}
	if err := database.QueryRowContext(ctx, `SELECT 1 FROM e2ee_local_launch_recoveries WHERE session=? LIMIT 1`, sessionID).Scan(&found); err == nil {
		return true
	}
	return false
}

func dispatchRecovery(ctx context.Context, cfg machineServeConfig, client *http.Client, credential machineCredential, session machineRecoverableSession, stdout, stderr io.Writer, adapters *sync.WaitGroup, onDone func(), reportFailure machineSessionFailureReporter, diagnostics *machineClientDiagnostics) {
	handoff, err := recoverMachineSession(ctx, client, credential, session)
	if err != nil {
		if onDone != nil {
			onDone()
		}
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: recover session %s: %v\n", session.SessionID, err)
		// A Session the platform has already reopened is live, so nobody else
		// will end it. Reporting the failure is what returns it to a terminal
		// state instead of leaving it 'recovering' forever.
		if errors.Is(err, errProviderSessionNotResumable) && reportFailure != nil {
			if reportErr := reportFailure(ctx, session.SessionID, errProviderSessionNotResumable.Error()); reportErr != nil {
				_, _ = fmt.Fprintf(stderr, "wharf machine serve: report resume failure for %s: %v\n", session.SessionID, reportErr)
			}
		}
		return
	}
	if err := saveMachineDispatch(*handoff); err != nil {
		if onDone != nil {
			onDone()
		}
		_, _ = fmt.Fprintf(stderr, "wharf machine serve: persist recovery %s: %v\n", session.SessionID, err)
		return
	}
	handoff.reportWorktree = func(reportCtx context.Context, sessionID string, payload machineWorktreeReportPayload) error {
		return reportMachineSessionWorktree(reportCtx, client, credential, sessionID, payload)
	}
	startBackgroundAdapter(adapters, func() {
		keepAdapterAlive(ctx, cfg, handoff, stdout, stderr, onDone, reportFailure, diagnostics)
	})
}

func startBackgroundAdapter(adapters *sync.WaitGroup, run func()) {
	adapters.Add(1)
	go func() {
		defer adapters.Done()
		run()
	}()
}

// maybeRefreshMachineCredential refreshes the machine bearer when it is within
// the given lead time of expiry. It writes the refreshed credential back to the
// machine credential store.
func maybeRefreshMachineCredential(ctx context.Context, client *http.Client, credential machineCredential, leadTime time.Duration) (bool, error) {
	expiresAt, err := time.Parse(time.RFC3339, credential.ExpiresAt)
	if err == nil && leadTime > 0 && time.Until(expiresAt) > leadTime {
		return false, nil
	}
	endpoint, err := cloudAPIEndpoint(credential.CloudAPIURL, "/machine-token/refresh")
	if err != nil {
		return false, err
	}
	status, body, err := postCloudAPIJSON(ctx, client, endpoint, credential.MachineToken, struct{}{})
	if err != nil {
		return false, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		// The 24-hour bearer expired while this machine was offline. Recover a
		// fresh one from the pairing-time refresh secret instead of forcing a
		// re-pair. recoverMachineCredential persists the new bearer.
		if _, err := recoverMachineCredential(ctx, client, credential); err != nil {
			return false, err
		}
		return true, nil
	}
	if status != http.StatusOK {
		return false, newCloudStatusError("refresh machine token", status, body)
	}
	var envelope machineTokenRefreshEnvelope
	if err := decodeCloudAPIJSON(body, &envelope); err != nil {
		return false, fmt.Errorf("decode refreshed machine token: %w", err)
	}
	if envelope.Data.MachineToken == "" || envelope.Data.ExpiresAt == "" || envelope.Data.Machine.ID != credential.MachineID {
		return false, errors.New("refresh machine token response is incomplete")
	}
	credential.MachineToken = envelope.Data.MachineToken
	credential.ExpiresAt = envelope.Data.ExpiresAt
	if err := saveMachineCredential(credential); err != nil {
		return false, fmt.Errorf("persist refreshed machine credential: %w", err)
	}
	return true, nil
}

// recoverMachineCredential exchanges the long-lived refresh secret for a fresh
// machine bearer. It is the offline-recovery path: a machine whose 24-hour
// bearer expired while it was offline can come back online without re-pairing,
// because the refresh secret is the pairing-time trust anchor and stays valid
// until the machine is released.
func recoverMachineCredential(ctx context.Context, client *http.Client, credential machineCredential) (machineCredential, error) {
	if strings.TrimSpace(credential.RefreshSecret) == "" {
		return credential, errors.New("machine refresh secret is unavailable")
	}
	endpoint, err := cloudAPIEndpoint(credential.CloudAPIURL, "/machine-token/recover")
	if err != nil {
		return credential, err
	}
	status, body, err := postCloudAPIJSON(ctx, client, endpoint, "", machineTokenRecoverRequest{
		RefreshSecret: credential.RefreshSecret,
	})
	if err != nil {
		return credential, err
	}
	if status != http.StatusOK {
		return credential, newCloudStatusError("recover machine token", status, body)
	}
	var envelope machineTokenRefreshEnvelope
	if err := decodeCloudAPIJSON(body, &envelope); err != nil {
		return credential, fmt.Errorf("decode recovered machine token: %w", err)
	}
	if envelope.Data.MachineToken == "" || envelope.Data.ExpiresAt == "" || envelope.Data.Machine.ID != credential.MachineID {
		return credential, errors.New("recovered machine token response is incomplete")
	}
	credential.MachineToken = envelope.Data.MachineToken
	credential.ExpiresAt = envelope.Data.ExpiresAt
	if err := saveMachineCredential(credential); err != nil {
		return credential, fmt.Errorf("persist recovered machine credential: %w", err)
	}
	return credential, nil
}

type machineTokenRecoverRequest struct {
	RefreshSecret string `json:"refresh_secret"`
}

// serveWrapConfig builds the adapter configuration from the exchange handoff,
// mirroring the manual `wharf task claim` launch path.
func serveWrapConfig(handoff machineServeDispatch, startupSmoke bool) wrapConfig {
	agent := handoff.Provider
	if agent == "claude-code" {
		agent = "claude"
	}
	if agent == "deepseek-harness" {
		agent = "dsh"
	}
	if agent == "pi" {
		agent = "pi"
	}
	return wrapConfig{
		HubURL:            handoff.HubWSURL,
		SessionID:         handoff.SessionID,
		Agent:             agent,
		Provider:          handoff.Provider,
		AdapterToken:      handoff.AdapterToken,
		SecretDir:         envOrDefault("AGENTWHARF_SECRET_DIR", ""),
		Format:            "acp",
		ForceHeadless:     providerBridgeRequired(handoff.Provider),
		ProviderCommand:   defaultProviderCommand(agent),
		ProtocolVersion:   protocol.HubProtocolVersion,
		StartupSmoke:      startupSmoke,
		WorkingDirectory:  handoff.WorkingDirectory,
		ProviderSessionID: handoff.ProviderSessionID,
		LaunchSettings:    wrapLaunchSettings{ModelID: handoff.ModelID, ReasoningEffortID: handoff.ReasoningEffortID, PermissionModeID: handoff.PermissionModeID},
	}
}

// rememberProviderSession writes the opaque ACP session id into the in-memory
// wrap config and the durable dispatch file. The restart loop reads
// adapterCfg.ProviderSessionID, so skipping this update would start a fresh
// provider context after a crash and drop Claude/Codex conversation state
// while the Hub transcript still looks complete.
func rememberAdapterCredential(handoff *machineServeDispatch, stderr io.Writer, handoffMu *sync.Mutex) func(string, time.Time) {
	return func(token string, expiresAt time.Time) {
		if handoff == nil || strings.TrimSpace(token) == "" || expiresAt.IsZero() {
			return
		}
		if handoffMu != nil {
			handoffMu.Lock()
			defer handoffMu.Unlock()
		}
		handoff.AdapterToken = token
		handoff.AdapterExpiresAt = expiresAt.UTC().Format(time.RFC3339Nano)
		if err := saveMachineDispatch(*handoff); err != nil && stderr != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: persist adapter credential %s: %v\n", handoff.SessionID, err)
		}
	}
}

func rememberProviderSession(handoff *machineServeDispatch, adapterCfg *wrapConfig, stderr io.Writer, handoffMu *sync.Mutex) func(string) {
	return func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || adapterCfg == nil || handoff == nil {
			return
		}
		if handoffMu != nil {
			handoffMu.Lock()
			defer handoffMu.Unlock()
		}
		adapterCfg.ProviderSessionID = id
		if handoff.ProviderSessionID == id {
			return
		}
		handoff.ProviderSessionID = id
		if err := saveMachineDispatch(*handoff); err != nil && stderr != nil {
			_, _ = fmt.Fprintf(stderr, "wharf machine serve: persist provider session %s: %v\n", handoff.SessionID, err)
		}
	}
}

// sendFirstInstructionWithRetry delivers the instruction as the Session's
// client, retrying with bounded backoff while the client credential is valid.
// Each attempt is windowed: while the Session is still `starting`, the Hub
// admits the client hello as attach-only without an event subscription, so a
// fresh hello after the Adapter turned the Session interactive is what finally
// receives the ready state (via replay). The command ID is deterministic per
// claim, so a resend after a lost acknowledgement is a duplicate, never a
// second delivery.
func sendFirstInstructionWithRetry(ctx context.Context, handoff machineServeDispatch) error {
	mode, err := effectiveDispatchEncryptionMode(handoff)
	if err != nil {
		return err
	}
	var commandID string
	if mode == protocol.ContentModeRequired {
		commandID, err = decodeEncryptedLaunchCarrier(handoff.EncryptedFirstInstruction)
		if err != nil {
			return err
		}
	} else {
		if handoff.ClaimID == "" || handoff.PlaintextFirstInstruction == "" || handoff.EncryptedFirstInstruction != "" {
			return errors.New("legacy launch instruction is incomplete")
		}
		commandID = handoff.ClaimID + ":command"
	}
	delay := machineServeSenderRetryInitial
	for {
		err := sendFirstInstruction(ctx, handoff, commandID)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errNoInteractiveState) {
			return err
		}
		expiresAt, parseErr := time.Parse(time.RFC3339, handoff.ClientExpiresAt)
		if parseErr != nil || !time.Now().UTC().Before(expiresAt) {
			return fmt.Errorf("client credential expired: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if delay < machineServeSenderRetryMax {
			delay *= 2
		}
	}
}

func decodeEncryptedLaunchCarrier(raw string) (string, error) {
	var routing struct {
		MessageID string `json:"message_id"`
	}
	if err := json.Unmarshal([]byte(raw), &routing); err != nil || routing.MessageID == "" {
		return "", errors.New("encrypted launch carrier is invalid")
	}
	if _, err := protocol.DecodeEncryptedPacketCarrier([]byte(raw), "command", "session.send", routing.MessageID); err != nil {
		return "", errors.New("encrypted launch carrier is invalid")
	}
	return routing.MessageID, nil
}

// sendFirstInstruction opens one client connection, waits for the Session to
// reach an interactive state, sends the instruction, and waits for the
// acknowledgement. A single attempt is bounded by the attempt window so a
// still-`starting` Session (attach-only admission, no event subscription)
// yields to a fresh hello on the next attempt.
func sendFirstInstruction(ctx context.Context, handoff machineServeDispatch, commandID string) error {
	mode, err := effectiveDispatchEncryptionMode(handoff)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, machineServeSenderAttemptWindow)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, handoff.HubWSURL, nil)
	if err != nil {
		return fmt.Errorf("dial hub: %w", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	if err := writeCLIProtocolFrame(ctx, conn, &protocol.Hello{
		ProtocolVersion: protocol.ProtocolVersionV2,
		ContentMode:     mode,
		Role:            protocol.RoleClient,
		Token:           handoff.ClientToken,
		Subscriptions:   []protocol.Subscription{{SessionID: handoff.SessionID, LastSeq: 0}},
	}); err != nil {
		return fmt.Errorf("send client hello: %w", err)
	}
	instruction := handoff.EncryptedFirstInstruction
	if mode == protocol.ContentModeLegacy {
		instruction = handoff.PlaintextFirstInstruction
	}
	negotiated := false
	for {
		frame, err := readCLIProtocolFrame(ctx, conn)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return errNoInteractiveState
			}
			return fmt.Errorf("read hub frame: %w", err)
		}
		switch typed := frame.(type) {
		case *protocol.HelloAck:
			if typed.ProtocolVersion != protocol.ProtocolVersionV2 || typed.ContentMode != mode || len(typed.Sessions) != 1 || typed.Sessions[0].SessionID != handoff.SessionID {
				if mode == protocol.ContentModeRequired {
					return errors.New("encrypted launch negotiation mismatch")
				}
				return errors.New("legacy launch negotiation mismatch")
			}
			negotiated = true
			for _, summary := range typed.Sessions {
				if summary.SessionID == handoff.SessionID && serveInteractiveState(summary.State) {
					return sendClientCommandForMode(ctx, conn, handoff.SessionID, mode, instruction, commandID)
				}
			}
		case *protocol.Event:
			if !negotiated {
				return errors.New("encrypted launch event before negotiation")
			}
			if typed.SessionID == handoff.SessionID && typed.Type == "session.state" {
				var payload struct {
					State string `json:"state"`
				}
				_ = json.Unmarshal(typed.Payload, &payload)
				if serveInteractiveState(payload.State) {
					return sendClientCommandForMode(ctx, conn, handoff.SessionID, mode, instruction, commandID)
				}
			}
		case *protocol.Ping:
			_ = writeCLIProtocolFrame(ctx, conn, &protocol.Pong{Nonce: typed.Nonce})
		case *protocol.Error:
			return fmt.Errorf("hub error: %s: %s", typed.Code, typed.Message)
		}
	}
}

func sendClientCommand(ctx context.Context, conn *websocket.Conn, sessionID, instruction, commandID string) error {
	return sendClientCommandForMode(ctx, conn, sessionID, protocol.ContentModeRequired, instruction, commandID)
}

func sendClientCommandForMode(ctx context.Context, conn *websocket.Conn, sessionID, mode, instruction, commandID string) error {
	var payload []byte
	switch mode {
	case protocol.ContentModeRequired:
		// Validate routing before any write, including callers bypassing the retry loop.
		id, err := decodeEncryptedLaunchCarrier(instruction)
		if err != nil || id != commandID {
			return errors.New("encrypted launch carrier or command id is invalid")
		}
		payload = []byte(instruction)
	case protocol.ContentModeLegacy:
		if instruction == "" || commandID == "" {
			return errors.New("legacy launch instruction or command id is invalid")
		}
		encoded, err := json.Marshal(map[string]any{
			"content": []map[string]any{
				{"kind": "text", "text": instruction},
			},
		})
		if err != nil {
			return fmt.Errorf("encode legacy instruction payload: %w", err)
		}
		payload = encoded
	default:
		return fmt.Errorf("unsupported content_mode %q", mode)
	}
	cmd := &protocol.Command{
		CommandID: commandID, Type: protocol.CommandSessionSend, SessionID: sessionID, Payload: payload,
	}
	if frameBytes, err := protocol.Encode(cmd); err != nil {
		return fmt.Errorf("encode instruction frame: %w", err)
	} else if len(frameBytes) > protocol.MaxWebSocketFrameBytes {
		return fmt.Errorf("instruction frame exceeds maximum size (%d > %d)", len(frameBytes), protocol.MaxWebSocketFrameBytes)
	}
	if err := writeCLIProtocolFrame(ctx, conn, cmd); err != nil {
		return fmt.Errorf("send instruction: %w", err)
	}
	for {
		frame, err := readCLIProtocolFrame(ctx, conn)
		if err != nil {
			return fmt.Errorf("read hub frame after send: %w", err)
		}
		switch typed := frame.(type) {
		case *protocol.CommandAck:
			if typed.CommandID != commandID {
				continue
			}
			if typed.Status == protocol.AckAccepted || typed.Status == protocol.AckDuplicate {
				return nil
			}
			return fmt.Errorf("instruction rejected: %s", typed.Reason)
		case *protocol.Ping:
			_ = writeCLIProtocolFrame(ctx, conn, &protocol.Pong{Nonce: typed.Nonce})
		case *protocol.Error:
			return fmt.Errorf("hub error after send: %s: %s", typed.Code, typed.Message)
		}
	}
}

func serveInteractiveState(state string) bool {
	switch state {
	case "ready", "busy", "waiting_permission", "recovering":
		return true
	default:
		return false
	}
}

func isMachineRecoveryDispatch(handoff machineServeDispatch) bool {
	return strings.HasPrefix(handoff.ClaimID, "recovery:") && handoff.TaskID == "" && handoff.RunID == "" &&
		handoff.ClientToken == "" && handoff.EncryptedFirstInstruction == "" && handoff.PlaintextFirstInstruction == ""
}

func dispatchCredentialAlive(handoff machineServeDispatch) bool {
	expiresAt, err := time.Parse(time.RFC3339, handoff.AdapterExpiresAt)
	if err != nil {
		return false
	}
	return time.Now().UTC().Before(expiresAt)
}

// claimActiveNow reports whether a pending claim is still exchangeable by the
// server clock; the server remains authoritative at exchange time.
func claimActiveNow(claim machinePendingClaim) bool {
	expiresAt, err := time.Parse(time.RFC3339, claim.ExpiresAt)
	if err != nil {
		return false
	}
	return time.Now().UTC().Before(expiresAt)
}

func machineDispatchDir() (string, error) {
	credentialPath, err := machineCredentialFile()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(credentialPath), "dispatch"), nil
}

func validateDispatchPersistence(dispatch machineServeDispatch) error {
	mode, err := effectiveDispatchEncryptionMode(dispatch)
	if err != nil {
		return err
	}
	switch mode {
	case protocol.ContentModeRequired:
		if dispatch.PlaintextFirstInstruction != "" {
			return errors.New("required dispatch cannot store plaintext instruction")
		}
		if dispatch.EncryptedFirstInstruction != "" {
			if _, err := decodeEncryptedLaunchCarrier(dispatch.EncryptedFirstInstruction); err != nil {
				return err
			}
		}
	case protocol.ContentModeLegacy:
		if dispatch.EncryptedFirstInstruction != "" {
			return errors.New("legacy dispatch cannot store encrypted launch carrier")
		}
	}
	return nil
}

func saveMachineDispatch(dispatch machineServeDispatch) error {
	if err := validateDispatchPersistence(dispatch); err != nil {
		return err
	}
	dir, err := machineDispatchDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dispatch directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("secure dispatch directory: %w", err)
	}
	data, err := json.MarshalIndent(dispatch, "", "  ")
	if err != nil {
		return fmt.Errorf("encode dispatch: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".dispatch.*")
	if err != nil {
		return fmt.Errorf("create temporary dispatch: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary dispatch: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary dispatch: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary dispatch: %w", err)
	}
	path := filepath.Join(dir, dispatch.ClaimID+".json")
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace dispatch: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("secure dispatch: %w", err)
	}
	return nil
}

func loadMachineDispatches() ([]machineServeDispatch, error) {
	dir, err := machineDispatchDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read dispatch directory: %w", err)
	}
	var dispatches []machineServeDispatch
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read dispatch %s: %w", entry.Name(), err)
		}
		var dispatch machineServeDispatch
		if err := json.Unmarshal(data, &dispatch); err != nil {
			return nil, fmt.Errorf("decode dispatch %s: %w", entry.Name(), err)
		}
		if dispatch.ClaimID == "" || dispatch.SessionID == "" || dispatch.AdapterToken == "" ||
			(!isMachineRecoveryDispatch(dispatch) && dispatch.ClientToken == "") {
			return nil, fmt.Errorf("dispatch %s is incomplete", entry.Name())
		}
		mode, err := effectiveDispatchEncryptionMode(dispatch)
		if err != nil {
			return nil, fmt.Errorf("dispatch %s has invalid encryption_mode: %w", entry.Name(), err)
		}
		switch mode {
		case protocol.ContentModeRequired:
			if dispatch.PlaintextFirstInstruction != "" {
				return nil, fmt.Errorf("dispatch %s mixes required mode with plaintext instruction", entry.Name())
			}
			if dispatch.EncryptedFirstInstruction != "" {
				if _, err := decodeEncryptedLaunchCarrier(dispatch.EncryptedFirstInstruction); err != nil {
					return nil, fmt.Errorf("dispatch %s has invalid encrypted launch carrier: %w", entry.Name(), err)
				}
			}
		case protocol.ContentModeLegacy:
			if dispatch.EncryptedFirstInstruction != "" {
				return nil, fmt.Errorf("dispatch %s mixes legacy mode with encrypted launch carrier", entry.Name())
			}
			if !isMachineRecoveryDispatch(dispatch) && dispatch.PlaintextFirstInstruction == "" {
				return nil, fmt.Errorf("dispatch %s is missing plaintext first instruction", entry.Name())
			}
		}
		dispatches = append(dispatches, dispatch)
	}
	return dispatches, nil
}

func removeMachineDispatch(claimID string) error {
	dir, err := machineDispatchDir()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, claimID+".json")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete dispatch: %w", err)
	}
	return nil
}
