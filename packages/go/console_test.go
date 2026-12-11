package phinehas_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/phinehas-hq/sdks/packages/go"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func clientFromHandler(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}
}

func TestIsIPAllowedCIDR(t *testing.T) {
	if !phinehas.IsIPAllowed("203.0.113.42", []string{"203.0.113.0/24"}) {
		t.Fatalf("expected IPv4 CIDR match")
	}
	if phinehas.IsIPAllowed("203.0.114.1", []string{"203.0.113.0/24"}) {
		t.Fatalf("expected non-matching IPv4 CIDR")
	}
	if !phinehas.IsIPAllowed("::ffff:10.24.8.15", []string{"10.24.0.0/16"}) {
		t.Fatalf("expected IPv4-mapped CIDR match")
	}
	if !phinehas.IsIPAllowed("2001:db8:abcd::12", []string{"2001:db8::/32"}) {
		t.Fatalf("expected IPv6 CIDR match")
	}
	if phinehas.IsIPAllowed("2001:db9::1", []string{"2001:db8::/32"}) {
		t.Fatalf("expected non-matching IPv6 CIDR")
	}
}

func TestConsoleClientVerifySyncBatchAndFailOpen(t *testing.T) {
	var syncCalls atomic.Int32
	var ingestCount atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer phn_live_go" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/ingest/verify":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(phinehas.VerifyKeyResponse{
				Valid:     true,
				ProjectID: "prj_go",
				Plan:      "pro",
			})
		case "/v1/sdk/sync":
			n := syncCalls.Add(1)
			if n == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("ETag", `"go-v1"`)
				_ = json.NewEncoder(w).Encode(phinehas.SDKSyncResponse{
					ETag:          `"go-v1"`,
					ConfigVersion: 4,
					Settings: phinehas.SyncedProjectSettings{
						Whitelist:          []string{"10.10.0.0/16"},
						CustomTraps:        []string{"/go-secret"},
						DefaultAction:      phinehas.ActionReject,
						BanDurationSeconds: 1200,
						GlobalFeedEnabled:  true,
					},
					GlobalIPs:        []string{"45.155.205.91"},
					GlobalFeedPaused: false,
				})
				return
			}
			if r.Header.Get("If-None-Match") != `"go-v1"` {
				t.Errorf("expected If-None-Match header")
			}
			w.WriteHeader(http.StatusNotModified)
		case "/v1/ingest/strikes":
			var req struct {
				Service string            `json:"service"`
				Events  []json.RawMessage `json:"events"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ingestCount.Add(int32(len(req.Events)))
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(phinehas.IngestBatchResponse{
				Accepted:       len(req.Events),
				QuotaRemaining: 999,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	client := phinehas.NewConsoleClient(&phinehas.ConsoleConfig{
		APIKey:       "phn_live_go",
		ProjectID:    "prj_go",
		Service:      "go-svc",
		Endpoint:     "https://ingest.test.local",
		BatchSize:    2,
		MaxQueueSize: 3,
		HTTPClient:   clientFromHandler(handler),
	}, "phinehas-go@1.0.0")

	ctx := context.Background()
	verified, err := client.Verify(ctx, "")
	if err != nil || !verified.Valid || verified.ProjectID != "prj_go" {
		t.Fatalf("verify failed: %+v err=%v", verified, err)
	}

	s1, err := client.SyncOnce(ctx)
	if err != nil || s1 == nil {
		t.Fatalf("first sync failed: %v", err)
	}
	s2, err := client.SyncOnce(ctx)
	if err != nil || s2 != nil {
		t.Fatalf("expected clean 304 on second sync, got s2=%v err=%v", s2, err)
	}

	// Queue 4 into capacity 3 -> ring buffer drops oldest
	for i := 0; i < 4; i++ {
		client.EnqueueStrike(phinehas.StrikeEvent{
			IP:          "198.51.100.1",
			Path:        "/.env",
			Method:      "GET",
			Headers:     map[string]string{},
			RuleMatched: phinehas.RuleRFC8615Wildcard,
			Timestamp:   "2026-12-08T19:00:00Z",
		}, phinehas.ActionReject, "memory", 1200)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	if ingestCount.Load() == 0 {
		t.Fatalf("expected flushed strike events > 0")
	}

	// Fail-open when server returns 503
	var syncErrs atomic.Int32
	failClient := phinehas.NewConsoleClient(&phinehas.ConsoleConfig{
		APIKey:   "phn_live_down",
		Endpoint: "https://ingest.test.local",
		HTTPClient: clientFromHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		})),
		OnSyncError: func(err error) {
			syncErrs.Add(1)
		},
	}, "phinehas-go@1.0.0")
	_, _ = failClient.SyncOnce(ctx)
	if syncErrs.Load() != 1 {
		t.Fatalf("expected OnSyncError callback on 503")
	}
}

func TestGuardConsolePrecedenceAndGlobalFeed(t *testing.T) {
	var paused atomic.Bool
	var ingested atomic.Int32

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sdk/sync":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(phinehas.SDKSyncResponse{
				ETag:          `"guard-v1"`,
				ConfigVersion: 5,
				Settings: phinehas.SyncedProjectSettings{
					Whitelist:          []string{"203.0.113.0/24"},
					CustomTraps:        []string{"/internal/backup.sql"},
					DefaultAction:      phinehas.ActionReject,
					BanDurationSeconds: 1800,
					GlobalFeedEnabled:  true,
				},
				GlobalIPs:        []string{"203.0.113.99", "45.155.205.50", "45.155.205.51"},
				GlobalFeedPaused: paused.Load(),
			})
		case "/v1/ingest/strikes":
			var req struct {
				Events []json.RawMessage `json:"events"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ingested.Add(int32(len(req.Events)))
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(phinehas.IngestBatchResponse{Accepted: len(req.Events)})
		}
	})

	guard := phinehas.New(phinehas.Config{
		AllowList: []string{},
		Console: &phinehas.ConsoleConfig{
			APIKey:          "phn_live_guard",
			Endpoint:        "https://ingest.test.local",
			SyncIntervalMs:  60000,
			FlushIntervalMs: 60000,
			HTTPClient:      clientFromHandler(handler),
		},
	})

	ctx := context.Background()
	if _, err := guard.Sync(ctx); err != nil {
		t.Fatalf("sync failed: %v", err)
	}

	// 1. Whitelist CIDR overrides global_ips AND traps
	recWL := httptest.NewRecorder()
	reqWL := httptest.NewRequest("GET", "/internal/backup.sql", nil)
	reqWL.RemoteAddr = "203.0.113.99:443"
	guard.Wrap(dummyHandler()).ServeHTTP(recWL, reqWL)
	if recWL.Code != http.StatusOK {
		t.Fatalf("expected whitelisted IP to pass, got %d", recWL.Code)
	}

	// 2. Global feed IP hit blocked with synced ActionReject (403)
	recGF := httptest.NewRecorder()
	reqGF := httptest.NewRequest("GET", "/api/users", nil)
	reqGF.RemoteAddr = "45.155.205.50:443"
	guard.Wrap(dummyHandler()).ServeHTTP(recGF, reqGF)
	if recGF.Code != http.StatusForbidden {
		t.Fatalf("expected global_feed IP blocked 403, got %d", recGF.Code)
	}

	// 3. Remote custom trap blocks clean IP
	recCT := httptest.NewRecorder()
	reqCT := httptest.NewRequest("GET", "/internal/backup.sql", nil)
	reqCT.RemoteAddr = "198.51.100.77:443"
	guard.Wrap(dummyHandler()).ServeHTTP(recCT, reqCT)
	if recCT.Code != http.StatusForbidden {
		t.Fatalf("expected custom trap blocked 403, got %d", recCT.Code)
	}

	// 4. Pausing global feed allows fresh global_ips entry
	paused.Store(true)
	if _, err := guard.Sync(ctx); err != nil {
		t.Fatalf("resync failed: %v", err)
	}
	recPaused := httptest.NewRecorder()
	reqPaused := httptest.NewRequest("GET", "/api/users", nil)
	reqPaused.RemoteAddr = "45.155.205.51:443"
	guard.Wrap(dummyHandler()).ServeHTTP(recPaused, reqPaused)
	if recPaused.Code != http.StatusOK {
		t.Fatalf("expected paused global feed to allow IP, got %d", recPaused.Code)
	}

	if err := guard.Close(); err != nil {
		t.Fatalf("guard close failed: %v", err)
	}
	if ingested.Load() != 2 {
		t.Fatalf("expected 2 ingested strikes, got %d", ingested.Load())
	}
}

func TestGuardRepeatBlockAggregationByIPAndPath(t *testing.T) {
	type capturedEvent struct {
		Event  string `json:"event"`
		Target struct {
			Path           string `json:"path"`
			NormalizedPath string `json:"normalized_path"`
		} `json:"target"`
		Verdict struct {
			RepeatCount int64 `json:"repeat_count"`
		} `json:"verdict"`
	}
	var batches [][]capturedEvent

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sdk/sync":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(phinehas.SDKSyncResponse{
				ETag:          `"v1"`,
				ConfigVersion: 1,
				Settings: phinehas.SyncedProjectSettings{
					DefaultAction: phinehas.ActionReject,
				},
			})
		case "/v1/ingest/strikes":
			var req struct {
				Events []capturedEvent `json:"events"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			batches = append(batches, req.Events)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(phinehas.IngestBatchResponse{Accepted: len(req.Events)})
		}
	})

	guard := phinehas.New(phinehas.Config{
		Action:    phinehas.ActionReject,
		AllowList: []string{},
		Console: &phinehas.ConsoleConfig{
			APIKey:          "phn_live_go_rep",
			Endpoint:        "https://ingest.test.local",
			SyncIntervalMs:  60000,
			FlushIntervalMs: 60000,
			HTTPClient:      clientFromHandler(handler),
		},
	})

	hit := func(path string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "198.51.100.40:1234"
		guard.Wrap(dummyHandler()).ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s, got %d", path, rec.Code)
		}
	}

	hit("/.env")
	hit("/.env")
	hit("/.env/")
	hit("/wp-login.php")

	if _, err := guard.Flush(context.Background()); err != nil {
		t.Fatalf("flush failed: %v", err)
	}
	_ = guard.Close()

	if len(batches) != 1 || len(batches[0]) != 3 {
		t.Fatalf("expected 1 batch of 3 events, got %+v", batches)
	}
	if batches[0][0].Event != "PHINEHAS_SPEAR_STRIKE" {
		t.Fatalf("expected initial PHINEHAS_SPEAR_STRIKE, got %+v", batches[0][0])
	}
	byPath := map[string]capturedEvent{}
	for _, ev := range batches[0][1:] {
		p := ev.Target.NormalizedPath
		if p == "" {
			p = ev.Target.Path
		}
		byPath[p] = ev
	}
	if byPath["/.env"].Event != "PHINEHAS_REPEAT_BLOCK" || byPath["/.env"].Verdict.RepeatCount != 2 {
		t.Fatalf("expected /.env repeat_count=2, got %+v", byPath["/.env"])
	}
	if byPath["/wp-login.php"].Event != "PHINEHAS_REPEAT_BLOCK" || byPath["/wp-login.php"].Verdict.RepeatCount != 1 {
		t.Fatalf("expected /wp-login.php repeat_count=1, got %+v", byPath["/wp-login.php"])
	}
}
