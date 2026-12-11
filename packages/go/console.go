package phinehas

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultIngestEndpoint = "https://ingest.phinehas.dev"
	maxServerBatchSize    = 100
)

type syncState struct {
	hasSynced        bool
	etag             string
	configVersion    int64
	settings         SyncedProjectSettings
	globalIPs        map[string]struct{}
	globalFeedPaused bool
}

type incomingStrikeActor struct {
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent,omitempty"`
}

type incomingStrikeTarget struct {
	Path           string `json:"path"`
	NormalizedPath string `json:"normalized_path,omitempty"`
	Method         string `json:"method"`
	Host           string `json:"host,omitempty"`
}

type incomingStrikeVerdict struct {
	RuleMatched   RuleMatched   `json:"rule_matched"`
	ActionTaken   Action        `json:"action_taken"`
	BanStore      string        `json:"ban_store,omitempty"`
	BanTTLSeconds int           `json:"ban_ttl_seconds,omitempty"`
	Source        VerdictSource `json:"source"`
	RepeatCount   int64         `json:"repeat_count,omitempty"`
}

type incomingStrikeEvent struct {
	EventID   string                `json:"event_id"`
	Timestamp string                `json:"timestamp"`
	Event     string                `json:"event"`
	Actor     incomingStrikeActor   `json:"actor"`
	Target    incomingStrikeTarget  `json:"target"`
	Verdict   incomingStrikeVerdict `json:"verdict"`
}

type ingestBatchRequest struct {
	Service     string                `json:"service"`
	Environment string                `json:"environment"`
	SDK         string                `json:"sdk"`
	Events      []incomingStrikeEvent `json:"events"`
}

func generateEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return fmt.Sprintf("%s-%s-%s-%s-%s",
			hex.EncodeToString(b[0:4]),
			hex.EncodeToString(b[4:6]),
			hex.EncodeToString(b[6:8]),
			hex.EncodeToString(b[8:10]),
			hex.EncodeToString(b[10:16]),
		)
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

// ConsoleClient manages async batching, verification, and ETag rule/feed sync.
type ConsoleClient struct {
	apiKey         string
	projectID      string
	service        string
	environment    string
	endpoint       string
	sdkIdentifier  string
	syncGlobalFeed bool
	syncSettings   bool
	syncInterval   time.Duration
	batchSize      int
	flushInterval  time.Duration
	maxQueueSize   int
	verifyOnStart  bool
	onSyncError    func(err error)
	httpClient     *http.Client

	queueMu     sync.Mutex
	queue       []incomingStrikeEvent
	repeatBuf   map[string]*incomingStrikeEvent
	repeatOrder []string

	flushMu sync.Mutex
	syncMu  sync.Mutex

	stateMu sync.RWMutex
	state   syncState

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewConsoleClient initializes a ConsoleClient for a non-empty ConsoleConfig.
func NewConsoleClient(cfg *ConsoleConfig, sdkIdentifier string) *ConsoleClient {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		endpoint = defaultIngestEndpoint
	}
	service := strings.TrimSpace(cfg.Service)
	if service == "" {
		service = "default"
	}
	env := strings.TrimSpace(cfg.Environment)
	if env == "" {
		if nodeEnv := strings.TrimSpace(os.Getenv("ENV")); nodeEnv != "" {
			env = nodeEnv
		} else {
			env = "production"
		}
	}

	syncFeed := true
	if cfg.SyncGlobalFeed != nil {
		syncFeed = *cfg.SyncGlobalFeed
	}
	syncSettings := true
	if cfg.SyncSettings != nil {
		syncSettings = *cfg.SyncSettings
	}

	syncInterval := 60 * time.Second
	if cfg.SyncIntervalMs >= 1000 {
		syncInterval = time.Duration(cfg.SyncIntervalMs) * time.Millisecond
	}
	flushInterval := 2 * time.Second
	if cfg.FlushIntervalMs >= 100 {
		flushInterval = time.Duration(cfg.FlushIntervalMs) * time.Millisecond
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = 50
	}
	if batchSize > maxServerBatchSize {
		batchSize = maxServerBatchSize
	}
	maxQueue := cfg.MaxQueueSize
	if maxQueue <= 0 {
		maxQueue = 1000
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	if sdkIdentifier == "" {
		sdkIdentifier = "phinehas-go@1.0.0"
	}

	return &ConsoleClient{
		apiKey:         strings.TrimSpace(cfg.APIKey),
		projectID:      strings.TrimSpace(cfg.ProjectID),
		service:        service,
		environment:    env,
		endpoint:       endpoint,
		sdkIdentifier:  sdkIdentifier,
		syncGlobalFeed: syncFeed,
		syncSettings:   syncSettings,
		syncInterval:   syncInterval,
		batchSize:      batchSize,
		flushInterval:  flushInterval,
		maxQueueSize:   maxQueue,
		verifyOnStart:  cfg.VerifyOnStart,
		onSyncError:    cfg.OnSyncError,
		httpClient:     httpClient,
		state: syncState{
			settings: SyncedProjectSettings{
				DefaultAction:      ActionTerminate,
				BanDurationSeconds: 3600,
				GlobalFeedEnabled:  true,
			},
			globalIPs: make(map[string]struct{}),
		},
		repeatBuf: make(map[string]*incomingStrikeEvent),
		stopCh:    make(chan struct{}),
	}
}

func (c *ConsoleClient) reportError(err error) {
	if err == nil || c.onSyncError == nil {
		return
	}
	defer func() { _ = recover() }()
	c.onSyncError(err)
}

func (c *ConsoleClient) applyHeaders(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	if c.projectID != "" {
		req.Header.Set("X-Phinehas-Project-Id", c.projectID)
	}
}

// Start launches non-blocking background flush and sync goroutines.
func (c *ConsoleClient) Start() {
	if c.verifyOnStart {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := c.Verify(ctx, ""); err != nil {
				c.reportError(err)
			}
		}()
	}

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		flushTicker := time.NewTicker(c.flushInterval)
		defer flushTicker.Stop()

		var syncTicker *time.Ticker
		var syncCh <-chan time.Time
		if c.syncGlobalFeed || c.syncSettings {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = c.SyncOnce(ctx)
			cancel()

			syncTicker = time.NewTicker(c.syncInterval)
			syncCh = syncTicker.C
			defer syncTicker.Stop()
		}

		for {
			select {
			case <-c.stopCh:
				return
			case <-flushTicker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = c.Flush(ctx)
				cancel()
			case <-syncCh:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = c.SyncOnce(ctx)
				cancel()
			}
		}
	}()
}

// Verify checks the configured API key via POST /v1/ingest/verify.
func (c *ConsoleClient) Verify(ctx context.Context, projectIDOverride string) (*VerifyKeyResponse, error) {
	targetProject := strings.TrimSpace(projectIDOverride)
	if targetProject == "" {
		targetProject = c.projectID
	}
	payload := map[string]string{}
	if targetProject != "" {
		payload["project_id"] = targetProject
	}
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.endpoint+"/v1/ingest/verify",
		bytes.NewReader(rawBody),
	)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("phinehas verify failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	var parsed VerifyKeyResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return nil, err
	}
	return &parsed, nil
}

// SyncOnce polls GET /v1/sdk/sync using If-None-Match ETag caching. Never panics.
func (c *ConsoleClient) SyncOnce(ctx context.Context) (*SDKSyncResponse, error) {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()

	c.stateMu.RLock()
	etag := c.state.etag
	c.stateMu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+"/v1/sdk/sync", nil)
	if err != nil {
		c.reportError(err)
		return nil, err
	}
	c.applyHeaders(req)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.reportError(err)
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		c.stateMu.Lock()
		c.state.hasSynced = true
		c.stateMu.Unlock()
		return nil, nil
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err = fmt.Errorf("phinehas sdk/sync failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
		c.reportError(err)
		return nil, err
	}

	var parsed SDKSyncResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		c.reportError(err)
		return nil, err
	}

	nextEtag := strings.TrimSpace(resp.Header.Get("ETag"))
	if nextEtag == "" {
		nextEtag = parsed.ETag
	}

	ipSet := make(map[string]struct{}, len(parsed.GlobalIPs))
	if c.syncGlobalFeed {
		for _, ip := range parsed.GlobalIPs {
			ipSet[NormalizeIP(ip)] = struct{}{}
		}
	}

	c.stateMu.Lock()
	if nextEtag != "" {
		c.state.etag = nextEtag
	}
	c.state.hasSynced = true
	c.state.configVersion = parsed.ConfigVersion
	if c.syncSettings {
		c.state.settings = parsed.Settings
	}
	if c.syncGlobalFeed {
		c.state.globalIPs = ipSet
	}
	c.state.globalFeedPaused = parsed.GlobalFeedPaused
	c.stateMu.Unlock()

	return &parsed, nil
}

func buildIncomingEvent(
	strike StrikeEvent,
	actionTaken Action,
	banStoreName string,
	banTTLSeconds int,
	eventName string,
	repeatCount int64,
) incomingStrikeEvent {
	source := strike.Source
	if source == "" {
		if strike.RuleMatched == RuleGlobalFeed {
			source = SourceGlobalFeed
		} else {
			source = SourceLocalRule
		}
	}

	return incomingStrikeEvent{
		EventID:   generateEventID(),
		Timestamp: strike.Timestamp,
		Event:     eventName,
		Actor: incomingStrikeActor{
			IP:        strike.IP,
			UserAgent: strike.Headers["user-agent"],
		},
		Target: incomingStrikeTarget{
			Path:           strike.Path,
			NormalizedPath: strike.NormalizedPath,
			Method:         strike.Method,
			Host:           strike.Headers["host"],
		},
		Verdict: incomingStrikeVerdict{
			RuleMatched:   strike.RuleMatched,
			ActionTaken:   actionTaken,
			BanStore:      banStoreName,
			BanTTLSeconds: banTTLSeconds,
			Source:        source,
			RepeatCount:   repeatCount,
		},
	}
}

// EnqueueStrike pushes a strike onto the bounded ring buffer and triggers async flush at threshold.
func (c *ConsoleClient) EnqueueStrike(strike StrikeEvent, actionTaken Action, banStoreName string, banTTLSeconds int) {
	ev := buildIncomingEvent(strike, actionTaken, banStoreName, banTTLSeconds, "PHINEHAS_SPEAR_STRIKE", 0)

	shouldFlush := false
	c.queueMu.Lock()
	if len(c.queue) >= c.maxQueueSize {
		c.queue = c.queue[1:]
	}
	c.queue = append(c.queue, ev)
	if len(c.queue)+len(c.repeatBuf) >= c.batchSize {
		shouldFlush = true
	}
	c.queueMu.Unlock()

	if shouldFlush {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = c.Flush(ctx)
		}()
	}
}

// EnqueueRepeatBlock aggregates repeat blocks from already-banned IPs keyed by (ip, normalizedPath, actionTaken).
func (c *ConsoleClient) EnqueueRepeatBlock(strike StrikeEvent, actionTaken Action, banStoreName string, banTTLSeconds int) {
	normPath := strike.NormalizedPath
	if normPath == "" {
		normPath = strike.Path
	}
	key := strike.IP + "|" + normPath + "|" + string(actionTaken)

	c.queueMu.Lock()
	if existing, ok := c.repeatBuf[key]; ok {
		if existing.Verdict.RepeatCount <= 0 {
			existing.Verdict.RepeatCount = 1
		}
		existing.Verdict.RepeatCount++
		existing.Timestamp = strike.Timestamp
		if existing.Actor.UserAgent == "" {
			existing.Actor.UserAgent = strike.Headers["user-agent"]
		}
		if existing.Target.Host == "" {
			existing.Target.Host = strike.Headers["host"]
		}
		c.queueMu.Unlock()
		return
	}

	if len(c.repeatBuf) >= c.maxQueueSize && len(c.repeatOrder) > 0 {
		oldest := c.repeatOrder[0]
		c.repeatOrder = c.repeatOrder[1:]
		delete(c.repeatBuf, oldest)
	}
	ev := buildIncomingEvent(strike, actionTaken, banStoreName, banTTLSeconds, "PHINEHAS_REPEAT_BLOCK", 1)
	c.repeatBuf[key] = &ev
	c.repeatOrder = append(c.repeatOrder, key)
	c.queueMu.Unlock()
}

// Flush drains up to batchSize events (including repeat-block summaries) and transmits POST /v1/ingest/strikes.
func (c *ConsoleClient) Flush(ctx context.Context) (*IngestBatchResponse, error) {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()

	c.queueMu.Lock()
	if len(c.queue) == 0 && len(c.repeatBuf) == 0 {
		c.queueMu.Unlock()
		return nil, nil
	}
	batch := make([]incomingStrikeEvent, 0, c.batchSize)
	if len(c.queue) > 0 {
		take := c.batchSize
		if len(c.queue) < take {
			take = len(c.queue)
		}
		batch = append(batch, c.queue[:take]...)
		c.queue = c.queue[take:]
	}
	for len(batch) < c.batchSize && len(c.repeatOrder) > 0 {
		key := c.repeatOrder[0]
		c.repeatOrder = c.repeatOrder[1:]
		if ev, ok := c.repeatBuf[key]; ok {
			batch = append(batch, *ev)
			delete(c.repeatBuf, key)
		}
	}
	c.queueMu.Unlock()

	reqBody, err := json.Marshal(ingestBatchRequest{
		Service:     c.service,
		Environment: c.environment,
		SDK:         c.sdkIdentifier,
		Events:      batch,
	})
	if err != nil {
		c.reportError(err)
		return nil, err
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.endpoint+"/v1/ingest/strikes",
		bytes.NewReader(reqBody),
	)
	if err != nil {
		c.reportError(err)
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.reportError(err)
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err = fmt.Errorf("phinehas ingest/strikes failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
		c.reportError(err)
		return nil, err
	}

	var parsed IngestBatchResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		c.reportError(err)
		return nil, err
	}
	return &parsed, nil
}

// Close halts background timers and flushes any buffered strikes.
func (c *ConsoleClient) Close() error {
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	c.wg.Wait()

	for {
		c.queueMu.Lock()
		remaining := len(c.queue) + len(c.repeatBuf)
		c.queueMu.Unlock()
		if remaining == 0 {
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = c.Flush(ctx)
		cancel()
	}
	return nil
}
