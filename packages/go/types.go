package phinehas

import (
	"net/http"
	"time"

	"github.com/phinehas-hq/sdks/packages/go/store"
)

// Action defines the enforcement behavior upon detecting an attack or banned IP.
type Action string

const (
	ActionTerminate Action = "terminate" // Hijacks and severs raw TCP socket immediately (Default)
	ActionReject    Action = "reject"    // Returns HTTP 403 Forbidden with empty body
	ActionTarpit    Action = "tarpit"    // Holds connection open and drips bytes
)

// LogFormat defines the structured vs compact log output format.
type LogFormat string

const (
	LogFormatCompact    LogFormat = "compact"
	LogFormatStructured LogFormat = "structured"
)

// RuleMatched identifies which detection rule was triggered.
type RuleMatched string

const (
	RuleRFC8615Wildcard RuleMatched = "rfc8615_wildcard"
	RuleExplicitTrap    RuleMatched = "explicit_trap"
	RuleCustomTrap      RuleMatched = "custom_trap"
	RuleGlobalFeed      RuleMatched = "global_feed"
)

// VerdictSource distinguishes local rule matches from global threat IP feed matches.
type VerdictSource string

const (
	SourceLocalRule  VerdictSource = "local_rule"
	SourceGlobalFeed VerdictSource = "global_feed"
)

// StrikeEvent represents structured metadata about a detected attack.
type StrikeEvent struct {
	IP             string            `json:"ip"`
	Path           string            `json:"path"`
	NormalizedPath string            `json:"normalizedPath,omitempty"`
	Method         string            `json:"method"`
	Headers        map[string]string `json:"headers"`
	RuleMatched    RuleMatched       `json:"ruleMatched"`
	Source         VerdictSource     `json:"source,omitempty"`
	Timestamp      string            `json:"timestamp"` // ISO 8601
}

// StrikeCallback defines a custom listener for strike notifications.
type StrikeCallback func(strike StrikeEvent)

// EvaluationResult contains the outcome of a path evaluation.
type EvaluationResult struct {
	IsBlocked      bool
	NormalizedPath string
	RuleMatched    RuleMatched
	Reason         string
}

// ProxyConfig defines reverse proxy parsing rules.
type ProxyConfig struct {
	Trust  bool   // Whether to trust proxy headers
	Header string // Custom IP header (e.g. "CF-Connecting-IP")
	Depth  int    // Number of proxy hops to inspect in X-Forwarded-For
}

// ConsoleConfig holds optional Phinehas Console & Ingestion Engine settings.
type ConsoleConfig struct {
	APIKey          string
	ProjectID       string
	Service         string
	Environment     string
	Endpoint        string
	SyncGlobalFeed  *bool
	SyncSettings    *bool
	SyncIntervalMs  int
	BatchSize       int
	FlushIntervalMs int
	MaxQueueSize    int
	VerifyOnStart   bool
	OnSyncError     func(err error)
	HTTPClient      *http.Client
}

// VerifyKeyResponse mirrors POST /v1/ingest/verify.
type VerifyKeyResponse struct {
	Valid         bool   `json:"valid"`
	ProjectID     string `json:"project_id"`
	WorkspaceID   string `json:"workspace_id"`
	Environment   string `json:"environment"`
	Plan          string `json:"plan"`
	RetentionDays int    `json:"retention_days"`
	MonthlyLimit  int64  `json:"monthly_limit"`
	MonthlyUsed   int64  `json:"monthly_used"`
	ConfigVersion int64  `json:"config_version"`
	ServerTime    string `json:"server_time"`
}

// SyncedProjectSettings mirrors project settings synced from GET /v1/sdk/sync.
type SyncedProjectSettings struct {
	Whitelist           []string `json:"whitelist"`
	CustomTraps         []string `json:"custom_traps"`
	ExcludeDefaultTraps bool     `json:"exclude_default_traps"`
	DefaultAction       Action   `json:"default_action"`
	BanDurationSeconds  int      `json:"ban_duration_seconds"`
	GlobalFeedEnabled   bool     `json:"global_feed_enabled"`
}

// SDKSyncResponse mirrors GET /v1/sdk/sync.
type SDKSyncResponse struct {
	ETag                string                `json:"etag"`
	ConfigVersion       int64                 `json:"config_version"`
	Settings            SyncedProjectSettings `json:"settings"`
	GlobalIPs           []string              `json:"global_ips"`
	GlobalFeedPaused    bool                  `json:"global_feed_paused"`
	SyncIntervalSeconds int                   `json:"sync_interval_seconds"`
}

// IngestBatchResponse mirrors POST /v1/ingest/strikes 202 response.
type IngestBatchResponse struct {
	Accepted       int   `json:"accepted"`
	Deduplicated   int   `json:"deduplicated"`
	QuotaRemaining int64 `json:"quota_remaining"`
}

// Config specifies the runtime configuration for the Phinehas guard.
type Config struct {
	Store           store.BanStore
	TTL             time.Duration  // Ban duration (Default: 1 hour)
	Action          Action         // Action to take on strike (Default: ActionTerminate)
	CustomTraps     []string       // Extra paths to trap
	ExcludeDefaults bool           // Disable default non-dot traps
	AllowList       []string       // Whitelisted IP addresses / CIDRs (Default: 127.0.0.1, ::1)
	Proxy           ProxyConfig    // Trusted reverse proxy settings
	LoggingEnabled  bool           // Whether logging is active (Default: true)
	LogFormat       LogFormat      // "structured" or "compact"
	OnStrike        StrikeCallback // Custom strike notification callback
	Console         *ConsoleConfig // Optional Console & Ingestion client configuration
}
