package phinehas

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/phinehas-hq/sdks/packages/go/store"
)

// NormalizeIP cleans IPv6-mapped IPv4 addresses (::ffff:127.0.0.1 -> 127.0.0.1).
func NormalizeIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if strings.HasPrefix(ip, "::ffff:") {
		ip = ip[7:]
	}
	if idx := strings.IndexByte(ip, '%'); idx != -1 {
		ip = ip[:idx]
	}
	return ip
}

// ExtractClientIP extracts the remote client IP according to proxy configuration.
func ExtractClientIP(r *http.Request, proxy ProxyConfig) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	socketIP := NormalizeIP(host)

	if !proxy.Trust {
		return socketIP
	}

	// 1. Custom proxy header
	if proxy.Header != "" {
		customVal := r.Header.Get(proxy.Header)
		if customVal != "" {
			parts := strings.Split(customVal, ",")
			return NormalizeIP(parts[0])
		}
	}

	// 2. Cloudflare header
	if cfIP := r.Header.Get("CF-Connecting-IP"); cfIP != "" {
		parts := strings.Split(cfIP, ",")
		return NormalizeIP(parts[0])
	}

	// 3. X-Real-IP
	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return NormalizeIP(realIP)
	}

	// 4. X-Forwarded-For with depth
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		var ips []string
		for _, part := range strings.Split(xff, ",") {
			ips = append(ips, NormalizeIP(part))
		}
		if proxy.Depth > 0 {
			targetIdx := len(ips) - proxy.Depth
			if targetIdx >= 0 && targetIdx < len(ips) {
				return ips[targetIdx]
			}
		}
		return ips[0]
	}

	return socketIP
}

// IsIPAllowed checks if an IP matches any exact IP, localhost alias, or IPv4/IPv6 CIDR.
func IsIPAllowed(ip string, allowList []string) bool {
	norm := NormalizeIP(ip)
	parsedIP, ipErr := netip.ParseAddr(norm)

	for _, entry := range allowList {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			if ipErr == nil {
				if prefix, pErr := netip.ParsePrefix(trimmed); pErr == nil && prefix.Contains(parsedIP) {
					return true
				}
			}
			continue
		}

		normAllowed := NormalizeIP(trimmed)
		if norm == normAllowed {
			return true
		}
		if (norm == "127.0.0.1" || norm == "::1") &&
			(normAllowed == "127.0.0.1" || normAllowed == "::1" || normAllowed == "localhost") {
			return true
		}
	}
	return false
}

// Guard is the Phinehas HTTP middleware guard.
type Guard struct {
	store                   store.BanStore
	storeName               string
	evaluator               *ThreatEvaluator
	logger                  *Logger
	ttl                     time.Duration
	explicitTTL             bool
	action                  Action
	explicitAction          bool
	explicitExcludeDefaults bool
	allowList               []string
	proxy                   ProxyConfig
	console                 *ConsoleClient
}

// New initializes a Phinehas Guard with the provided configuration.
func New(cfg Config) *Guard {
	s := cfg.Store
	sName := "memory"
	if s == nil {
		s = store.NewMemoryStore(25000, cfg.TTL)
	} else {
		sName = "custom"
	}

	explicitAction := cfg.Action != ""
	action := cfg.Action
	if action == "" {
		action = ActionTerminate
	}

	explicitTTL := cfg.TTL > 0
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}

	allows := cfg.AllowList

	eval := NewThreatEvaluator(cfg.CustomTraps, cfg.ExcludeDefaults)
	log := NewLogger(cfg.LoggingEnabled, cfg.LogFormat, cfg.OnStrike)

	var consoleClient *ConsoleClient
	if cfg.Console != nil && strings.TrimSpace(cfg.Console.APIKey) != "" {
		consoleClient = NewConsoleClient(cfg.Console, "phinehas-go@1.0.0")
		consoleClient.Start()
	}

	return &Guard{
		store:                   s,
		storeName:               sName,
		evaluator:               eval,
		logger:                  log,
		ttl:                     ttl,
		explicitTTL:             explicitTTL,
		action:                  action,
		explicitAction:          explicitAction,
		explicitExcludeDefaults: cfg.ExcludeDefaults,
		allowList:               allows,
		proxy:                   cfg.Proxy,
		console:                 consoleClient,
	}
}

func (g *Guard) effectiveSettings() (Action, time.Duration, []string, *bool, bool, bool, map[string]struct{}) {
	action := g.action
	ttl := g.ttl
	if g.console == nil {
		return action, ttl, nil, nil, false, false, nil
	}

	g.console.stateMu.RLock()
	st := g.console.state
	g.console.stateMu.RUnlock()

	if !st.hasSynced {
		return action, ttl, nil, nil, false, false, nil
	}

	if !g.explicitAction && st.settings.DefaultAction != "" {
		action = st.settings.DefaultAction
	}
	if !g.explicitTTL && st.settings.BanDurationSeconds > 0 {
		ttl = time.Duration(st.settings.BanDurationSeconds) * time.Second
	}

	var excludeOverride *bool
	if !g.explicitExcludeDefaults {
		val := st.settings.ExcludeDefaultTraps
		excludeOverride = &val
	}

	feedActive := st.settings.GlobalFeedEnabled && !st.globalFeedPaused
	return action, ttl, st.settings.CustomTraps, excludeOverride, feedActive, true, st.globalIPs
}

func (g *Guard) isWhitelisted(clientIP string) bool {
	if IsIPAllowed(clientIP, g.allowList) {
		return true
	}
	if g.console == nil {
		return false
	}
	g.console.stateMu.RLock()
	hasSynced := g.console.state.hasSynced
	whitelist := g.console.state.settings.Whitelist
	g.console.stateMu.RUnlock()

	return hasSynced && IsIPAllowed(clientIP, whitelist)
}

func (g *Guard) recordStrike(
	ip string,
	rawPath string,
	normalizedPath string,
	method string,
	headers map[string]string,
	rule RuleMatched,
	source VerdictSource,
	action Action,
	ttl time.Duration,
	userAgent string,
	host string,
	sendToConsole bool,
	isRepeatBlock bool,
) {
	strike := StrikeEvent{
		IP:             ip,
		Path:           rawPath,
		NormalizedPath: normalizedPath,
		Method:         method,
		Headers:        headers,
		RuleMatched:    rule,
		Source:         source,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
	}
	ttlSec := int(ttl.Seconds())
	g.logger.LogStrike(strike, action, g.storeName, ttlSec, userAgent, host)
	if sendToConsole && g.console != nil {
		if isRepeatBlock {
			g.console.EnqueueRepeatBlock(strike, action, g.storeName, ttlSec)
		} else {
			g.console.EnqueueStrike(strike, action, g.storeName, ttlSec)
		}
	}
}

// Wrap returns an http.Handler wrapping the downstream handler.
func (g *Guard) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			// Fail-open: catch panics in security logic and yield to next handler
			if rec := recover(); rec != nil {
				next.ServeHTTP(w, r)
			}
		}()

		clientIP := ExtractClientIP(r, g.proxy)

		// 1. Local allowList U Synced project whitelist ALWAYS wins
		if g.isWhitelisted(clientIP) {
			next.ServeHTTP(w, r)
			return
		}

		headers := make(map[string]string)
		for k, v := range r.Header {
			if len(v) > 0 {
				headers[strings.ToLower(k)] = v[0]
			}
		}

		action, ttl, extraCustomTraps, excludeOverride, feedActive, _, globalIPs := g.effectiveSettings()

		// 2. Check existing ban
		isBanned, err := g.store.IsBanned(clientIP)
		if err == nil && isBanned {
			normPath := NormalizePath(r.URL.Path)
			g.recordStrike(
				clientIP, r.URL.Path, normPath, r.Method, headers,
				RuleExplicitTrap, SourceLocalRule, action, ttl, r.UserAgent(), r.Host, true, true,
			)
			ExecuteAction(action, w)
			return
		}

		// 3. Check synced Global Threat IP Feed
		if feedActive {
			if _, hit := globalIPs[NormalizeIP(clientIP)]; hit {
				_ = g.store.Ban(clientIP, ttl)
				g.recordStrike(
					clientIP, r.URL.Path, r.URL.Path, r.Method, headers,
					RuleGlobalFeed, SourceGlobalFeed, action, ttl, r.UserAgent(), r.Host, true, false,
				)
				ExecuteAction(action, w)
				return
			}
		}

		// 4. Evaluate Request Path (local + synced traps)
		res := g.evaluator.EvaluateWithRemote(r.URL.Path, extraCustomTraps, excludeOverride)
		if res.IsBlocked {
			_ = g.store.Ban(clientIP, ttl)
			g.recordStrike(
				clientIP, r.URL.Path, res.NormalizedPath, r.Method, headers,
				res.RuleMatched, SourceLocalRule, action, ttl, r.UserAgent(), r.Host, true, false,
			)
			ExecuteAction(action, w)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// HandlerFunc wraps a standard http.HandlerFunc.
func (g *Guard) HandlerFunc(next http.HandlerFunc) http.HandlerFunc {
	return g.Wrap(next).ServeHTTP
}

// Verify validates the configured API key via POST /v1/ingest/verify.
func (g *Guard) Verify(ctx context.Context, projectIDOverride string) (*VerifyKeyResponse, error) {
	if g.console == nil {
		return nil, errors.New("phinehas Verify requires Console.APIKey to be configured")
	}
	return g.console.Verify(ctx, projectIDOverride)
}

// Sync polls GET /v1/sdk/sync once immediately.
func (g *Guard) Sync(ctx context.Context) (*SDKSyncResponse, error) {
	if g.console == nil {
		return nil, nil
	}
	return g.console.SyncOnce(ctx)
}

// Flush immediately pushes pending queued strikes to POST /v1/ingest/strikes.
func (g *Guard) Flush(ctx context.Context) (*IngestBatchResponse, error) {
	if g.console == nil {
		return nil, nil
	}
	return g.console.Flush(ctx)
}

// Close flushes console strikes and disposes store resources.
func (g *Guard) Close() error {
	var consoleErr error
	if g.console != nil {
		consoleErr = g.console.Close()
	}
	storeErr := g.store.Close()
	if consoleErr != nil {
		return consoleErr
	}
	return storeErr
}
