"""
Phinehas Core Type Definitions
Specification Version: 1.3.0
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Literal, Optional, Tuple, TypedDict, Union

BanAction = Literal["terminate", "reject", "tarpit"]
LogFormat = Literal["compact", "structured"]
RuleMatched = Literal["rfc8615_wildcard", "explicit_trap", "custom_trap", "global_feed"]
VerdictSource = Literal["local_rule", "global_feed"]

HttpTransport = Callable[
    [str, str, Dict[str, str], Optional[bytes]],
    Tuple[int, Dict[str, str], bytes],
]


class StrikeEvent(TypedDict):
    ip: str
    path: str
    method: str
    headers: Dict[str, str]
    ruleMatched: RuleMatched
    timestamp: str  # ISO 8601


@dataclass(frozen=True)
class EvaluationResult:
    is_blocked: bool
    normalized_path: str
    rule_matched: Optional[RuleMatched] = None
    reason: Optional[str] = None


StrikeCallback = Callable[[StrikeEvent], None]
SyncErrorCallback = Callable[[Exception], None]


@dataclass
class ConsoleConfig:
    """Optional Phinehas Console & Ingestion Engine configuration."""

    api_key: Optional[str] = None
    project_id: Optional[str] = None
    service: str = "default"
    environment: Optional[str] = None
    endpoint: str = "https://ingest.phinehas.dev"
    sync_global_feed: bool = True
    sync_settings: bool = True
    sync_interval_ms: int = 60_000
    batch_size: int = 50
    flush_interval_ms: int = 2_000
    max_queue_size: int = 1_000
    verify_on_start: bool = False
    on_sync_error: Optional[SyncErrorCallback] = None
    transport: Optional[HttpTransport] = field(default=None, repr=False)


def coerce_console_config(
    raw: Optional[Union[ConsoleConfig, Dict[str, Any]]],
) -> Optional[ConsoleConfig]:
    """Normalize ConsoleConfig or dict (including Django UPPERCASE settings) cleanly."""
    if raw is None:
        return None
    if isinstance(raw, ConsoleConfig):
        return raw
    if not isinstance(raw, dict):
        return None

    def _pick(*keys: str, default: Any = None) -> Any:
        for k in keys:
            if k in raw and raw[k] is not None:
                return raw[k]
        return default

    return ConsoleConfig(
        api_key=_pick("api_key", "API_KEY", "apiKey"),
        project_id=_pick("project_id", "PROJECT_ID", "projectId"),
        service=_pick("service", "SERVICE", default="default"),
        environment=_pick("environment", "ENVIRONMENT"),
        endpoint=_pick("endpoint", "ENDPOINT", default="https://ingest.phinehas.dev"),
        sync_global_feed=bool(
            _pick("sync_global_feed", "SYNC_GLOBAL_FEED", "syncGlobalFeed", default=True)
        ),
        sync_settings=bool(_pick("sync_settings", "SYNC_SETTINGS", "syncSettings", default=True)),
        sync_interval_ms=int(
            _pick("sync_interval_ms", "SYNC_INTERVAL_MS", "syncIntervalMs", default=60_000)
        ),
        batch_size=int(_pick("batch_size", "BATCH_SIZE", "batchSize", default=50)),
        flush_interval_ms=int(
            _pick("flush_interval_ms", "FLUSH_INTERVAL_MS", "flushIntervalMs", default=2_000)
        ),
        max_queue_size=int(
            _pick("max_queue_size", "MAX_QUEUE_SIZE", "maxQueueSize", default=1_000)
        ),
        verify_on_start=bool(
            _pick("verify_on_start", "VERIFY_ON_START", "verifyOnStart", default=False)
        ),
        on_sync_error=_pick("on_sync_error", "ON_SYNC_ERROR", "onSyncError"),
        transport=_pick("transport", "TRANSPORT"),
    )
