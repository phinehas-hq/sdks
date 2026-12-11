"""
Phinehas Console & Ingestion Engine Client
Non-blocking strike telemetry batching, API key verification, and rule/feed ETag sync.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from .ip import normalize_ip
from .types import BanAction, ConsoleConfig, HttpTransport, StrikeEvent, VerdictSource

DEFAULT_ENDPOINT = "https://ingest.phinehas.dev"
MAX_SERVER_BATCH_SIZE = 100


@dataclass
class SyncState:
    has_synced: bool = False
    etag: Optional[str] = None
    config_version: int = 0
    whitelist: List[str] = field(default_factory=list)
    custom_traps: List[str] = field(default_factory=list)
    exclude_default_traps: bool = False
    default_action: BanAction = "terminate"
    ban_duration_seconds: int = 3600
    global_feed_enabled: bool = True
    global_ips: Set[str] = field(default_factory=set)
    global_feed_paused: bool = False


def _default_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, resp.read()
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return int(exc.code), resp_headers, exc.read()


class ConsoleClient:
    """Zero-dependency thread-safe client for Phinehas Ingestion Engine."""

    def __init__(
        self,
        config: ConsoleConfig,
        sdk_identifier: str = "phinehas-python@1.0.0",
    ) -> None:
        if not config.api_key or not config.api_key.strip():
            raise ValueError("ConsoleConfig.api_key is required for ConsoleClient.")

        self.api_key = config.api_key.strip()
        self.project_id = config.project_id.strip() if config.project_id else None
        self.service = (config.service or "default").strip()
        self.environment = (
            config.environment.strip()
            if config.environment
            else os.getenv("ENV", os.getenv("NODE_ENV", "production"))
        )
        self.endpoint = (config.endpoint or DEFAULT_ENDPOINT).strip().rstrip("/")
        self.sdk_identifier = sdk_identifier
        self.sync_global_feed = config.sync_global_feed
        self.sync_settings = config.sync_settings
        self.sync_interval_seconds = max(1.0, config.sync_interval_ms / 1000.0)
        self.batch_size = min(MAX_SERVER_BATCH_SIZE, max(1, config.batch_size))
        self.flush_interval_seconds = max(0.1, config.flush_interval_ms / 1000.0)
        self.max_queue_size = max(1, config.max_queue_size)
        self.verify_on_start = config.verify_on_start
        self.on_sync_error = config.on_sync_error
        self._transport: HttpTransport = config.transport or _default_transport

        self._queue: Deque[Dict[str, Any]] = deque(maxlen=self.max_queue_size)
        self._repeat_buffer: Dict[str, Dict[str, Any]] = {}
        self._queue_lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._flush_thread: Optional[threading.Thread] = None
        self._sync_thread: Optional[threading.Thread] = None
        self._closed = False
        self.state = SyncState()

    def _report_error(self, exc: Exception) -> None:
        if self.on_sync_error is None:
            return
        with contextlib.suppress(Exception):
            self.on_sync_error(exc)

    def _auth_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers: Dict[str, str] = {"Authorization": f"Bearer {self.api_key}"}
        if self.project_id:
            headers["X-Phinehas-Project-Id"] = self.project_id
        if extra:
            headers.update(extra)
        return headers

    def start(self) -> None:
        """Start daemon background threads for telemetry flushing and settings/feed sync."""
        if self._closed or self._flush_thread is not None:
            return

        if self.verify_on_start:
            threading.Thread(target=self._safe_verify, daemon=True).start()

        def _flush_loop() -> None:
            while not self._stop_event.wait(self.flush_interval_seconds):
                self.flush()

        self._flush_thread = threading.Thread(
            target=_flush_loop, name="phinehas-flush", daemon=True
        )
        self._flush_thread.start()

        if self.sync_global_feed or self.sync_settings:

            def _sync_loop() -> None:
                self.sync_once()
                while not self._stop_event.wait(self.sync_interval_seconds):
                    self.sync_once()

            self._sync_thread = threading.Thread(
                target=_sync_loop, name="phinehas-sync", daemon=True
            )
            self._sync_thread.start()

    def _safe_verify(self) -> None:
        try:
            self.verify()
        except Exception as exc:
            self._report_error(exc)

    def verify(self, project_id_override: Optional[str] = None) -> Dict[str, Any]:
        """Validate the configured API key via POST /v1/ingest/verify."""
        target_proj = (
            project_id_override.strip()
            if project_id_override and project_id_override.strip()
            else self.project_id
        )
        body_dict: Dict[str, Any] = {"project_id": target_proj} if target_proj else {}
        body_bytes = json.dumps(body_dict).encode("utf-8")
        status_code, _, raw = self._transport(
            "POST",
            f"{self.endpoint}/v1/ingest/verify",
            self._auth_headers({"Content-Type": "application/json"}),
            body_bytes,
        )
        if status_code < 200 or status_code >= 300:
            detail = raw.decode("utf-8", errors="replace")
            raise RuntimeError(f"Phinehas verify failed ({status_code}): {detail}")
        return json.loads(raw.decode("utf-8"))

    def sync_once(self) -> Optional[Dict[str, Any]]:
        """Poll GET /v1/sdk/sync using If-None-Match ETag. Never raises on error."""
        if self._closed:
            return None
        with self._sync_lock:
            if self._closed:
                return None
            try:
                headers = self._auth_headers()
                if self.state.etag:
                    headers["If-None-Match"] = self.state.etag

                status_code, resp_headers, raw = self._transport(
                    "GET",
                    f"{self.endpoint}/v1/sdk/sync",
                    headers,
                    None,
                )
                if status_code == 304:
                    self.state.has_synced = True
                    return None
                if status_code < 200 or status_code >= 300:
                    detail = raw.decode("utf-8", errors="replace")
                    self._report_error(
                        RuntimeError(f"Phinehas sdk/sync failed ({status_code}): {detail}")
                    )
                    return None

                payload = json.loads(raw.decode("utf-8"))
                settings = payload.get("settings") or {}
                next_etag = resp_headers.get("etag") or payload.get("etag") or self.state.etag

                if self.sync_settings:
                    whitelist = list(settings.get("whitelist") or [])
                    custom_traps = list(settings.get("custom_traps") or [])
                    exclude_default_traps = bool(settings.get("exclude_default_traps", False))
                    default_action = settings.get("default_action", "terminate")
                    ban_duration = int(settings.get("ban_duration_seconds", 3600))
                    global_feed_enabled = bool(settings.get("global_feed_enabled", True))
                else:
                    whitelist = self.state.whitelist
                    custom_traps = self.state.custom_traps
                    exclude_default_traps = self.state.exclude_default_traps
                    default_action = self.state.default_action
                    ban_duration = self.state.ban_duration_seconds
                    global_feed_enabled = self.state.global_feed_enabled

                global_ips = (
                    {normalize_ip(ip) for ip in (payload.get("global_ips") or [])}
                    if self.sync_global_feed
                    else set()
                )
                self.state = SyncState(
                    has_synced=True,
                    etag=next_etag,
                    config_version=int(payload.get("config_version", self.state.config_version)),
                    whitelist=whitelist,
                    custom_traps=custom_traps,
                    exclude_default_traps=exclude_default_traps,
                    default_action=default_action,
                    ban_duration_seconds=ban_duration,
                    global_feed_enabled=global_feed_enabled,
                    global_ips=global_ips,
                    global_feed_paused=bool(payload.get("global_feed_paused", False)),
                )
                return payload
            except Exception as exc:
                self._report_error(exc)
                return None

    def _build_event(
        self,
        *,
        strike: StrikeEvent,
        action_taken: BanAction,
        ban_store_name: str,
        ban_ttl_seconds: Optional[int],
        normalized_path: Optional[str],
        source: Optional[VerdictSource],
        user_agent: Optional[str],
        host: Optional[str],
        event_name: str,
        repeat_count: Optional[int] = None,
    ) -> Dict[str, Any]:
        ua = user_agent or strike["headers"].get("user-agent")
        target_host = host or strike["headers"].get("host")
        resolved_source: VerdictSource = (
            source
            if source is not None
            else ("global_feed" if strike["ruleMatched"] == "global_feed" else "local_rule")
        )

        actor: Dict[str, Any] = {"ip": strike["ip"]}
        if ua:
            actor["user_agent"] = ua

        target: Dict[str, Any] = {"path": strike["path"], "method": strike["method"]}
        if normalized_path:
            target["normalized_path"] = normalized_path
        if target_host:
            target["host"] = target_host

        verdict: Dict[str, Any] = {
            "rule_matched": strike["ruleMatched"],
            "action_taken": action_taken,
            "ban_store": ban_store_name,
            "source": resolved_source,
        }
        if ban_ttl_seconds and ban_ttl_seconds > 0:
            verdict["ban_ttl_seconds"] = ban_ttl_seconds
        if repeat_count is not None:
            verdict["repeat_count"] = repeat_count

        return {
            "event_id": str(uuid.uuid4()),
            "timestamp": strike["timestamp"],
            "event": event_name,
            "actor": actor,
            "target": target,
            "verdict": verdict,
        }

    def enqueue_strike(
        self,
        *,
        strike: StrikeEvent,
        action_taken: BanAction,
        ban_store_name: str,
        ban_ttl_seconds: Optional[int],
        normalized_path: Optional[str] = None,
        source: Optional[VerdictSource] = None,
        user_agent: Optional[str] = None,
        host: Optional[str] = None,
    ) -> None:
        if self._closed:
            return

        event = self._build_event(
            strike=strike,
            action_taken=action_taken,
            ban_store_name=ban_store_name,
            ban_ttl_seconds=ban_ttl_seconds,
            normalized_path=normalized_path,
            source=source,
            user_agent=user_agent,
            host=host,
            event_name="PHINEHAS_SPEAR_STRIKE",
        )

        trigger_flush = False
        with self._queue_lock:
            self._queue.append(event)
            if len(self._queue) + len(self._repeat_buffer) >= self.batch_size:
                trigger_flush = True

        if trigger_flush:
            threading.Thread(target=self.flush, daemon=True).start()

    def enqueue_repeat_block(
        self,
        *,
        strike: StrikeEvent,
        action_taken: BanAction,
        ban_store_name: str,
        ban_ttl_seconds: Optional[int],
        normalized_path: Optional[str] = None,
        source: Optional[VerdictSource] = None,
        user_agent: Optional[str] = None,
        host: Optional[str] = None,
    ) -> None:
        if self._closed:
            return

        norm_path = normalized_path or strike["path"]
        key = f"{strike['ip']}|{norm_path}|{action_taken}"
        ua = user_agent or strike["headers"].get("user-agent")
        target_host = host or strike["headers"].get("host")

        with self._queue_lock:
            existing = self._repeat_buffer.get(key)
            if existing is not None:
                verdict = existing["verdict"]
                verdict["repeat_count"] = int(verdict.get("repeat_count", 1)) + 1
                existing["timestamp"] = strike["timestamp"]
                if ua and "user_agent" not in existing["actor"]:
                    existing["actor"]["user_agent"] = ua
                if target_host and "host" not in existing["target"]:
                    existing["target"]["host"] = target_host
                return

            if len(self._repeat_buffer) >= self.max_queue_size:
                oldest_key = next(iter(self._repeat_buffer))
                del self._repeat_buffer[oldest_key]

            self._repeat_buffer[key] = self._build_event(
                strike=strike,
                action_taken=action_taken,
                ban_store_name=ban_store_name,
                ban_ttl_seconds=ban_ttl_seconds,
                normalized_path=norm_path,
                source=source,
                user_agent=user_agent,
                host=host,
                event_name="PHINEHAS_REPEAT_BLOCK",
                repeat_count=1,
            )

    @property
    def queued_count(self) -> int:
        with self._queue_lock:
            return len(self._queue) + len(self._repeat_buffer)

    def flush(self) -> Optional[Dict[str, Any]]:
        """Drain up to batch_size queued strikes and repeat-block summaries and send POST /v1/ingest/strikes."""
        with self._flush_lock:
            with self._queue_lock:
                if not self._queue and not self._repeat_buffer:
                    return None
                batch: List[Dict[str, Any]] = []
                while self._queue and len(batch) < self.batch_size:
                    batch.append(self._queue.popleft())
                while self._repeat_buffer and len(batch) < self.batch_size:
                    _, rep_event = self._repeat_buffer.popitem()
                    batch.append(rep_event)

            try:
                body_bytes = json.dumps(
                    {
                        "service": self.service,
                        "environment": self.environment,
                        "sdk": self.sdk_identifier,
                        "events": batch,
                    }
                ).encode("utf-8")
                status_code, _, raw = self._transport(
                    "POST",
                    f"{self.endpoint}/v1/ingest/strikes",
                    self._auth_headers({"Content-Type": "application/json"}),
                    body_bytes,
                )
                if status_code < 200 or status_code >= 300:
                    detail = raw.decode("utf-8", errors="replace")
                    self._report_error(
                        RuntimeError(
                            f"Phinehas ingest/strikes failed ({status_code}): {detail}"
                        )
                    )
                    return None
                return json.loads(raw.decode("utf-8"))
            except Exception as exc:
                self._report_error(exc)
                return None

    def close(self) -> None:
        """Stop background loops and flush any remaining strikes."""
        self._closed = True
        self._stop_event.set()
        for t in (self._flush_thread, self._sync_thread):
            if t is not None and t.is_alive():
                t.join(timeout=1.0)
        while self.queued_count > 0:
            self.flush()
        # Safety small pause if a background flush thread had started right before close
        time.sleep(0)
