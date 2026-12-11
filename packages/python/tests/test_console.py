"""Tests for Python SDK ConsoleConfig, CIDR allowlist, ConsoleClient, and middleware sync."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

import pytest

from phinehas import (
    ConsoleClient,
    ConsoleConfig,
    Phinehas,
    PhinehasDefenseEngine,
    PhinehasMiddleware,
    PhinehasWSGIMiddleware,
    is_ip_allowed,
)
from phinehas.django import PhinehasMiddleware as DjangoMiddleware


def _json_resp(
    body: Any, status: int = 200, headers: Optional[Dict[str, str]] = None
) -> Tuple[int, Dict[str, str], bytes]:
    hdrs = {"content-type": "application/json", **(headers or {})}
    return status, hdrs, json.dumps(body).encode("utf-8")


def test_cidr_and_exact_ip_matching() -> None:
    assert is_ip_allowed("203.0.113.42", ["203.0.113.0/24"]) is True
    assert is_ip_allowed("203.0.114.1", ["203.0.113.0/24"]) is False
    assert is_ip_allowed("::ffff:10.24.8.15", ["10.24.0.0/16"]) is True
    assert is_ip_allowed("2001:db8:abcd::12", ["2001:db8::/32"]) is True
    assert is_ip_allowed("2001:db9::1", ["2001:db8::/32"]) is False


def test_console_client_verify_sync_etag_batching_and_fail_open() -> None:
    calls: List[Tuple[str, str, Dict[str, str], Any]] = []
    sync_count = 0

    def mock_transport(
        method: str, url: str, headers: Dict[str, str], body: Optional[bytes]
    ) -> Tuple[int, Dict[str, str], bytes]:
        nonlocal sync_count
        parsed = json.loads(body.decode("utf-8")) if body else None
        calls.append((method, url, headers, parsed))

        if url.endswith("/v1/ingest/verify"):
            return _json_resp(
                {
                    "valid": True,
                    "project_id": "prj_py",
                    "workspace_id": "ws_1",
                    "environment": "production",
                    "plan": "pro",
                    "retention_days": 30,
                    "monthly_limit": 1_000_000,
                    "monthly_used": 10,
                    "config_version": 2,
                    "server_time": "2026-12-08T19:00:00Z",
                }
            )
        if url.endswith("/v1/sdk/sync"):
            sync_count += 1
            if sync_count == 1:
                return _json_resp(
                    {
                        "etag": '"py-v1"',
                        "config_version": 2,
                        "settings": {
                            "whitelist": ["10.10.0.0/16"],
                            "custom_traps": ["/py-secret"],
                            "exclude_default_traps": False,
                            "default_action": "reject",
                            "ban_duration_seconds": 1200,
                            "global_feed_enabled": True,
                        },
                        "global_ips": ["45.155.205.91"],
                        "global_feed_paused": False,
                        "sync_interval_seconds": 60,
                    },
                    headers={"etag": '"py-v1"'},
                )
            assert headers.get("If-None-Match") == '"py-v1"'
            return 304, {}, b""

        if url.endswith("/v1/ingest/strikes"):
            return _json_resp(
                {"accepted": len(parsed["events"]), "deduplicated": 0, "quota_remaining": 999},
                status=202,
            )
        return 404, {}, b""

    client = ConsoleClient(
        ConsoleConfig(
            api_key="phn_live_py",
            project_id="prj_py",
            service="py-billing",
            environment="staging",
            endpoint="https://ingest.test.local/",
            batch_size=2,
            max_queue_size=3,
            transport=mock_transport,
        ),
        sdk_identifier="phinehas-python@1.0.0",
    )

    verified = client.verify()
    assert verified["valid"] is True
    assert calls[0][2]["Authorization"] == "Bearer phn_live_py"
    assert calls[0][2]["X-Phinehas-Project-Id"] == "prj_py"

    assert client.sync_once() is not None
    assert "45.155.205.91" in client.state.global_ips
    assert client.sync_once() is None  # 304 Not Modified preserves cached state
    assert "45.155.205.91" in client.state.global_ips

    for i in range(1, 5):
        client.enqueue_strike(
            strike={
                "ip": f"198.51.100.{i}",
                "path": f"/p{i}",
                "method": "GET",
                "headers": {"user-agent": "scanner"},
                "ruleMatched": "rfc8615_wildcard",
                "timestamp": "2026-12-08T19:00:00Z",
            },
            action_taken="reject",
            ban_store_name="memory",
            ban_ttl_seconds=1200,
            normalized_path=f"/p{i}",
            source="local_rule",
        )

    client.close()
    ingest_calls = [c for c in calls if c[1].endswith("/v1/ingest/strikes")]
    assert len(ingest_calls) >= 1
    assert ingest_calls[0][3]["service"] == "py-billing"
    assert ingest_calls[0][3]["events"][0]["verdict"]["source"] == "local_rule"

    # Fail-open verification
    errors: List[str] = []

    def broken_transport(method: str, url: str, hdrs: Dict[str, str], body: Optional[bytes]):
        if url.endswith("/v1/sdk/sync"):
            return 503, {}, b'{"error":"paused"}'
        raise ConnectionError("network timeout")

    failing = ConsoleClient(
        ConsoleConfig(
            api_key="phn_live_broken",
            endpoint="https://ingest.test.local",
            transport=broken_transport,
            on_sync_error=lambda e: errors.append(str(e)),
        )
    )
    assert failing.sync_once() is None
    failing.enqueue_strike(
        strike={
            "ip": "198.51.100.88",
            "path": "/.env",
            "method": "GET",
            "headers": {},
            "ruleMatched": "rfc8615_wildcard",
            "timestamp": "2026-12-08T19:00:00Z",
        },
        action_taken="terminate",
        ban_store_name="memory",
        ban_ttl_seconds=3600,
    )
    assert failing.flush() is None
    assert len(errors) == 2


def test_defense_engine_precedence_and_sync_wrappers() -> None:
    paused = False
    flushed = 0

    def mock_transport(method: str, url: str, hdrs: Dict[str, str], body: Optional[bytes]):
        nonlocal flushed
        if url.endswith("/v1/ingest/verify"):
            return _json_resp(
                {
                    "valid": True,
                    "project_id": "prj_eng",
                    "workspace_id": "ws_1",
                    "environment": "production",
                    "plan": "free",
                    "retention_days": 2,
                    "monthly_limit": 20000,
                    "monthly_used": 0,
                    "config_version": 1,
                    "server_time": "2026-12-08T19:00:00Z",
                }
            )
        if url.endswith("/v1/sdk/sync"):
            return _json_resp(
                {
                    "etag": '"paused"' if paused else '"live"',
                    "config_version": 3,
                    "settings": {
                        "whitelist": ["203.0.113.0/24"],
                        "custom_traps": ["/internal/backup.sql"],
                        "exclude_default_traps": False,
                        "default_action": "reject",
                        "ban_duration_seconds": 1800,
                        "global_feed_enabled": True,
                    },
                    "global_ips": ["203.0.113.99", "45.155.205.50", "45.155.205.51"],
                    "global_feed_paused": paused,
                    "sync_interval_seconds": 60,
                }
            )
        if url.endswith("/v1/ingest/strikes"):
            data = json.loads((body or b"{}").decode("utf-8"))
            flushed += len(data.get("events", []))
            return _json_resp(
                {"accepted": len(data["events"]), "deduplicated": 0, "quota_remaining": 100},
                status=202,
            )
        return 404, {}, b""

    engine = PhinehasDefenseEngine(
        allow_list=[],
        logging_enabled=False,
        console=ConsoleConfig(
            api_key="phn_live_eng",
            endpoint="https://ingest.test.local",
            transport=mock_transport,
            sync_interval_ms=60_000,
            flush_interval_ms=60_000,
        ),
    )
    engine.sync()

    # 1. Whitelist CIDR overrides global_ips + trap
    wl = engine.evaluate_sync(ip="203.0.113.99", path="/internal/backup.sql")
    assert wl.is_blocked is False

    # 2. Global feed IP hit
    gf = engine.evaluate_sync(ip="45.155.205.50", path="/api/users")
    assert gf.is_blocked is True
    assert gf.rule_matched == "global_feed"
    assert gf.source == "global_feed"
    assert gf.action == "reject"

    # 3. Remote custom trap hit
    ct = engine.evaluate_sync(ip="198.51.100.77", path="/internal/backup.sql")
    assert ct.is_blocked is True
    assert ct.rule_matched == "custom_trap"

    # 4. global_feed_paused stops fresh global_ips hits
    paused = True
    engine.sync()
    ok = engine.evaluate_sync(ip="45.155.205.51", path="/api/users")
    assert ok.is_blocked is False
    engine.close()
    assert flushed == 2

    # Verify WSGI, Flask, and Django expose console methods & respect ConsoleConfig
    wsgi = PhinehasWSGIMiddleware(
        lambda env, sr: [b"ok"],
        allow_list=[],
        logging_enabled=False,
        console=ConsoleConfig(
            api_key="phn_live_wsgi",
            endpoint="https://ingest.test.local",
            transport=mock_transport,
            sync_interval_ms=60_000,
            flush_interval_ms=60_000,
        ),
    )
    assert wsgi.verify()["project_id"] == "prj_eng"
    wsgi.close()

    flask_ext = Phinehas(
        allow_list=[],
        logging_enabled=False,
        console=ConsoleConfig(
            api_key="phn_live_flask",
            endpoint="https://ingest.test.local",
            transport=mock_transport,
            sync_interval_ms=60_000,
            flush_interval_ms=60_000,
        ),
    )
    assert flask_ext.verify()["valid"] is True
    flask_ext.close()

    django_mw = DjangoMiddleware(
        lambda req: b"ok",
        allow_list=[],
        logging_enabled=False,
        console={
            "api_key": "phn_live_dj",
            "endpoint": "https://ingest.test.local",
            "transport": mock_transport,
        },
    )
    assert django_mw.verify()["valid"] is True
    django_mw.close()


@pytest.mark.asyncio
async def test_fastapi_middleware_console_integration() -> None:
    flushed = 0

    def mock_transport(method: str, url: str, hdrs: Dict[str, str], body: Optional[bytes]):
        nonlocal flushed
        if url.endswith("/v1/ingest/verify"):
            return _json_resp(
                {
                    "valid": True,
                    "project_id": "prj_fastapi",
                    "workspace_id": "ws_1",
                    "environment": "production",
                    "plan": "pro",
                    "retention_days": 30,
                    "monthly_limit": 1_000_000,
                    "monthly_used": 0,
                    "config_version": 1,
                    "server_time": "2026-12-08T19:00:00Z",
                }
            )
        if url.endswith("/v1/sdk/sync"):
            return _json_resp(
                {
                    "etag": '"fa-1"',
                    "config_version": 1,
                    "settings": {
                        "whitelist": ["10.0.0.0/8"],
                        "custom_traps": ["/asgi-secret"],
                        "exclude_default_traps": False,
                        "default_action": "reject",
                        "ban_duration_seconds": 900,
                        "global_feed_enabled": True,
                    },
                    "global_ips": ["45.155.205.60"],
                    "global_feed_paused": False,
                    "sync_interval_seconds": 60,
                }
            )
        if url.endswith("/v1/ingest/strikes"):
            data = json.loads((body or b"{}").decode("utf-8"))
            flushed += len(data.get("events", []))
            return _json_resp(
                {"accepted": len(data["events"]), "deduplicated": 0, "quota_remaining": 100},
                status=202,
            )
        return 404, {}, b""

    reached = False

    async def dummy_app(scope, receive, send):
        nonlocal reached
        reached = True

    mw = PhinehasMiddleware(
        dummy_app,
        allow_list=[],
        logging_enabled=False,
        console=ConsoleConfig(
            api_key="phn_live_fa",
            endpoint="https://ingest.test.local",
            transport=mock_transport,
            sync_interval_ms=60_000,
            flush_interval_ms=60_000,
        ),
    )

    assert (await mw.verify())["project_id"] == "prj_fastapi"
    await mw.sync()

    # Whitelisted CIDR bypasses trap
    await mw(
        {
            "type": "http",
            "path": "/asgi-secret",
            "method": "GET",
            "headers": [],
            "client": ("10.5.0.1", 1234),
        },
        lambda: None,
        lambda msg: None,
    )
    assert reached is True

    # Global feed IP blocked and flushed
    sent: List[Dict[str, Any]] = []

    async def capture_send(msg: Dict[str, Any]) -> None:
        sent.append(msg)

    reached = False
    await mw(
        {
            "type": "http",
            "path": "/health",
            "method": "GET",
            "headers": [],
            "client": ("45.155.205.60", 1234),
        },
        lambda: None,
        capture_send,
    )
    assert reached is False
    assert sent[0]["status"] == 403
    await mw.close()
    assert flushed == 1


def test_repeat_block_aggregation_per_ip_and_path():
    batches: List[Dict[str, Any]] = []

    def mock_transport(method, url, headers, body):
        if url.endswith("/v1/sdk/sync"):
            return (
                200,
                {},
                json.dumps(
                    {
                        "etag": '"v1"',
                        "config_version": 1,
                        "settings": {
                            "whitelist": [],
                            "custom_traps": [],
                            "exclude_default_traps": False,
                            "default_action": "terminate",
                            "ban_duration_seconds": 3600,
                            "global_feed_enabled": False,
                        },
                        "global_ips": [],
                        "global_feed_paused": False,
                        "sync_interval_seconds": 60,
                    }
                ).encode("utf-8"),
            )
        if url.endswith("/v1/ingest/strikes"):
            payload = json.loads(body.decode("utf-8"))
            batches.append(payload)
            return (
                202,
                {},
                json.dumps({"accepted": len(payload["events"]), "deduplicated": 0, "quota_remaining": 100}).encode("utf-8"),
            )
        return 404, {}, b""

    engine = PhinehasDefenseEngine(
        action="terminate",
        allow_list=[],
        logging_enabled=False,
        console=ConsoleConfig(
            api_key="phn_live_py_rep",
            endpoint="https://ingest.test.local",
            transport=mock_transport,
            sync_interval_ms=60_000,
            flush_interval_ms=60_000,
        ),
    )

    engine.evaluate_sync(ip="198.51.100.30", path="/.env")
    engine.evaluate_sync(ip="198.51.100.30", path="/.env")
    engine.evaluate_sync(ip="198.51.100.30", path="/%2eenv/")
    engine.evaluate_sync(ip="198.51.100.30", path="/wp-login.php")
    engine.flush()
    engine.close()

    assert len(batches) == 1
    events = batches[0]["events"]
    assert len(events) == 3
    assert events[0]["event"] == "PHINEHAS_SPEAR_STRIKE"
    repeats = {e["target"].get("normalized_path", e["target"]["path"]): e for e in events[1:]}
    assert repeats["/.env"]["event"] == "PHINEHAS_REPEAT_BLOCK"
    assert repeats["/.env"]["verdict"]["repeat_count"] == 2
    assert repeats["/wp-login.php"]["verdict"]["repeat_count"] == 1
