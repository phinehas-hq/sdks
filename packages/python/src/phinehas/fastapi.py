"""
Phinehas FastAPI & Starlette ASGI Middleware
Specification: Section 5.4
"""

import asyncio
from typing import Any, Callable, Dict, List, Optional, Union

from .defense import PhinehasDefenseEngine
from .ip import is_ip_allowed, normalize_ip
from .store import BanStore
from .types import BanAction, ConsoleConfig, LogFormat, StrikeCallback

__all__ = [
    "PhinehasMiddleware",
    "extract_asgi_headers",
    "extract_client_ip",
    "is_ip_allowed",
    "normalize_ip",
]


def extract_asgi_headers(scope: Dict[str, Any]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for raw_name, raw_val in scope.get("headers", []):
        try:
            name = raw_name.decode("latin-1").lower()
            val = raw_val.decode("latin-1")
            headers[name] = val
        except Exception:
            continue
    return headers


def extract_client_ip(
    scope: Dict[str, Any],
    headers: Dict[str, str],
    proxy_trust: bool = False,
    proxy_header: Optional[str] = None,
    proxy_depth: Optional[int] = None,
) -> str:
    client = scope.get("client")
    socket_ip = normalize_ip(client[0]) if client and client[0] else "127.0.0.1"

    if not proxy_trust:
        return socket_ip

    if proxy_header:
        custom_val = headers.get(proxy_header.lower())
        if custom_val:
            return normalize_ip(custom_val.split(",")[0].strip())

    cf_ip = headers.get("cf-connecting-ip")
    if cf_ip:
        return normalize_ip(cf_ip.split(",")[0].strip())

    real_ip = headers.get("x-real-ip")
    if real_ip:
        return normalize_ip(real_ip.strip())

    xff = headers.get("x-forwarded-for")
    if xff:
        ips = [normalize_ip(item.strip()) for item in xff.split(",")]
        if proxy_depth and proxy_depth > 0:
            target_idx = len(ips) - proxy_depth
            if 0 <= target_idx < len(ips):
                return ips[target_idx]
        return ips[0]

    return socket_ip


class PhinehasMiddleware:
    """
    Phinehas Active Defense ASGI Middleware for FastAPI and Starlette.
    """

    def __init__(
        self,
        app: Any,
        storage: Optional[BanStore] = None,
        redis_client: Optional[Any] = None,
        ttl: Optional[int] = 3600,
        action: Optional[BanAction] = None,
        custom_traps: Optional[List[str]] = None,
        exclude_defaults: Optional[bool] = None,
        allow_list: Optional[List[str]] = None,
        proxy_trust: bool = False,
        proxy_header: Optional[str] = None,
        proxy_depth: Optional[int] = None,
        logging_enabled: bool = True,
        logging_format: LogFormat = "structured",
        on_strike: Optional[StrikeCallback] = None,
        console: Optional[Union[ConsoleConfig, Dict[str, Any]]] = None,
    ) -> None:
        self.app = app
        self.proxy_trust = proxy_trust
        self.proxy_header = proxy_header
        self.proxy_depth = proxy_depth

        self.engine = PhinehasDefenseEngine(
            storage=storage,
            redis_client=redis_client,
            ttl=ttl,
            action=action if action is not None else "terminate",
            custom_traps=custom_traps,
            exclude_defaults=bool(exclude_defaults) if exclude_defaults is not None else False,
            allow_list=allow_list,
            logging_enabled=logging_enabled,
            logging_format=logging_format,
            on_strike=on_strike,
            console=console,
            sdk_identifier="phinehas-fastapi@1.0.0",
            explicit_action=action is not None,
            explicit_ttl=ttl != 3600,
            explicit_exclude_defaults=exclude_defaults is not None,
        )
        self.store = self.engine.store
        self.evaluator = self.engine.evaluator
        self.logger = self.engine.logger

    async def __call__(
        self,
        scope: Dict[str, Any],
        receive: Callable[[], Any],
        send: Callable[[Dict[str, Any]], Any],
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        try:
            headers = extract_asgi_headers(scope)
            client_ip = extract_client_ip(
                scope=scope,
                headers=headers,
                proxy_trust=self.proxy_trust,
                proxy_header=self.proxy_header,
                proxy_depth=self.proxy_depth,
            )
            raw_path = scope.get("path", "/")
            decision = await self.engine.evaluate_async(
                ip=client_ip,
                path=raw_path,
                method=scope.get("method", "GET"),
                headers=headers,
            )

            if decision.is_blocked:
                await self._enforce_action(send, decision.action)
                return

            await self.app(scope, receive, send)
        except Exception:
            # Graceful Fail-Open: security checks must never bring down host app
            await self.app(scope, receive, send)

    async def _enforce_action(
        self, send: Callable[[Dict[str, Any]], Any], action: BanAction
    ) -> None:
        if action == "terminate":
            return

        if action == "reject":
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-length", b"0"),
                        (b"connection", b"close"),
                        (b"x-phinehas-verdict", b"blocked"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b"", "more_body": False})
            return

        if action == "tarpit":
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/octet-stream"),
                        (b"transfer-encoding", b"chunked"),
                        (b"connection", b"keep-alive"),
                    ],
                }
            )
            for _ in range(6):
                await asyncio.sleep(10)
                await send({"type": "http.response.body", "body": b" ", "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def verify(self, project_id_override: Optional[str] = None) -> Dict[str, Any]:
        return await self.engine.verify_async(project_id_override)

    async def sync(self) -> Optional[Dict[str, Any]]:
        return await self.engine.sync_async()

    async def flush(self) -> Optional[Dict[str, Any]]:
        return await self.engine.flush_async()

    async def close(self) -> None:
        await self.engine.close_async()
