"""
Phinehas Universal WSGI Middleware
Compatible with Gunicorn, uWSGI, Flask, Bottle, Falcon, and standard WSGI servers.
"""

import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Union

from .defense import PhinehasDefenseEngine
from .ip import normalize_ip
from .store import BanStore
from .types import BanAction, ConsoleConfig, LogFormat, StrikeCallback


def extract_wsgi_headers(environ: Dict[str, Any]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for key, val in environ.items():
        if key.startswith("HTTP_"):
            header_name = key[5:].replace("_", "-").lower()
            if isinstance(val, str):
                headers[header_name] = val
    if "CONTENT_TYPE" in environ and environ["CONTENT_TYPE"]:
        headers["content-type"] = str(environ["CONTENT_TYPE"])
    if "CONTENT_LENGTH" in environ and environ["CONTENT_LENGTH"]:
        headers["content-length"] = str(environ["CONTENT_LENGTH"])
    return headers


def extract_wsgi_client_ip(
    environ: Dict[str, Any],
    headers: Dict[str, str],
    proxy_trust: bool = False,
    proxy_header: Optional[str] = None,
    proxy_depth: Optional[int] = None,
) -> str:
    socket_ip = normalize_ip(environ.get("REMOTE_ADDR", "127.0.0.1"))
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


class PhinehasWSGIMiddleware:
    """
    Universal WSGI Middleware for Phinehas Active Defense.
    """

    def __init__(
        self,
        app: Any,
        storage: Optional[BanStore] = None,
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
            ttl=ttl,
            action=action if action is not None else "terminate",
            custom_traps=custom_traps,
            exclude_defaults=bool(exclude_defaults) if exclude_defaults is not None else False,
            allow_list=allow_list,
            logging_enabled=logging_enabled,
            logging_format=logging_format,
            on_strike=on_strike,
            console=console,
            sdk_identifier="phinehas-wsgi@1.0.0",
            explicit_action=action is not None,
            explicit_ttl=ttl != 3600,
            explicit_exclude_defaults=exclude_defaults is not None,
        )
        self.store = self.engine.store
        self.evaluator = self.engine.evaluator
        self.logger = self.engine.logger

    def __call__(
        self,
        environ: Dict[str, Any],
        start_response: Callable[..., Any],
    ) -> Iterable[bytes]:
        try:
            headers = extract_wsgi_headers(environ)
            client_ip = extract_wsgi_client_ip(
                environ=environ,
                headers=headers,
                proxy_trust=self.proxy_trust,
                proxy_header=self.proxy_header,
                proxy_depth=self.proxy_depth,
            )
            raw_path = environ.get("PATH_INFO", "/")
            decision = self.engine.evaluate_sync(
                ip=client_ip,
                path=raw_path,
                method=environ.get("REQUEST_METHOD", "GET"),
                headers=headers,
            )

            if decision.is_blocked:
                return self._enforce_action(start_response, decision.action)

            return self.app(environ, start_response)
        except Exception:
            # Graceful Fail-Open
            return self.app(environ, start_response)

    def _enforce_action(
        self, start_response: Callable[..., Any], action: BanAction
    ) -> Iterable[bytes]:
        if action == "terminate":
            start_response(
                "403 Forbidden",
                [
                    ("Content-Type", "text/plain"),
                    ("Content-Length", "0"),
                    ("Connection", "close"),
                    ("X-Phinehas-Verdict", "terminated"),
                ],
            )
            return [b""]

        if action == "reject":
            start_response(
                "403 Forbidden",
                [
                    ("Content-Type", "text/plain"),
                    ("Content-Length", "0"),
                    ("Connection", "close"),
                    ("X-Phinehas-Verdict", "blocked"),
                ],
            )
            return [b""]

        if action == "tarpit":
            time.sleep(5)
            start_response(
                "403 Forbidden",
                [
                    ("Content-Type", "text/plain"),
                    ("Content-Length", "0"),
                    ("Connection", "close"),
                    ("X-Phinehas-Verdict", "tarpit"),
                ],
            )
            return [b""]

        return [b""]

    def verify(self, project_id_override: Optional[str] = None) -> Dict[str, Any]:
        return self.engine.verify(project_id_override)

    def sync(self) -> Optional[Dict[str, Any]]:
        return self.engine.sync()

    def flush(self) -> Optional[Dict[str, Any]]:
        return self.engine.flush()

    def close(self) -> None:
        self.engine.close()
