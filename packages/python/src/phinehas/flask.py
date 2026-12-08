"""
Phinehas Flask Extension
Specification: Section 5.4 & Flask Integration
"""

from typing import Any, Dict, List, Optional, Union

from .defense import PhinehasDefenseEngine
from .ip import normalize_ip
from .store import BanStore
from .types import BanAction, ConsoleConfig, LogFormat, StrikeCallback

try:
    from flask import make_response, request
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False
    request = None  # type: ignore

    def make_response(content: bytes, status: int) -> Any:  # type: ignore
        return (content, status)


def extract_flask_ip(
    req: Any,
    proxy_trust: bool = False,
    proxy_header: Optional[str] = None,
    proxy_depth: Optional[int] = None,
) -> str:
    socket_ip = normalize_ip(getattr(req, "remote_addr", "127.0.0.1"))
    if not proxy_trust:
        return socket_ip

    headers = getattr(req, "headers", {})

    if proxy_header:
        custom_val = headers.get(proxy_header)
        if custom_val:
            return normalize_ip(custom_val.split(",")[0].strip())

    cf_ip = headers.get("CF-Connecting-IP")
    if cf_ip:
        return normalize_ip(cf_ip.split(",")[0].strip())

    real_ip = headers.get("X-Real-IP")
    if real_ip:
        return normalize_ip(real_ip.strip())

    xff = headers.get("X-Forwarded-For")
    if xff:
        ips = [normalize_ip(item.strip()) for item in xff.split(",")]
        if proxy_depth and proxy_depth > 0:
            target_idx = len(ips) - proxy_depth
            if 0 <= target_idx < len(ips):
                return ips[target_idx]
        return ips[0]

    return socket_ip


class Phinehas:
    """
    Phinehas extension for Flask applications.
    """

    def __init__(
        self,
        app: Optional[Any] = None,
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
            sdk_identifier="phinehas-flask@1.0.0",
            explicit_action=action is not None,
            explicit_ttl=ttl != 3600,
            explicit_exclude_defaults=exclude_defaults is not None,
        )
        self.store = self.engine.store
        self.evaluator = self.engine.evaluator
        self.logger = self.engine.logger

        if app is not None:
            self.init_app(app)

    def init_app(self, app: Any) -> None:
        """Register the before_request hook on the Flask application."""
        app.before_request(self.intercept_request)

    def intercept_request(self, req: Optional[Any] = None) -> Optional[Any]:
        current_req = req or request
        if current_req is None:
            return None

        try:
            client_ip = extract_flask_ip(
                req=current_req,
                proxy_trust=self.proxy_trust,
                proxy_header=self.proxy_header,
                proxy_depth=self.proxy_depth,
            )
            raw_path = getattr(current_req, "path", "/")
            method = getattr(current_req, "method", "GET")
            headers = dict(getattr(current_req, "headers", {}))

            decision = self.engine.evaluate_sync(
                ip=client_ip,
                path=raw_path,
                method=method,
                headers=headers,
            )
            if decision.is_blocked:
                return self._create_blocked_response()

            return None
        except Exception:
            # Graceful Fail-Open
            return None

    def _create_blocked_response(self) -> Any:
        if FLASK_AVAILABLE:
            resp = make_response(b"", 403)
            resp.headers["Content-Length"] = "0"
            resp.headers["Connection"] = "close"
            resp.headers["X-Phinehas-Verdict"] = "blocked"
            return resp
        return (
            b"",
            403,
            {"Content-Length": "0", "Connection": "close", "X-Phinehas-Verdict": "blocked"},
        )

    def verify(self, project_id_override: Optional[str] = None) -> Dict[str, Any]:
        return self.engine.verify(project_id_override)

    def sync(self) -> Optional[Dict[str, Any]]:
        return self.engine.sync()

    def flush(self) -> Optional[Dict[str, Any]]:
        return self.engine.flush()

    def close(self) -> None:
        self.engine.close()
