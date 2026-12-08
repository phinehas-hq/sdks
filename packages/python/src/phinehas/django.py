"""
Phinehas Django Middleware
Specification: Section 5.4 & Django Integration
"""

from typing import Any, Callable, Dict, Optional

from .defense import PhinehasDefenseEngine
from .ip import normalize_ip

try:
    from django.http import HttpResponse, HttpResponseForbidden
    DJANGO_AVAILABLE = True
except ImportError:
    DJANGO_AVAILABLE = False

    class HttpResponse:
        def __init__(self, content: bytes = b"", status: int = 200, **kwargs: Any):
            self.content = content
            self.status_code = status
            self.headers: Dict[str, str] = kwargs.get("headers", {})

        def __setitem__(self, key: str, value: str) -> None:
            self.headers[key] = str(value)

        def __getitem__(self, key: str) -> str:
            return self.headers.get(key, "")

    class HttpResponseForbidden(HttpResponse):
        def __init__(self, content: bytes = b"", **kwargs: Any):
            super().__init__(content, status=403, **kwargs)


def get_django_settings() -> Dict[str, Any]:
    try:
        from django.conf import settings

        return getattr(settings, "PHINEHAS", {})
    except Exception:
        return {}


def extract_django_ip(
    request: Any,
    proxy_trust: bool = False,
    proxy_header: Optional[str] = None,
    proxy_depth: Optional[int] = None,
) -> str:
    meta = getattr(request, "META", {})
    socket_ip = normalize_ip(meta.get("REMOTE_ADDR", "127.0.0.1"))

    if not proxy_trust:
        return socket_ip

    if proxy_header:
        meta_key = proxy_header.upper().replace("-", "_")
        if not meta_key.startswith("HTTP_"):
            meta_key = f"HTTP_{meta_key}"
        custom_val = meta.get(meta_key)
        if custom_val:
            return normalize_ip(custom_val.split(",")[0].strip())

    cf_ip = meta.get("HTTP_CF_CONNECTING_IP")
    if cf_ip:
        return normalize_ip(cf_ip.split(",")[0].strip())

    real_ip = meta.get("HTTP_X_REAL_IP")
    if real_ip:
        return normalize_ip(real_ip.strip())

    xff = meta.get("HTTP_X_FORWARDED_FOR")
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
    Django middleware for Phinehas active-defense threat interception.
    """

    def __init__(
        self,
        get_response: Callable[[Any], Any],
        **kwargs: Any,
    ) -> None:
        self.get_response = get_response
        django_opts = get_django_settings()

        raw_action = kwargs.get("action", django_opts.get("ACTION"))
        raw_ttl = kwargs.get("ttl", django_opts.get("TTL", 3600))
        allow_list = kwargs.get("allow_list", django_opts.get("ALLOW_LIST"))

        proxy_opts = django_opts.get("PROXY", {})
        self.proxy_trust: bool = kwargs.get("proxy_trust", proxy_opts.get("TRUST", False))
        self.proxy_header: Optional[str] = kwargs.get(
            "proxy_header", proxy_opts.get("HEADER", None)
        )
        self.proxy_depth: Optional[int] = kwargs.get(
            "proxy_depth", proxy_opts.get("DEPTH", None)
        )

        custom_traps = kwargs.get("custom_traps", django_opts.get("CUSTOM_TRAPS", None))
        raw_exclude = kwargs.get("exclude_defaults", django_opts.get("EXCLUDE_DEFAULTS"))
        logging_opts = django_opts.get("LOGGING", {})
        console_cfg = kwargs.get(
            "console", django_opts.get("CONSOLE", django_opts.get("console"))
        )

        self.engine = PhinehasDefenseEngine(
            storage=kwargs.get("storage"),
            ttl=raw_ttl,
            action=raw_action if raw_action is not None else "terminate",
            custom_traps=custom_traps,
            exclude_defaults=bool(raw_exclude) if raw_exclude is not None else False,
            allow_list=allow_list,
            logging_enabled=kwargs.get("logging_enabled", logging_opts.get("ENABLED", True)),
            logging_format=kwargs.get(
                "logging_format", logging_opts.get("FORMAT", "structured")
            ),
            on_strike=kwargs.get("on_strike", logging_opts.get("ON_STRIKE", None)),
            console=console_cfg,
            sdk_identifier="phinehas-django@1.0.0",
            explicit_action=raw_action is not None,
            explicit_ttl="ttl" in kwargs or "TTL" in django_opts,
            explicit_exclude_defaults=raw_exclude is not None,
        )
        self.store = self.engine.store
        self.evaluator = self.engine.evaluator
        self.logger = self.engine.logger

    def __call__(self, request: Any) -> Any:
        try:
            client_ip = extract_django_ip(
                request=request,
                proxy_trust=self.proxy_trust,
                proxy_header=self.proxy_header,
                proxy_depth=self.proxy_depth,
            )
            raw_path = getattr(request, "path_info", getattr(request, "path", "/"))
            method = getattr(request, "method", "GET")
            headers = {
                k[5:].replace("_", "-").lower(): str(v)
                for k, v in getattr(request, "META", {}).items()
                if k.startswith("HTTP_")
            }

            decision = self.engine.evaluate_sync(
                ip=client_ip,
                path=raw_path,
                method=method,
                headers=headers,
            )
            if decision.is_blocked:
                return self._create_blocked_response()

            return self.get_response(request)
        except Exception:
            # Graceful Fail-Open
            return self.get_response(request)

    def _create_blocked_response(self) -> Any:
        response = HttpResponseForbidden(b"", content_type="text/plain")
        response["Content-Length"] = "0"
        response["Connection"] = "close"
        response["X-Phinehas-Verdict"] = "blocked"
        return response

    def verify(self, project_id_override: Optional[str] = None) -> Dict[str, Any]:
        return self.engine.verify(project_id_override)

    def sync(self) -> Optional[Dict[str, Any]]:
        return self.engine.sync()

    def flush(self) -> Optional[Dict[str, Any]]:
        return self.engine.flush()

    def close(self) -> None:
        self.engine.close()
