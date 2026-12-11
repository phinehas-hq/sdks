"""
Shared Phinehas Request Evaluation Engine (ASGI async & WSGI/Flask/Django sync)
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

from .console import ConsoleClient
from .evaluator import ThreatEvaluator
from .ip import is_ip_allowed, normalize_ip
from .logger import PhinehasLogger
from .normalizer import normalize_path
from .store import BanStore, MemoryStore, RedisStore
from .types import (
    BanAction,
    ConsoleConfig,
    LogFormat,
    RuleMatched,
    StrikeCallback,
    StrikeEvent,
    VerdictSource,
    coerce_console_config,
)


@dataclass(frozen=True)
class DefenseDecision:
    is_blocked: bool
    action: BanAction
    normalized_path: str
    rule_matched: Optional[RuleMatched] = None
    source: Optional[VerdictSource] = None


class PhinehasDefenseEngine:
    """Unified evaluation engine handling allowlists, BanStore, global_ips, and traps."""

    def __init__(
        self,
        *,
        storage: Optional[BanStore] = None,
        redis_client: Optional[Any] = None,
        ttl: Optional[int] = 3600,
        action: BanAction = "terminate",
        custom_traps: Optional[List[str]] = None,
        exclude_defaults: bool = False,
        allow_list: Optional[List[str]] = None,
        logging_enabled: bool = True,
        logging_format: LogFormat = "structured",
        on_strike: Optional[StrikeCallback] = None,
        console: Optional[Union[ConsoleConfig, Dict[str, Any]]] = None,
        sdk_identifier: str = "phinehas-python@1.0.0",
        explicit_action: bool = False,
        explicit_ttl: bool = False,
        explicit_exclude_defaults: bool = False,
    ) -> None:
        self.ttl = ttl
        self.action: BanAction = action
        self.allow_list = list(allow_list) if allow_list is not None else []
        self.explicit_action = explicit_action
        self.explicit_ttl = explicit_ttl
        self.explicit_exclude_defaults = explicit_exclude_defaults

        self.evaluator = ThreatEvaluator(
            custom_traps=custom_traps,
            exclude_defaults=exclude_defaults,
        )
        self.logger = PhinehasLogger(
            enabled=logging_enabled,
            log_format=logging_format,
            on_strike=on_strike,
        )

        if storage is not None:
            self.store: BanStore = storage
            self.store_name = storage.__class__.__name__.lower()
        elif redis_client is not None:
            self.store = RedisStore(client=redis_client, default_ttl_seconds=ttl)
            self.store_name = "redis"
        else:
            self.store = MemoryStore(default_ttl_seconds=ttl)
            self.store_name = "memory"

        parsed_console = coerce_console_config(console)
        if parsed_console is not None and parsed_console.api_key and parsed_console.api_key.strip():
            self.console_client: Optional[ConsoleClient] = ConsoleClient(
                parsed_console, sdk_identifier=sdk_identifier
            )
            self.console_client.start()
        else:
            self.console_client = None

    def _effective_action(self) -> BanAction:
        synced = self.console_client and self.console_client.state.has_synced
        if self.explicit_action or not synced:
            return self.action
        assert self.console_client is not None
        return self.console_client.state.default_action or self.action

    def _effective_ttl(self) -> Optional[int]:
        if self.explicit_ttl or not (self.console_client and self.console_client.state.has_synced):
            return self.ttl
        remote_ttl = self.console_client.state.ban_duration_seconds
        return remote_ttl if remote_ttl > 0 else self.ttl

    def _is_whitelisted(self, normalized_ip: str) -> bool:
        if is_ip_allowed(normalized_ip, self.allow_list):
            return True
        return bool(
            self.console_client is not None
            and self.console_client.state.has_synced
            and is_ip_allowed(normalized_ip, self.console_client.state.whitelist)
        )

    def _is_global_threat_ip(self, normalized_ip: str) -> bool:
        if self.console_client is None:
            return False
        st = self.console_client.state
        return (
            st.has_synced
            and st.global_feed_enabled
            and not st.global_feed_paused
            and normalized_ip in st.global_ips
        )

    def _emit_strike(
        self,
        *,
        ip: str,
        path: str,
        normalized_path: str,
        method: str,
        headers: Dict[str, str],
        rule_matched: RuleMatched,
        source: VerdictSource,
        action: BanAction,
        ttl: Optional[int],
        send_to_console: bool,
        is_repeat_block: bool = False,
    ) -> None:
        strike: StrikeEvent = {
            "ip": ip,
            "path": path,
            "method": method,
            "headers": headers,
            "ruleMatched": rule_matched,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.logger.log_strike(
            strike=strike,
            action_taken=action,
            ban_store_name=self.store_name,
            ban_ttl_seconds=ttl,
            user_agent=headers.get("user-agent") or headers.get("User-Agent"),
            host=headers.get("host") or headers.get("Host"),
        )
        if send_to_console and self.console_client is not None:
            enqueue_fn = (
                self.console_client.enqueue_repeat_block
                if is_repeat_block
                else self.console_client.enqueue_strike
            )
            enqueue_fn(
                strike=strike,
                action_taken=action,
                ban_store_name=self.store_name,
                ban_ttl_seconds=ttl,
                normalized_path=normalized_path,
                source=source,
            )

    def _evaluate_traps(self, raw_path: str) -> Any:
        extra_traps = None
        exclude_override = None
        if self.console_client is not None and self.console_client.state.has_synced:
            extra_traps = self.console_client.state.custom_traps
            if not self.explicit_exclude_defaults:
                exclude_override = self.console_client.state.exclude_default_traps
        return self.evaluator.evaluate(
            raw_path,
            extra_custom_traps=extra_traps,
            exclude_defaults_override=exclude_override,
        )

    def evaluate_sync(
        self,
        *,
        ip: str,
        path: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
    ) -> DefenseDecision:
        action = self._effective_action()
        ttl = self._effective_ttl()
        norm_ip = normalize_ip(ip)
        hdrs = headers or {}

        if self._is_whitelisted(norm_ip):
            return DefenseDecision(is_blocked=False, action=action, normalized_path=path)

        is_banned = (
            self.store.is_banned_sync(norm_ip)
            if isinstance(self.store, MemoryStore)
            else False
        )
        if is_banned:
            norm_path = normalize_path(path)
            self._emit_strike(
                ip=norm_ip,
                path=path,
                normalized_path=norm_path,
                method=method,
                headers=hdrs,
                rule_matched="explicit_trap",
                source="local_rule",
                action=action,
                ttl=ttl,
                send_to_console=True,
                is_repeat_block=True,
            )
            return DefenseDecision(
                is_blocked=True,
                action=action,
                normalized_path=norm_path,
                rule_matched="explicit_trap",
                source="local_rule",
            )

        if self._is_global_threat_ip(norm_ip):
            if isinstance(self.store, MemoryStore):
                self.store.ban_sync(norm_ip, ttl)
            self._emit_strike(
                ip=norm_ip,
                path=path,
                normalized_path=path,
                method=method,
                headers=hdrs,
                rule_matched="global_feed",
                source="global_feed",
                action=action,
                ttl=ttl,
                send_to_console=True,
            )
            return DefenseDecision(
                is_blocked=True,
                action=action,
                normalized_path=path,
                rule_matched="global_feed",
                source="global_feed",
            )

        eval_res = self._evaluate_traps(path)
        if eval_res.is_blocked and eval_res.rule_matched:
            if isinstance(self.store, MemoryStore):
                self.store.ban_sync(norm_ip, ttl)
            self._emit_strike(
                ip=norm_ip,
                path=path,
                normalized_path=eval_res.normalized_path,
                method=method,
                headers=hdrs,
                rule_matched=eval_res.rule_matched,
                source="local_rule",
                action=action,
                ttl=ttl,
                send_to_console=True,
            )
            return DefenseDecision(
                is_blocked=True,
                action=action,
                normalized_path=eval_res.normalized_path,
                rule_matched=eval_res.rule_matched,
                source="local_rule",
            )

        return DefenseDecision(
            is_blocked=False,
            action=action,
            normalized_path=eval_res.normalized_path,
        )

    async def evaluate_async(
        self,
        *,
        ip: str,
        path: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
    ) -> DefenseDecision:
        action = self._effective_action()
        ttl = self._effective_ttl()
        norm_ip = normalize_ip(ip)
        hdrs = headers or {}

        if self._is_whitelisted(norm_ip):
            return DefenseDecision(is_blocked=False, action=action, normalized_path=path)

        if await self.store.is_banned(norm_ip):
            norm_path = normalize_path(path)
            self._emit_strike(
                ip=norm_ip,
                path=path,
                normalized_path=norm_path,
                method=method,
                headers=hdrs,
                rule_matched="explicit_trap",
                source="local_rule",
                action=action,
                ttl=ttl,
                send_to_console=True,
                is_repeat_block=True,
            )
            return DefenseDecision(
                is_blocked=True,
                action=action,
                normalized_path=norm_path,
                rule_matched="explicit_trap",
                source="local_rule",
            )

        if self._is_global_threat_ip(norm_ip):
            await self.store.ban(norm_ip, ttl)
            self._emit_strike(
                ip=norm_ip,
                path=path,
                normalized_path=path,
                method=method,
                headers=hdrs,
                rule_matched="global_feed",
                source="global_feed",
                action=action,
                ttl=ttl,
                send_to_console=True,
            )
            return DefenseDecision(
                is_blocked=True,
                action=action,
                normalized_path=path,
                rule_matched="global_feed",
                source="global_feed",
            )

        eval_res = self._evaluate_traps(path)
        if eval_res.is_blocked and eval_res.rule_matched:
            await self.store.ban(norm_ip, ttl)
            self._emit_strike(
                ip=norm_ip,
                path=path,
                normalized_path=eval_res.normalized_path,
                method=method,
                headers=hdrs,
                rule_matched=eval_res.rule_matched,
                source="local_rule",
                action=action,
                ttl=ttl,
                send_to_console=True,
            )
            return DefenseDecision(
                is_blocked=True,
                action=action,
                normalized_path=eval_res.normalized_path,
                rule_matched=eval_res.rule_matched,
                source="local_rule",
            )

        return DefenseDecision(
            is_blocked=False,
            action=action,
            normalized_path=eval_res.normalized_path,
        )

    def verify(self, project_id_override: Optional[str] = None) -> Dict[str, Any]:
        if self.console_client is None:
            raise RuntimeError("Phinehas verify() requires ConsoleConfig(api_key=...).")
        return self.console_client.verify(project_id_override=project_id_override)

    async def verify_async(self, project_id_override: Optional[str] = None) -> Dict[str, Any]:
        return await asyncio.to_thread(self.verify, project_id_override)

    def sync(self) -> Optional[Dict[str, Any]]:
        if self.console_client is None:
            return None
        return self.console_client.sync_once()

    async def sync_async(self) -> Optional[Dict[str, Any]]:
        return await asyncio.to_thread(self.sync)

    def flush(self) -> Optional[Dict[str, Any]]:
        if self.console_client is None:
            return None
        return self.console_client.flush()

    async def flush_async(self) -> Optional[Dict[str, Any]]:
        return await asyncio.to_thread(self.flush)

    def close(self) -> None:
        if self.console_client is not None:
            self.console_client.close()

    async def close_async(self) -> None:
        await asyncio.to_thread(self.close)
        await self.store.close()
