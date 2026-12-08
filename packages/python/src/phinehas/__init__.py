"""
Phinehas Python SDK
The Spear: Active Defense & Threat Severance Security Middleware
"""

from .console import ConsoleClient, SyncState
from .defense import DefenseDecision, PhinehasDefenseEngine
from .evaluator import ThreatEvaluator
from .fastapi import PhinehasMiddleware
from .flask import Phinehas
from .ip import is_ip_allowed, normalize_ip
from .logger import PhinehasLogger
from .normalizer import normalize_path, resolve_path_traversal, safe_url_decode
from .store import BanStore, MemoryStore, RedisStore
from .traps import DEFAULT_EXPLICIT_TRAPS, RFC8615_PATTERN
from .types import (
    BanAction,
    ConsoleConfig,
    EvaluationResult,
    LogFormat,
    RuleMatched,
    StrikeEvent,
    VerdictSource,
)
from .wsgi import PhinehasWSGIMiddleware

__all__ = [
    "ConsoleClient",
    "ConsoleConfig",
    "DefenseDecision",
    "PhinehasDefenseEngine",
    "SyncState",
    "ThreatEvaluator",
    "PhinehasMiddleware",
    "PhinehasWSGIMiddleware",
    "Phinehas",
    "PhinehasLogger",
    "is_ip_allowed",
    "normalize_ip",
    "normalize_path",
    "safe_url_decode",
    "resolve_path_traversal",
    "BanStore",
    "MemoryStore",
    "RedisStore",
    "DEFAULT_EXPLICIT_TRAPS",
    "RFC8615_PATTERN",
    "BanAction",
    "EvaluationResult",
    "LogFormat",
    "RuleMatched",
    "StrikeEvent",
    "VerdictSource",
]
