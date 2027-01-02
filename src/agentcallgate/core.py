"""Local, deny-by-default tool-call decisions and one-use human approvals."""
from __future__ import annotations

import hmac
import json
import math
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Literal, Mapping

Mode = Literal["allow", "approval", "deny"]
Kind = Literal["string", "integer", "number", "boolean", "null"]
Scalar = str | int | float | bool | None
_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_KINDS = {"string", "integer", "number", "boolean", "null"}
_MODES = {"allow", "approval", "deny"}


def _valid_name(value: object) -> bool:
    return type(value) is str and _NAME.fullmatch(value) is not None


@dataclass(frozen=True)
class Field:
    """An explicitly permitted JSON scalar argument."""

    kind: Kind
    required: bool = True
    max_length: int = 4096
    minimum: int | float | None = None
    maximum: int | float | None = None

    def __post_init__(self) -> None:
        if type(self.kind) is not str or self.kind not in _KINDS:
            raise ValueError("unknown field kind")
        if type(self.required) is not bool:
            raise ValueError("required must be boolean")
        if type(self.max_length) is not int or not 0 <= self.max_length <= 65536:
            raise ValueError("max_length must be between 0 and 65536")
        for bound in (self.minimum, self.maximum):
            if bound is not None and not _numeric(bound):
                raise ValueError("numeric bounds must be finite numbers")
        if (self.minimum is not None or self.maximum is not None) and self.kind not in {"integer", "number"}:
            raise ValueError("numeric bounds require a numeric field")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise ValueError("minimum exceeds maximum")

    def accepts(self, value: object) -> bool:
        if self.kind == "string":
            # A valid Unicode scalar string is required; JSON escaping otherwise
            # aliases literal supplementary characters with surrogate pairs.
            return (type(value) is str and len(value) <= self.max_length
                    and not any(0xD800 <= ord(char) <= 0xDFFF for char in value))
        if self.kind == "boolean":
            return type(value) is bool
        if self.kind == "null":
            return value is None
        if self.kind == "integer" and type(value) is not int:
            return False
        if not _numeric(value):
            return False
        return (self.minimum is None or value >= self.minimum) and (
            self.maximum is None or value <= self.maximum
        )


def _numeric(value: object) -> bool:
    # Bounded integers avoid downstream conversion/serialization surprises.
    return (type(value) is int and -(2**63) <= value < 2**63) or (
        type(value) is float and math.isfinite(value)
    )


@dataclass(frozen=True)
class ToolRule:
    mode: Mode
    fields: Mapping[str, Field] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if type(self.mode) is not str or self.mode not in _MODES:
            raise ValueError("unknown tool mode")
        copied = dict(self.fields)
        if len(copied) > 128 or any(not _valid_name(key) or type(rule) is not Field for key, rule in copied.items()):
            raise ValueError("invalid field rules")
        object.__setattr__(self, "fields", MappingProxyType(copied))


@dataclass(frozen=True)
class Decision:
    status: Literal["allow", "deny", "approval_required"]
    reason: str
    tool: str | None = None
    arguments: Mapping[str, Scalar] | None = field(default=None, repr=False)

    @property
    def allowed(self) -> bool:
        return self.status == "allow"

    def audit(self) -> dict[str, str | None]:
        """A structured result containing no argument values or approval tokens."""
        return {"status": self.status, "reason": self.reason, "tool": self.tool}


@dataclass(frozen=True)
class _Approval:
    binding: bytes = field(repr=False)
    expires: float


class Gate:
    """A process-local decision helper, not an execution sandbox."""

    def __init__(self, rules: Mapping[str, ToolRule], *, max_pending: int = 256):
        snapshot = dict(rules)
        if any(not _valid_name(key) or type(rule) is not ToolRule for key, rule in snapshot.items()):
            raise ValueError("invalid tool rules")
        if type(max_pending) is not int or not 1 <= max_pending <= 10000:
            raise ValueError("invalid pending approval limit")
        self._rules = MappingProxyType(snapshot)
        self._max_pending = max_pending
        self._pending: dict[str, _Approval] = {}
        self._binding_key = secrets.token_bytes(32)
        self._lock = threading.Lock()

    def _validate(self, tool: object, arguments: object):
        if not _valid_name(tool) or tool not in self._rules:
            return Decision("deny", "unknown_tool"), None
        rule = self._rules[tool]
        if rule.mode == "deny":
            return Decision("deny", "tool_denied", tool), None
        if type(arguments) is not dict or len(arguments) > 128:
            return Decision("deny", "invalid_arguments", tool), None
        values = dict(arguments)
        if any(type(name) is not str or name not in rule.fields for name in values):
            return Decision("deny", "unknown_argument", tool), None
        for name, spec in rule.fields.items():
            if name not in values:
                if spec.required:
                    return Decision("deny", "missing_argument", tool), None
            elif not spec.accepts(values[name]):
                return Decision("deny", "invalid_argument", tool), None
        # Bind and execute the exact same scalar snapshot. JSON sorting ignores key order.
        # Bound the serialized binding as it is produced. Each scalar string is
        # already length-limited, but escaping many such strings at once could
        # otherwise allocate far more than the total call size limit.
        encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
        # Retain only a fixed-size keyed digest per pending approval, not the
        # serialized argument values. The byte cap still applies to the input.
        binding = hmac.new(self._binding_key, digestmod="sha256")
        size = 0
        for chunk in encoder.iterencode([tool, values]):
            # ensure_ascii is True by default, so character and byte counts agree.
            size += len(chunk)
            if size > 262144:
                return Decision("deny", "call_too_large", tool), None
            binding.update(chunk.encode("ascii"))
        return Decision("allow", "validated", tool, MappingProxyType(values)), binding.digest()

    def _prune(self, now: float) -> None:
        for token, approval in tuple(self._pending.items()):
            if approval.expires <= now:
                del self._pending[token]

    def approve(self, tool: str, arguments: dict[str, Scalar], *, ttl: int | float = 120) -> str:
        """Trusted host only: issue one approval after a real human approves this exact call."""
        if not _numeric(ttl) or not 0 < ttl <= 3600:
            raise ValueError("approval TTL must be within (0, 3600] seconds")
        decision, binding = self._validate(tool, arguments)
        if not decision.allowed or self._rules[tool].mode != "approval":
            raise ValueError("call is not eligible for approval")
        with self._lock:
            now = time.monotonic()
            self._prune(now)
            if len(self._pending) >= self._max_pending:
                raise ValueError("too many pending approvals")
            token = secrets.token_urlsafe(32)
            self._pending[token] = _Approval(binding, now + ttl)
            return token

    def revoke(self, approval: str) -> bool:
        """Trusted host only: invalidate a pending approval without executing its call.

        Return True only when this call removed a still-valid pending token.
        Revocation and consumption are mutually exclusive within this instance.
        """
        if type(approval) is not str or len(approval) > 128:
            return False
        with self._lock:
            self._prune(time.monotonic())
            return self._pending.pop(approval, None) is not None

    def revoke_all(self) -> int:
        """Trusted host only: invalidate all currently valid pending approvals.

        Return the number of live tokens removed. The lock serializes this with
        approval issuance and consumption; new approvals may be issued afterward.
        """
        with self._lock:
            self._prune(time.monotonic())
            count = len(self._pending)
            self._pending.clear()
            return count

    def decide(self, tool: str, arguments: dict[str, Scalar], *, approval: str | None = None) -> Decision:
        decision, binding = self._validate(tool, arguments)
        if not decision.allowed:
            return decision
        if self._rules[tool].mode == "allow":
            return Decision("allow", "policy_allowed", tool, decision.arguments)
        if approval is None:
            return Decision("approval_required", "human_approval_required", tool)
        if type(approval) is not str or len(approval) > 128:
            return Decision("deny", "invalid_approval", tool)
        with self._lock:
            self._prune(time.monotonic())
            pending = self._pending.get(approval)
            if pending is None or not hmac.compare_digest(pending.binding, binding):
                return Decision("deny", "invalid_approval", tool)
            del self._pending[approval]
        return Decision("allow", "approval_consumed", tool, decision.arguments)
