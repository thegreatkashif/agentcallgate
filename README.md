# AgentCallGate

**Give your AI agent explicit rules before it touches real tools.**

Created by Mohammad Kashif Rather.

AgentCallGate is a dependency-free Python decision helper for AI applications. It rejects unknown tools and arguments, validates a small typed scalar schema, and requires one-use, expiring approvals for sensitive calls. No model calls, network requests, or telemetry.

## Quick start

```python
from agentcallgate import Field, Gate, ToolRule

gate = Gate({
    "search_docs": ToolRule("allow", {"query": Field("string", max_length=200)}),
    "change_label": ToolRule("approval", {"id": Field("integer", minimum=1),
                                         "label": Field("string", max_length=40)}),
    "delete_record": ToolRule("deny"),
})

assert gate.decide("search_docs", {"query": "sample"}).allowed
args = {"id": 42, "label": "Reviewed"}
assert gate.decide("change_label", args).status == "approval_required"

# This step belongs ONLY to the trusted host, after an actual human approves:
token = gate.approve("change_label", args, ttl=60)
decision = gate.decide("change_label", args, approval=token)
assert decision.allowed

# Dispatch ONLY decision.tool and decision.arguments after success.
# The approved argument snapshot is immutable, and the token cannot be reused.
assert not gate.decide("change_label", args, approval=token).allowed
print(decision.audit())  # No argument values or tokens
```

## Cancel pending approvals

If the human withdraws consent before dispatch, the trusted host can call
`gate.revoke(token)`. It returns `True` only if it removed a still-valid pending
approval, and frees that slot immediately. Expired, already consumed, and unknown
tokens return `False`. Revocation and consumption share the same lock; revocation
cannot undo a call that has already been allowed or dispatched. Host code must
still handle cancellation at the tool itself where necessary.

For a session reset or logout, the trusted host can call
`gate.revoke_all()` to atomically invalidate all currently pending approvals
in that instance. The return value counts only still-valid tokens. This does
not disable the gate: approvals issued after the reset remain valid. Use
separate Gate instances for independently managed sessions.

## Install

```sh
python -m pip install agentcallgate
```

## Install from source

```sh
python -m pip install .
python -m unittest discover -s tests -v
```

Python 3.10+; no runtime dependencies.

## Security boundary and limitations

- This is an early-stage **decision helper**, not a sandbox, prompt-injection detector, identity system, or replacement for tool-side authorization.
- Configure rules in trusted host code, never from the model or user-supplied configuration. Only expose the trusted host's approval issuer after real approval; never hand it to an untrusted agent.
- Pass only the immutable approved snapshot to the actual tool dispatch. Recheck permissions at the tool itself. A decision does not execute any tool.
- v0.1 supports flat JSON scalar arguments only (string, integer, number, boolean, null). Unknown fields, nested values, Unicode surrogate code points, out-of-range integers, and nonfinite numbers are rejected. Numeric bounds and string lengths are configurable.
- Approvals bind the exact tool and argument values, expire after a bounded TTL, are one-use and thread-safe within this Gate instance. Pending approvals store a fixed-size keyed digest of the canonical call, not its serialized argument values. They remain process-local, not persisted or shared across instances. Protect approval tokens like credentials.
- Audit output includes decision status, a stable reason, and a configured tool name only. It does not include argument values. This project does not claim to prevent every unsafe agent action.

MIT licensed.
