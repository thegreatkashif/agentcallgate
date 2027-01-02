import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from agentcallgate import Field, Gate, ToolRule


def fixture_gate(**kwargs):
    return Gate({
        "lookup": ToolRule("allow", {"query": Field("string", max_length=8)}),
        "update": ToolRule("approval", {
            "record": Field("integer", minimum=1, maximum=100),
            "label": Field("string", max_length=20),
            "confirmed": Field("boolean", required=False),
        }),
        "erase": ToolRule("deny"),
    }, **kwargs)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.gate = fixture_gate()
        self.args = {"record": 7, "label": "fictional"}

    def test_allow_and_immutable_snapshot(self):
        args = {"query": "sample"}
        result = self.gate.decide("lookup", args)
        self.assertTrue(result.allowed)
        args["query"] = "changed"
        self.assertEqual(result.arguments["query"], "sample")
        with self.assertRaises(TypeError):
            result.arguments["query"] = "changed"

    def test_unknown_tool_does_not_echo_input(self):
        result = self.gate.decide("fictional-private-tool", {})
        self.assertFalse(result.allowed)
        self.assertEqual(result.audit(), {"status": "deny", "reason": "unknown_tool", "tool": None})

    def test_denied_tool(self):
        self.assertEqual(self.gate.decide("erase", {}).reason, "tool_denied")

    def test_invalid_fields_fail_closed(self):
        for args in ({}, {"query": 4}, {"query": "too long!"}, {"query": "ok", "extra": 1},
                     {"query": ["secret"]}, {"query": {"nested": "value"}}, None):
            with self.subTest(args=args):
                self.assertEqual(self.gate.decide("lookup", args).status, "deny")
        self.assertFalse(self.gate.decide("update", {"record": True, "label": "ok"}).allowed)
        self.assertFalse(self.gate.decide("update", {"record": 101, "label": "ok"}).allowed)
        self.assertFalse(self.gate.decide("update", {"record": 0, "label": "ok"}).allowed)

    def test_no_approval_required_without_valid_call(self):
        self.assertEqual(self.gate.decide("update", {}).status, "deny")
        self.assertEqual(self.gate.decide("update", self.args).status, "approval_required")

    def test_exact_one_use_approval_and_key_order(self):
        token = self.gate.approve("update", self.args)
        altered = {"record": 8, "label": "fictional"}
        self.assertEqual(self.gate.decide("update", altered, approval=token).reason, "invalid_approval")
        self.assertEqual(self.gate.decide("update", {"label": "fictional", "record": 7}, approval=token).reason, "approval_consumed")
        self.assertFalse(self.gate.decide("update", self.args, approval=token).allowed)

    def test_different_tool_cannot_reuse_token(self):
        policy = ToolRule("approval", {"value": Field("string")})
        gate = Gate({"one": policy, "two": policy})
        token = gate.approve("one", {"value": "x"})
        self.assertFalse(gate.decide("two", {"value": "x"}, approval=token).allowed)
        self.assertTrue(gate.decide("one", {"value": "x"}, approval=token).allowed)

    def test_expiration(self):
        with patch("agentcallgate.core.time.monotonic", return_value=100):
            token = self.gate.approve("update", self.args, ttl=2)
        with patch("agentcallgate.core.time.monotonic", return_value=102):
            self.assertFalse(self.gate.decide("update", self.args, approval=token).allowed)

    def test_one_winner_concurrent_consumption(self):
        token = self.gate.approve("update", self.args)
        barrier = threading.Barrier(8)
        def use():
            barrier.wait()
            return self.gate.decide("update", self.args, approval=token).allowed
        with ThreadPoolExecutor(max_workers=8) as executor:
            self.assertEqual(sum(executor.map(lambda _: use(), range(8))), 1)

    def test_policy_is_copied(self):
        fields = {"query": Field("string")}
        rules = {"read": ToolRule("allow", fields)}
        gate = Gate(rules)
        fields["extra"] = Field("integer")
        rules["erase"] = ToolRule("allow")
        self.assertFalse(gate.decide("erase", {}).allowed)
        self.assertFalse(gate.decide("read", {"query": "x", "extra": 1}).allowed)

    def test_audit_does_not_include_arguments_or_tokens(self):
        token = self.gate.approve("update", self.args)
        result = self.gate.decide("update", self.args, approval=token)
        output = json.dumps(result.audit()) + repr(result)
        self.assertNotIn("fictional", output)
        self.assertNotIn(token, output)

    def test_limit_and_invalid_ttl(self):
        gate = fixture_gate(max_pending=1)
        for ttl in (0, -1, float("nan"), True, 3601):
            with self.assertRaises(ValueError):
                gate.approve("update", self.args, ttl=ttl)
        token = gate.approve("update", self.args)
        with self.assertRaises(ValueError):
            gate.approve("update", self.args)
        self.assertTrue(gate.decide("update", self.args, approval=token).allowed)
        self.assertIsInstance(gate.approve("update", self.args), str)

    def test_revoke_invalidates_only_the_selected_token(self):
        revoked = self.gate.approve("update", self.args)
        retained = self.gate.approve("update", self.args)
        self.assertTrue(self.gate.revoke(revoked))
        self.assertFalse(self.gate.revoke(revoked))
        self.assertFalse(self.gate.decide("update", self.args, approval=revoked).allowed)
        self.assertTrue(self.gate.decide("update", self.args, approval=retained).allowed)
        self.assertFalse(self.gate.revoke(retained))

    def test_revoke_reclaims_capacity_and_rejects_invalid_tokens(self):
        gate = fixture_gate(max_pending=1)
        token = gate.approve("update", self.args)
        for malformed in (None, [], True, "bogus", "x" * 129):
            self.assertFalse(gate.revoke(malformed))
        self.assertTrue(gate.revoke(token))
        self.assertIsInstance(gate.approve("update", self.args), str)

    def test_revoke_expired_token(self):
        with patch("agentcallgate.core.time.monotonic", return_value=100):
            token = self.gate.approve("update", self.args, ttl=2)
        with patch("agentcallgate.core.time.monotonic", return_value=102):
            self.assertFalse(self.gate.revoke(token))

    def test_revoke_all_clears_only_current_pending_approvals(self):
        gate = fixture_gate(max_pending=2)
        with patch("agentcallgate.core.time.monotonic", return_value=100):
            expired = gate.approve("update", self.args, ttl=1)
            pending = gate.approve("update", self.args, ttl=10)
        with patch("agentcallgate.core.time.monotonic", return_value=102):
            self.assertEqual(gate.revoke_all(), 1)
            for token in (expired, pending):
                self.assertFalse(gate.decide("update", self.args, approval=token).allowed)
            self.assertEqual(gate.revoke_all(), 0)
            new_token = gate.approve("update", self.args)
            self.assertTrue(gate.decide("update", self.args, approval=new_token).allowed)

    def test_bulk_revocation_and_consumption_are_mutually_exclusive(self):
        token = self.gate.approve("update", self.args)
        barrier = threading.Barrier(2)
        def revoke():
            barrier.wait()
            return self.gate.revoke_all()
        def consume():
            barrier.wait()
            return self.gate.decide("update", self.args, approval=token).allowed
        with ThreadPoolExecutor(max_workers=2) as executor:
            revoke_future = executor.submit(revoke)
            consume_future = executor.submit(consume)
            self.assertEqual(sum((revoke_future.result(), consume_future.result())), 1)

    def test_revocation_and_consumption_are_mutually_exclusive(self):
        token = self.gate.approve("update", self.args)
        barrier = threading.Barrier(2)
        def revoke():
            barrier.wait()
            return self.gate.revoke(token)
        def consume():
            barrier.wait()
            return self.gate.decide("update", self.args, approval=token).allowed
        with ThreadPoolExecutor(max_workers=2) as executor:
            revoke_future = executor.submit(revoke)
            consume_future = executor.submit(consume)
            self.assertEqual(sum((revoke_future.result(), consume_future.result())), 1)

    def test_string_fields_require_unicode_scalar_values(self):
        gate = Gate({"read": ToolRule("allow", {"value": Field("string")})})
        for value in ("ordinary", "雪", "\U0001F600"):
            self.assertTrue(gate.decide("read", {"value": value}).allowed)
        for value in ("\ud800", "\udfff", "\ud83d\ude00", "text\ud800"):
            self.assertEqual(gate.decide("read", {"value": value}).reason, "invalid_argument")

    def test_surrogate_pair_cannot_alias_approved_supplementary_character(self):
        gate = Gate({"change": ToolRule("approval", {"value": Field("string")})})
        literal = {"value": "\U0001F600"}
        surrogate_pair = {"value": "\ud83d\ude00"}
        token = gate.approve("change", literal)
        self.assertFalse(gate.decide("change", surrogate_pair, approval=token).allowed)
        with self.assertRaises(ValueError):
            gate.approve("change", surrogate_pair)
        self.assertTrue(gate.decide("change", literal, approval=token).allowed)

    def test_call_size_limit_preserves_exact_encoding_boundary(self):
        names = ["a", "b", "c", "d"]
        gate = Gate({"bulk": ToolRule("approval", {
            name: Field("string", max_length=65536) for name in names
        })})
        values = dict.fromkeys(names, "x" * 65536)
        overhead = len(json.dumps(["bulk", dict.fromkeys(names, "")],
                                  sort_keys=True, separators=(",", ":")))
        values["d"] = values["d"][:-overhead]
        token = gate.approve("bulk", values)
        self.assertEqual(gate.decide("bulk", dict(reversed(tuple(values.items()))),
                                     approval=token).reason, "approval_consumed")
        self.assertEqual(gate.decide("bulk", {**values, "d": values["d"] + "x"}).reason,
                         "call_too_large")

    def test_pending_binding_has_fixed_size_and_no_plaintext_arguments(self):
        gate = Gate({"bulk": ToolRule("approval", {
            "value": Field("string", max_length=65536)
        })})
        value = "fictional-sensitive-value" * 2000
        token = gate.approve("bulk", {"value": value})
        binding = gate._pending[token].binding
        self.assertEqual(len(binding), 32)
        self.assertNotIn(b"fictional-sensitive-value", binding)
        self.assertFalse(gate.decide("bulk", {"value": value + "x"}, approval=token).allowed)
        self.assertTrue(gate.decide("bulk", {"value": value}, approval=token).allowed)

    def test_oversized_escaped_unicode_is_denied(self):
        gate = Gate({"bulk": ToolRule("approval", {
            "value": Field("string", max_length=65536)
        })})
        values = {"value": "\U0001F600" * 65536}
        self.assertEqual(gate.decide("bulk", values).reason, "call_too_large")
        with self.assertRaises(ValueError):
            gate.approve("bulk", values)

    def test_numeric_validation(self):
        gate = Gate({"number": ToolRule("allow", {"n": Field("number")})})
        for value in (0, -2, 3.5):
            self.assertTrue(gate.decide("number", {"n": value}).allowed)
        for value in (True, float("nan"), float("inf"), 2**64, "3"):
            self.assertFalse(gate.decide("number", {"n": value}).allowed)

    def test_approval_cannot_override_denial(self):
        with self.assertRaises(ValueError):
            self.gate.approve("erase", {})
        with self.assertRaises(ValueError):
            self.gate.approve("lookup", {"query": "sample"})

    def test_malformed_token_fails_closed(self):
        for token in ([], {}, True, "x" * 129, "bogus"):
            self.assertFalse(self.gate.decide("update", self.args, approval=token).allowed)

    def test_two_instances_do_not_share_approvals(self):
        token = self.gate.approve("update", self.args)
        self.assertFalse(fixture_gate().decide("update", self.args, approval=token).allowed)


if __name__ == "__main__":
    unittest.main()
