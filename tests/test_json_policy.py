"""JSON policies preserve the demo and reject ambiguous or invalid configuration."""
import json
from pathlib import Path
import tempfile
import unittest

from demo import POLICY, SCRIPT
from guardrails import Guard, Session, ToolPolicy, tainted_escalation


class JsonPolicy(unittest.TestCase):
    def load(self, value=None, *, text=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "policy.json"
        path.write_text(json.dumps(value) if text is None else text, encoding="utf-8")
        return Guard.from_json(str(path))

    def test_example_matches_every_demo_decision(self):
        loaded = Guard.from_json(Path(__file__).resolve().parents[1] / "examples/policy.json")
        self.assertEqual(loaded.policies, POLICY)
        original = Guard(POLICY)
        old_session, new_session = Session(), Session()
        for actor, tool, args in SCRIPT:
            with self.subTest(actor=actor, tool=tool):
                if tool is None:
                    old_session.ingest_untrusted("demo")
                    new_session.ingest_untrusted("demo")
                    continue
                self.assertEqual(tainted_escalation(loaded, new_session, tool, args),
                                 tainted_escalation(original, old_session, tool, args))

    def test_defaults_zero_limit_and_high_risk_are_preserved(self):
        guard = self.load({"read_note": {}, "disabled": {"max_calls_per_minute": 0},
                           "send_email": {"risk": "high"}})
        self.assertEqual(guard.policies["read_note"], ToolPolicy())
        self.assertEqual(guard.check(Session(), "missing", {}).action, "deny")
        self.assertEqual(guard.check(Session(), "disabled", {}).action, "deny")
        self.assertEqual(guard.check(Session(), "send_email", {}).action, "approve")
        self.assertEqual(guard.check(Session(), "read_note", {}).action, "allow")

    def test_unknown_field_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "allowed_domain"):
            self.load({"search": {"allowed_domain": ["example.com"]}})

    def test_invalid_field_values_are_rejected(self):
        for values in [
            {"risk": "hgh"}, {"risk": True}, {"allowed_domains": "example.com"},
            {"allowed_domains": [1]}, {"allowed_domains": [""]},
            {"allowed_recipients": {}}, {"sandbox_root": False}, {"sandbox_root": ""},
            {"max_calls_per_minute": True}, {"max_calls_per_minute": -1},
            {"max_calls_per_minute": 1.5}, {"deny_args": []},
            {"deny_args": {"cmd": "curl"}}, {"deny_args": {"cmd": [None]}},
        ]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                self.load({"tool": values})

    def test_top_level_and_tool_objects_are_validated(self):
        for value in [None, [], {"": {}}, {"tool": []}, {"tool": "allow"}]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.load(value)
        self.assertEqual(self.load({}).check(Session(), "anything", {}).action, "deny")

    def test_duplicate_keys_are_rejected(self):
        for text in ['{"tool":{"risk":"high","risk":"low"}}',
                     '{"tool":{"risk":"high"},"tool":{}}']:
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "duplicate"):
                self.load(text=text)

    def test_malformed_json_is_an_error(self):
        with self.assertRaises(ValueError):
            self.load(text="{not valid JSON}")


if __name__ == "__main__":
    unittest.main()
