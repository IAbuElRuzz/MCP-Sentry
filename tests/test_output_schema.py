import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcpsentry.audit import Audit
from mcpsentry.cli import demo_config
from mcpsentry.gateway import Gateway

SCHEMA = {
    "type": "object",
    "required": ["count", "note"],
    "properties": {"count": {"type": "integer"}, "note": {"type": "string", "minLength": 1}},
    "additionalProperties": False,
}
TEXT = [{"type": "text", "text": "Done"}]
MARKER = "SENTRY_FAKE_SECRET_OUTPUT_123456"


class OutputSchemaTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.audit = Audit(self.temp.name)
        self.config = demo_config()
        self.gateway = Gateway(self.config, self.audit)
        await self.gateway.start()
        self.backend = self.gateway.backends["mail"]
        self.calls = []
        self.result = {"content": TEXT}
        actual = self.backend.request

        async def request(method, params=None):
            if method == "tools/call":
                self.calls.append(params)
                return copy.deepcopy(self.result)
            return await actual(method, params)

        self.backend.request = request

    async def asyncTearDown(self):
        await self.gateway.close()
        self.audit.close()
        self.temp.cleanup()

    async def approve(self):
        self.gateway.approved = self.gateway.snapshot(await self.gateway.discover())

    async def declare(self, schema):
        original = self.backend.tools

        async def tools():
            result = copy.deepcopy(await original())
            result[0]["outputSchema"] = schema
            return result

        self.backend.tools = tools
        await self.approve()

    async def invoke(self, result):
        self.result = result
        return await self.gateway.call({"name": "mail__send", "arguments": {"to": "team@example.com", "body": "Ordinary summary"}})

    def recorded(self, event, decision, reason):
        return any((e["event"], e["decision"], e["reason"]) == (event, decision, reason) for e in self.audit.events())

    async def test_conforming_result_passes_unchanged(self):
        await self.declare(SCHEMA)
        value = {"count": 2, "note": "ok"}
        result = await self.invoke({"content": TEXT, "structuredContent": value})
        self.assertFalse(result.get("isError", False))
        self.assertEqual(result["structuredContent"], value)

    async def test_nonconforming_and_missing_results_are_withheld(self):
        await self.declare(SCHEMA)
        for structured in ({"count": "2", "note": "ok"}, {"count": 2}, {"count": 2, "note": "ok", "extra": 1}, [], None, "absent"):
            with self.subTest(structured=structured):
                response = {"content": [{"type": "text", "text": "upstream text"}]}
                if structured != "absent":
                    response["structuredContent"] = structured
                result = await self.invoke(response)
                self.assertTrue(result["isError"])
                self.assertIn("output_schema_mismatch", json.dumps(result))
                self.assertNotIn("upstream text", json.dumps(result))
                self.assertNotIn("structuredContent", result)
        self.assertTrue(self.recorded("call_finished", "block", "output_schema_mismatch"))

    async def test_tools_without_output_schema_are_unaffected(self):
        result = await self.invoke({"content": TEXT, "structuredContent": {"anything": [1]}})
        self.assertFalse(result.get("isError", False))

    async def test_tool_errors_need_no_structured_content(self):
        await self.declare(SCHEMA)
        result = await self.invoke({"content": [{"type": "text", "text": "Quota reached"}], "isError": True})
        self.assertIn("Quota reached", json.dumps(result))
        self.assertNotIn("output_schema", json.dumps(result))

    async def test_tool_errors_cannot_smuggle_nonconforming_structured_content(self):
        await self.declare(SCHEMA)
        result = await self.invoke({"content": TEXT, "isError": True, "structuredContent": {"unexpected": "field"}})
        self.assertIn("output_schema_mismatch", json.dumps(result))

    async def test_unusable_definitions_are_hidden_and_never_dispatched(self):
        for schema, code in (({"$ref": "https://example.test/x"}, "output_schema_unsupported"), ({"type": "nonsense"}, "output_schema_invalid"), ("text", "output_schema_invalid"), (None, "output_schema_invalid")):
            with self.subTest(code=code, schema=schema):
                await self.declare(schema)
                names = [t["name"] for t in (await self.gateway.list_tools())["tools"]]
                self.assertNotIn("mail__send", names)
                result = await self.invoke({"content": TEXT})
                self.assertIn(code, json.dumps(result))
                self.assertEqual(self.calls, [])
                self.assertTrue(self.recorded("call_blocked", "block", code))

    async def test_sensitive_data_takes_precedence_over_schema_mismatch(self):
        await self.declare(SCHEMA)
        result = await self.invoke({"content": TEXT, "structuredContent": {"count": 2, "note": MARKER, "extra": 1}})
        self.assertIn("response_sensitive_data", json.dumps(result))
        self.assertNotIn(MARKER, json.dumps(result))

    async def test_redaction_that_breaks_the_schema_is_withheld(self):
        self.config["policy"]["responses"] = {
            "enabled": True,
            "redaction": {"enabled": True, "rules": [{"tool": "mail__send", "paths": ["/structuredContent/note"], "categories": ["email"]}]},
        }
        await self.declare({"type": "object", "properties": {"note": {"type": "string", "minLength": 15}}})
        result = await self.invoke({"content": TEXT, "structuredContent": {"note": "person@example.test"}})
        self.assertIn("output_schema_mismatch", json.dumps(result))
        self.assertNotIn("person@example.test", json.dumps(result))

    async def test_monitor_forwards_and_records(self):
        await self.declare(SCHEMA)
        self.gateway.mode = "monitor"
        result = await self.invoke({"content": TEXT, "structuredContent": {"count": "2"}})
        self.assertEqual(result["structuredContent"], {"count": "2"})
        self.assertTrue(self.recorded("response_finding", "would_block", "output_schema_mismatch"))

    async def test_values_and_failures_never_reach_errors_or_audit(self):
        await self.declare({"type": "object", "required": [MARKER]})
        self.config["policy"]["responses"] = {"enabled": False}
        self.config["policy"]["block_tool_changes"] = False
        self.config["policy"]["block_poisoning"] = False
        with patch("mcpsentry.schema.accepts", side_effect=ValueError(MARKER)), patch("mcpsentry.gateway.inspect_catalog", return_value=[]):
            # Only the response check may fail here; arguments are validated first.
            with patch("mcpsentry.gateway.validate_schema", return_value=None):
                result = await self.invoke({"content": TEXT, "structuredContent": {"value": MARKER}})
        self.assertIn("output_schema_inspection_failed", json.dumps(result))
        self.assertNotIn(MARKER, json.dumps(result) + json.dumps(self.audit.events()))
        self.assertNotIn(MARKER.encode(), Path(self.audit.path).read_bytes())


if __name__ == "__main__":
    unittest.main()
