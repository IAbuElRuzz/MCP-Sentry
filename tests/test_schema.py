"""Synthetic conformance and adversarial checks for the bounded schema subset."""

import copy
import json
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch

from mcpsentry.audit import Audit
from mcpsentry.cli import demo_config
from mcpsentry.gateway import Gateway
from mcpsentry.schema import validate


class SchemaTests(unittest.TestCase):
    def test_nested_objects_arrays_required_and_extra_fields(self):
        schema = {
            "type": "object",
            "required": ["rows"],
            "additionalProperties": False,
            "properties": {
                "rows": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "properties": {"count": {"type": "integer", "minimum": 1}},
                        "required": ["count"],
                        "additionalProperties": False,
                    },
                }
            },
        }
        self.assertIsNone(validate(schema, {"rows": [{"count": 2}]}))
        for value in (
            {},
            {"rows": []},
            {"rows": [{}]},
            {"rows": [{"count": True}]},
            {"rows": [{"count": 0}]},
            {"rows": [{"count": 2, "extra": 3}]},
            {"rows": [{"count": 2}], "unexpected": 1},
        ):
            with self.subTest(value=value):
                self.assertEqual(validate(schema, value), "arguments_schema_invalid")

    def test_types_and_numeric_json_semantics(self):
        for kind, allowed, denied in (
            ("integer", [0, 1.0], [True, 1.5, "1"]),
            ("number", [0, 1.5], [False, "2"]),
            ("boolean", [True, False], [0, 1]),
            ("null", [None], ["", False]),
            ("object", [{}], [[]]),
            ("array", [[]], [{}]),
            ("string", [""], [1]),
        ):
            for value in allowed:
                self.assertIsNone(validate({"type": kind}, value))
            for value in denied:
                self.assertEqual(
                    validate({"type": kind}, value), "arguments_schema_invalid"
                )
        self.assertIsNone(validate({"type": ["null", "string"]}, None))
        self.assertIsNone(validate({"enum": [1]}, 1.0))
        self.assertEqual(validate({"enum": [1]}, True), "arguments_schema_invalid")
        self.assertEqual(
            validate({"enum": [1, 1.0]}, {}, definition_only=True), "schema_invalid"
        )
        self.assertIsNone(validate({"const": {"x": [1]}}, {"x": [1.0]}))
        self.assertEqual(
            validate({"const": {"x": [1]}}, {"x": [True]}), "arguments_schema_invalid"
        )

    def test_limits_and_unique_items(self):
        for schema, good, bad in (
            ({"minLength": 2, "maxLength": 3}, "éé", "x"),
            ({"minimum": 2, "exclusiveMaximum": 4}, 2, 4),
            ({"exclusiveMinimum": 2, "maximum": 4}, 4, 2),
            ({"minProperties": 1, "maxProperties": 1}, {"x": 1}, {}),
            ({"minItems": 1, "maxItems": 2, "uniqueItems": True}, [True, 1], [1, 1.0]),
        ):
            self.assertIsNone(validate(schema, good))
            self.assertEqual(validate(schema, bad), "arguments_schema_invalid")
        self.assertEqual(
            validate({"uniqueItems": True}, [{"a": 1}, {"a": 1.0}]),
            "arguments_schema_invalid",
        )

    def test_combinators_and_conditionals(self):
        schema = {
            "allOf": [{"type": "number"}, {"anyOf": [{"maximum": 0}, {"minimum": 10}]}]
        }
        self.assertIsNone(validate(schema, 10))
        self.assertEqual(validate(schema, 5), "arguments_schema_invalid")
        self.assertEqual(
            validate({"oneOf": [{"type": "number"}, {"type": "integer"}]}, 1),
            "arguments_schema_invalid",
        )
        self.assertIsNone(validate({"not": {"type": "number"}}, "plain"))
        conditional = {
            "if": {"type": "number"},
            "then": {"minimum": 5},
            "else": {"const": "public"},
        }
        for value in (5, "public"):
            self.assertIsNone(validate(conditional, value))
        for value in (4, "other"):
            self.assertEqual(validate(conditional, value), "arguments_schema_invalid")
        self.assertIsNone(validate({"then": False, "else": False}, {}))

    def test_boolean_subschemas_and_schema_additional_properties(self):
        self.assertIsNone(validate({"properties": {"x": True}}, {"x": 1}))
        self.assertEqual(
            validate({"properties": {"x": False}}, {"x": 1}), "arguments_schema_invalid"
        )
        self.assertEqual(
            validate({"additionalProperties": {"type": "integer"}}, {"x": "no"}),
            "arguments_schema_invalid",
        )
        self.assertIsNone(validate({"items": False}, []))
        self.assertEqual(validate({"items": False}, [0]), "arguments_schema_invalid")

    def test_annotations_do_not_coerce_or_insert_defaults(self):
        schema = {
            "properties": {"x": {"type": "integer", "default": 2}},
            "required": ["x"],
        }
        args = {}
        self.assertEqual(validate(schema, args), "arguments_schema_invalid")
        self.assertEqual(args, {})
        self.assertEqual(validate(schema, {"x": "2"}), "arguments_schema_invalid")
        self.assertIsNone(
            validate({"format": "email", "readOnly": True}, "not-an-email")
        )

    def test_unsupported_keywords_fail_even_on_unvisited_branches(self):
        for schema in (
            {"$ref": "https://example.test/secret"},
            {"pattern": "(a+)+$"},
            {"properties": {"unused": {"$ref": "#/$defs/x"}}},
            {"anyOf": [{}, {"pattern": "x"}]},
            {"multipleOf": 2},
            {"prefixItems": [{}]},
            {"unknownConstraint": True},
            {"$schema": "https://example.test/custom"},
        ):
            self.assertEqual(validate(schema, {}), "schema_unsupported")

    def test_malformed_schema_is_not_accepted(self):
        for schema in (
            True,
            [],
            {"type": []},
            {"type": ["integer", "integer"]},
            {"required": "x"},
            {"required": [1]},
            {"required": ["x", "x"]},
            {"properties": []},
            {"items": []},
            {"minimum": True},
            {"minLength": -1},
            {"maxItems": 1.5},
            {"oneOf": []},
            {"enum": []},
            {"uniqueItems": 1},
            {"description": 4},
        ):
            self.assertEqual(validate(schema, {}), "schema_invalid")

    def test_depth_size_and_combinatorial_limits_fail_closed(self):
        nested = {}
        for _ in range(40):
            nested = {"properties": {"x": nested}}
        self.assertEqual(validate(nested, {}), "schema_inspection_limit")
        self.assertEqual(
            validate({}, {"x": "a" * 1_048_577}), "schema_inspection_limit"
        )
        self.assertEqual(
            validate({"uniqueItems": True}, list(range(1000))),
            "schema_inspection_limit",
        )
        branch = {"oneOf": [True, False]}
        for _ in range(10):
            branch = {"oneOf": [copy.deepcopy(branch), copy.deepcopy(branch)]}
        self.assertIn(
            validate(branch, {}),
            ("schema_inspection_limit", "arguments_schema_invalid"),
        )

    def test_non_json_values_and_internal_failures(self):
        for value in (float("inf"), float("nan"), object()):
            self.assertEqual(validate({}, value), "schema_invalid")
        with patch(
            "mcpsentry.schema.accepts",
            side_effect=ValueError("SENTRY_FAKE_SECRET_HIDDEN_123456"),
        ):
            self.assertEqual(validate({}, {}), "schema_inspection_failed")

    def test_seeded_integer_bounds(self):
        rng = random.Random(4242)
        for _ in range(200):
            low = rng.randrange(-100, 100)
            high = low + rng.randrange(1, 30)
            value = rng.randrange(-150, 150)
            self.assertEqual(
                validate({"type": "integer", "minimum": low, "maximum": high}, value)
                is None,
                low <= value <= high,
            )


class SchemaGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.audit = Audit(self.temp.name)
        self.config = demo_config()
        self.gateway = Gateway(self.config, self.audit)
        await self.gateway.start()
        self.backend = self.gateway.backends["mail"]
        actual = self.backend.request
        self.calls = []

        async def spy(method, params=None):
            if method == "tools/call":
                self.calls.append(copy.deepcopy(params))
            return await actual(method, params)

        self.backend.request = spy

    async def asyncTearDown(self):
        await self.gateway.close()
        self.audit.close()
        self.temp.cleanup()

    async def set_schema(self, schema):
        original = self.backend.tools

        async def tools():
            result = copy.deepcopy(await original())
            result[0]["inputSchema"] = schema
            return result

        self.backend.tools = tools
        self.gateway.approved = self.gateway.snapshot(await self.gateway.discover())

    async def invoke(self, args):
        return await self.gateway.call({"name": "mail__send", "arguments": args})

    async def test_invalid_args_do_not_dispatch_and_benign_args_pass(self):
        bad = await self.invoke({"to": "team@example.com", "body": 123})
        self.assertIn("arguments_schema_invalid", json.dumps(bad))
        self.assertEqual(self.calls, [])
        good = await self.invoke({"to": "team@example.com", "body": "Ordinary summary"})
        self.assertFalse(good.get("isError", False))
        self.assertEqual(len(self.calls), 1)

    async def test_unsupported_schema_is_hidden_and_direct_call_blocked(self):
        await self.set_schema({"type": "object", "$ref": "https://example.test/schema"})
        self.assertNotIn(
            "mail__send",
            [t["name"] for t in (await self.gateway.list_tools())["tools"]],
        )
        result = await self.invoke({"to": "team@example.com", "body": "Ordinary"})
        self.assertIn("schema_unsupported", json.dumps(result))
        self.assertEqual(self.calls, [])

    async def test_redaction_cannot_invalidate_nonempty_field_then_dispatch(self):
        import base64

        await self.set_schema(
            {
                "type": "object",
                "required": ["to", "body"],
                "properties": {
                    "to": {"type": "string"},
                    "body": {"type": "string", "minLength": 1},
                },
            }
        )
        self.config["policy"]["redaction"] = {
            "enabled": True,
            "rules": [
                {"tool": "mail__send", "paths": ["/body"], "categories": ["email"]}
            ],
        }
        self.gateway.approved = self.gateway.snapshot(await self.gateway.discover())
        result = await self.invoke(
            {
                "to": "team@example.com",
                "body": base64.b64encode(b"person@example.test").decode(),
            }
        )
        self.assertIn("arguments_schema_invalid", json.dumps(result))
        self.assertEqual(self.calls, [])

    async def test_schema_errors_do_not_expose_values_paths_or_constraints(self):
        marker = "SENTRY_FAKE_SECRET_SCHEMA_123456"
        await self.set_schema({"required": [marker]})
        await self.invoke({"to": "team@example.com", "body": "Ordinary"})
        self.assertNotIn(marker, json.dumps(self.audit.events()))
        self.assertNotIn(marker.encode(), Path(self.audit.path).read_bytes())

    async def test_monitor_reports_schema_violation(self):
        self.gateway.mode = "monitor"
        await self.invoke({"to": "team@example.com", "body": 123})
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(
            any(
                e["event"] == "call_started"
                and e["decision"] == "would_block"
                and e["reason"] == "arguments_schema_invalid"
                for e in self.audit.events()
            )
        )

    async def test_evaluator_failure_blocks_without_raw_error(self):
        with patch(
            "mcpsentry.schema.accepts",
            side_effect=ValueError("SENTRY_FAKE_SECRET_SCHEMA_FAILURE"),
        ):
            result = await self.invoke({"to": "team@example.com", "body": "Ordinary"})
        self.assertIn("schema_inspection_failed", json.dumps(result))
        self.assertNotIn(
            "SENTRY_FAKE_SECRET", json.dumps(result) + json.dumps(self.audit.events())
        )
        self.assertEqual(self.calls, [])


class ReferenceValidatorTests(unittest.TestCase):
    def test_supported_subset_matches_reference_validator(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest(
                "Reference validator available with optional interop dependencies"
            )
        schemas = [
            {},
            {"type": "integer"},
            {"type": ["null", "string"]},
            {"enum": [False, 1, "x", None]},
            {"const": {"x": [1]}},
            {
                "type": "object",
                "properties": {"x": {"type": "integer"}},
                "required": ["x"],
                "additionalProperties": False,
            },
            {
                "items": {"type": "number"},
                "uniqueItems": True,
                "minItems": 1,
                "maxItems": 3,
            },
            {"minLength": 1, "maxLength": 3},
            {"minimum": 0, "exclusiveMaximum": 3},
            {"allOf": [{"type": "number"}, {"not": {"const": 1}}]},
            {"anyOf": [{"type": "string"}, {"const": None}]},
            {"oneOf": [{"type": "number"}, {"type": "integer"}]},
            {"if": {"type": "integer"}, "then": {"minimum": 1}, "else": {"const": "x"}},
            {"properties": {"x": False}, "additionalProperties": {"type": "string"}},
            {"type": "object", "minProperties": 1, "maxProperties": 2},
        ]
        values = [
            None,
            False,
            True,
            0,
            1,
            1.0,
            1.5,
            3,
            "",
            "x",
            "four",
            {},
            {"x": 1},
            {"x": True},
            {"x": [1]},
            {"y": "x"},
            {"x": 1, "y": 2},
            [],
            [True, 1],
            [1, 1.0],
            [1, 2],
            [{"x": 1}, {"x": 1.0}],
        ]
        for schema in schemas:
            Draft202012Validator.check_schema(schema)
            reference = Draft202012Validator(schema)
            for value in values:
                with self.subTest(schema=schema, value=value):
                    self.assertEqual(
                        validate(schema, value) is None, reference.is_valid(value)
                    )
