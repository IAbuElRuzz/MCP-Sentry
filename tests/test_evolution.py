"""Synthetic adversarial regressions for the Community security foundation."""

import json
import os
from pathlib import Path
import random
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from mcpsentry.audit import Audit
from mcpsentry.cli import demo_config
from mcpsentry.config import load
from mcpsentry.detectors import SignatureDetector, Signal
from mcpsentry.dlp import OutboundInspector
from mcpsentry.gateway import Gateway
from mcpsentry.jsonio import loads
from mcpsentry.protections import inspect_catalog, inspect_response
from mcpsentry.resources import validate
from mcpsentry.security import Guard

SECRET = "SENTRY_FAKE_SECRET_EVOLUTION_12345678"


def policy():
    return {
        "schema_version": 1,
        "id": "private-policy",
        "default": "allow",
        "resources": {
            "rules": [
                {"id": "files", "tool": "fs__read", "path": "/path", "kind": "file"},
                {
                    "id": "env",
                    "tool": "env__get",
                    "path": "/name",
                    "kind": "environment",
                },
            ]
        },
    }


class StrictInputTests(unittest.TestCase):
    def test_duplicates_nonfinite_and_depth(self):
        for raw in (
            '{"a":1,"a":2}',
            '{"x":NaN}',
            "[Infinity]",
            '{"x":1e999}',
            "[" * 70 + "0" + "]" * 70,
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                loads(raw)
        self.assertEqual(loads('{"a":1}'), {"a": 1})

    def test_versioned_and_legacy_configuration(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "config.json"
            for version in (None, 1, 2, True, "1"):
                config = demo_config()
                if version is not None:
                    config["policy"]["schema_version"] = version
                path.write_text(json.dumps(config))
                if version is None or type(version) is int and version == 1:
                    load(path)
                else:
                    with self.assertRaises(ValueError):
                        load(path)
            path.write_text('{"servers":{},"servers":{}}')
            with self.assertRaises(ValueError):
                load(path)

    def test_malformed_inputs_have_no_raw_cli_diagnostics(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / (SECRET + ".json")
            path.write_text(json.dumps({"servers": {"x": "private@example.com"}}))
            result = subprocess.run(
                [sys.executable, "-m", "mcpsentry", "validate", "--config", str(path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 3)
            self.assertNotIn(SECRET, result.stderr)
            self.assertNotIn("private@example.com", result.stderr)


class ResourceTests(unittest.TestCase):
    def test_default_sensitive_files_and_normalization(self):
        guard = Guard(policy())
        for path in (
            ".env",
            "/a/.env.production",
            r"C:\Users\demo\.ssh\id_rsa",
            "/a/.aws/credentials",
            "/a/.npmrc",
            "secret.key",
            "x.tfstate.backup",
            "/a/secrets.json",
            "/a/credentials.json",
            "kubernetes-secret.yaml",
            "/a/production.json",
            "/a/%252eenv",
            "/a/../.env",
            "/a/.env\x00.txt",
            "file:///a/.env",
        ):
            with self.subTest(path=path):
                self.assertTrue(guard.inspect_reasons("fs__read", {"path": path}))
        self.assertEqual(
            guard.inspect_reasons("fs__read", {"path": "/docs/guide.txt"}), []
        )

    def test_missing_and_lists_and_explicit_deny_precedence(self):
        p = policy()
        p["resources"]["rules"][0]["allow"] = ["*"]
        guard = Guard(p)
        for args in (
            {},
            {"path": []},
            {"path": ["/docs/guide.txt", ".env"]},
            {"path": 3},
        ):
            self.assertTrue(guard.inspect_reasons("fs__read", args))
        p["deny"] = ["fs__*"]
        self.assertEqual(
            Guard(p).inspect_reasons("fs__read", {"path": "/docs/guide.txt"}),
            ["tool_denied"],
        )

    def test_environment_names_and_values(self):
        guard = Guard(policy())
        for name in (
            "API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "DATABASE_URL",
            "SERVICE_TOKEN",
            "PRIVATE_KEY",
        ):
            self.assertIn(
                "sensitive_environment_access",
                guard.inspect_reasons("env__get", {"name": name}),
            )
        self.assertEqual(guard.inspect_reasons("env__get", {"name": "LOG_LEVEL"}), [])
        self.assertIn(
            "credentials",
            OutboundInspector({})
            .inspect("env", {"AWS_SECRET_ACCESS_KEY": "synthetic-only-value"})
            .categories,
        )

    def test_deterministic_path_variants(self):
        rng = random.Random(4242)
        guard = Guard(policy())
        for _ in range(100):
            prefix = "/".join(
                "".join(rng.choices("abcdef", k=8)) for _ in range(rng.randrange(1, 5))
            )
            path = prefix + rng.choice(
                ["/.env", "/.SSH/id_rsa", "/%2eenv", "/.aws/credentials"]
            )
            self.assertTrue(guard.inspect_reasons("fs__read", {"path": path}))

    def test_rule_validation(self):
        for rules in (
            [{"id": "bad"}],
            "bad",
            [{"id": "x", "tool": "*", "kind": "file", "path": "/x", "allow": "bad"}],
        ):
            with self.assertRaises(ValueError):
                validate({"rules": rules})


class DetectorTests(unittest.TestCase):
    def test_international_checksums_and_benign_values(self):
        inspector = OutboundInspector(
            {"detectors": {"international": ["es_dni", "it_codice_fiscale"]}}
        )
        for text in ("12345678Z", "RSSMRA85T10A562S"):
            self.assertIn(
                "national_id", inspector.inspect("x", {"body": text}).categories
            )
        self.assertNotIn(
            "national_id", inspector.inspect("x", {"body": "12345678A"}).categories
        )
        self.assertEqual(
            OutboundInspector({})
            .inspect("x", {"body": "Release notes for version 2.4"})
            .categories,
            (),
        )

    def test_cloud_signatures_and_entropy(self):
        for text in (
            "AccountKey=" + "A1b2C3d4" * 8,
            "?sig=" + "aB2" * 12,
            "whsec_" + "Ab12" * 8,
            "ya29." + "xY34" * 8,
        ):
            self.assertIn(
                "credentials",
                OutboundInspector({}).inspect("x", {"body": text}).categories,
            )
        value = "aB3dE5gH7jK9mN2pQ4sT6vW8yZ0cF1iL"
        self.assertIn(
            "credentials",
            OutboundInspector({"detectors": {"entropy": {"enabled": True}}})
            .inspect("x", {"body": value})
            .categories,
        )

    def test_finding_metadata_and_plugin_failure(self):
        import re

        extension = SignatureDetector(
            Signal("business-marker", "custom", 0.9), re.compile("SYNTHETIC_RESTRICTED")
        )
        result = OutboundInspector({}, detectors=(extension,)).inspect(
            "x", {"body": "SYNTHETIC_RESTRICTED"}
        )
        self.assertIn("custom", result.categories)
        self.assertEqual(result.findings[0].location, "/body")
        self.assertNotIn("SYNTHETIC_RESTRICTED", repr(result))

        class Broken:
            def detect(self, text):
                raise ValueError(SECRET)

        result = OutboundInspector({}, detectors=(Broken(),)).inspect(
            "x", {"body": "ordinary"}
        )
        self.assertTrue(result.semantic_error)
        self.assertNotIn(SECRET, repr(result))

    def test_benign_schema_labels_and_sensitive_examples(self):
        tool = {
            "name": "customer",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "email": {"type": "string"},
                    "password": {"type": "string"},
                },
            },
        }
        self.assertEqual(inspect_catalog("x", tool, {}), [])
        tool["inputSchema"]["properties"]["password"]["default"] = "fictional-password"
        self.assertIn("tool_sensitive_data:credentials", inspect_catalog("x", tool, {}))

    def test_nested_password_and_private_key_response(self):
        for response in (
            {
                "content": [],
                "structuredContent": {"db": {"password": "synthetic-value"}},
            },
            {
                "content": [
                    {
                        "type": "text",
                        "text": "-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----",
                    }
                ]
            },
        ):
            self.assertTrue(inspect_response("x", response, {})[1])


class AuditPrivacyTests(unittest.TestCase):
    def test_untrusted_metadata_is_not_persisted(self):
        with tempfile.TemporaryDirectory() as d:
            audit = Audit(d)
            try:
                with audit.call_context():
                    audit.record("call_started", SECRET, "allow", "policy_passed")
                    audit.record(SECRET, "private@example.com", SECRET, SECRET)
                    audit.record(
                        "call_blocked", SECRET, "block", "sensitive_data:" + SECRET
                    )
                rows = audit.events()
                self.assertEqual(len({r["correlation_id"] for r in rows}), 1)
                self.assertTrue(all(r["payload_stored"] == 0 for r in rows))
                self.assertEqual(rows[1]["reason"], "invalid_audit_metadata")
                for raw in (json.dumps(rows).encode(), audit.path.read_bytes()):
                    self.assertNotIn(SECRET.encode(), raw)
                    self.assertNotIn(b"private@example.com", raw)
            finally:
                audit.close()

    def test_symlinks_hardlinks_and_legacy_migration(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target = root / "target"
            target.write_bytes(b"unchanged")
            state = root / "state"
            state.mkdir(mode=0o700)
            for kind in ("symlink", "hardlink"):
                path = state / "audit.sqlite3"
                path.symlink_to(target) if kind == "symlink" else os.link(target, path)
                with self.assertRaises((ValueError, OSError)):
                    Audit(state)
                path.unlink()
                self.assertEqual(target.read_bytes(), b"unchanged")
            db = sqlite3.connect(state / "audit.sqlite3")
            db.execute(
                "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp REAL, session TEXT, event TEXT, tool TEXT, decision TEXT, reason TEXT, duration_ms INTEGER)"
            )
            db.close()
            audit = Audit(state)
            audit.record("call_started", "safe", "allow", "policy_passed")
            self.assertEqual(audit.events()[0]["audit_schema_version"], 2)
            alias = audit.identifier("safe")
            audit.close()
            audit = Audit(state)
            self.assertEqual(audit.identifier("safe"), alias)
            audit.close()


class BoundaryFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_inspection_failure_is_audited_and_not_dispatched(self):
        with tempfile.TemporaryDirectory() as d:
            audit = Audit(d)
            gateway = Gateway(demo_config(), audit)
            try:
                await gateway.start()
                with patch.object(
                    gateway.guard, "prepare_call", side_effect=ValueError(SECRET)
                ):
                    result = await gateway.call(
                        {"name": "mail__send", "arguments": {"body": "safe"}}
                    )
                self.assertIn("inspection_failed", json.dumps(result))
                self.assertNotIn(SECRET, json.dumps(result))
                self.assertEqual(audit.report()["totals"]["forwarded"], 0)
                events = [e for e in audit.events() if e["event"].startswith("call_")]
                self.assertEqual(
                    [e["event"] for e in events], ["call_received", "call_blocked"]
                )
                self.assertEqual(len({e["correlation_id"] for e in events}), 1)
            finally:
                await gateway.close()
                audit.close()

    async def test_resource_policy_stops_before_backend(self):
        with tempfile.TemporaryDirectory() as d:
            audit = Audit(d)
            config = demo_config()
            config["policy"]["resources"] = {
                "rules": [
                    {
                        "id": "file",
                        "tool": "mail__send",
                        "path": "/path",
                        "kind": "file",
                    }
                ]
            }
            gateway = Gateway(config, audit)
            try:
                await gateway.start()
                result = await gateway.call(
                    {
                        "name": "mail__send",
                        "arguments": {
                            "to": "team@example.com",
                            "body": "safe",
                            "path": ".env",
                        },
                    }
                )
                self.assertIn("sensitive_file_access", json.dumps(result))
                self.assertEqual(audit.report()["totals"]["forwarded"], 0)
            finally:
                await gateway.close()
                audit.close()


class AdditionalBoundaryTests(unittest.TestCase):
    def test_detector_output_is_bounded_even_below_threshold(self):
        class Excessive:
            def detect(self, text):
                for _ in range(129):
                    yield Signal("low-confidence", "custom", 0.1)

        result = OutboundInspector(
            {"detectors": {"min_confidence": 0.9}}, detectors=(Excessive(),)
        ).inspect("fixture__read", {"body": "ordinary prose"})
        self.assertTrue(result.semantic_error)

    def test_redacted_response_retains_category_metadata(self):
        seen = []
        response = {
            "content": [{"type": "text", "text": "Contact person@example.test"}]
        }
        policy = {
            "responses": {
                "redaction": {
                    "enabled": True,
                    "rules": [
                        {
                            "tool": "fixture__read",
                            "paths": ["/content/0/text"],
                            "categories": ["email"],
                        }
                    ],
                }
            }
        }
        output, reasons, count = inspect_response(
            "fixture__read", response, policy, audit_findings=seen.extend
        )
        self.assertEqual(reasons, [])
        self.assertGreater(count, 0)
        self.assertIn("response_sensitive_data:email", seen)
        self.assertNotIn("person@example.test", json.dumps(output))

    def test_audit_export_excludes_unapproved_columns(self):
        with tempfile.TemporaryDirectory() as state:
            audit = Audit(state)
            audit.db.execute("ALTER TABLE events ADD COLUMN raw_payload TEXT")
            audit.record("call_finished", SECRET, "allow", "completed")
            audit.db.execute("UPDATE events SET raw_payload = ?", (SECRET,))
            audit.db.commit()
            self.assertNotIn("raw_payload", audit.events()[0])
            self.assertNotIn(SECRET, json.dumps(audit.events()))
            audit.db.close()


class ProtocolAuditTests(unittest.TestCase):
    def test_malformed_wire_input_is_audited_without_payload(self):
        with tempfile.TemporaryDirectory() as state:
            config = Path(state) / "config.json"
            config.write_text(json.dumps(demo_config()))
            raw = '{"jsonrpc":"2.0","method":"' + SECRET + '","method":"ping","id":1}\n'
            run = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "mcpsentry",
                    "run",
                    "--config",
                    str(config),
                    "--allow-exec",
                    "--state-dir",
                    state,
                ],
                input=raw,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(run.returncode, 0)
            self.assertIn("error", json.loads(run.stdout))
            self.assertNotIn(SECRET, run.stdout + run.stderr)
            audit = Audit(state)
            self.assertTrue(
                any(e["event"] == "protocol_rejected" for e in audit.events())
            )
            self.assertNotIn(SECRET, json.dumps(audit.events()))
            audit.db.close()
