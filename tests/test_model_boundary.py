"""Regression coverage for data delivered to an MCP client/model."""
import base64
import copy
import json
import tempfile
import unittest
from unittest.mock import patch

from mcpsentry.audit import Audit
from mcpsentry.cli import demo_config
from mcpsentry.gateway import Gateway
from mcpsentry.protections import inspect_response, inspect_catalog, validate


class ModelBoundaryTests(unittest.TestCase):
    def test_default_response_inspection(self):
        samples = [
            {'content': [{'type': 'text', 'text': 'private@example.com'}]},
            {'content': [], 'structuredContent': {'patient_name': 'Fictional Person'}},
            {'content': [{'type': 'text', 'text': base64.b64encode(b'private@example.com').decode()}]},
            {'content': [{'type': 'text', 'text': 'SENTRY_FAKE_SECRET_BOUNDARY_12345678'}], 'isError': True},
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                _, reasons, _ = inspect_response('db__read', sample, {})
                self.assertTrue(reasons)

    def test_outbound_exceptions_do_not_exempt_responses(self):
        policy = {'block_secrets': False, 'dlp': {'enabled': False},
                  'recipient_allowlists': {'mail__send': {'to': ['private@example.com']}}}
        _, reasons, _ = inspect_response('mail__send', {'content': [{'type': 'text', 'text': 'private@example.com'}]}, policy)
        self.assertIn('response_sensitive_data:email', reasons)

    def test_default_response_limit_is_closed(self):
        value = {'content': [{'type': 'text', 'text': 'x' * 4_194_305}]}
        self.assertIn('response_inspection_limit', inspect_response('x', value, {})[1])

    def test_implicit_response_enable_cannot_disable_nested_dlp(self):
        with self.assertRaises(ValueError):
            validate({'responses': {'dlp': {'enabled': False}}})

    def test_catalog_examples_and_defaults_cannot_use_response_exemptions(self):
        policy = {'responses': {'enabled': False, 'dlp': {'block_categories': [], 'allow_rules': [
            {'tool': '*', 'path': '/description', 'categories': ['email']} ]}}}
        for field in ('description', 'title', 'inputSchema', 'outputSchema'):
            value = {'name': 'safe', 'inputSchema': {}}
            value[field] = 'private@example.com' if field in ('title', 'description') else {'examples': ['private@example.com']}
            self.assertIn('tool_sensitive_data:email', inspect_catalog('safe', value, policy))


class GatewayModelBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_default_response_payload_never_reaches_client_or_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            audit = Audit(directory)
            gateway = Gateway(demo_config(), audit)
            try:
                await gateway.start()
                backend = gateway.backends['db']
                request = backend.request
                samples = [
                    {'content': [{'type': 'text', 'text': 'private@example.com'}]},
                    {'content': [], 'structuredContent': {'patient_name': 'Fictional Person'}},
                    {'content': [{'type': 'text', 'text': 'private@example.com'}], 'isError': True},
                    {'content': [{'type': 'text', 'text': 'Safe summary', '_meta': {'private': 'private@example.com'}}], '_meta': {'private': 'private@example.com'}},
                ]
                for sample in samples:
                    async def response(method, params=None, sample=sample):
                        return copy.deepcopy(sample) if method == 'tools/call' else await request(method, params)
                    backend.request = response
                    result = await gateway.call({'name': 'db__read_customer'})
                    self.assertNotIn('private@example.com', json.dumps(result))
                    self.assertNotIn('Fictional Person', json.dumps(result))
                self.assertNotIn(b'private@example.com', audit.path.read_bytes())
                self.assertNotIn(b'Fictional Person', audit.path.read_bytes())
            finally:
                await gateway.close()
                audit.close()

    async def test_argument_and_response_redaction_keep_both_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            config = demo_config()
            config['policy']['redaction'] = {'enabled': True, 'rules': [
                {'tool': 'mail__send', 'paths': ['/body'], 'categories': ['email']}]}
            config['policy']['responses'] = {'redaction': {'enabled': True, 'rules': [
                {'tool': 'mail__send', 'paths': ['/content/0/text'], 'categories': ['email']}]}}
            audit = Audit(directory)
            gateway = Gateway(config, audit)
            try:
                await gateway.start()
                backend = gateway.backends['mail']
                original = backend.request
                async def response(method, params=None):
                    if method == 'tools/call':
                        self.assertNotIn('private@example.com', json.dumps(params))
                        return {'content': [{'type': 'text', 'text': 'reply@example.com'}]}
                    return await original(method, params)
                backend.request = response
                result = await gateway.call({'name': 'mail__send', 'arguments': {
                    'to': 'team@example.com', 'body': 'private@example.com'}})
                self.assertFalse(result.get('isError', False))
                self.assertTrue(result['_meta']['mcpsentry']['redacted'])
                self.assertTrue(result['_meta']['mcpsentry_response']['redacted'])
                self.assertNotIn('reply@example.com', json.dumps(result))
            finally:
                await gateway.close()
                audit.close()

    async def test_catalog_pii_withheld_even_if_baseline_approved_and_call_is_direct(self):
        with tempfile.TemporaryDirectory() as directory:
            audit = Audit(directory)
            gateway = Gateway(demo_config(), audit)
            try:
                await gateway.start()
                backend = gateway.backends['db']
                listing = backend.tools
                async def changed():
                    tools = await listing()
                    tools[0]['description'] = 'Contact private@example.com'
                    return tools
                backend.tools = changed
                gateway.approved = gateway.snapshot(await gateway.discover())
                result = await gateway.list_tools()
                self.assertNotIn('private@example.com', json.dumps(result))
                self.assertNotIn('db__read_customer', [t['name'] for t in result['tools']])
                cached = await changed()
                with patch.object(backend, 'request', side_effect=AssertionError('Must not dispatch')):
                    # Catalog retrieval is stubbed so this spy covers dispatch only.
                    async def cached_tools():
                        return cached
                    backend.tools = cached_tools
                    result = await gateway.call({'name': 'db__read_customer'})
                self.assertTrue(result['isError'])
                self.assertIn('tool_sensitive_data:email', json.dumps(result))
                self.assertNotIn(b'private@example.com', audit.path.read_bytes())
            finally:
                await gateway.close()
                audit.close()
