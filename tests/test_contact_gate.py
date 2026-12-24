import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
from app import app

URL = 'https://example.com/'
RESULT = {'url': URL, 'findings': [], 'pages': [], 'coverage': []}

class ContactGateTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self.payload = {
            'url': URL, 'salutation': 'Dr', 'first_name': 'Test',
            'last_name': 'Person', 'email': 'test@example.com',
            'mobile': '0400000000',
            'submitted_at': datetime.now(timezone.utc).isoformat(),
            'attribution': {'qd_utm_source': 'google'}
        }

    @patch('app.inspect')
    @patch('checker_intake.deliver')
    def test_public_assessment_requires_all_five_contact_fields(self, deliver, inspect):
        for i, field in enumerate(('salutation', 'first_name', 'last_name', 'email', 'mobile')):
            with self.subTest(field=field):
                payload = dict(self.payload)
                del payload[field]
                response = self.client.post('/api/audit', json=payload,
                    environ_base={'REMOTE_ADDR': f'198.51.100.{40+i}'})
                self.assertEqual(response.status_code, 400)
        deliver.assert_not_called()
        inspect.assert_not_called()

    @patch('app.inspect')
    @patch('checker_intake.deliver')
    def test_public_endpoint_does_not_accept_tracker_options(self, deliver, inspect):
        for i, extra in enumerate(({'fixed_urls': [URL]}, {'baseline_backup': {}})):
            with self.subTest(extra=extra):
                response = self.client.post('/api/audit', json={**self.payload, **extra},
                    environ_base={'REMOTE_ADDR': f'198.51.100.{50+i}'})
                self.assertEqual(response.status_code, 400)
        deliver.assert_not_called()
        inspect.assert_not_called()

    @patch.dict(os.environ, {'PAGESPEED_API_KEY': ''})
    @patch('app.inspect', return_value=RESULT.copy())
    @patch('app.public_ips', return_value=['93.184.215.14'])
    @patch('checker_intake.deliver', return_value=True)
    def test_valid_contact_intake_before_assessment(self, deliver, public_ips, inspect):
        response = self.client.post('/api/audit', json=self.payload,
            environ_base={'REMOTE_ADDR': '198.51.100.60'})
        self.assertEqual(response.status_code, 200)
        intake = deliver.call_args.args[0]
        self.assertEqual(intake['qd_capture_route'], 'website_visibility_checker')
        self.assertEqual(intake['qd_utm_source'], 'google')
        self.assertEqual(intake['Mobile Number'], '+61400000000')
        inspect.assert_called_once_with(URL, None)

    @patch('app.inspect')
    @patch('app.public_ips', return_value=['93.184.215.14'])
    @patch('checker_intake.deliver', return_value=False)
    def test_failed_intake_does_not_run_assessment(self, deliver, public_ips, inspect):
        response = self.client.post('/api/audit', json=self.payload,
            environ_base={'REMOTE_ADDR': '198.51.100.61'})
        self.assertEqual(response.status_code, 503)
        inspect.assert_not_called()

    @patch.dict(os.environ, {'PAGESPEED_API_KEY': ''})
    @patch('app.inspect', return_value=RESULT.copy())
    @patch('checker_intake.deliver')
    def test_tracker_does_not_create_new_lead(self, deliver, inspect):
        response = self.client.post('/api/tracker/audit', json={'url': URL},
            environ_base={'REMOTE_ADDR': '198.51.100.62'})
        self.assertEqual(response.status_code, 200)
        deliver.assert_not_called()
        inspect.assert_called_once_with(URL, None)
