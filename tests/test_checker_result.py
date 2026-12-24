import os
import unittest
from datetime import datetime, timezone
from unittest.mock import Mock, patch

from checker_result import result_payload, deliver

class ResultTests(unittest.TestCase):
    def test_report_and_score(self):
        intake = {"Email": "test@example.com", "Website": "https://example.com/?private=secret", "Submission Date": "2026-12-24T13:01:00+00:00"}
        findings = [{"status": "Pass", "name": "Passed"} for _ in range(5)]
        findings.extend([
            {"status": "Review", "name": "Low issue", "priority": "Low"},
            {"status": "Review", "name": "Critical issue", "priority": "Critical", "evidence": "See https://example.com/page?token=secret", "recommendation": "Fix issue"},
            {"status": "Review", "name": "High issue", "priority": "High"},
            {"status": "Not verified", "name": "Unverified"},
        ])
        report = result_payload(intake, {"url": intake["Website"], "findings": findings}, now=datetime(2026, 12, 24, 13, 2, tzinfo=timezone.utc))
        self.assertEqual(report["score"], 63)
        self.assertEqual(report["completed_date"], "2026-12-25")
        self.assertIn("1. [Critical] Critical issue", report["priority_summary"])
        self.assertIn("Unverified", report["report_text"])
        self.assertNotIn("secret", report["report_text"])
        self.assertNotIn(intake["Email"], report["report_text"])
        self.assertTrue(report["filename"].endswith(".txt"))

    def test_no_verified_checks(self):
        with self.assertRaises(ValueError):
            result_payload({}, {"findings": []})

    @patch.dict(os.environ, {"QD_CHECKER_RESULT_WEBHOOK_URL": "https://hook.us2.make.com/test123"})
    def test_confirmed_save_only(self):
        for status, content, expected in [(200, "saved", True), (200, "already_saved", True), (200, "Accepted", False), (400, "error", False)]:
            with self.subTest(status=status, content=content):
                post = Mock(return_value=Mock(status_code=status, text=content))
                self.assertEqual(deliver({}, post), expected)
                post.assert_called_once()

    @patch.dict(os.environ, {"QD_CHECKER_RESULT_WEBHOOK_URL": "https://hook.us2.make.com/test123"})
    def test_match_retry(self):
        post = Mock(side_effect=[Mock(status_code=409, text="not_found"), Mock(status_code=200, text="saved")])
        pause = Mock()
        self.assertTrue(deliver({}, post, pause=pause))
        self.assertEqual(post.call_count, 2)
        pause.assert_called_once_with(2)

    @patch.dict(os.environ, {"QD_CHECKER_RESULT_WEBHOOK_URL": "https://untrusted.example.com/test123"})
    def test_allowlist(self):
        post = Mock()
        self.assertFalse(deliver({}, post))
        post.assert_not_called()
