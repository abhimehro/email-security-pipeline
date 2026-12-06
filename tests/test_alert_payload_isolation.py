"""Phase 1 safety: external alert payloads never include attachment bytes/bodies."""

from __future__ import annotations

import unittest
from datetime import datetime

from src.modules.alert_channels import build_webhook_payload
from src.modules.alert_report import ThreatReport, generate_threat_report
from src.modules.email_data import EmailData
from src.modules.media_analyzer import MediaAnalysisResult
from src.modules.nlp_analyzer import NLPAnalysisResult
from src.modules.spam_analyzer import SpamAnalysisResult


class TestAlertPayloadIsolation(unittest.TestCase):
    def _sample_report(self) -> ThreatReport:
        email = EmailData(
            message_id="msg-1",
            subject="Invoice",
            sender="attacker@evil.example",
            recipient="victim@example.com",
            date=datetime(2024, 1, 1),
            body_text="SECRET_BODY_SHOULD_NOT_LEAK",
            body_html="<p>SECRET_HTML_SHOULD_NOT_LEAK</p>",
            headers={},
            attachments=[
                {
                    "filename": "payload.bin",
                    "content_type": "application/octet-stream",
                    "size": 4,
                    "data": b"\x00SECRET_ATTACHMENT_BYTES\xff",
                    "truncated": False,
                }
            ],
            raw_email=b"From: raw\nSECRET_RAW_EMAIL",
            account_email="victim@example.com",
            folder="INBOX",
        )
        spam = SpamAnalysisResult(
            score=10.0,
            risk_level="high",
            indicators=["phish"],
            suspicious_urls=[
                "https://evil.example/login?password=super_secret&token=abc"
            ],
            header_issues=[],
        )
        nlp = NLPAnalysisResult(
            threat_score=1.0,
            risk_level="low",
            social_engineering_indicators=[],
            urgency_markers=[],
            authority_impersonation=[],
            psychological_triggers=[],
        )
        media = MediaAnalysisResult(
            threat_score=5.0,
            suspicious_attachments=["Archive evil.zip contains dangerous file: drop.exe"],
            file_type_warnings=["Dangerous file type: drop.exe"],
            size_anomalies=[],
            potential_deepfakes=[],
            risk_level="high",
        )
        return generate_threat_report(email, spam, nlp, media)

    def test_webhook_payload_excludes_message_bodies_and_bytes(self):
        report = self._sample_report()
        payload = build_webhook_payload(report)
        serialized = repr(payload)

        self.assertNotIn("SECRET_BODY_SHOULD_NOT_LEAK", serialized)
        self.assertNotIn("SECRET_HTML_SHOULD_NOT_LEAK", serialized)
        self.assertNotIn("SECRET_ATTACHMENT_BYTES", serialized)
        self.assertNotIn("SECRET_RAW_EMAIL", serialized)
        self.assertNotIn(b"\x00SECRET_ATTACHMENT_BYTES\xff".decode("latin1"), serialized)

        # Structural: ThreatReport / webhook JSON must not grow raw content fields.
        for forbidden in ("body_text", "body_html", "raw_email", "attachments", "data"):
            self.assertNotIn(forbidden, payload)

    def test_webhook_payload_redacts_sensitive_url_params(self):
        report = self._sample_report()
        payload = build_webhook_payload(report)
        urls = payload["spam_analysis"]["suspicious_urls"]
        self.assertEqual(len(urls), 1)
        decoded = urls[0].replace("%5B", "[").replace("%5D", "]")
        self.assertIn("password=[REDACTED]", decoded)
        self.assertIn("token=[REDACTED]", decoded)
        self.assertNotIn("super_secret", urls[0])
        self.assertNotIn("abc", decoded.split("token=")[-1])


if __name__ == "__main__":
    unittest.main()
