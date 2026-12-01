"""MIME parse must keep raw null-byte names for analysis gating."""

from __future__ import annotations

import io
import tarfile
import unittest
from datetime import datetime
from typing import Any
from unittest.mock import MagicMock

from email.message import Message

from src.modules.email_data import EmailData
from src.modules.email_parser import EmailParser, EmailParserConfig
from src.modules.media_analyzer import MediaAuthenticityAnalyzer
from src.utils.config import AnalysisConfig, EmailAccountConfig


def _corpus_email(message_id: str, attachments: list[dict[str, Any]], subject: str) -> EmailData:
    return EmailData(
        message_id=message_id,
        subject=subject,
        sender="phish@evil.example",
        recipient="user@example.com",
        date=datetime.now(),
        body_text="see attached",
        body_html="",
        headers={},
        attachments=attachments,
        raw_email=None,
        account_email="user@example.com",
        folder="INBOX",
    )


def _make_test_parser() -> EmailParser:
    account = MagicMock(spec=EmailAccountConfig)
    account.provider = "test"
    account.email = "user@example.com"
    parser = EmailParser(
        account,
        parser_config=EmailParserConfig(
            max_body_size=1024 * 1024,
            max_attachment_bytes=25 * 1024 * 1024,
            max_total_attachment_bytes=100 * 1024 * 1024,
            max_attachment_count=10,
        ),
    )
    parser.logger = MagicMock()
    return parser


def _mime_attachment_part(content_type: str, filename: str, payload: bytes) -> Message:
    part = Message()
    part.add_header("Content-Type", content_type)
    part["Content-Disposition"] = f'attachment; filename="{filename}"'
    part.set_payload(payload)
    return part


def _tar_with_traversal_exe() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tf:
        info = tarfile.TarInfo(name="../../evil.exe")
        payload = b"MZ\x90\x00fake-pe"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


class TestMimeAnalysisFilenamePreservation(unittest.TestCase):
    def setUp(self):
        self.config = MagicMock(spec=AnalysisConfig)
        self.config.check_media_attachments = True
        self.config.deepfake_detection_enabled = False
        self.config.media_analysis_timeout = 5
        self.analyzer = MediaAuthenticityAnalyzer(self.config)
        self.parser = _make_test_parser()

    def test_mime_parse_preserves_exe_null_byte_analysis_name(self):
        """invoice.exe\\0.pdf keeps analysis_filename and dangerous verdict."""
        part = _mime_attachment_part(
            "application/pdf", "invoice.exe\0.pdf", b"%PDF-fake"
        )
        extracted = self.parser._extract_attachment(part, [], 0, "mime-null-1")
        self.assertIsNotNone(extracted)
        self.assertNotIn("\0", extracted["filename"])
        self.assertIn("\0", extracted["analysis_filename"])
        self.assertTrue(
            extracted["analysis_filename"].startswith("invoice.exe"),
            extracted["analysis_filename"],
        )

        result = self.analyzer.analyze(
            _corpus_email("mime-null-analyze", [extracted], "invoice")
        )
        self.assertTrue(
            any("Dangerous file type" in w for w in result.file_type_warnings),
            f"MIME-sanitized name lost dangerous verdict: {result.file_type_warnings}",
        )

    def test_mime_parse_preserves_tar_null_byte_analysis_name(self):
        """payload.tar\\0.jpg keeps analysis_filename and tar inspection."""
        tar_part = _mime_attachment_part(
            "image/jpeg", "payload.tar\0.jpg", _tar_with_traversal_exe()
        )
        tar_extracted = self.parser._extract_attachment(
            tar_part, [], 0, "mime-null-2"
        )
        self.assertIsNotNone(tar_extracted)
        self.assertIn("\0", tar_extracted["analysis_filename"])

        tar_result = self.analyzer.analyze(
            _corpus_email("mime-null-tar", [tar_extracted], "photo")
        )
        self.assertTrue(
            any(
                "path traversal" in w.lower() or "dangerous file" in w.lower()
                for w in tar_result.suspicious_attachments
            ),
            f"MIME tar null-byte lost inspection: {tar_result.suspicious_attachments}",
        )

    def test_mime_scrubbed_chars_bat_still_scores_dangerous(self):
        """payload.b<at sanitizes to payload.bat and keeps dangerous verdict."""
        part = _mime_attachment_part(
            "application/octet-stream",
            "payload.b<at",
            b"@echo off\r\necho pwned\r\n",
        )
        extracted = self.parser._extract_attachment(part, [], 0, "mime-scrub-bat")
        self.assertIsNotNone(extracted)
        self.assertEqual(extracted["filename"], "payload.bat")
        self.assertIn("<", extracted["analysis_filename"])
        self.assertFalse(
            extracted["analysis_filename"].lower().endswith(".bat"),
            extracted["analysis_filename"],
        )

        result = self.analyzer.analyze(
            _corpus_email("mime-scrub-bat", [extracted], "invoice")
        )
        self.assertGreaterEqual(result.threat_score, 5.0)
        self.assertTrue(
            any("Dangerous file type" in w for w in result.file_type_warnings),
            f"Sanitized .bat lost dangerous verdict: {result.file_type_warnings}",
        )

    def test_mime_scrubbed_chars_tar_still_inspects_archive(self):
        """payload.t<ar sanitizes to payload.tar and still inspects members."""
        tar_part = _mime_attachment_part(
            "application/octet-stream",
            "payload.t<ar",
            _tar_with_traversal_exe(),
        )
        tar_extracted = self.parser._extract_attachment(
            tar_part, [], 0, "mime-scrub-tar"
        )
        self.assertIsNotNone(tar_extracted)
        self.assertEqual(tar_extracted["filename"], "payload.tar")
        self.assertIn("<", tar_extracted["analysis_filename"])
        self.assertFalse(
            tar_extracted["analysis_filename"].lower().endswith(".tar"),
            tar_extracted["analysis_filename"],
        )

        tar_result = self.analyzer.analyze(
            _corpus_email("mime-scrub-tar", [tar_extracted], "archive")
        )
        self.assertGreaterEqual(tar_result.threat_score, 5.0)
        self.assertTrue(
            any(
                "path traversal" in w.lower() or "dangerous file" in w.lower()
                for w in tar_result.suspicious_attachments
            ),
            f"Sanitized .tar skipped inspection: {tar_result.suspicious_attachments}",
        )


if __name__ == "__main__":
    unittest.main()
