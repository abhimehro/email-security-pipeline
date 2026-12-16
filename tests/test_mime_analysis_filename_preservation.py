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


# Scrubbed-char cases share the same parse→analysis assertions; only the
# MIME name, sanitized form, payload, and hit kind differ.
_SCRUBBED_CHAR_CASES = (
    {
        "label": "bat",
        "mime_name": "payload.b<at",
        "sanitized": "payload.bat",
        "payload": b"@echo off\r\necho pwned\r\n",
        "hit": "dangerous_ext",
    },
    {
        "label": "tar",
        "mime_name": "payload.t<ar",
        "sanitized": "payload.tar",
        "payload": _tar_with_traversal_exe(),
        "hit": "archive",
    },
)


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

    def _assert_scrubbed_char_gates(self, case: dict[str, Any]) -> None:
        """Shared parse→analysis checks for scrubbed-char MIME names."""
        label = case["label"]
        mime_name = case["mime_name"]
        sanitized = case["sanitized"]
        part = _mime_attachment_part(
            "application/octet-stream", mime_name, case["payload"]
        )
        extracted = self.parser._extract_attachment(
            part, [], 0, f"mime-scrub-{label}"
        )
        self.assertIsNotNone(extracted)
        self.assertEqual(extracted["filename"], sanitized)
        self.assertIn("<", extracted["analysis_filename"])
        suffix = sanitized.rsplit(".", 1)[-1]
        self.assertFalse(
            extracted["analysis_filename"].lower().endswith(f".{suffix}"),
            extracted["analysis_filename"],
        )

        result = self.analyzer.analyze(
            _corpus_email(f"mime-scrub-{label}", [extracted], label)
        )
        self.assertGreaterEqual(result.threat_score, 5.0)
        if case["hit"] == "dangerous_ext":
            self.assertTrue(
                any("Dangerous file type" in w for w in result.file_type_warnings),
                f"Sanitized .{suffix} lost dangerous verdict: "
                f"{result.file_type_warnings}",
            )
            return
        self.assertTrue(
            any(
                "path traversal" in w.lower() or "dangerous file" in w.lower()
                for w in result.suspicious_attachments
            ),
            f"Sanitized .{suffix} skipped inspection: "
            f"{result.suspicious_attachments}",
        )

    def test_mime_scrubbed_chars_keep_sanitized_candidates(self):
        """Scrubbed MIME names still gate via sanitized display candidates."""
        for case in _SCRUBBED_CHAR_CASES:
            with self.subTest(case["label"]):
                self._assert_scrubbed_char_gates(case)


if __name__ == "__main__":
    unittest.main()
