"""
Phase 1 safety: malicious synthetic attachment corpus regressions.

Covers null-byte names, zip/tar traversal, and sanitized mismatch alerts.
IMAP, alert, MIME parse, and deepfake gating live in sibling test modules.
"""

from __future__ import annotations

import io
import tarfile
import unittest
import zipfile
from datetime import datetime
from typing import Any, Optional
from unittest.mock import MagicMock

from src.modules.email_data import EmailData
from src.modules.media_analyzer import MediaAuthenticityAnalyzer
from src.utils.config import AnalysisConfig


def _corpus_email(
    message_id: str,
    attachments: list[dict[str, Any]],
    *,
    subject: str = "see attached",
) -> EmailData:
    """Build a minimal EmailData fixture for corpus analyzer tests."""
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


def _attachment(
    filename: str,
    data: bytes,
    content_type: str,
    *,
    analysis_filename: Optional[str] = None,
) -> dict[str, Any]:
    """Build one attachment dict; optionally keep a raw analysis name."""
    item: dict[str, Any] = {
        "filename": filename,
        "content_type": content_type,
        "size": len(data),
        "data": data,
        "truncated": False,
    }
    if analysis_filename is not None:
        item["analysis_filename"] = analysis_filename
    return item


def _tar_with_traversal_exe() -> bytes:
    """Tar bytes with a path-traversal executable member."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tf:
        info = tarfile.TarInfo(name="../../evil.exe")
        payload = b"MZ\x90\x00fake-pe"
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


class TestMaliciousSyntheticCorpus(unittest.TestCase):
    def setUp(self):
        self.config = MagicMock(spec=AnalysisConfig)
        self.config.check_media_attachments = True
        self.config.deepfake_detection_enabled = False
        self.config.media_analysis_timeout = 5
        self.analyzer = MediaAuthenticityAnalyzer(self.config)

    def _zip_with_traversal_and_exe(self) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr("../../var/evil.exe", b"MZ\x90\x00fake-pe")
            nested = io.BytesIO()
            with zipfile.ZipFile(nested, "w") as inner:
                inner.writestr("inner.scr", b"MZ nested")
            zf.writestr("nested.zip", nested.getvalue())
        return buffer.getvalue()

    def test_corpus_flags_null_byte_and_archive_threats(self):
        zip_bytes = self._zip_with_traversal_and_exe()
        email_data = _corpus_email(
            "corpus-1",
            [
                _attachment("invoice.exe\0.pdf", b"%PDF-fake", "application/pdf"),
                _attachment("docs.zip", zip_bytes, "application/zip"),
            ],
            subject="Please review",
        )

        result = self.analyzer.analyze(email_data)

        self.assertGreaterEqual(result.threat_score, 5.0)
        joined_warnings = " ".join(
            result.file_type_warnings
            + result.suspicious_attachments
            + result.size_anomalies
        )
        self.assertNotIn("\0", joined_warnings)
        self.assertNotIn("../", joined_warnings)
        self.assertTrue(
            any("Dangerous file type" in w for w in result.file_type_warnings),
            f"null-byte exe not flagged: {result.file_type_warnings}",
        )
        self.assertTrue(
            any(
                "path traversal" in w.lower() or "dangerous file" in w.lower()
                for w in result.suspicious_attachments
            ),
            f"archive threats not flagged: {result.suspicious_attachments}",
        )

    def test_null_byte_tar_name_still_deep_inspects(self):
        """``payload.tar\\0.jpg`` must still inspect tar members (no ZIP-like magic)."""
        email_data = _corpus_email(
            "corpus-tar-null",
            [_attachment("payload.tar\0.jpg", _tar_with_traversal_exe(), "image/jpeg")],
            subject="photo",
        )

        result = self.analyzer.analyze(email_data)
        joined = " ".join(result.suspicious_attachments).lower()
        self.assertTrue(
            "dangerous file" in joined or "path traversal" in joined,
            f"null-byte tar bypassed deep inspection: {result.suspicious_attachments}",
        )
        self.assertNotIn("\0", " ".join(result.suspicious_attachments))

    def test_safe_temp_suffix_rejects_pathful_names(self):
        suffix = self.analyzer._safe_temp_suffix("../../etc/passwd\0.mp4")
        self.assertTrue(suffix.startswith("."))
        self.assertNotIn("/", suffix)
        self.assertNotIn("\\", suffix)
        self.assertNotIn("\0", suffix)
        self.assertLessEqual(len(suffix), 16)

    def test_null_byte_small_media_size_anomaly_still_scores(self):
        """``tiny.mp4\\0.pdf`` must still hit the small-media size heuristic."""
        email_data = _corpus_email(
            "corpus-small-null",
            [_attachment("tiny.mp4\0.pdf", b"%PDF-tiny", "application/pdf")],
            subject="clip",
        )
        result = self.analyzer.analyze(email_data)
        joined = " ".join(result.size_anomalies)
        self.assertTrue(
            any("Suspiciously small media file" in item for item in result.size_anomalies),
            f"null-byte small media bypassed size heuristic: {result.size_anomalies}",
        )
        self.assertNotIn("\0", joined)

    def test_content_type_mismatch_warning_uses_sanitized_name(self):
        """Mismatch warnings must not embed raw null-byte filenames."""
        email_data = _corpus_email(
            "corpus-mismatch-null",
            [
                _attachment(
                    "report.pdf\0.bin",
                    b"\x89PNG\r\n\x1a\n" + b"\x00" * 24,
                    "application/pdf",
                )
            ],
            subject="doc",
        )
        result = self.analyzer.analyze(email_data)
        joined = " ".join(result.suspicious_attachments)
        self.assertNotIn("\0", joined)
        mismatch_items = [
            item for item in result.suspicious_attachments if "File type mismatch" in item
        ]
        self.assertTrue(
            mismatch_items,
            f"expected mismatch warning: {result.suspicious_attachments}",
        )
        self.assertTrue(
            all("report.pdf.bin" in item or "report.pdf" in item for item in mismatch_items),
            f"sanitized name missing from mismatch warning: {mismatch_items}",
        )


if __name__ == "__main__":
    unittest.main()
