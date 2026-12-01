"""
Phase 1 safety: untrusted attachment isolation regressions.

Covers:
- IMAP surface stays read-only (no delete/move/forward/send)
- External alert payloads never include attachment bytes / bodies
- Malicious synthetic corpus (null-byte name, zip traversal, nested exe)
"""

from __future__ import annotations

import ast
import io
import inspect
import tarfile
import tempfile
import unittest
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional
from unittest.mock import MagicMock, patch

from email.message import Message

from src.modules.alert_channels import build_webhook_payload
from src.modules.alert_report import ThreatReport, generate_threat_report
from src.modules.email_data import EmailData
from src.modules.email_ingestion import IMAPClient
from src.modules.email_parser import EmailParser, EmailParserConfig
from src.modules.imap_connection import IMAPConnection
from src.modules.media_analyzer import MediaAnalysisResult, MediaAuthenticityAnalyzer
from src.modules.nlp_analyzer import NLPAnalysisResult
from src.modules.spam_analyzer import SpamAnalysisResult
from src.utils.config import AnalysisConfig, EmailAccountConfig


REPO_ROOT = Path(__file__).resolve().parents[1]

# Product model: analyze + alert only. Mailbox mutation requires a human gate
# that does not exist in this codebase — so these must stay absent.
FORBIDDEN_IMAP_METHOD_NAMES = frozenset(
    {
        "delete",
        "delete_message",
        "expunge",
        "uid_store",
        "uid_copy",
        "uid_move",
        "move",
        "move_message",
        "copy_message",
        "append",
        "send",
        "send_message",
        "forward",
        "forward_message",
        "store",
    }
)

# Attribute names that are mailbox mutations when invoked on an IMAP connection.
# Exclude generic names like list.append — only flag connection.* receivers.
FORBIDDEN_IMAP_CONNECTION_CALLS = frozenset(
    {
        "expunge",
        "store",
        "append",
        "copy",
        "move",
    }
)
FORBIDDEN_UID_COMMANDS = frozenset({"STORE", "COPY", "MOVE", "EXPUNGE", "APPEND"})
IMAP_CONNECTION_RECEIVERS = frozenset({"connection", "client", "conn", "imap"})


def _callable_public_names(cls: type) -> set[str]:
    names = {name for name, _ in inspect.getmembers(cls, predicate=inspect.isfunction)}
    names |= {name for name, _ in inspect.getmembers(cls, predicate=inspect.ismethod)}
    names |= {
        name
        for name, value in vars(cls).items()
        if callable(value) and not name.startswith("__")
    }
    return names


def _receiver_attr_name(receiver: ast.AST) -> str:
    if isinstance(receiver, ast.Name):
        return receiver.id
    if isinstance(receiver, ast.Attribute):
        return receiver.attr
    return ""


def _uid_mutation_command(node: ast.Call) -> Optional[str]:
    """Return a forbidden UID command name when the first arg is a constant."""
    if not node.args:
        return None
    if not isinstance(node.args[0], ast.Constant):
        return None
    cmd = str(node.args[0].value).upper()
    if cmd not in FORBIDDEN_UID_COMMANDS:
        return None
    return cmd


def _attr_call_parts(node: ast.AST) -> Optional[tuple[ast.Call, ast.Attribute]]:
    """Return ``(call, attr)`` when *node* is an attribute method call."""
    if not isinstance(node, ast.Call):
        return None
    if not isinstance(node.func, ast.Attribute):
        return None
    return node, node.func


def _uid_violation_message(call: ast.Call, func: ast.Attribute) -> Optional[str]:
    """Format a ``connection.uid(MUTATION)`` violation, if any."""
    if func.attr != "uid":
        return None
    cmd = _uid_mutation_command(call)
    if cmd is None:
        return None
    return f"connection.uid({cmd!r}) at line {call.lineno}"


def _connection_mutation_message(call: ast.Call, func: ast.Attribute) -> Optional[str]:
    """Format a connection.* mutation call violation, if any."""
    if func.attr not in FORBIDDEN_IMAP_CONNECTION_CALLS:
        return None
    if _receiver_attr_name(func.value) not in IMAP_CONNECTION_RECEIVERS:
        return None
    return f".{func.attr}() at line {call.lineno}"


def _iter_imap_mutation_violations(tree: ast.AST) -> Iterable[str]:
    """Yield human-readable violations for IMAP mutation calls in *tree*."""
    for node in ast.walk(tree):
        parts = _attr_call_parts(node)
        if parts is None:
            continue
        call, func = parts
        message = _uid_violation_message(call, func) or _connection_mutation_message(
            call, func
        )
        if message is None:
            continue
        yield message


class TestImapReadOnlyInvariant(unittest.TestCase):
    def test_public_api_has_no_mutation_methods(self):
        for cls in (IMAPConnection, IMAPClient):
            overlap = _callable_public_names(cls) & FORBIDDEN_IMAP_METHOD_NAMES
            self.assertFalse(
                overlap,
                f"{cls.__name__} exposes irreversible mailbox methods: {sorted(overlap)}",
            )

    def test_imap_modules_do_not_call_mutation_apis(self):
        """Static gate: src IMAP modules must not invoke STORE/EXPUNGE/APPEND/etc.

        Disposition (Copilot Discuss / Medium): Phase 1 scopes this gate to
        irreversible mailbox mutations (delete/move/copy/append/send). Writable
        ``SELECT`` + ``(RFC822)`` can still set ``\\Seen``. Switching to
        ``BODY.PEEK[]`` / read-only select without a separate seen-state would
        leave messages ``UNSEEN`` and re-analyze them every poll — deferred to a
        follow-up that pairs PEEK with explicit consumption tracking.
        """
        targets = [
            REPO_ROOT / "src/modules/imap_connection.py",
            REPO_ROOT / "src/modules/email_ingestion.py",
        ]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            violations = list(_iter_imap_mutation_violations(tree))
            self.assertEqual(
                violations,
                [],
                f"{path} calls IMAP mutation APIs: {violations}",
            )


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
        email_data = EmailData(
            message_id="corpus-1",
            subject="Please review",
            sender="phish@evil.example",
            recipient="user@example.com",
            date=datetime.now(),
            body_text="see attached",
            body_html="",
            headers={},
            attachments=[
                {
                    "filename": "invoice.exe\0.pdf",
                    "content_type": "application/pdf",
                    "size": 12,
                    "data": b"%PDF-fake",
                    "truncated": False,
                },
                {
                    "filename": "docs.zip",
                    "content_type": "application/zip",
                    "size": len(zip_bytes),
                    "data": zip_bytes,
                    "truncated": False,
                },
            ],
            raw_email=None,
            account_email="user@example.com",
            folder="INBOX",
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
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            info = tarfile.TarInfo(name="../../evil.exe")
            payload = b"MZ\x90\x00fake-pe"
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        tar_bytes = buffer.getvalue()

        email_data = EmailData(
            message_id="corpus-tar-null",
            subject="photo",
            sender="phish@evil.example",
            recipient="user@example.com",
            date=datetime.now(),
            body_text="see attached",
            body_html="",
            headers={},
            attachments=[
                {
                    "filename": "payload.tar\0.jpg",
                    "content_type": "image/jpeg",
                    "size": len(tar_bytes),
                    "data": tar_bytes,
                    "truncated": False,
                }
            ],
            raw_email=None,
            account_email="user@example.com",
            folder="INBOX",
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
        email_data = EmailData(
            message_id="corpus-small-null",
            subject="clip",
            sender="phish@evil.example",
            recipient="user@example.com",
            date=datetime.now(),
            body_text="see attached",
            body_html="",
            headers={},
            attachments=[
                {
                    "filename": "tiny.mp4\0.pdf",
                    "content_type": "application/pdf",
                    "size": 64,
                    "data": b"%PDF-tiny",
                    "truncated": False,
                }
            ],
            raw_email=None,
            account_email="user@example.com",
            folder="INBOX",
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
        # PNG bytes + PDF-looking name forces "File type mismatch: …".
        email_data = EmailData(
            message_id="corpus-mismatch-null",
            subject="doc",
            sender="phish@evil.example",
            recipient="user@example.com",
            date=datetime.now(),
            body_text="see attached",
            body_html="",
            headers={},
            attachments=[
                {
                    "filename": "report.pdf\0.bin",
                    "content_type": "application/pdf",
                    "size": 32,
                    "data": b"\x89PNG\r\n\x1a\n" + b"\x00" * 24,
                    "truncated": False,
                }
            ],
            raw_email=None,
            account_email="user@example.com",
            folder="INBOX",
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

    def test_null_byte_media_name_still_enters_deepfake_heuristics(self):
        """``clip.mp4\\0.jpg`` must still hit media size/deepfake gating."""
        self.config.deepfake_detection_enabled = True
        small_video = b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 200
        with patch.object(
            self.analyzer, "_run_deepfake_frame_analysis", return_value=(0.0, [])
        ) as mock_frames:
            score, indicators = self.analyzer._check_deepfake_indicators(
                "clip.mp4\0.jpg",
                small_video,
                "video/mp4",
            )
        self.assertGreater(score, 0.0)
        self.assertTrue(
            any("Suspicious video size" in item for item in indicators),
            f"null-byte media skipped size heuristic: {indicators}",
        )
        self.assertTrue(mock_frames.called)
        self.assertNotIn("\0", " ".join(indicators))

    def test_invalid_null_byte_media_skips_frame_runner(self):
        """``clip.mp4\\0.txt`` with unrecognized bytes must not reach OpenCV."""
        self.config.deepfake_detection_enabled = True
        # 2 KB of unrecognized bytes: missing signature on the .mp4 candidate
        # must score critical and skip deepfake/frame decoding.
        bogus = b"not-a-real-media-file" + b"\x00" * 2000
        email_data = EmailData(
            message_id="corpus-mp4-null-invalid",
            subject="clip",
            sender="phish@evil.example",
            recipient="user@example.com",
            date=datetime.now(),
            body_text="see attached",
            body_html="",
            headers={},
            attachments=[
                {
                    "filename": "clip.mp4\0.txt",
                    "content_type": "text/plain",
                    "size": len(bogus),
                    "data": bogus,
                    "truncated": False,
                }
            ],
            raw_email=None,
            account_email="user@example.com",
            folder="INBOX",
        )
        with patch.object(
            self.analyzer, "_run_deepfake_frame_analysis", return_value=(0.0, [])
        ) as mock_frames:
            result = self.analyzer.analyze(email_data)
        self.assertGreaterEqual(result.threat_score, 5.0)
        self.assertFalse(
            mock_frames.called,
            "invalid null-byte media must not invoke the frame runner",
        )
        joined = " ".join(
            result.file_type_warnings + result.suspicious_attachments
        )
        self.assertNotIn("\0", joined)
        self.assertTrue(
            any(
                "Invalid file signature" in item
                for item in result.suspicious_attachments
            ),
            f"expected missing-signature verdict: {result.suspicious_attachments}",
        )

    def test_mime_parse_preserves_analysis_filename_for_null_byte(self):
        """MIME parse must keep raw null-byte names for analysis gating."""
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

        # Build a MIME part whose Content-Disposition carries a null byte.
        # email.message can strip/encode odd params, so set the raw header
        # and assert via _extract_attachment / get_filename path.
        part = Message()
        part.add_header("Content-Type", "application/pdf")
        part["Content-Disposition"] = 'attachment; filename="invoice.exe\0.pdf"'
        part.set_payload(b"%PDF-fake")

        extracted = parser._extract_attachment(part, [], 0, "mime-null-1")
        self.assertIsNotNone(extracted)
        self.assertNotIn("\0", extracted["filename"])
        self.assertIn("\0", extracted["analysis_filename"])
        self.assertTrue(
            extracted["analysis_filename"].startswith("invoice.exe"),
            extracted["analysis_filename"],
        )

        # End-to-end: sanitized display alone loses .exe; analysis name must
        # still produce a dangerous-extension verdict through the analyzer.
        self.config.deepfake_detection_enabled = False
        email_data = EmailData(
            message_id="mime-null-analyze",
            subject="invoice",
            sender="phish@evil.example",
            recipient="user@example.com",
            date=datetime.now(),
            body_text="see attached",
            body_html="",
            headers={},
            attachments=[extracted],
            raw_email=None,
            account_email="user@example.com",
            folder="INBOX",
        )
        result = self.analyzer.analyze(email_data)
        self.assertTrue(
            any("Dangerous file type" in w for w in result.file_type_warnings),
            f"MIME-sanitized name lost dangerous verdict: {result.file_type_warnings}",
        )

        # Tar null-byte path: analysis_filename must still trigger inspection.
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            info = tarfile.TarInfo(name="../../evil.exe")
            payload = b"MZ\x90\x00fake-pe"
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        tar_bytes = buffer.getvalue()

        tar_part = Message()
        tar_part.add_header("Content-Type", "image/jpeg")
        tar_part["Content-Disposition"] = 'attachment; filename="payload.tar\0.jpg"'
        tar_part.set_payload(tar_bytes)
        tar_extracted = parser._extract_attachment(tar_part, [], 0, "mime-null-2")
        self.assertIsNotNone(tar_extracted)
        self.assertIn("\0", tar_extracted["analysis_filename"])

        tar_email = EmailData(
            message_id="mime-null-tar",
            subject="photo",
            sender="phish@evil.example",
            recipient="user@example.com",
            date=datetime.now(),
            body_text="see attached",
            body_html="",
            headers={},
            attachments=[tar_extracted],
            raw_email=None,
            account_email="user@example.com",
            folder="INBOX",
        )
        tar_result = self.analyzer.analyze(tar_email)
        self.assertTrue(
            any(
                "path traversal" in w.lower() or "dangerous file" in w.lower()
                for w in tar_result.suspicious_attachments
            ),
            f"MIME tar null-byte lost inspection: {tar_result.suspicious_attachments}",
        )

    @patch("src.modules.media_analyzer.tempfile.NamedTemporaryFile")
    def test_deepfake_tempfile_uses_safe_suffix(self, mock_tmp):
        self.config.deepfake_detection_enabled = True
        handle = MagicMock()
        # Use the platform temp dir helper so Bandit B108 does not fire on a
        # hardcoded "/tmp/..." literal in the test fixture.
        handle.name = str(Path(tempfile.gettempdir()) / "mock_clip.mp4")
        handle.__enter__.return_value = handle
        handle.__exit__.return_value = False
        mock_tmp.return_value = handle

        self.analyzer._extract_frames_from_video = MagicMock(return_value=[])
        mock_tmp.reset_mock()
        self.analyzer._check_deepfake_indicators(
            "clip.mp4",
            b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 200,
            "video/mp4",
        )
        self.assertTrue(mock_tmp.called)
        kwargs = mock_tmp.call_args.kwargs
        self.assertIn("suffix", kwargs)
        self.assertRegex(kwargs["suffix"], r"^\.[A-Za-z0-9]{1,15}$")


if __name__ == "__main__":
    unittest.main()
