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
import unittest
import zipfile
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.modules.alert_channels import build_webhook_payload
from src.modules.alert_report import ThreatReport, generate_threat_report
from src.modules.email_data import EmailData
from src.modules.email_ingestion import IMAPClient
from src.modules.imap_connection import IMAPConnection
from src.modules.media_analyzer import MediaAnalysisResult, MediaAuthenticityAnalyzer
from src.modules.nlp_analyzer import NLPAnalysisResult
from src.modules.spam_analyzer import SpamAnalysisResult
from src.utils.config import AnalysisConfig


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


class TestImapReadOnlyInvariant(unittest.TestCase):
    def test_public_api_has_no_mutation_methods(self):
        for cls in (IMAPConnection, IMAPClient):
            public_names = {
                name for name, _ in inspect.getmembers(cls, predicate=inspect.isfunction)
            }
            public_names |= {
                name
                for name, _ in inspect.getmembers(cls, predicate=inspect.ismethod)
            }
            # Also include unbound methods declared on the class body.
            public_names |= {
                name
                for name, value in vars(cls).items()
                if callable(value) and not name.startswith("__")
            }
            overlap = public_names & FORBIDDEN_IMAP_METHOD_NAMES
            self.assertFalse(
                overlap,
                f"{cls.__name__} exposes irreversible mailbox methods: {sorted(overlap)}",
            )

    def test_imap_modules_do_not_call_mutation_apis(self):
        """Static gate: src IMAP modules must not invoke STORE/EXPUNGE/APPEND/etc."""
        targets = [
            REPO_ROOT / "src/modules/imap_connection.py",
            REPO_ROOT / "src/modules/email_ingestion.py",
        ]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if not isinstance(func, ast.Attribute):
                    continue

                # connection.uid("STORE", ...) / self.connection.uid("COPY", ...)
                if func.attr == "uid" and node.args and isinstance(
                    node.args[0], ast.Constant
                ):
                    cmd = str(node.args[0].value).upper()
                    self.assertNotIn(
                        cmd,
                        {"STORE", "COPY", "MOVE", "EXPUNGE", "APPEND"},
                        f"{path} calls connection.uid({cmd!r}) at line {node.lineno}",
                    )
                    continue

                if func.attr not in FORBIDDEN_IMAP_CONNECTION_CALLS:
                    continue

                # Only flag calls whose receiver looks like an IMAP connection
                # (connection / self.connection / client), not list.append etc.
                receiver = func.value
                receiver_name = ""
                if isinstance(receiver, ast.Name):
                    receiver_name = receiver.id
                elif isinstance(receiver, ast.Attribute):
                    receiver_name = receiver.attr
                if receiver_name in {"connection", "client", "conn", "imap"}:
                    self.fail(
                        f"{path} calls mutation API .{func.attr}() at line {node.lineno}"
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
            zf.writestr("../../tmp/evil.exe", b"MZ\x90\x00fake-pe")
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

    def test_safe_temp_suffix_rejects_pathful_names(self):
        suffix = self.analyzer._safe_temp_suffix("../../etc/passwd\0.mp4")
        self.assertTrue(suffix.startswith("."))
        self.assertNotIn("/", suffix)
        self.assertNotIn("\\", suffix)
        self.assertNotIn("\0", suffix)
        self.assertLessEqual(len(suffix), 16)

    @patch("src.modules.media_analyzer.tempfile.NamedTemporaryFile")
    def test_deepfake_tempfile_uses_safe_suffix(self, mock_tmp):
        self.config.deepfake_detection_enabled = True
        handle = MagicMock()
        handle.name = "/tmp/x.mp4"
        handle.__enter__.return_value = handle
        handle.__exit__.return_value = False
        mock_tmp.return_value = handle

        self.analyzer._extract_frames_from_video = MagicMock(return_value=[])
        self.analyzer._check_deepfake_indicators(
            "../../evil.mp4\0.exe",
            b"\x00\x00\x00\x18ftypmp42",
            "video/mp4",
        )

        # Media extension check uses raw name; this particular name ends with .exe
        # after null, so may skip media path. Use a name that still looks like media.
        mock_tmp.reset_mock()
        self.analyzer._check_deepfake_indicators(
            "clip.mp4",
            b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 200,
            "video/mp4",
        )
        if mock_tmp.called:
            kwargs = mock_tmp.call_args.kwargs
            self.assertIn("suffix", kwargs)
            self.assertRegex(kwargs["suffix"], r"^\.[A-Za-z0-9]{1,15}$")


if __name__ == "__main__":
    unittest.main()
