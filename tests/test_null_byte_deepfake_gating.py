"""Null-byte media names must still gate deepfake/OpenCV correctly."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from src.modules.email_data import EmailData
from src.modules.media_analyzer import MediaAuthenticityAnalyzer
from src.utils.config import AnalysisConfig


def _corpus_email(message_id: str, attachments: list[dict[str, Any]]) -> EmailData:
    return EmailData(
        message_id=message_id,
        subject="clip",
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


def _attachment(filename: str, data: bytes, content_type: str) -> dict[str, Any]:
    return {
        "filename": filename,
        "content_type": content_type,
        "size": len(data),
        "data": data,
        "truncated": False,
    }


class TestNullByteDeepfakeGating(unittest.TestCase):
    def setUp(self):
        self.config = MagicMock(spec=AnalysisConfig)
        self.config.check_media_attachments = True
        self.config.deepfake_detection_enabled = True
        self.config.media_analysis_timeout = 5
        self.analyzer = MediaAuthenticityAnalyzer(self.config)

    def test_null_byte_media_name_still_enters_deepfake_heuristics(self):
        """``clip.mp4\\0.jpg`` must still hit media size/deepfake gating."""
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
        bogus = b"not-a-real-media-file" + b"\x00" * 2000
        email_data = _corpus_email(
            "corpus-mp4-null-invalid",
            [_attachment("clip.mp4\0.txt", bogus, "text/plain")],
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

    @patch("src.modules.media_analyzer.tempfile.NamedTemporaryFile")
    def test_deepfake_tempfile_uses_safe_suffix(self, mock_tmp):
        handle = MagicMock()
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
