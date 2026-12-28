"""Unit tests for missing-signature scoring and the strict-extension class caches.

Salvaged from #1877 onto current main: main's #1956 already extracted the
lazy cache helper (``_ensure_strict_validation_maps``), so only the direct
scoring and caching coverage is carried forward.
"""

import unittest
from typing import NamedTuple

from src.modules.media_analyzer import MediaAuthenticityAnalyzer
from src.modules.media_file_type import (
    _ensure_strict_validation_maps,
    _validate_missing_signature,
)


class DummyAnalyzer:
    """Stand-in carrying the production analyzer's MEDIA_EXTENSIONS.

    Derived from MediaAuthenticityAnalyzer so the critical-media set tested
    here cannot drift from production.
    """

    MEDIA_EXTENSIONS = MediaAuthenticityAnalyzer.MEDIA_EXTENSIONS


class ValidationScenario(NamedTuple):
    """Scenario parameters for missing signature validation."""

    filename: str
    expected_score: float
    expected_warning_substr: str


class TestMediaSignatureValidation(unittest.TestCase):
    """Test suite for missing signature validation and strict config caching."""

    def setUp(self):
        """Set up test environment."""
        self.analyzer = DummyAnalyzer()

    def test_ensure_strict_validation_maps_initialization(self):
        """Test lazy initialization and caching of strict validation attributes."""

        class IsolatedClass:
            MEDIA_EXTENSIONS = (".mp4", ".mov")

        instance = IsolatedClass()
        strict_exts, crit_exts, exts_tuple = _ensure_strict_validation_maps(instance)

        # Verify initial dictionary content and attributes
        self.assertIn(".mp4", strict_exts)
        self.assertIn(".pdf", strict_exts)
        self.assertIn(".wav", crit_exts)
        self.assertIn(".mp4", crit_exts)
        self.assertNotIn(".pdf", crit_exts)
        self.assertIsInstance(exts_tuple, tuple)
        self.assertEqual(vars(IsolatedClass)["_STRICT_VALIDATION_EXTS"], strict_exts)
        self.assertEqual(vars(IsolatedClass)["_CRITICAL_MEDIA_EXTS"], crit_exts)
        self.assertEqual(
            vars(IsolatedClass)["_STRICT_VALIDATION_EXTS_TUPLE"], exts_tuple
        )

        # Calling again should return cached structures. NOTE: the caches live
        # on the class and are computed once from the first caller's
        # MEDIA_EXTENSIONS, so a subclass with a different MEDIA_EXTENSIONS
        # inherits them (kilo review on #1877/#1972). If that is changed to a
        # per-extension-set cache, update this expectation deliberately.
        cached_strict, cached_crit, cached_tuple = _ensure_strict_validation_maps(
            IsolatedClass()
        )
        self.assertIs(cached_strict, strict_exts)
        self.assertIs(cached_crit, crit_exts)
        self.assertIs(cached_tuple, exts_tuple)

    def test_validate_missing_signature_scenarios(self):
        """Test various file extensions and sanitization edge cases."""
        scenarios = [
            # Critical media files -> 5.0 score
            ValidationScenario("video.mp4", 5.0, "Invalid file signature for .mp4"),
            ValidationScenario("movie.mov", 5.0, "Invalid file signature for .mov"),
            ValidationScenario("audio.wav", 5.0, "Invalid file signature for .wav"),
            ValidationScenario("clip.mkv", 5.0, "Invalid file signature for .mkv"),
            # Non-critical strict files -> 2.0 score
            ValidationScenario("doc.pdf", 2.0, "Invalid file signature for .pdf"),
            ValidationScenario("archive.zip", 2.0, "Invalid file signature for .zip"),
            ValidationScenario("image.png", 2.0, "Invalid file signature for .png"),
            ValidationScenario("binary.exe", 2.0, "Invalid file signature for .exe"),
            # Benign / unmonitored files -> 0.0 score
            ValidationScenario("notes.txt", 0.0, ""),
            ValidationScenario("data.csv", 0.0, ""),
            # Double extensions: only the terminal extension is scored
            ValidationScenario("video.mp4.txt", 0.0, ""),
            ValidationScenario("video.mp4.exe", 2.0, "Invalid file signature for .exe"),
            # Sanitization edge cases
            ValidationScenario("SAMPLE.MP4", 5.0, "Invalid file signature for .mp4"),
            ValidationScenario("video.mp4.", 5.0, "Invalid file signature for .mp4"),
            ValidationScenario("video.mp4\0", 5.0, "Invalid file signature for .mp4"),
            ValidationScenario("doc.pdf   ", 2.0, "Invalid file signature for .pdf"),
            # Null-byte candidates (main #1956): highest-scoring candidate wins
            ValidationScenario(
                "clip.mp4\0.pdf", 5.0, "Invalid file signature for .mp4"
            ),
        ]

        for scenario in scenarios:
            with self.subTest(filename=scenario.filename):
                score, warning = _validate_missing_signature(
                    self.analyzer, scenario.filename
                )
                self.assertEqual(score, scenario.expected_score)
                if scenario.expected_warning_substr:
                    self.assertIn(scenario.expected_warning_substr, warning)
                else:
                    self.assertEqual(warning, "")

    def test_validate_missing_signature_without_media_extensions(self):
        """Test fallback when instance lacks MEDIA_EXTENSIONS attribute."""

        class MinimalInstance:
            pass

        instance = MinimalInstance()
        # .wav is always in critical extensions even if MEDIA_EXTENSIONS is empty/missing
        score_wav, warning_wav = _validate_missing_signature(instance, "audio.wav")
        self.assertEqual(score_wav, 5.0)
        self.assertIn("Invalid file signature for .wav", warning_wav)

        # .mp4 without MEDIA_EXTENSIONS is treated as non-critical strict (score 2.0)
        # Note: we test on an isolated class to avoid pollution from previous tests
        class FreshClass:
            pass

        fresh_instance = FreshClass()
        score_mp4, warning_mp4 = _validate_missing_signature(fresh_instance, "clip.mp4")
        self.assertEqual(score_mp4, 2.0)
        self.assertIn("Invalid file signature for .mp4", warning_mp4)


if __name__ == "__main__":
    unittest.main()
