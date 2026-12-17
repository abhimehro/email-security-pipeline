"""
Alert System Console Rendering Tests
Tests _console_clean_report and its helper methods:
_get_visual_length, _truncate_text, _get_terminal_width.
"""

import sys
import unittest
from datetime import datetime
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.modules.alert_system import AlertSystem, ThreatReport
from src.utils.config import AlertConfig


def _make_alert_system() -> AlertSystem:
    """Return an AlertSystem wired for console-only output."""
    config = MagicMock(spec=AlertConfig)
    config.console = True
    config.webhook_enabled = False
    config.slack_enabled = False
    config.threat_low = 30
    config.threat_medium = 60
    config.threat_high = 85
    return AlertSystem(config)


def _make_clean_report(**kwargs) -> ThreatReport:
    """Return a ThreatReport with a score below the clean threshold."""
    defaults = dict(
        email_id="test-console-001",
        subject="Meeting Tomorrow",
        sender="alice@example.com",
        recipient="bob@example.com",
        date=datetime.now().isoformat(),
        overall_threat_score=5.0,
        risk_level="low",
        spam_analysis={},
        nlp_analysis={},
        media_analysis={},
        recommendations=[],
        timestamp=datetime.now().isoformat(),
    )
    defaults.update(kwargs)
    return ThreatReport(**defaults)


class TestGetVisualLength(unittest.TestCase):
    """Unit tests for AlertSystem._get_visual_length."""

    def setUp(self):
        self.alert = _make_alert_system()

    def test_plain_text_returns_len(self):
        """Plain text: visual length equals len()."""
        text = "Hello, world!"
        self.assertEqual(self.alert._get_visual_length(text), len(text))

    def test_ansi_codes_not_counted(self):
        """ANSI colour codes should not be included in the visual length.

        SECURITY STORY: Email senders/subjects may contain crafted ANSI sequences
        designed to confuse column-width calculations and misalign the display.
        _get_visual_length must strip them so truncation remains predictable.
        """
        # "\033[31mRed\033[0m" is "Red" wrapped in ANSI red + reset
        ansi_text = "\033[31mRed\033[0m"
        self.assertEqual(self.alert._get_visual_length(ansi_text), 3)

    def test_empty_string_returns_zero(self):
        """Empty string has visual length of 0."""
        self.assertEqual(self.alert._get_visual_length(""), 0)

    def test_multiple_ansi_sequences(self):
        """Multiple ANSI codes within a string are all stripped."""
        text = "\033[1m\033[32mBold Green\033[0m"
        self.assertEqual(self.alert._get_visual_length(text), len("Bold Green"))


class TestTruncateText(unittest.TestCase):
    """Unit tests for AlertSystem._truncate_text."""

    def setUp(self):
        self.alert = _make_alert_system()

    def test_short_text_unchanged(self):
        """Text shorter than width is returned unchanged."""
        self.assertEqual(self.alert._truncate_text("Hi", 10), "Hi")

    def test_exact_width_unchanged(self):
        """Text exactly equal to width is returned unchanged."""
        text = "A" * 20
        self.assertEqual(self.alert._truncate_text(text, 20), text)

    def test_exceeds_width_truncated_with_ellipsis(self):
        """Text exceeding width is truncated and '...' is appended.

        SECURITY STORY: Without truncation, an attacker could supply an
        arbitrarily long sender/subject to overflow terminal line buffers or
        obscure subsequent output.
        """
        text = "A" * 50
        result = self.alert._truncate_text(text, 20)
        self.assertTrue(result.endswith("..."))
        self.assertLessEqual(len(result), 20)

    def test_width_le_3_returns_dots(self):
        """Width ≤ 3 returns '.' repeated width times (edge case)."""
        self.assertEqual(self.alert._truncate_text("Hello", 3), "...")
        self.assertEqual(self.alert._truncate_text("Hello", 2), "..")
        self.assertEqual(self.alert._truncate_text("Hello", 1), ".")

    def test_empty_string_returns_empty(self):
        """Empty string input returns empty string."""
        self.assertEqual(self.alert._truncate_text("", 20), "")


class TestGetTerminalWidth(unittest.TestCase):
    """Unit tests for AlertSystem._get_terminal_width."""

    def setUp(self):
        self.alert = _make_alert_system()

    def test_returns_positive_integer(self):
        """Normal call returns an integer >= 1."""
        width = self.alert._get_terminal_width()
        self.assertIsInstance(width, int)
        self.assertGreaterEqual(width, 1)

    def test_oserror_falls_back_to_80(self):
        """When shutil.get_terminal_size raises OSError, falls back to 80."""
        with patch("shutil.get_terminal_size", side_effect=OSError("no tty")):
            width = self.alert._get_terminal_width()
        self.assertEqual(width, 80)


class TestConsoleCleanReport(unittest.TestCase):
    """Integration tests for AlertSystem._console_clean_report."""

    def setUp(self):
        self.alert = _make_alert_system()

    def test_completes_without_raising(self):
        """_console_clean_report must not raise for a normal report."""
        report = _make_clean_report()
        with patch("sys.stdout", new_callable=StringIO):
            self.alert._console_clean_report(report)  # should not raise

    def test_output_contains_sender(self):
        """Output written to stdout must include the sender address.

        SECURITY STORY: If truncation or sanitisation silently swallows the
        sender entirely, defenders lose key attribution information. We verify
        that the full sender (local-part *and* domain) is visible in the
        rendered line. Terminal width is pinned to a generous value so that
        truncation cannot hide the domain.
        """
        report = _make_clean_report(sender="alice@example.com")
        captured = StringIO()
        with patch.object(self.alert, "_get_terminal_width", return_value=200):
            with patch("sys.stdout", captured):
                self.alert._console_clean_report(report)
        output = captured.getvalue()
        self.assertIn("alice", output)
        self.assertIn("example.com", output)

    def test_invalid_timestamp_does_not_raise(self):
        """A non-ISO timestamp falls back to the raw value in the rendered output."""
        report = _make_clean_report(timestamp="not-a-date")
        captured = StringIO()
        with patch("sys.stdout", captured):
            self.alert._console_clean_report(report)  # should not raise
        output = captured.getvalue()
        self.assertIn("not-a-date", output)

    def test_empty_subject_shows_placeholder(self):
        """An empty subject should display a placeholder, not crash."""
        report = _make_clean_report(subject="")
        captured = StringIO()
        with patch("sys.stdout", captured):
            self.alert._console_clean_report(report)
        output = captured.getvalue()
        self.assertIn("No Subject", output)


class TestConsoleAlert(unittest.TestCase):
    """Integration tests for AlertSystem._console_alert."""

    def setUp(self):
        self.alert = _make_alert_system()

    def test_suspicious_urls_are_rendered_safely(self):
        """Suspicious URLs should be visible without leaking terminal escapes or secrets."""
        report = _make_clean_report(
            overall_threat_score=35.0,
            spam_analysis={
                "risk_level": "medium",
                "suspicious_urls": ["https://evil.example/\x1b[2J?token=abc123"],
            },
        )
        captured = StringIO()
        with patch("sys.stdout", captured):
            self.alert._console_alert(report)
        output = captured.getvalue()
        self.assertIn("Suspicious URLs", output)
        self.assertIn("evil.example", output)
        self.assertNotIn("\x1b[2J", output)
        self.assertNotIn("[2J", output)
        self.assertIn("token=[REDACTED]", output)
        self.assertNotIn("%5BREDACTED%5D", output)
        self.assertNotIn("%5bREDACTED%5d", output)
        self.assertNotIn("abc123", output)

    def test_header_issues_count_as_spam_findings(self):
        """Header-only spam findings should not render as a clean spam section."""
        report = _make_clean_report(
            overall_threat_score=35.0,
            spam_analysis={
                "risk_level": "medium",
                "header_issues": ["SPF check failed"],
            },
        )
        captured = StringIO()
        with patch("sys.stdout", captured):
            self.alert._console_alert(report)
        output = captured.getvalue()
        self.assertIn("Header Issues", output)
        self.assertIn("SPF check failed", output)
        self.assertNotIn("No suspicious patterns", output)

    def test_render_alert_dynamic_terminal_width(self):
        """Test render_alert respects dynamic terminal width limits (clamped 60 to 100)."""
        from src.modules.alert_console import render_alert

        report = _make_clean_report(
            overall_threat_score=75.0,
            risk_level="high",
        )

        # Test small width (clamped to 60) -> border line length = 58 chars + 2 corners = 60
        captured = StringIO()
        with patch("src.modules.alert_console.get_terminal_width", return_value=40):
            with patch("sys.stdout", captured):
                render_alert(report, {})
        output = captured.getvalue()
        self.assertIn("┌" + "─" * 58 + "┐", output)

        # Test large width (clamped to 100) -> border line length = 98 chars + 2 corners = 100
        captured = StringIO()
        with patch("src.modules.alert_console.get_terminal_width", return_value=120):
            with patch("sys.stdout", captured):
                render_alert(report, {})
        output = captured.getvalue()
        self.assertIn("┌" + "─" * 98 + "┐", output)

    def test_empty_recommendations_rendered_with_positive_feedback(self):
        """Empty recommendations list should display '✔ No specific actions required'."""
        from src.modules.alert_console import print_recommendations

        captured = StringIO()
        with patch("sys.stdout", captured):
            print_recommendations([], 60, "\033[32m")
        output = captured.getvalue()
        self.assertIn("RECOMMENDATIONS", output)
        self.assertIn("No specific actions required", output)

    def test_threat_score_meter_scales_with_card_width(self) -> None:
        """The threat-score meter length follows the card width (floor 20)."""
        from src.modules.alert_console import print_threat_score

        for width, expected_len in ((40, 20), (60, 30), (70, 40), (100, 70)):
            captured = StringIO()
            with (
                patch("sys.stdout", captured),
                patch("src.utils.colors.Colors.ENABLED", False),
            ):
                print_threat_score(50.0, "medium", width, "")
            bar_line = captured.getvalue().splitlines()[1]
            bar = bar_line.lstrip("│ ")
            self.assertEqual(len(bar), expected_len, msg=f"width={width}")
            self.assertEqual(bar.count("█"), expected_len // 2)

    def test_render_alert_meter_uses_terminal_width(self) -> None:
        """An in-range terminal width drives both the card and the meter."""
        from src.modules.alert_console import render_alert

        report = _make_clean_report(overall_threat_score=100.0, risk_level="high")
        captured = StringIO()
        with (
            patch("src.modules.alert_console.get_terminal_width", return_value=80),
            patch("src.utils.colors.Colors.ENABLED", False),
            patch("sys.stdout", captured),
        ):
            render_alert(report, {})
        output = captured.getvalue()
        self.assertIn("┌" + "─" * 78 + "┐", output)
        self.assertIn("█" * 50, output)
        self.assertNotIn("█" * 51, output)

    def test_contextual_recommendation_icons_rendered(self):
        """Contextual recommendation icons (🎣, 🔗, ⏰, 📎, 🎭) should be preserved in console recommendations."""
        from src.modules.alert_console import print_recommendations

        recs = [
            "🎣 Potential phishing: Do not click links or provide credentials",
            "🔗 Suspicious URLs detected: Verify links before clicking",
            "⏰ Urgency tactics detected: Take time to verify before acting",
            "Unprefixed custom recommendation text",
        ]
        captured = StringIO()
        with patch("sys.stdout", captured):
            print_recommendations(recs, 80, "\033[31m")
        output = captured.getvalue()

        self.assertIn("🎣", output)
        self.assertIn("🔗", output)
        self.assertIn("⏰", output)
        self.assertIn("►", output)  # Fallback for unprefixed recommendation
        self.assertIn("Potential phishing: Do not click links", output)
        self.assertIn("Suspicious URLs detected", output)

    def test_extract_and_strip_recommendation_prefix_helper(self):
        """Test _extract_and_strip_recommendation_prefix extracts icon and strips prefix."""
        from src.modules.alert_console import _extract_and_strip_recommendation_prefix

        icon1, text1 = _extract_and_strip_recommendation_prefix(
            "🎣 Potential phishing: Do not click links"
        )
        self.assertEqual(icon1, "🎣")
        self.assertEqual(text1, "Potential phishing: Do not click links")

        icon2, text2 = _extract_and_strip_recommendation_prefix(
            "🔗 Suspicious URLs detected"
        )
        self.assertEqual(icon2, "🔗")
        self.assertEqual(text2, "Suspicious URLs detected")

        icon3, text3 = _extract_and_strip_recommendation_prefix(
            "Plain recommendation without prefix"
        )
        self.assertEqual(icon3, "►")
        self.assertEqual(text3, "Plain recommendation without prefix")

    def test_extract_prefix_edge_cases(self):
        """Only the first icon is kept; stacked and bare prefixes are stripped."""
        from src.modules.alert_console import _extract_and_strip_recommendation_prefix

        self.assertEqual(
            _extract_and_strip_recommendation_prefix("🎣 🔗 Stacked icons"),
            ("🎣", "Stacked icons"),
        )
        self.assertEqual(
            _extract_and_strip_recommendation_prefix("⚠ HIGH RISK: Do not act"),
            ("⚠", "HIGH RISK: Do not act"),
        )
        self.assertEqual(_extract_and_strip_recommendation_prefix("🎣 "), ("🎣", ""))

    def test_longest_prefix_wins(self):
        """A longer prefix that extends a shorter one is matched first."""
        from src.modules import alert_console

        with patch.object(alert_console, "_PREFIXES_LONGEST_FIRST", ("⚠️ ", "⚠ ")):
            self.assertEqual(alert_console._match_single_prefix("⚠️ text"), "⚠️ ")
            self.assertEqual(alert_console._match_single_prefix("⚠ text"), "⚠ ")
        self.assertEqual(
            list(alert_console._PREFIXES_LONGEST_FIRST),
            sorted(alert_console.RECOMMENDATION_PREFIXES, key=len, reverse=True),
        )

    def test_icon_display_width(self):
        """Wide emoji take two columns; narrow symbols take one."""
        from src.modules.alert_console import _icon_display_width

        self.assertEqual(_icon_display_width("►"), 1)
        self.assertEqual(_icon_display_width("⚠"), 1)
        self.assertEqual(_icon_display_width("⚠️"), 2)
        for icon in ("🎣", "🔗", "⏰", "📎", "👤", "🎭"):
            self.assertEqual(_icon_display_width(icon), 2, icon)

    def test_wrapped_lines_align_under_emoji_icon(self):
        """Continuation lines indent past a double-width emoji icon."""
        from src.modules.alert_console import _print_wrapped_lines

        rows = []
        with patch(
            "src.modules.alert_console.print_alert_row",
            side_effect=lambda content, _color: rows.append(content),
        ):
            _print_wrapped_lines(["first", "second"], "🎣", "", "")
            _print_wrapped_lines(["first", "second"], "►", "", "")
        self.assertEqual(rows[1], "   second")
        self.assertEqual(rows[3], "  second")

    def test_bare_prefix_recommendation_prints_no_row(self):
        """A recommendation that is only an icon prints nothing for that entry."""
        from src.modules.alert_console import print_recommendations

        captured = StringIO()
        with patch("sys.stdout", captured):
            print_recommendations(["🎣 "], 80, "")
        self.assertNotIn("🎣", captured.getvalue())


class TestPrintAlertMetadata(unittest.TestCase):
    """Unit tests for print_alert_metadata."""

    def _render_metadata(
        self, report, width: int = 80, formatted_time: str = "2023-10-24"
    ) -> str:
        """Helper to invoke print_alert_metadata and capture stdout."""
        from src.modules.alert_console import print_alert_metadata

        captured = StringIO()
        with patch("sys.stdout", captured), patch("src.utils.colors.Colors.colorize", side_effect=lambda text, color: text):
            print_alert_metadata(
                report, width=width, risk_color="", formatted_time=formatted_time
            )
        return captured.getvalue()

    def test_print_alert_metadata_basic(self):
        """Test basic metadata printing without truncation."""
        report = _make_clean_report(
            subject="Urgent invoice",
            sender="finance@example.com",
            recipient="accounting@example.com",
        )
        output = self._render_metadata(
            report, formatted_time="Oct 24, 2023 at 10:00:00"
        )

        self.assertIn("Timestamp: Oct 24, 2023 at 10:00:00", output)
        self.assertIn("Subject:   Urgent invoice", output)
        self.assertIn("From:      finance@example.com", output)
        self.assertIn("To:        accounting@example.com", output)

    def test_print_alert_metadata_truncation(self):
        """Test fields exceeding max_field_len (width - 15) are truncated with ellipsis."""
        width = 40  # max_field_len = 25
        long_subject = "A" * 30
        report = _make_clean_report(
            subject=long_subject,
            sender="user@example.com",
            recipient="target@example.com",
        )
        output = self._render_metadata(report, width=width)

        # max_field_len is 25, so truncated to 25 - 3 = 22 characters + '...'
        expected_subject = "A" * 22 + "..."
        self.assertIn(f"Subject:   {expected_subject}", output)
        self.assertNotIn(long_subject, output)

    def test_print_alert_metadata_exact_boundary(self):
        """Test fields exactly at max_field_len are not truncated."""
        width = 40  # max_field_len = 25
        exact_subject = "B" * 25
        report = _make_clean_report(
            subject=exact_subject,
            sender="user@example.com",
            recipient="target@example.com",
        )
        output = self._render_metadata(report, width=width)

        self.assertIn(f"Subject:   {exact_subject}", output)
        self.assertNotIn("...", output)

    def test_print_alert_metadata_csv_sanitization(self):
        """Test fields with formula injection prefixes are sanitized."""
        report = _make_clean_report(
            subject="=1+1",
            sender="@danger.com",
            recipient="+12345",
        )
        output = self._render_metadata(report)

        # CSV safe sanitization prefixes formula chars (=, +, -, @) with single quote
        self.assertIn("Subject:   '=1+1", output)
        self.assertIn("From:      '@danger.com", output)
        self.assertIn("To:        '+12345", output)

    def test_print_alert_metadata_empty_or_none_fields(self):
        """Test handling of empty and None fields without crashing."""
        report_empty = _make_clean_report(
            subject="",
            sender="",
            recipient="",
        )
        output_empty = self._render_metadata(report_empty)
        self.assertIn("Subject:", output_empty)
        self.assertIn("From:", output_empty)
        self.assertIn("To:", output_empty)

        report_none = _make_clean_report(
            subject=None,
            sender=None,
            recipient=None,
        )
        output_none = self._render_metadata(report_none)
        self.assertIn("Subject:", output_none)
        self.assertIn("From:", output_none)
        self.assertIn("To:", output_none)
class TestSpamIndicatorRows(unittest.TestCase):
    """Unit tests for spam_indicator_rows helper function."""

    def test_empty_indicators_returns_empty_list(self):
        """Empty indicators list returns an empty list."""
        from src.modules.alert_console import spam_indicator_rows

        rows = spam_indicator_rows([], max_spam=5)
        self.assertEqual(rows, [])

    def test_indicators_within_limit(self):
        """Indicators within max_spam limit are all returned with indent 3."""
        from src.modules.alert_console import spam_indicator_rows
        from src.utils.colors import Colors

        indicators = ["Excessive exclamation marks", "Spam words detected"]
        rows = spam_indicator_rows(indicators, max_spam=5)

        self.assertEqual(len(rows), 2)
        bullet = Colors.colorize("•", Colors.GREY)
        for i, indicator in enumerate(indicators):
            text, indent = rows[i]
            self.assertEqual(text, f"{bullet} {indicator}")
            self.assertEqual(indent, 3)

    def test_indicators_exceeding_limit_truncated(self):
        """Indicators exceeding max_spam limit are truncated to max_spam."""
        from src.modules.alert_console import spam_indicator_rows

        indicators = [f"Indicator {i}" for i in range(10)]
        rows = spam_indicator_rows(indicators, max_spam=3)

        self.assertEqual(len(rows), 3)
        self.assertTrue(rows[0][0].endswith("Indicator 0"))
        self.assertTrue(rows[1][0].endswith("Indicator 1"))
        self.assertTrue(rows[2][0].endswith("Indicator 2"))

    def test_max_spam_zero(self):
        """Zero max_spam returns an empty list."""
        from src.modules.alert_console import spam_indicator_rows

        indicators = ["Spam indicator 1", "Spam indicator 2"]
        self.assertEqual(spam_indicator_rows(indicators, max_spam=0), [])

    def test_colorized_bullet_formatting(self):
        """Row items contain grey bullet and expected indentation."""
        from src.modules.alert_console import spam_indicator_rows
        from src.utils.colors import Colors

        with (
            patch.object(Colors, "ENABLED", True),
            patch.object(Colors, "GREY", "\033[90m"),
            patch.object(Colors, "RESET", "\033[0m"),
        ):
            rows = spam_indicator_rows(["Suspicious phrase"], max_spam=1)
            self.assertEqual(len(rows), 1)
            text, indent = rows[0]
            self.assertEqual(indent, 3)
            self.assertIn("Suspicious phrase", text)
            self.assertIn("\033[90m•\033[0m", text)
class TestPrintAlertRow(unittest.TestCase):
    """Unit tests for print_alert_row helper function in alert_console."""

    def test_default_indent(self) -> None:
        """print_alert_row with default indent produces left border and two spaces."""
        from src.modules.alert_console import print_alert_row
        from src.utils.colors import Colors

        captured = StringIO()
        with (
            patch("sys.stdout", captured),
            patch.object(Colors, "ENABLED", False),
        ):
            print_alert_row("Sample alert text", Colors.RED)

        self.assertEqual(captured.getvalue(), "│  Sample alert text\n")

    def test_custom_indent(self) -> None:
        """print_alert_row with custom indent produces 2 + indent spaces."""
        from src.modules.alert_console import print_alert_row
        from src.utils.colors import Colors

        captured = StringIO()
        with (
            patch("sys.stdout", captured),
            patch.object(Colors, "ENABLED", False),
        ):
            print_alert_row("Indented line", Colors.YELLOW, indent=4)

        # 2 default + 4 custom indent = 6 spaces
        self.assertEqual(captured.getvalue(), "│      Indented line\n")

    def test_empty_text(self) -> None:
        """print_alert_row with empty text renders border and spacing without errors."""
        from src.modules.alert_console import print_alert_row
        from src.utils.colors import Colors

        captured = StringIO()
        with (
            patch("sys.stdout", captured),
            patch.object(Colors, "ENABLED", False),
        ):
            print_alert_row("", Colors.GREEN)

        self.assertEqual(captured.getvalue(), "│  \n")

    def test_colors_enabled(self) -> None:
        """print_alert_row wraps the border character with ANSI color codes when enabled."""
        from src.modules.alert_console import print_alert_row
        from src.utils.colors import Colors

        test_color = "\033[91m"
        reset_code = "\033[0m"
        captured = StringIO()
        with (
            patch("sys.stdout", captured),
            patch.object(Colors, "ENABLED", True),
            patch.object(Colors, "RESET", reset_code),
        ):
            print_alert_row("Colored border text", test_color, indent=1)

        expected = f"{test_color}│{reset_code}   Colored border text\n"
        self.assertEqual(captured.getvalue(), expected)


class TestSpamHeaderIssueRows(unittest.TestCase):
    """Unit tests for spam_header_issue_rows in alert_console."""

    def test_empty_header_issues_returns_empty_list(self):
        """Empty header issues input should return an empty list of rows."""
        from src.modules.alert_console import spam_header_issue_rows

        rows = spam_header_issue_rows([], 5)
        self.assertEqual(rows, [])

    def test_header_issues_under_max_limit(self):
        """Header issues count below max limit should include all issues."""
        from src.modules.alert_console import spam_header_issue_rows

        issues = ["SPF failure detected", "DKIM signature invalid"]
        rows = spam_header_issue_rows(issues, 5)

        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0][1], 3)
        self.assertIn("Header Issues:", rows[0][0])
        self.assertEqual(rows[1][1], 5)
        self.assertIn("SPF failure detected", rows[1][0])
        self.assertEqual(rows[2][1], 5)
        self.assertIn("DKIM signature invalid", rows[2][0])

    def test_header_issues_exceeding_max_limit_truncated(self):
        """Header issues exceeding max limit should be sliced to max_header items."""
        from src.modules.alert_console import spam_header_issue_rows

        issues = ["Issue 1", "Issue 2", "Issue 3", "Issue 4"]
        rows = spam_header_issue_rows(issues, 2)

        self.assertEqual(len(rows), 3)
        self.assertIn("Header Issues:", rows[0][0])
        self.assertIn("Issue 1", rows[1][0])
        self.assertIn("Issue 2", rows[2][0])

    def test_header_issues_with_zero_max_limit(self):
        """Zero max limit should output only the title header row and zero issues."""
        from src.modules.alert_console import spam_header_issue_rows

        issues = ["Issue 1", "Issue 2"]
        rows = spam_header_issue_rows(issues, 0)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1], 3)
        self.assertIn("Header Issues:", rows[0][0])

    def test_header_issues_content_and_colors_disabled(self):
        """Formatted rows without ANSI colors verify literal text and bullets."""
        from src.modules.alert_console import spam_header_issue_rows

        issues = ["Missing Message-ID"]
        with patch("src.utils.colors.Colors.ENABLED", False):
            rows = spam_header_issue_rows(issues, 5)

        expected = [
            ("Header Issues:", 3),
            ("• Missing Message-ID", 5),
        ]
        self.assertEqual(rows, expected)


class TestPrintAlertHeader(unittest.TestCase):
    """Unit tests for print_alert_header in alert_console."""

    def _render_header(self, risk_level: str, render_config) -> str:
        """Invoke print_alert_header without colors and capture its stdout."""
        from src.modules.alert_console import print_alert_header
        from src.utils.colors import Colors

        captured = StringIO()
        with (
            patch("sys.stdout", captured),
            patch.object(Colors, "ENABLED", False),
        ):
            print_alert_header(risk_level, render_config)
        return captured.getvalue()

    def test_print_alert_header_standard_output(self):
        """Header prints expected top border, title, risk label, symbol, and separator."""
        from src.modules.alert_report import RenderConfig

        config = RenderConfig(width=80, risk_color="", risk_symbol="🔴")
        output = self._render_header("high", config)
        lines = output.splitlines()

        self.assertEqual(lines[0], "")
        self.assertEqual(lines[1], "┌" + "─" * 78 + "┐")
        self.assertIn("🚨 SECURITY ALERT", lines[2])
        self.assertIn("HIGH RISK 🔴", lines[2])
        self.assertEqual(lines[3], "├" + "─" * 78 + "┤")

    def test_print_alert_header_narrow_width_clamps_padding(self):
        """Narrow card widths clamp padding_len to a minimum of 1 space without errors."""
        from src.modules.alert_report import RenderConfig

        config = RenderConfig(width=20, risk_color="", risk_symbol="💥")
        output = self._render_header("critical", config)
        lines = output.splitlines()

        self.assertEqual(lines[1], "┌" + "─" * 18 + "┐")
        self.assertIn("🚨 SECURITY ALERT CRITICAL RISK 💥", lines[2])
        self.assertEqual(lines[3], "├" + "─" * 18 + "┤")

    def test_print_alert_header_case_insensitivity_and_symbols(self):
        """Risk levels are uppercase-formatted and match the corresponding risk symbol."""
        from src.modules.alert_report import RenderConfig

        scenarios = [
            ("low", "🟢", "LOW RISK"),
            ("critical", "💥", "CRITICAL RISK"),
            ("Medium", "🟡", "MEDIUM RISK"),
        ]
        for level, symbol, expected_label in scenarios:
            config = RenderConfig(width=70, risk_color="", risk_symbol=symbol)
            output = self._render_header(level, config)
            self.assertIn(f"{expected_label} {symbol}", output)

    def test_print_alert_header_colorization(self):
        """ANSI color and bold codes are applied when Colors are enabled."""
        from src.modules.alert_console import print_alert_header
        from src.modules.alert_report import RenderConfig
        from src.utils.colors import Colors

        risk_color = "\033[91m"
        bold_code = "\033[1m"
        reset_code = "\033[0m"
        config = RenderConfig(width=60, risk_color=risk_color, risk_symbol="🔴")

        captured = StringIO()
        with (
            patch("sys.stdout", captured),
            patch.object(Colors, "ENABLED", True),
            patch.object(Colors, "BOLD", bold_code),
            patch.object(Colors, "RESET", reset_code),
        ):
            print_alert_header("high", config)
        output = captured.getvalue()

        expected_top = f"{risk_color}┌{'─'*58}┐{reset_code}"
        expected_sep = f"{risk_color}├{'─'*58}┤{reset_code}"
        expected_title = f"{bold_code}🚨 SECURITY ALERT{reset_code}"
        expected_label = f"{risk_color}{bold_code}HIGH RISK{reset_code}"

        self.assertIn(expected_top, output)
        self.assertIn(expected_sep, output)
        self.assertIn(expected_title, output)
        self.assertIn(expected_label, output)


class TestPrintNlpDetails(unittest.TestCase):
    """Unit tests for print_nlp_details in alert_console."""

    def _render_nlp(
        self,
        nlp_data: dict,
        risk_color: str = "",
        max_nlp: int = 3,
        colors_enabled: bool = False,
    ) -> str:
        """Capture output of print_nlp_details."""
        from src.modules.alert_console import print_nlp_details

        captured = StringIO()
        with (
            patch("src.utils.colors.Colors.ENABLED", colors_enabled),
            patch("sys.stdout", captured),
        ):
            print_nlp_details(nlp_data, risk_color, max_nlp)
        return captured.getvalue()

    def test_clean_nlp_shows_success_message(self) -> None:
        """Clean NLP dictionary shows success indicator and message."""
        output = self._render_nlp({})
        self.assertIn("No NLP threats detected", output)
        self.assertIn("✔", output)

    def test_all_indicator_types_rendered(self) -> None:
        """All four NLP indicator categories render with titles and bullets."""
        nlp_data = {
            "social_engineering_indicators": ["Phishing attempt detected"],
            "urgency_markers": ["Immediate action required"],
            "authority_impersonation": ["Impersonating executive"],
            "psychological_triggers": ["Fear of account closure"],
        }
        output = self._render_nlp(nlp_data, max_nlp=3)
        self.assertNotIn("No NLP threats detected", output)
        self.assertIn("Social Engineering:", output)
        self.assertIn("Phishing attempt detected", output)
        self.assertIn("Urgency Markers:", output)
        self.assertIn("Immediate action required", output)
        self.assertIn("Authority Impersonation:", output)
        self.assertIn("Impersonating executive", output)
        self.assertIn("Psychological Triggers:", output)
        self.assertIn("Fear of account closure", output)
        self.assertEqual(output.count("•"), 4)

    def test_max_nlp_limits_items_per_category(self) -> None:
        """Indicators exceeding max_nlp are truncated."""
        nlp_data = {
            "urgency_markers": [
                "Urgent 1",
                "Urgent 2",
                "Urgent 3",
                "Urgent 4",
                "Urgent 5",
            ],
        }
        output = self._render_nlp(nlp_data, max_nlp=2)
        self.assertIn("Urgent 1", output)
        self.assertIn("Urgent 2", output)
        self.assertNotIn("Urgent 3", output)
        self.assertNotIn("Urgent 4", output)
        self.assertNotIn("Urgent 5", output)
        self.assertEqual(output.count("•"), 2)

    def test_partial_indicators_only_renders_present_categories(self) -> None:
        """Categories that are empty or omitted are not displayed."""
        nlp_data = {
            "social_engineering_indicators": ["Wire transfer request"],
            "urgency_markers": [],
        }
        output = self._render_nlp(nlp_data, max_nlp=3)
        self.assertIn("Social Engineering:", output)
        self.assertIn("Wire transfer request", output)
        self.assertNotIn("Urgency Markers:", output)
        self.assertNotIn("Authority Impersonation:", output)
        self.assertNotIn("Psychological Triggers:", output)
        self.assertNotIn("No NLP threats detected", output)


class TestSafeConsoleUrl(unittest.TestCase):
    """Unit tests for safe_console_url in src.modules.alert_console."""

    def test_clean_url_unchanged(self):
        """Clean URLs without sensitive params or escape codes remain unchanged."""
        from src.modules.alert_console import safe_console_url

        url = "https://example.com/path/to/page?page=1&sort=desc"
        self.assertEqual(safe_console_url(url), url)

    def test_redacts_sensitive_query_parameters(self):
        """Sensitive query parameters are redacted."""
        from src.modules.alert_console import safe_console_url

        url = "https://example.com/api?token=secret123&user=alice&apikey=xyz"
        result = safe_console_url(url)
        self.assertNotIn("secret123", result)
        self.assertNotIn("xyz", result)
        self.assertIn("token=[REDACTED]", result)
        self.assertIn("apikey=[REDACTED]", result)
        self.assertIn("user=alice", result)

    def test_replaces_percent_encoded_redacted_tokens(self):
        """Percent-encoded redacted tokens (%5bREDACTED%5d) are replaced with [REDACTED]."""
        from src.modules.alert_console import safe_console_url

        url = "https://example.com/?auth=%5bREDACTED%5d&key=%5BREDACTED%5D"
        result = safe_console_url(url)
        self.assertNotIn("%5bREDACTED%5d", result)
        self.assertNotIn("%5BREDACTED%5D", result)
        self.assertIn("auth=[REDACTED]", result)
        self.assertIn("key=[REDACTED]", result)

    def test_strips_ansi_escape_sequences(self):
        """ANSI terminal escape sequences embedded in URLs are removed."""
        from src.modules.alert_console import safe_console_url

        url = "https://evil.example.com/" + chr(27) + "[31mevil" + chr(27) + "[0m?token=secret"
        result = safe_console_url(url)
        self.assertNotIn(chr(27), result)
        self.assertNotIn("secret", result)
        self.assertIn("https://evil.example.com/evil?token=[REDACTED]", result)

    def test_sanitizes_csv_formula_injection(self):
        """URLs prefixed with CSV formula triggers are prefixed with a quote."""
        from src.modules.alert_console import safe_console_url

        for prefix in ("=", "+", "-", "@"):
            url = f"{prefix}https://evil.example.com"
            result = safe_console_url(url)
            self.assertTrue(result.startswith("'"), msg=f"Failed for prefix: {prefix}")
            self.assertEqual(result, f"'{url}")

    def test_handles_empty_and_control_characters(self):
        """Empty string returns empty, and control characters/whitespace are normalized."""
        from src.modules.alert_console import safe_console_url

        self.assertEqual(safe_console_url(""), "")
        dirty_url = "https://example.com/" + chr(10) + chr(13) + chr(9) + "resource"
        result = safe_console_url(dirty_url)
        self.assertNotIn(chr(10), result)
        self.assertNotIn(chr(13), result)
        self.assertNotIn(chr(9), result)
        self.assertEqual(result, "https://example.com/   resource")


class TestPrintAnalysisSectionHeader(unittest.TestCase):
    """Unit tests for print_analysis_section_header in alert_console."""

    @staticmethod
    def _render_header(
        title: str, analysis_data: dict, risk_color: str, colors_enabled: bool = False
    ) -> str:
        """Render header via print_analysis_section_header and capture stdout."""
        from src.modules.alert_console import print_analysis_section_header

        captured = StringIO()
        with (
            patch("sys.stdout", captured),
            patch("src.utils.colors.Colors.ENABLED", colors_enabled),
        ):
            print_analysis_section_header(title, analysis_data, risk_color)
        return captured.getvalue()

    def test_known_risk_levels_without_colors(self) -> None:
        """Test formatting of known risk levels (high, medium, low) without colors."""
        scenarios = (
            ("high", "🔴"),
            ("medium", "🟡"),
            ("low", "🟢"),
        )
        for risk_level, expected_symbol in scenarios:
            output = self._render_header(
                "📧 SPAM", {"risk_level": risk_level}, "", colors_enabled=False
            )
            expected = f"│  📧 SPAM: {risk_level.upper()} {expected_symbol}\n"
            self.assertEqual(output, expected)

    def test_missing_risk_level_defaults_to_unknown(self) -> None:
        """When risk_level is omitted, defaults to unknown with neutral symbol."""
        output = self._render_header("🧠 NLP", {}, "", colors_enabled=False)
        self.assertEqual(output, "│  🧠 NLP: UNKNOWN ⚪\n")

    def test_custom_or_unrecognized_risk_level(self) -> None:
        """Unrecognized risk level strings are uppercased and use neutral symbol."""
        output = self._render_header(
            "📎 MEDIA", {"risk_level": "critical"}, "", colors_enabled=False
        )
        self.assertEqual(output, "│  📎 MEDIA: CRITICAL ⚪\n")

    def test_colorized_output_structure(self) -> None:
        """When Colors.ENABLED is True, verify color codes and risk_color border."""
        from src.utils.colors import Colors

        output = self._render_header(
            "📧 SPAM",
            {"risk_level": "high"},
            Colors.RED,
            colors_enabled=True,
        )
        # Left border should be colored with risk_color
        self.assertIn(Colors.colorize("│", Colors.RED), output)
        # Title should be bolded
        self.assertIn(Colors.colorize("📧 SPAM:", Colors.BOLD), output)
        # Risk level should be uppercase and colored in RED
        self.assertIn(Colors.colorize("HIGH", Colors.RED), output)
        # Symbol included
        self.assertIn("🔴", output)


if __name__ == "__main__":
    unittest.main()
