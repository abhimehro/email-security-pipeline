"""
Tests for diagnose_docker_connectivity.py script.
"""

import imaplib
import unittest
from typing import NamedTuple
from unittest.mock import patch

import pytest

import diagnose_docker_connectivity

MOCK_IMAP_SECRET = "mock_value_placeholder"  # nosec B105 - test fixture only


def _disable_all_providers(monkeypatch: pytest.MonkeyPatch) -> None:
    for prefix in ("GMAIL", "OUTLOOK", "PROTON"):
        monkeypatch.setenv(f"{prefix}_ENABLED", "false")


class OutlookTipCase(NamedTuple):
    label: str
    host: str
    email: str
    expect_outlook_tip: bool


class TestDiagnoseDockerConnectivity(unittest.TestCase):
    """Tests for diagnostic checks and the command-line interface."""

    @pytest.fixture(autouse=True)
    def _inject_fixtures(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Provide isolated environment and captured output for each test."""
        self.monkeypatch = monkeypatch
        self.capsys = capsys

    def test_no_accounts_enabled_warns_and_exits_nonzero(self) -> None:
        """Empty results trigger the setup hint and a non-zero exit."""
        _disable_all_providers(self.monkeypatch)

        with (
            patch("diagnose_docker_connectivity.load_dotenv"),
            pytest.raises(SystemExit) as exc_info,
        ):
            diagnose_docker_connectivity.main()

        self.assertEqual(exc_info.value.code, 1)
        captured = self.capsys.readouterr()
        self.assertIn("No email providers enabled in .env", captured.out)

    def test_outlook_configured_runs_connection_test(self) -> None:
        """Outlook diagnostics run with the configured account when enabled."""
        _disable_all_providers(self.monkeypatch)
        self.monkeypatch.setenv("OUTLOOK_ENABLED", "true")
        self.monkeypatch.setenv("OUTLOOK_EMAIL", "user@outlook.com")
        self.monkeypatch.setenv("OUTLOOK_APP_PASSWORD", MOCK_IMAP_SECRET)
        self.monkeypatch.setenv("OUTLOOK_IMAP_SERVER", "outlook.office365.com")
        self.monkeypatch.setenv("OUTLOOK_IMAP_PORT", "993")

        with (
            patch("diagnose_docker_connectivity.load_dotenv"),
            patch.object(
                diagnose_docker_connectivity, "test_connection", return_value=True
            ) as mock_test,
            pytest.raises(SystemExit) as exc_info,
        ):
            diagnose_docker_connectivity.main()

        self.assertEqual(exc_info.value.code, 0)
        self.assertEqual(mock_test.call_count, 1)
        config_arg = mock_test.call_args[0][0]
        self.assertEqual(config_arg.label, "Outlook")
        self.assertEqual(config_arg.email, "user@outlook.com")
        self.assertEqual(config_arg.host, "outlook.office365.com")

    def test_outlook_unconfigured_warns(self) -> None:
        """Outlook enabled without credentials prints a configuration warning."""
        _disable_all_providers(self.monkeypatch)
        self.monkeypatch.setenv("OUTLOOK_ENABLED", "true")
        self.monkeypatch.setenv("OUTLOOK_EMAIL", "")
        self.monkeypatch.setenv("OUTLOOK_APP_PASSWORD", "")

        with (
            patch("diagnose_docker_connectivity.load_dotenv"),
            pytest.raises(SystemExit) as exc_info,
        ):
            diagnose_docker_connectivity.main()

        self.assertEqual(exc_info.value.code, 1)
        captured = self.capsys.readouterr()
        self.assertIn("Outlook credentials not configured", captured.out)

    def _check_imap_error(self, case: OutlookTipCase) -> str:
        """Verify that an IMAP login failure is reported and return its output."""
        config = diagnose_docker_connectivity.ConnectionConfig(
            label=case.label,
            host=case.host,
            port=993,
            email=case.email,
            password=MOCK_IMAP_SECRET,
        )

        with patch.object(
            diagnose_docker_connectivity,
            "_create_imap_client",
            side_effect=imaplib.IMAP4.error("LOGIN failed"),
        ):
            self.assertIs(diagnose_docker_connectivity.test_connection(config), False)

        out = self.capsys.readouterr().out
        self.assertIn("IMAP Error: LOGIN failed", out)
        return out

    def test_imap_error_outlook_tip_behavior(self) -> None:
        """Outlook IMAP errors show the OAuth2 tip; other providers do not."""
        out = self._check_imap_error(
            OutlookTipCase("Outlook", "outlook.office365.com", "test@outlook.com", True)
        )
        self.assertIn(
            "no longer support password authentication (OAuth2 required)", out
        )
        self.assertIn("OUTLOOK_TROUBLESHOOTING.md", out)

        gmail_out = self._check_imap_error(
            OutlookTipCase("Gmail", "imap.gmail.com", "test@gmail.com", False)
        )
        self.assertIn("IMAP Error: LOGIN failed", gmail_out)
        self.assertNotIn("OAuth2", gmail_out)

    def test_help_exits_zero_without_loading_env(self) -> None:
        """--help prints usage and exits 0 before any .env load or IMAP test."""
        with (
            patch("diagnose_docker_connectivity.load_dotenv") as mock_load,
            patch.object(diagnose_docker_connectivity, "test_connection") as mock_test,
            pytest.raises(SystemExit) as exc_info,
        ):
            diagnose_docker_connectivity.main(["--help"])

        self.assertEqual(exc_info.value.code, 0)
        mock_load.assert_not_called()
        mock_test.assert_not_called()
        out = self.capsys.readouterr().out
        self.assertIn("usage: diagnose_docker_connectivity.py", out)
        self.assertIn("Diagnostic script to test email connectivity", out)
        self.assertIn("exit status 2", out)

    def test_unknown_argument_exits_with_usage_error(self) -> None:
        """Unknown flags fail with argparse's usage error instead of running checks."""
        with (
            patch("diagnose_docker_connectivity.load_dotenv") as mock_load,
            pytest.raises(SystemExit) as exc_info,
        ):
            diagnose_docker_connectivity.main(["--bogus"])

        self.assertEqual(exc_info.value.code, 2)
        mock_load.assert_not_called()
        self.assertIn("unrecognized arguments: --bogus", self.capsys.readouterr().err)

    def test_empty_argv_runs_diagnostics(self) -> None:
        """main([]) keeps the normal run path and exit status."""
        _disable_all_providers(self.monkeypatch)

        with (
            patch("diagnose_docker_connectivity.load_dotenv") as mock_load,
            pytest.raises(SystemExit) as exc_info,
        ):
            diagnose_docker_connectivity.main([])

        mock_load.assert_called_once_with(".env")
        self.assertEqual(exc_info.value.code, 1)

    def test_proton_checks_configured_then_fallback(self) -> None:
        """Proton runs the configured SSL connection before STARTTLS fallback."""
        _disable_all_providers(self.monkeypatch)
        self.monkeypatch.setenv("PROTON_ENABLED", "true")
        self.monkeypatch.setenv("PROTON_EMAIL", "user@proton.me")
        self.monkeypatch.setenv("PROTON_APP_PASSWORD", MOCK_IMAP_SECRET)
        self.monkeypatch.delenv("PROTON_IMAP_SERVER", raising=False)
        self.monkeypatch.delenv("PROTON_IMAP_PORT", raising=False)
        self.monkeypatch.delenv("PROTON_VERIFY_SSL", raising=False)

        with (
            patch("diagnose_docker_connectivity.load_dotenv"),
            patch.object(
                diagnose_docker_connectivity,
                "test_connection",
                side_effect=[False, True],
            ) as mock_test,
            pytest.raises(SystemExit) as exc_info,
        ):
            diagnose_docker_connectivity.main([])

        self.assertEqual(exc_info.value.code, 1)
        configs = [call.args[0] for call in mock_test.call_args_list]
        self.assertEqual(
            configs,
            [
                diagnose_docker_connectivity.ConnectionConfig(
                    "Proton Mail Bridge (as configured)",
                    "127.0.0.1",
                    1143,
                    "user@proton.me",
                    MOCK_IMAP_SECRET,
                    use_ssl=True,
                    verify_ssl=True,
                ),
                diagnose_docker_connectivity.ConnectionConfig(
                    "Proton Mail Bridge (STARTTLS fallback)",
                    "127.0.0.1",
                    1143,
                    "user@proton.me",
                    MOCK_IMAP_SECRET,
                    use_ssl=False,
                    verify_ssl=False,
                ),
            ],
        )
        self.assertIn(
            "--- Trying Proton without SSL (STARTTLS) ---",
            self.capsys.readouterr().out,
        )
