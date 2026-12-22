"""
Tests for diagnose_docker_connectivity.py script.
"""

import imaplib
import unittest
from unittest.mock import patch

import pytest

import diagnose_docker_connectivity

MOCK_IMAP_SECRET = "mock_value_placeholder"  # nosec B105 - test fixture only
_CHECK = unittest.TestCase()


def _disable_all_providers(monkeypatch: pytest.MonkeyPatch) -> None:
    for prefix in ("GMAIL", "OUTLOOK", "PROTON"):
        monkeypatch.setenv(f"{prefix}_ENABLED", "false")


def test_no_accounts_enabled_warns_and_exits_nonzero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Empty results trigger the setup hint and a non-zero exit."""
    _disable_all_providers(monkeypatch)

    with (
        patch("diagnose_docker_connectivity.load_dotenv"),
        pytest.raises(SystemExit) as exc_info,
    ):
        diagnose_docker_connectivity.main()

    _CHECK.assertEqual(exc_info.value.code, 1)
    captured = capsys.readouterr()
    _CHECK.assertIn("No email providers enabled in .env", captured.out)


def test_outlook_configured_runs_connection_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Outlook diagnostics run with the configured account when enabled."""
    _disable_all_providers(monkeypatch)
    monkeypatch.setenv("OUTLOOK_ENABLED", "true")
    monkeypatch.setenv("OUTLOOK_EMAIL", "user@outlook.com")
    monkeypatch.setenv("OUTLOOK_APP_PASSWORD", MOCK_IMAP_SECRET)
    monkeypatch.setenv("OUTLOOK_IMAP_SERVER", "outlook.office365.com")
    monkeypatch.setenv("OUTLOOK_IMAP_PORT", "993")

    with (
        patch("diagnose_docker_connectivity.load_dotenv"),
        patch.object(
            diagnose_docker_connectivity, "test_connection", return_value=True
        ) as mock_test,
        pytest.raises(SystemExit) as exc_info,
    ):
        diagnose_docker_connectivity.main()

    _CHECK.assertEqual(exc_info.value.code, 0)
    _CHECK.assertEqual(mock_test.call_count, 1)
    config_arg = mock_test.call_args[0][0]
    _CHECK.assertEqual(config_arg.label, "Outlook")
    _CHECK.assertEqual(config_arg.email, "user@outlook.com")
    _CHECK.assertEqual(config_arg.host, "outlook.office365.com")


def test_outlook_unconfigured_warns(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Outlook enabled without credentials prints a configuration warning."""
    _disable_all_providers(monkeypatch)
    monkeypatch.setenv("OUTLOOK_ENABLED", "true")
    monkeypatch.setenv("OUTLOOK_EMAIL", "")
    monkeypatch.setenv("OUTLOOK_APP_PASSWORD", "")

    with (
        patch("diagnose_docker_connectivity.load_dotenv"),
        pytest.raises(SystemExit) as exc_info,
    ):
        diagnose_docker_connectivity.main()

    _CHECK.assertEqual(exc_info.value.code, 1)
    captured = capsys.readouterr()
    _CHECK.assertIn("Outlook credentials not configured", captured.out)


@pytest.mark.parametrize(
    ("label", "host", "email", "expect_outlook_tip"),
    [
        ("Outlook", "outlook.office365.com", "test@outlook.com", True),
        ("Gmail", "imap.gmail.com", "test@gmail.com", False),
    ],
)
def test_imap_error_outlook_tip_behavior(
    capsys: pytest.CaptureFixture[str],
    label: str,
    host: str,
    email: str,
    expect_outlook_tip: bool,
) -> None:
    """Outlook IMAP errors show the OAuth2 tip; other providers do not."""
    config = diagnose_docker_connectivity.ConnectionConfig(
        label=label,
        host=host,
        port=993,
        email=email,
        password=MOCK_IMAP_SECRET,
    )

    with patch.object(
        diagnose_docker_connectivity,
        "_create_imap_client",
        side_effect=imaplib.IMAP4.error("LOGIN failed"),
    ):
        _CHECK.assertFalse(diagnose_docker_connectivity.test_connection(config))

    out = capsys.readouterr().out
    _CHECK.assertIn("IMAP Error: LOGIN failed", out)
    if expect_outlook_tip:
        _CHECK.assertIn(
            "no longer support password authentication (OAuth2 required)", out
        )
        _CHECK.assertIn("OUTLOOK_TROUBLESHOOTING.md", out)
    else:
        _CHECK.assertNotIn("OAuth2", out)


def test_help_exits_zero_without_loading_env(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--help prints usage and exits 0 before any .env load or IMAP test."""
    with (
        patch("diagnose_docker_connectivity.load_dotenv") as mock_load,
        patch.object(diagnose_docker_connectivity, "test_connection") as mock_test,
        pytest.raises(SystemExit) as exc_info,
    ):
        diagnose_docker_connectivity.main(["--help"])

    _CHECK.assertEqual(exc_info.value.code, 0)
    mock_load.assert_not_called()
    mock_test.assert_not_called()
    out = capsys.readouterr().out
    _CHECK.assertIn("usage: diagnose_docker_connectivity.py", out)
    _CHECK.assertIn("Diagnostic script to test email connectivity", out)
    _CHECK.assertIn("exit status 2", out)


def test_unknown_argument_exits_with_usage_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unknown flags fail with argparse's usage error instead of running checks."""
    with (
        patch("diagnose_docker_connectivity.load_dotenv") as mock_load,
        pytest.raises(SystemExit) as exc_info,
    ):
        diagnose_docker_connectivity.main(["--bogus"])

    _CHECK.assertEqual(exc_info.value.code, 2)
    mock_load.assert_not_called()
    _CHECK.assertIn("unrecognized arguments: --bogus", capsys.readouterr().err)


def test_empty_argv_runs_diagnostics(monkeypatch: pytest.MonkeyPatch) -> None:
    """main([]) keeps the normal run path and exit status."""
    _disable_all_providers(monkeypatch)

    with (
        patch("diagnose_docker_connectivity.load_dotenv") as mock_load,
        pytest.raises(SystemExit) as exc_info,
    ):
        diagnose_docker_connectivity.main([])

    mock_load.assert_called_once_with(".env")
    _CHECK.assertEqual(exc_info.value.code, 1)
