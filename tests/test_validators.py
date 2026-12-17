"""Unit tests for credential and configuration validators."""

import unittest
from unittest.mock import MagicMock, Mock

from src.utils.config import AlertConfig, Config, EmailAccountConfig
from src.utils.validators import (
    _is_placeholder_password,
    _is_placeholder_pattern,
    check_default_credentials,
)

SCENARIOS = [
    (
        "no_defaults_clean",
        True,
        "safe@domain.org",
        "mock_pass_val",
        False,
        None,
        False,
        None,
        [],
    ),
    (
        "default_email",
        True,
        "your-email@gmail.com",
        "mock_pass_val",
        False,
        None,
        False,
        None,
        ["Gmail account enabled but uses default email: your-email@gmail.com"],
    ),
    (
        "default_password",
        True,
        "safe@domain.org",
        "your-app-password-here",
        False,
        None,
        False,
        None,
        ["Gmail account enabled but uses default password"],
    ),
    (
        "disabled_account_ignored",
        False,
        "your-email@gmail.com",
        "your-app-password-here",
        False,
        None,
        False,
        None,
        [],
    ),
    (
        "default_webhook",
        None,
        None,
        None,
        True,
        "https://your-webhook-url.com/alerts",
        False,
        None,
        ["Webhook alerts enabled but uses default URL"],
    ),
    (
        "default_slack",
        None,
        None,
        None,
        False,
        None,
        True,
        "https://hooks.slack.com/services/YOUR/WEBHOOK/URL",
        ["Slack alerts enabled but uses default Webhook URL"],
    ),
    (
        "multiple_errors",
        True,
        "your-email@gmail.com",
        "your-app-password-here",
        True,
        "https://your-webhook-url.com/alerts",
        True,
        "https://hooks.slack.com/services/YOUR/WEBHOOK/URL",
        [
            "Gmail account enabled but uses default email: your-email@gmail.com",
            "Gmail account enabled but uses default password",
            "Webhook alerts enabled but uses default URL",
            "Slack alerts enabled but uses default Webhook URL",
        ],
    ),
    (
        "bridge_placeholder_password",
        True,
        "safe@domain.org",
        "your-bridge-password-here",
        False,
        None,
        False,
        None,
        ["Gmail account enabled but uses default password"],
    ),
    (
        "empty_password",
        True,
        "safe@domain.org",
        "",
        False,
        None,
        False,
        None,
        ["Gmail account enabled but uses default password"],
    ),
    (
        "whitespace_password",
        True,
        "safe@domain.org",
        "   ",
        False,
        None,
        False,
        None,
        ["Gmail account enabled but uses default password"],
    ),
    (
        "readme_placeholder_password",
        True,
        "safe@domain.org",
        "your-app-password",
        False,
        None,
        False,
        None,
        ["Gmail account enabled but uses default password"],
    ),
    (
        "generic_placeholder_password",
        True,
        "safe@domain.org",
        "changeme",
        False,
        None,
        False,
        None,
        ["Gmail account enabled but uses default password"],
    ),
]


class TestValidators(unittest.TestCase):
    """Test suite for credential validation routines."""

    def setUp(self):
        """Set up mock configuration for validator tests."""
        self.config = MagicMock(spec=Config)
        self.config.email_accounts = []
        self.config.alerts = MagicMock(spec=AlertConfig)
        self.config.alerts.webhook_enabled = False
        self.config.alerts.slack_enabled = False

    def test_check_default_credentials(self):
        """Test detection of default example credentials across providers."""
        for (
            name,
            acc_enabled,
            acc_email,
            acc_pw,
            wh_enabled,
            wh_url,
            sl_enabled,
            sl_url,
            expected,
        ) in SCENARIOS:
            with self.subTest(scenario=name):
                self.config.email_accounts = (
                    [
                        Mock(
                            spec=EmailAccountConfig,
                            enabled=acc_enabled,
                            email=acc_email,
                            app_password=acc_pw,
                            provider="gmail",
                        )
                    ]
                    if acc_email is not None
                    else []
                )
                self.config.alerts.webhook_enabled = wh_enabled
                self.config.alerts.webhook_url = wh_url
                self.config.alerts.slack_enabled = sl_enabled
                self.config.alerts.slack_webhook = sl_url

                errors = check_default_credentials(self.config)
                self.assertEqual(errors, expected)

    def test_is_placeholder_password(self):
        """Test dynamic placeholder pattern matching for passwords."""
        self.assertTrue(_is_placeholder_password(""))
        self.assertTrue(_is_placeholder_password("   "))
        self.assertTrue(_is_placeholder_password("your-app-password-here"))
        self.assertTrue(_is_placeholder_password("your-bridge-password-here"))
        self.assertTrue(_is_placeholder_password("YOUR-PASSWORD-HERE"))
        self.assertTrue(_is_placeholder_password("your-app-password"))
        self.assertTrue(_is_placeholder_password("your-bridge-password"))
        self.assertTrue(_is_placeholder_password("your-16-char-app-password"))
        self.assertTrue(_is_placeholder_password("changeme"))
        self.assertTrue(_is_placeholder_password("password"))
        self.assertTrue(_is_placeholder_password("default"))
        self.assertTrue(_is_placeholder_password("placeholder"))
        self.assertFalse(_is_placeholder_password("valid-app-token-1234"))
        self.assertFalse(_is_placeholder_password("my-secret-key"))

    def test_is_placeholder_pattern_rejects_non_strings(self):
        """Guard against unnormalized callers of the pattern helper."""
        self.assertFalse(_is_placeholder_pattern(""))
        self.assertFalse(_is_placeholder_pattern(None))  # type: ignore[arg-type]
        self.assertTrue(_is_placeholder_pattern("your-app-password-here"))


if __name__ == "__main__":
    unittest.main()
