"""Credential and configuration validators."""

from typing import List

from src.utils.config import Config


# SECURITY: Generic placeholder keywords that indicate unset credentials.
# Avoids storing actual secrets or provider-specific default passwords.
_GENERIC_PLACEHOLDERS = frozenset(
    {"changeme", "password", "default", "placeholder"}
)


def _is_placeholder_pattern(val: str) -> bool:
    """Return True when *val* matches a dynamic placeholder template.

    Expects a caller-normalized lowercase stripped string. Identifies
    templates such as ``your-*-here`` or ``your-*password*`` without
    relying on specific hardcoded secret strings.

    Args:
        val: Normalized credential candidate.

    Returns:
        True if the value looks like a placeholder template.
    """
    if not isinstance(val, str) or not val:
        return False
    if val.startswith("your-") and val.endswith("-here"):
        return True
    return val.startswith("your-") and "password" in val


def _is_placeholder_password(password: str) -> bool:
    """Return True when *password* is empty or a known placeholder.

    Avoids storing hardcoded default passwords in source code.

    Args:
        password: Raw credential value from configuration.

    Returns:
        True if the value should be treated as unset/default.
    """
    if not password or not str(password).strip():
        return True

    val = str(password).strip().lower()
    if val in _GENERIC_PLACEHOLDERS:
        return True
    return _is_placeholder_pattern(val)


def check_default_credentials(config: Config) -> List[str]:
    """Return errors when enabled accounts still use example defaults.

    Args:
        config: Loaded application configuration.

    Returns:
        A list of human-readable error messages (empty when clean).
    """
    errors = []

    # Default values from .env.example
    DEFAULT_EMAILS = [
        "your-email@gmail.com",
        "your-email@outlook.com",
        "your-email@pm.me",
    ]
    DEFAULT_WEBHOOK = "https://your-webhook-url.com/alerts"
    DEFAULT_SLACK = "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

    # Check Email Accounts
    for account in config.email_accounts:
        if account.enabled:
            if account.email in DEFAULT_EMAILS:
                errors.append(
                    f"{account.provider.title()} account enabled but uses default email: {account.email}"
                )
            if _is_placeholder_password(account.app_password):
                errors.append(
                    f"{account.provider.title()} account enabled but uses default password"
                )

    # Check Alerts
    if config.alerts.webhook_enabled and config.alerts.webhook_url == DEFAULT_WEBHOOK:
        errors.append("Webhook alerts enabled but uses default URL")

    if config.alerts.slack_enabled and config.alerts.slack_webhook == DEFAULT_SLACK:
        errors.append("Slack alerts enabled but uses default Webhook URL")

    return errors
