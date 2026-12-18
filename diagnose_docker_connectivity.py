#!/usr/bin/env python3
"""
Diagnostic script to test email connectivity from within Docker container context.
This helps identify whether issues are credential-based or network/SSL-based.
"""

import argparse
import imaplib
import os
import ssl
import sys
from dataclasses import dataclass
from typing import NoReturn

from dotenv import load_dotenv

from src.utils.colors import Colors
from src.utils.security_validators import validate_mail_server_host


@dataclass
class ConnectionConfig:
    label: str
    host: str
    port: int
    email: str
    password: str
    use_ssl: bool = True
    verify_ssl: bool = True


def _create_ssl_context(verify_ssl: bool):
    """Create an SSL context, optionally disabling certificate verification."""
    if verify_ssl:
        return ssl.create_default_context()

    print(Colors.colorize("⚠  SSL verification DISABLED", Colors.YELLOW))
    return ssl._create_unverified_context()  # nosec B323


def _print_pending(msg: str) -> None:
    """Print immediate visual pending indicator before blocking network operations."""
    if sys.stdout.isatty():
        sys.stdout.write(f"  ⏳ {msg} ...\r")
        sys.stdout.flush()
    else:
        print(f"  ⏳ {msg} ...")


def _clear_pending() -> None:
    """Clear pending line in interactive TTY environments."""
    if sys.stdout.isatty():
        sys.stdout.write("\r\033[K")
        sys.stdout.flush()


def _create_imap_client(config: ConnectionConfig):
    """Create an IMAP client based on SSL/STARTTLS configuration."""
    if config.use_ssl:
        context = _create_ssl_context(config.verify_ssl)
        _print_pending(f"Connecting to {config.host}:{config.port} with SSL")
        return imaplib.IMAP4_SSL(
            config.host, config.port, ssl_context=context, timeout=30
        )

    _print_pending(f"Connecting to {config.host}:{config.port} without SSL")
    imap = imaplib.IMAP4(config.host, config.port, timeout=30)
    _print_pending("Upgrading to TLS")
    imap.starttls(ssl_context=_create_ssl_context(config.verify_ssl))
    return imap


def test_connection(config: ConnectionConfig):
    """Test IMAP connection with detailed diagnostics."""
    try:
        config.host = validate_mail_server_host(config.host)
    except ValueError as e:
        print(f"\n{'='*60}")
        print(f"Testing: {config.label}")
        print(Colors.colorize(f"✖ Security Error: {e}", Colors.RED))
        print(f"{'='*60}")
        return False

    print(f"\n{'='*60}")
    print(f"Testing: {config.label}")
    print(f"Host: {config.host}:{config.port}")
    print(f"Email: {config.email}")
    print(f"SSL: {config.use_ssl}, Verify: {config.verify_ssl}")
    print(f"{'='*60}")

    try:
        imap = _create_imap_client(config)
        _clear_pending()
        print(Colors.colorize("✔ Connection established", Colors.GREEN))
        _print_pending(f"Logging in as {config.email}")

        imap.login(config.email, config.password)
        _clear_pending()
        print(Colors.colorize("✔ SUCCESS - Authentication successful!", Colors.GREEN))

        # Try to list folders
        _print_pending("Listing folders")
        status, folders = imap.list()
        _clear_pending()
        if status == "OK":
            print(Colors.colorize(f"✔ Found {len(folders)} folders", Colors.GREEN))

        imap.logout()
        return True

    except imaplib.IMAP4.error as e:
        _clear_pending()
        print(Colors.colorize(f"✖ IMAP Error: {e}", Colors.RED))
        if config.label.startswith("Outlook"):
            print(
                Colors.colorize(
                    "   Tip: Personal Outlook accounts no longer support password "
                    "authentication (OAuth2 required).",
                    Colors.YELLOW,
                )
            )
            print(
                "   See "
                + Colors.colorize("OUTLOOK_TROUBLESHOOTING.md", Colors.CYAN)
                + "; for now, disable Outlook or use Gmail/Proton."
            )
    except ssl.SSLError as e:
        _clear_pending()
        print(Colors.colorize(f"✖ SSL Error: {e}", Colors.RED))
        print(f"   Error type: {type(e).__name__}")
        print(f"   Error args: {e.args}")
    except Exception as e:
        _clear_pending()
        print(Colors.colorize(f"✖ Unexpected Error: {e}", Colors.RED))
        print(f"   Error type: {type(e).__name__}")

    return False


def _build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI parser so ``--help`` works without touching .env or IMAP."""
    return argparse.ArgumentParser(
        prog="diagnose_docker_connectivity.py",
        description=(
            "Diagnostic script to test email connectivity from within Docker "
            "container context. Reads provider settings from .env in the "
            "current directory."
        ),
        epilog=(
            "Takes no options besides -h/--help. Unrecognized arguments are "
            "rejected with a usage error (exit status 2)."
        ),
    )


def main(argv: list[str] | None = None) -> NoReturn:
    # No options yet: parse only so --help/-h exit cleanly and unknown args fail
    # fast (exit 2). argv=None means "no CLI args" (programmatic/test callers);
    # the __main__ entry point passes sys.argv[1:] explicitly.
    _build_arg_parser().parse_args([] if argv is None else argv)

    # Load environment
    load_dotenv(".env")

    print("Email Security Pipeline - Connection Diagnostics")
    print(f"Python SSL version: {ssl.OPENSSL_VERSION}")
    print(f"TLS support: {ssl.HAS_TLSv1_2}, {ssl.HAS_TLSv1_3}")

    results = []

    # Test Gmail
    if os.getenv("GMAIL_ENABLED", "").lower() == "true":
        gmail_email = os.getenv("GMAIL_EMAIL", "")
        gmail_password = os.getenv("GMAIL_APP_PASSWORD", "")

        if gmail_email and gmail_password:
            results.append(
                test_connection(
                    ConnectionConfig(
                        "Gmail",
                        os.getenv("GMAIL_IMAP_SERVER") or "imap.gmail.com",
                        int(os.getenv("GMAIL_IMAP_PORT", "993")),
                        gmail_email,
                        gmail_password,
                        use_ssl=True,
                        verify_ssl=True,
                    )
                )
            )
        else:
            print(
                Colors.colorize("\n⚠  Gmail credentials not configured", Colors.YELLOW)
            )

    # Test Outlook
    if os.getenv("OUTLOOK_ENABLED", "").lower() == "true":
        outlook_email = os.getenv("OUTLOOK_EMAIL", "")
        outlook_password = os.getenv("OUTLOOK_APP_PASSWORD", "")

        if outlook_email and outlook_password:
            results.append(
                test_connection(
                    ConnectionConfig(
                        "Outlook",
                        os.getenv("OUTLOOK_IMAP_SERVER") or "outlook.office365.com",
                        int(os.getenv("OUTLOOK_IMAP_PORT", "993")),
                        outlook_email,
                        outlook_password,
                        use_ssl=True,
                        verify_ssl=True,
                    )
                )
            )
        else:
            print(
                Colors.colorize(
                    "\n⚠  Outlook credentials not configured", Colors.YELLOW
                )
            )

    # Test Proton with SSL verification
    if os.getenv("PROTON_ENABLED", "").lower() == "true":
        proton_email = os.getenv("PROTON_EMAIL", "")
        proton_password = os.getenv("PROTON_APP_PASSWORD", "")
        proton_server = os.getenv("PROTON_IMAP_SERVER") or "127.0.0.1"
        proton_port = int(os.getenv("PROTON_IMAP_PORT", "1143"))

        if proton_email and proton_password:
            # First try with verification disabled (as configured)
            verify = os.getenv("PROTON_VERIFY_SSL", "true").lower() != "false"
            results.append(
                test_connection(
                    ConnectionConfig(
                        "Proton Mail Bridge (as configured)",
                        proton_server,
                        proton_port,
                        proton_email,
                        proton_password,
                        use_ssl=True,
                        verify_ssl=verify,
                    )
                )
            )

            # Also try without SSL entirely (STARTTLS fallback)
            print("\n--- Trying Proton without SSL (STARTTLS) ---")
            results.append(
                test_connection(
                    ConnectionConfig(
                        "Proton Mail Bridge (STARTTLS fallback)",
                        proton_server,
                        proton_port,
                        proton_email,
                        proton_password,
                        use_ssl=False,
                        verify_ssl=False,
                    )
                )
            )
        else:
            print(
                Colors.colorize("\n⚠  Proton credentials not configured", Colors.YELLOW)
            )

    if not results:
        print(Colors.colorize("\n⚠  No email providers enabled in .env", Colors.YELLOW))
        print(
            "   Run "
            + Colors.colorize("python src/utils/setup_wizard.py", Colors.CYAN)
            + " to configure an email account."
        )

    print("\n" + "=" * 60)
    print("Diagnostics complete")
    print("=" * 60)

    sys.exit(0 if (results and all(results)) else 1)


if __name__ == "__main__":
    main(sys.argv[1:])
