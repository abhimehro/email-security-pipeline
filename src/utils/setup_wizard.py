import argparse
import getpass
import logging
import os
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    # Static-only alias: the runtime name below may be rebound to None.
    from src.utils.config import EmailAccountConfig as _AccountConfig

# Check if Colors is available in the expected path, otherwise mock it
try:
    from src.utils.colors import Colors
except ImportError:

    class Colors:
        ENABLED = False
        RESET = ""
        BOLD = ""
        CYAN = ""
        GREEN = ""
        YELLOW = ""
        RED = ""
        GREY = ""

        @classmethod
        def colorize(cls, text, color):
            return text


class WizardSkipped(Exception):
    """Raised when the user intentionally skips interactive setup."""


try:
    from src.utils.security_validators import is_safe_email
except ImportError:
    # Allow running this file directly from src/utils/ when the package root
    # is not on sys.path (the module only depends on the standard library).
    from security_validators import is_safe_email

try:
    from src.modules.imap_connection import IMAPConnection
    from src.utils.config import EmailAccountConfig
    from src.utils.ui import Spinner
except ImportError:
    # If these imports fail, we might be in a constrained environment
    # or running standalone without full context. We can't verify credentials.
    EmailAccountConfig = None
    IMAPConnection = None
    Spinner = None

# Centralized Outlook troubleshooting tip to avoid duplication/drift
OUTLOOK_AUTH_ERROR_TIP = Colors.colorize(
    "Tip: Personal Outlook accounts NO LONGER support App Passwords.", Colors.YELLOW
)

# Provider chosen when the user just presses Enter at the provider prompt.
DEFAULT_PROVIDER_CHOICE = "1"  # Gmail (Recommended)


def _is_valid_email(email: str) -> bool:
    """Check if the email format is valid."""
    return is_safe_email(email)


def _styled_input(prompt: str) -> str:
    """Helper to conditionally apply BOLD styling to user input."""
    if Colors.ENABLED:
        prompt += Colors.BOLD

    try:
        val = input(prompt).strip()
    except EOFError:
        print()  # Print newline since input was interrupted
        raise KeyboardInterrupt()
    except KeyboardInterrupt:
        print()  # Print newline since input was interrupted
        raise
    finally:
        if Colors.ENABLED:
            import sys

            sys.stdout.write(Colors.RESET)
            sys.stdout.flush()

    return val


def _get_provider_connection_config(
    email: str, app_password: str, provider_choice: str
) -> "_AccountConfig | None":
    """Construct connection configuration for the chosen provider."""
    if not EmailAccountConfig:
        return None

    provider_settings = {
        "1": ("imap.gmail.com", 993, "gmail", True),
        "2": ("127.0.0.1", 1143, "proton", True),
        "3": ("outlook.office365.com", 993, "outlook", True),
    }

    if provider_choice not in provider_settings:
        return None

    imap_server, imap_port, provider, use_ssl = provider_settings[provider_choice]
    return EmailAccountConfig(
        enabled=True,
        email=email,
        imap_server=imap_server,
        imap_port=imap_port,
        app_password=app_password,
        folders=["INBOX"],
        provider=provider,
        use_ssl=use_ssl,
    )


def _verify_imap_connection(config: "_AccountConfig") -> bool:
    """Execute the network connection test to verify IMAP credentials.

    Logging is suppressed during the check and the caller's previous
    ``logging.disable`` level is restored afterwards. ``disconnect()`` always
    runs, because ``IMAPConnection.connect()`` keeps the socket open when
    login fails; ``disconnect()`` no-ops without a connection and swallows
    logout errors.
    """
    if IMAPConnection is None:
        return True  # Cannot verify; same fallback as _test_connection
    previous_disable = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    conn = None
    try:
        conn = IMAPConnection(config)
        return bool(conn.connect())
    finally:
        try:
            if conn is not None:
                conn.disconnect()
        finally:
            # Restore even if Ctrl+C interrupts the network LOGOUT, since the
            # wizard catches KeyboardInterrupt and the process keeps running.
            logging.disable(previous_disable)


def _test_connection(email: str, app_password: str, provider_choice: str) -> bool:
    """Test the connection with provided credentials."""
    if not (EmailAccountConfig and IMAPConnection and Spinner):
        return True  # Cannot verify, assume valid to proceed

    config = _get_provider_connection_config(email, app_password, provider_choice)
    if config is None:
        return True  # Unrecognized provider choice, assume valid to proceed

    print()  # Add visual spacing before verification

    try:
        with Spinner("Verifying credentials...") as spinner:
            success = _verify_imap_connection(config)
            if success:
                spinner.success("Connection successful!")
            else:
                spinner.fail("Connection failed.")

        if not success:
            if provider_choice == "3":
                print(OUTLOOK_AUTH_ERROR_TIP)
            return False

        return True

    except Exception as e:
        # Mask credentials in any uncaught error message before printing
        error_msg = str(e).replace(app_password, "***") if app_password else str(e)
        print(
            Colors.colorize(
                "✖ " + f"Error during connection test: {error_msg}", Colors.RED
            )
        )
        if provider_choice == "3":
            print(OUTLOOK_AUTH_ERROR_TIP)
        return False


def _select_provider() -> str:
    """Prompt user to select an email provider."""
    print(
        "\n" + Colors.colorize("Step 1 of 2: Choose your email provider", Colors.CYAN)
    )
    print(
        f"  {Colors.colorize('1.', Colors.BOLD)} Gmail {Colors.colorize('(Recommended)', Colors.GREEN)}"
    )
    print(
        f"  {Colors.colorize('2.', Colors.BOLD)} Proton Mail {Colors.colorize('(Requires Bridge)', Colors.GREY)}"
    )
    print(
        f"  {Colors.colorize('3.', Colors.BOLD)} Outlook {Colors.colorize('(Business Only)', Colors.YELLOW)}"
    )
    print(
        f"  {Colors.colorize('4.', Colors.BOLD)} Skip {Colors.colorize('(Manually edit .env)', Colors.GREY)}"
    )

    choices_map = {
        "1": "1",
        "gmail": "1",
        "2": "2",
        "proton": "2",
        "proton mail": "2",
        "protonmail": "2",
        "3": "3",
        "outlook": "3",
        "4": "4",
        "skip": "4",
    }

    while True:
        try:
            prompt = (
                "\n"
                + Colors.colorize("? ", Colors.CYAN)
                + Colors.colorize("Select provider ", Colors.BOLD)
                + Colors.colorize(
                    f"[1-4, default: {DEFAULT_PROVIDER_CHOICE}]", Colors.GREY
                )
                + Colors.colorize(": ", Colors.BOLD)
            )
            choice = _styled_input(prompt).lower()
            if choice in ("q", "quit", "exit"):
                raise KeyboardInterrupt()
            if choice == "":
                choice = DEFAULT_PROVIDER_CHOICE
            if choice in choices_map:
                return choices_map[choice]
            print(
                Colors.colorize("✖ " + "Invalid choice. ", Colors.RED)
                + Colors.colorize(
                    "Please enter a number (1-4) or provider name.", Colors.YELLOW
                )
            )
        except EOFError:
            return "4"


def _prompt_for_email(provider_name: str) -> str:
    """Prompt for a valid email address."""
    while True:
        prompt = (
            Colors.colorize("? ", Colors.CYAN)
            + Colors.colorize(f"Enter your {provider_name} email address ", Colors.BOLD)
            + Colors.colorize("(e.g. user@domain.com) ", Colors.GREY)
            + Colors.colorize("*", Colors.RED)
            + Colors.colorize(": ", Colors.BOLD)
        )
        email = _styled_input(prompt)
        if not email:
            print(
                Colors.colorize("✖ " + "Email is required. ", Colors.RED)
                + Colors.colorize("Please provide an email address.", Colors.YELLOW)
            )
            continue

        if _is_valid_email(email):
            return email

        print(
            Colors.colorize("✖ " + "Invalid email format. ", Colors.RED)
            + Colors.colorize(
                "Please enter a valid email address (e.g., user@example.com).",
                Colors.YELLOW,
            )
        )


def _print_provider_help(choice: str) -> None:
    """Print context-specific help for the selected provider."""
    if choice == "1":  # Gmail
        print(
            "\n"
            + Colors.colorize(
                "Note: Use an App Password, not your login password.\nGenerate one at: Google Account -> Security -> 2-Step Verification -> App passwords",
                Colors.GREY,
            )
        )
    elif choice == "2":  # Proton
        print(
            "\n"
            + Colors.colorize(
                "Note: Use the password generated by Proton Mail Bridge.\nFind it in: Proton Mail Bridge app -> Mailbox details",
                Colors.GREY,
            )
        )
    elif choice == "3":  # Outlook
        print(
            "\n"
            + Colors.colorize(
                "Note: Personal Outlook accounts are not supported.\nBusiness accounts may require an App Password if MFA is enabled.",
                Colors.GREY,
            )
        )


def _prompt_for_password(provider_name: str) -> str:
    """Prompt user for an app password, handling visual styling and empty inputs."""
    prompt = (
        Colors.colorize("? ", Colors.CYAN)
        + Colors.colorize(f"Enter your {provider_name} app password ", Colors.BOLD)
        + Colors.colorize("(typing will be hidden) ", Colors.GREY)
        + Colors.colorize("*", Colors.RED)
        + Colors.colorize(": ", Colors.BOLD)
    )

    if Colors.ENABLED:
        prompt += Colors.BOLD

    def _get_input() -> str:
        try:
            return getpass.getpass(prompt).strip()
        except EOFError:
            print()  # Print newline since input was interrupted
            raise KeyboardInterrupt()
        except KeyboardInterrupt:
            print()  # Print newline since input was interrupted
            raise
        finally:
            if Colors.ENABLED:
                import sys

                sys.stdout.write(Colors.RESET)
                sys.stdout.flush()

    app_secret = _get_input()
    while not app_secret:
        print(
            Colors.colorize("✖ " + "Password is required. ", Colors.RED)
            + Colors.colorize("Please provide a password.", Colors.YELLOW)
        )
        app_secret = _get_input()

    return app_secret


def _get_credentials(choice: str, provider_name: str) -> tuple[str, str]:
    """Prompt user for email and app secret."""
    print(
        "\n"
        + Colors.colorize(
            f"Step 2 of 2: Configure {provider_name} Credentials", Colors.CYAN
        )
    )

    try:
        while True:  # Outer loop for retry mechanism
            email = _prompt_for_email(provider_name)

            _print_provider_help(choice)
            app_secret = _prompt_for_password(provider_name)

            # Test the connection immediately
            if _test_connection(email, app_secret, choice):
                return email, app_secret

            # If connection failed, ask user how to proceed
            print(
                "\n"
                + Colors.colorize(
                    "Connection failed. Would you like to try entering credentials again?",
                    Colors.YELLOW,
                )
            )
            print(
                f"  {Colors.colorize('y:', Colors.BOLD)} Try again {Colors.colorize('(Recommended)', Colors.GREEN)}"
            )
            print(
                f"  {Colors.colorize('n:', Colors.BOLD)} Proceed anyway {Colors.colorize('(Skip verification)', Colors.YELLOW)}"
            )

            prompt = (
                Colors.colorize("? ", Colors.CYAN)
                + Colors.colorize("Retry? ", Colors.BOLD)
                + Colors.colorize("[Y/n]", Colors.GREY)
                + Colors.colorize(" ", Colors.BOLD)
            )
            retry = _styled_input(prompt).lower()
            if retry not in ("", "y", "yes"):
                print(
                    Colors.colorize(
                        "Proceeding with entered credentials (unverified).", Colors.GREY
                    )
                )
                return email, app_secret

            # Loop continues to ask for email/password again
            print("\n" + Colors.colorize("Let's try again...", Colors.CYAN))

    except EOFError:
        return "", ""


def _generate_config_content(
    template_content: str, provider_key: str, email: str, app_secret: str
) -> str:
    """Generate configuration content by replacing template variables."""
    # SECURITY: Strip newlines to prevent .env injection
    safe_email = email.replace("\n", "").replace("\r", "")
    safe_secret = app_secret.replace("\n", "").replace("\r", "")
    content = template_content

    # Helper to disable other providers
    all_providers = ["GMAIL", "PROTON", "OUTLOOK"]
    for provider in all_providers:
        if provider == provider_key:
            content = re.sub(
                f"{provider}_ENABLED=.*", lambda _: f"{provider}_ENABLED=true", content
            )
        else:
            content = re.sub(
                f"{provider}_ENABLED=.*", lambda _: f"{provider}_ENABLED=false", content
            )

    # Set email for selected provider
    content = re.sub(
        f"{provider_key}_EMAIL=.*", lambda _: f"{provider_key}_EMAIL={safe_email}", content
    )
    # Set app_secret safely
    content = re.sub(
        f"{provider_key}_APP_PASSWORD=.*",
        lambda _: f"{provider_key}_APP_PASSWORD={safe_secret}",
        content,
    )

    return content


def _print_manual_setup_instructions(
    config_file: str = ".env", template_file: str = ".env.example"
) -> None:
    """Helper to print consistent remediation instructions for manual setup."""
    print("\n" + Colors.colorize("To configure manually, run:", Colors.YELLOW))
    print(f"  {Colors.colorize(f'cp {template_file} {config_file}', Colors.CYAN)}")


def _validate_config_path(config_file: str) -> Path | None:
    """Validate the configuration file path securely."""
    if "\0" in config_file:
        print(
            Colors.colorize(
                "✖ " + f"Error: Invalid configuration file path '{config_file}'. ",
                Colors.RED,
            )
            + Colors.colorize("Ensure the path contains no null bytes.", Colors.YELLOW)
        )
        return None

    candidate_name = Path(config_file).name
    if (
        not candidate_name
        or candidate_name in (".", "..")
        or candidate_name != config_file
    ):
        print(
            Colors.colorize(
                "✖ " + f"Error: Unsafe configuration file path '{config_file}'. ",
                Colors.RED,
            )
            + Colors.colorize("Use a filename only.", Colors.YELLOW)
        )
        return None

    return (Path.cwd() / candidate_name).resolve()


def _exit_with_error(message: str) -> None:
    """Helper to print a colored error message and exit."""
    print("\n" + Colors.colorize("✖ " + message, Colors.RED))
    import sys

    sys.exit(1)


def _set_file_permissions(fd: int) -> None:
    """Set file permissions securely to prevent TOCTOU vulnerabilities."""
    try:
        os.fchmod(fd, 0o600)
    except (AttributeError, OSError, NotImplementedError):
        try:
            # Some platforms support os.chmod(fd, mode)
            os.chmod(fd, 0o600)
        except (AttributeError, OSError, NotImplementedError, TypeError):
            # Fail securely if atomic operations are unavailable
            _exit_with_error(
                "Error: Cannot securely set file permissions on this platform."
            )


def _write_config_file(
    config_file: str, new_content: str, template_file: str = ".env.example"
) -> bool:
    """Helper to write the configuration to a file securely."""
    config_path = _validate_config_path(config_file)
    if not config_path:
        return False

    try:
        # Create file with restrictive permissions (600)
        # Using os.open to set mode atomically if possible, or chmod after
        fd = os.open(
            str(config_path),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )

        # os.open mode only applies to new files. If the file exists, we must explicitly set permissions.
        # We prioritize using the file descriptor (fchmod or chmod with FD) to prevent TOCTOU
        # vulnerabilities. Path-based chmod is only used as a final fallback on systems
        # that don't support FD-based permission changes (like some older Windows versions).
        _set_file_permissions(fd)

        with os.fdopen(fd, "w") as f:
            f.write(new_content)

        print(
            "\n"
            + Colors.colorize(
                f"✔ Configuration saved to {str(config_path)}", Colors.GREEN
            )
        )
        return True
    except Exception as e:
        print(Colors.colorize("✖ " + f"Error writing config: {e}", Colors.RED))
        _print_manual_setup_instructions(config_file, template_file)
        return False


def _print_welcome() -> None:
    """Print the setup wizard introduction."""
    print(
        "\n"
        + Colors.colorize(
            "🧙 Welcome to the Email Security Pipeline Setup Wizard! 🧙", Colors.BOLD
        )
    )
    print(
        Colors.colorize("Let's get your environment configured quickly.", Colors.GREY)
    )
    print(Colors.colorize("(Press Ctrl+C at any time to cancel setup)", Colors.GREY))


def _read_template(template_file: str) -> str | None:
    """Read the environment template content."""
    try:
        with open(template_file, "r") as f:
            return f.read()
    except Exception as e:
        print(Colors.colorize("✖ " + f"Error reading template: {e}", Colors.RED))
        return None


def _print_next_steps(config_file: str) -> None:
    """Print post-wizard instructions."""
    print("\n" + Colors.colorize("Next Steps:", Colors.BOLD))
    print(
        f"1. Review {Colors.colorize(config_file, Colors.BOLD)} to ensure settings are correct."
    )
    print(f"2. Run the pipeline: {Colors.colorize('python src/main.py', Colors.CYAN)}")


def _execute_setup_steps(
    choice: str,
    template_file: str,
    config_file: str,
    raise_on_skip: bool,
) -> bool:
    """Process provider choice, credentials, and configuration writing."""
    if choice == "4":
        if raise_on_skip:
            raise WizardSkipped("User chose to skip setup.")
        _print_manual_setup_instructions(config_file, template_file)
        return False

    provider_map = {
        "1": ("GMAIL", "Gmail"),
        "2": ("PROTON", "Proton Mail"),
        "3": ("OUTLOOK", "Outlook"),
    }
    selected_key, selected_name = provider_map[choice]

    # 2. Get Credentials
    email, app_secret = _get_credentials(choice, selected_name)
    if not email or not app_secret:
        return False

    # 3. Read Template
    template_content = _read_template(template_file)
    if template_content is None:
        return False

    # 4. Generate Config
    new_content = _generate_config_content(
        template_content, selected_key, email, app_secret
    )

    # 5. Write Config
    if not _write_config_file(config_file, new_content, template_file):
        return False

    _print_next_steps(config_file)

    return True


def run_setup_wizard(
    config_file: str = ".env",
    template_file: str = ".env.example",
    raise_on_skip: bool = False,
) -> bool:
    """
    Run an interactive setup wizard to configure the application.
    Returns True if setup was successful, False otherwise.
    If raise_on_skip is True, a WizardSkipped exception is raised when the user
    chooses to skip the wizard instead of returning False.
    """

    if not Path(template_file).exists():
        print(
            Colors.colorize(
                "✖ " + f"Error: Template file '{template_file}' not found. ", Colors.RED
            )
            + Colors.colorize(
                "Ensure the file exists before running the wizard.", Colors.YELLOW
            )
        )
        return False

    _print_welcome()

    try:
        # 1. Select Provider
        choice = _select_provider()
        return _execute_setup_steps(choice, template_file, config_file, raise_on_skip)

    except KeyboardInterrupt:
        warning = Colors.colorize("⚠", Colors.YELLOW)
        message = Colors.colorize(
            "Setup cancelled by user. No changes were made.", Colors.YELLOW
        )
        print(f"\n\n{warning} {message}")
        _print_manual_setup_instructions(config_file, template_file)
        return False


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for setup.sh and other automation."""
    parser = argparse.ArgumentParser(
        description="Interactive setup wizard for the Email Security Pipeline."
    )
    parser.parse_args(argv)

    if not sys.stdin.isatty():
        print(
            Colors.colorize(
                "✖ " + "Interactive credential setup requires a TTY.", Colors.RED
            )
        )
        _print_manual_setup_instructions()
        return 1

    try:
        return 0 if run_setup_wizard(raise_on_skip=True) else 1
    except WizardSkipped:
        _print_manual_setup_instructions()
        return 2
    except EOFError:
        print("\n" + Colors.colorize("✖ " + "Interactive input closed.", Colors.RED))
        _print_manual_setup_instructions()
        return 1
    except KeyboardInterrupt:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
