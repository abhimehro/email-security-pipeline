"""Phase 1 safety: IMAP surface stays read-only (no delete/move/forward/send)."""

from __future__ import annotations

import ast
import inspect
import unittest
from pathlib import Path
from typing import Iterable, Optional

from src.modules.email_ingestion import IMAPClient
from src.modules.imap_connection import IMAPConnection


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
FORBIDDEN_UID_COMMANDS = frozenset({"STORE", "COPY", "MOVE", "EXPUNGE", "APPEND"})
IMAP_CONNECTION_RECEIVERS = frozenset({"connection", "client", "conn", "imap"})


def _callable_public_names(cls: type) -> set[str]:
    names = {name for name, _ in inspect.getmembers(cls, predicate=inspect.isfunction)}
    names |= {name for name, _ in inspect.getmembers(cls, predicate=inspect.ismethod)}
    names |= {
        name
        for name, value in vars(cls).items()
        if callable(value) and not name.startswith("__")
    }
    return names


def _receiver_attr_name(receiver: ast.AST) -> str:
    if isinstance(receiver, ast.Name):
        return receiver.id
    if isinstance(receiver, ast.Attribute):
        return receiver.attr
    return ""


def _uid_mutation_command(node: ast.Call) -> Optional[str]:
    """Return a forbidden UID command name when the first arg is a constant."""
    if not node.args:
        return None
    if not isinstance(node.args[0], ast.Constant):
        return None
    cmd = str(node.args[0].value).upper()
    if cmd not in FORBIDDEN_UID_COMMANDS:
        return None
    return cmd


def _attr_call_parts(node: ast.AST) -> Optional[tuple[ast.Call, ast.Attribute]]:
    """Return ``(call, attr)`` when *node* is an attribute method call."""
    if not isinstance(node, ast.Call):
        return None
    if not isinstance(node.func, ast.Attribute):
        return None
    return node, node.func


def _uid_violation_message(call: ast.Call, func: ast.Attribute) -> Optional[str]:
    """Format a ``connection.uid(MUTATION)`` violation, if any."""
    if func.attr != "uid":
        return None
    cmd = _uid_mutation_command(call)
    if cmd is None:
        return None
    return f"connection.uid({cmd!r}) at line {call.lineno}"


def _connection_mutation_message(call: ast.Call, func: ast.Attribute) -> Optional[str]:
    """Format a connection.* mutation call violation, if any."""
    if func.attr not in FORBIDDEN_IMAP_CONNECTION_CALLS:
        return None
    if _receiver_attr_name(func.value) not in IMAP_CONNECTION_RECEIVERS:
        return None
    return f".{func.attr}() at line {call.lineno}"


def _iter_imap_mutation_violations(tree: ast.AST) -> Iterable[str]:
    """Yield human-readable violations for IMAP mutation calls in *tree*."""
    for node in ast.walk(tree):
        parts = _attr_call_parts(node)
        if parts is None:
            continue
        call, func = parts
        message = _uid_violation_message(call, func) or _connection_mutation_message(
            call, func
        )
        if message is None:
            continue
        yield message


class TestImapReadOnlyInvariant(unittest.TestCase):
    def test_public_api_has_no_mutation_methods(self):
        for cls in (IMAPConnection, IMAPClient):
            overlap = _callable_public_names(cls) & FORBIDDEN_IMAP_METHOD_NAMES
            self.assertFalse(
                overlap,
                f"{cls.__name__} exposes irreversible mailbox methods: {sorted(overlap)}",
            )

    def test_imap_modules_do_not_call_mutation_apis(self):
        """Static gate: src IMAP modules must not invoke STORE/EXPUNGE/APPEND/etc.

        Disposition (Copilot Discuss / Medium): Phase 1 scopes this gate to
        irreversible mailbox mutations (delete/move/copy/append/send). Writable
        ``SELECT`` + ``(RFC822)`` can still set ``\\Seen``. Switching to
        ``BODY.PEEK[]`` / read-only select without a separate seen-state would
        leave messages ``UNSEEN`` and re-analyze them every poll — deferred to a
        follow-up that pairs PEEK with explicit consumption tracking.
        """
        targets = [
            REPO_ROOT / "src/modules/imap_connection.py",
            REPO_ROOT / "src/modules/email_ingestion.py",
        ]
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            violations = list(_iter_imap_mutation_violations(tree))
            self.assertEqual(
                violations,
                [],
                f"{path} calls IMAP mutation APIs: {violations}",
            )


if __name__ == "__main__":
    unittest.main()
