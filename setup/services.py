from __future__ import annotations

import io
import os
from datetime import UTC, datetime
from pathlib import Path

from dotenv import dotenv_values


def _read_env_text(env_file: Path) -> str:
    """Read .env as UTF-8, falling back to latin-1 on decode errors."""
    try:
        return env_file.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return env_file.read_text(encoding="latin-1")


def _read_env_values(env_file: Path) -> dict[str, str]:
    """Return non-empty key/value pairs from .env using python-dotenv parsing."""
    if not env_file.exists():
        return {}
    raw = dotenv_values(stream=io.StringIO(_read_env_text(env_file)), interpolate=False)
    return {
        key: value.strip()
        for key, value in raw.items()
        if value is not None and value.strip()
    }


def _preserved_hub_settings(env_file: Path) -> tuple[str, str]:
    """Return existing (consumer_group, start_position) from .env, or defaults."""
    values = _read_env_values(env_file)
    return (
        values.get("EVENT_HUB_CONSUMER_GROUP", "$Default"),
        values.get("EVENT_HUB_START_POSITION", "latest"),
    )


def get_existing_conn_str(env_file: Path) -> str | None:
    """Return a non-empty connection string from .env, or None."""
    return _read_env_values(env_file).get("EVENT_HUB_CONNECTION_STRING")


def has_entra_config(env_file: Path) -> bool:
    """Return True if .env has EVENT_HUB_NAMESPACE and EVENT_HUB_NAME set."""
    values = _read_env_values(env_file)
    return bool(values.get("EVENT_HUB_NAMESPACE") and values.get("EVENT_HUB_NAME"))


_POLICY_CONTEXT_COMMENT = (
    "# POLICY_CONTEXT=on reads the firewall, its policy and IP groups via Azure Resource Manager\n"
    "# (Reader role), may use an Azure CLI token, and caches the result in your user cache directory.\n"
)
_UPDATE_CHECK_COMMENT = (
    "# At start-up the viewer asks api.github.com whether a newer release exists (no logs or\n"
    "# credentials are sent). Uncomment to turn that off:\n"
    "# UPDATE_CHECK=off\n"
)


def _update_check_block(env_file: Path) -> str:
    """The UPDATE_CHECK part of a freshly written .env: the commented hint, or
    the value the user already set, so --reconfigure keeps an opt-out."""
    if env_file.exists():
        for line in _read_env_text(env_file).splitlines():
            if line.startswith("UPDATE_CHECK="):
                kept = _UPDATE_CHECK_COMMENT.splitlines()[:2]
                return "\n".join(kept) + "\n" + line.strip() + "\n"
    return _UPDATE_CHECK_COMMENT


def _policy_context_line(policy_context: bool) -> str:
    return f"POLICY_CONTEXT={'on' if policy_context else 'off'}\n"


def _write_private(env_file: Path, text: str) -> None:
    """Write .env readable by the user only (0600): it can carry a SAS key.
    On Windows the mode only sets the read-only flag; the user profile is
    private there already."""
    # No O_TRUNC yet: an existing file keeps its old mode through os.open, and
    # if that cannot be tightened the current .env must survive untouched.
    fd = os.open(env_file, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                if os.name != "nt":
                    raise  # never write the secret into a file others can read
        os.ftruncate(fd, 0)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def write_env(env_file: Path, conn_str: str, policy_context: bool = True) -> None:
    """Write a connection-string-based .env file."""
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    consumer_group, start_position = _preserved_hub_settings(env_file)
    _write_private(
        env_file,
        f"# Written by setup.app - {ts}\n"
        "# Do NOT commit this file - it contains a shared access key.\n"
        f"EVENT_HUB_CONNECTION_STRING={conn_str}\n"
        f"EVENT_HUB_CONSUMER_GROUP={consumer_group}\n"
        f"EVENT_HUB_START_POSITION={start_position}\n"
        + _POLICY_CONTEXT_COMMENT + _policy_context_line(policy_context)
        + _update_check_block(env_file),
    )


def write_env_entra(env_file: Path, namespace: str, hub_name: str, policy_context: bool = True) -> None:
    """Write an Entra ID (passwordless) .env file."""
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    consumer_group, start_position = _preserved_hub_settings(env_file)
    _write_private(
        env_file,
        f"# Written by setup.app - {ts}\n"
        "# Entra ID (passwordless) authentication: no secrets stored.\n"
        "# Your identity must have 'Azure Event Hubs Data Receiver' role.\n"
        f"EVENT_HUB_NAMESPACE={namespace}\n"
        f"EVENT_HUB_NAME={hub_name}\n"
        f"EVENT_HUB_CONSUMER_GROUP={consumer_group}\n"
        f"EVENT_HUB_START_POSITION={start_position}\n"
        + _POLICY_CONTEXT_COMMENT + _policy_context_line(policy_context)
        + _update_check_block(env_file),
    )


def set_env_value(env_file: Path, key: str, value: str) -> None:
    """Set ``KEY=value`` in .env, replacing an existing line or appending one.

    Comments and other keys are preserved. Creates the file if it is missing.
    """
    lines = _read_env_text(env_file).splitlines() if env_file.exists() else []
    prefix = f"{key}="
    replaced = False
    kept: list[str] = []
    for line in lines:
        if line.startswith(prefix):
            if replaced:
                continue  # drop duplicates (e.g. from manual edits) so the key is unambiguous
            kept.append(f"{key}={value}")
            replaced = True
        else:
            kept.append(line)
    lines = kept
    if not replaced:
        if key == "POLICY_CONTEXT":
            lines.extend(_POLICY_CONTEXT_COMMENT.rstrip("\n").splitlines())
        lines.append(f"{key}={value}")
    _write_private(env_file, "\n".join(lines) + "\n")
