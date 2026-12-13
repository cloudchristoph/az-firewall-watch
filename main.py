#!/usr/bin/env python3
"""
az-firewall-watch — Azure Firewall log stream in your terminal.

Connects to an Azure Event Hub and displays incoming firewall logs in a
filterable TUI table. Connection parameters are read from .env in this folder.

Key bindings
  q / ctrl+q  Quit
  ctrl+p      Pause / resume streaming  (or click the status bar)
  c        Clear all rows
  Escape   Clear all filter inputs
  f        Focus the Source-IP filter

Options
  --reconfigure     redo the setup wizard
  --policy-context      force policy context on for this run
  --no-policy-context   force it off (no ARM access, no cache, Logs tab only)
  --mcp                 run the MCP server instead of the viewer; every other option goes to it
"""
from __future__ import annotations

import os
import sys

# Checked before the first import that needs 3.11 (``datetime.UTC``, ...), so an
# older interpreter gets this message instead of an ImportError traceback.
if sys.version_info < (3, 11):  # noqa: UP036  (deliberate: the supported floor is what this guards)
    sys.exit(f"Azure Firewall Watch needs Python 3.11 or newer; this is {sys.version.split()[0]}.")

from viewer import FirewallLogApp  # noqa: E402
from viewer.config import BASE_DIR, load_env, policy_context_setting, update_check_enabled  # noqa: E402


def _maybe_run_wizard() -> bool:
    """Return whether to start the viewer, running setup when needed."""
    has_conn_str = bool(os.environ.get("EVENT_HUB_CONNECTION_STRING"))
    has_entra = bool(
        os.environ.get("EVENT_HUB_NAMESPACE") and os.environ.get("EVENT_HUB_NAME")
    )
    if (not has_conn_str and not has_entra) or "--reconfigure" in sys.argv:
        from setup.app import run_wizard
        if not run_wizard(BASE_DIR, reconfigure="--reconfigure" in sys.argv):
            return False
        for key in ("EVENT_HUB_CONNECTION_STRING", "EVENT_HUB_NAMESPACE", "EVENT_HUB_NAME"):
            os.environ.pop(key, None)
        load_env(BASE_DIR / ".env", override=True)

    return True


def main() -> None:
    if "--mcp" in sys.argv:
        # Before anything TUI-related: the MCP server has its own options and never runs the wizard.
        from mcp_server.cli import main as mcp_main
        sys.exit(mcp_main([arg for arg in sys.argv[1:] if arg != "--mcp"]))
    load_env(BASE_DIR / ".env")
    if not _maybe_run_wizard():
        return
    enabled, explicit = policy_context_setting(sys.argv, os.environ)
    FirewallLogApp(
        policy_context=enabled,
        policy_context_notice=enabled and not explicit,  # nobody decided yet → say what is on
        env_file=BASE_DIR / ".env",
        update_check=update_check_enabled(sys.argv, os.environ),
    ).run()


if __name__ == "__main__":
    main()
