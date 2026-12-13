from __future__ import annotations

import sys
from pathlib import Path

from textual.app import App
from textual.binding import Binding

from helpers import load_env

from .screens import WelcomeScreen
from .services import get_existing_conn_str, has_entra_config


class WizardApp(App[bool]):
    """Top-level Textual app for the setup wizard."""

    TITLE = "Azure Firewall Watch — Setup Wizard"

    CSS = """
    Screen {
        align: center middle;
    }
    .wiz-box {
        width: 76;
        max-width: 96%;
        height: auto;
        max-height: 95%;
        background: $surface;
        border: thick $primary;
        padding: 1 2;
    }
    /* A Label is only as wide as its text; these carry sentences that must wrap. */
    Label.wiz-info, Label.wiz-warn, Label.wiz-error {
        width: 100%;
    }
    .wiz-title {
        text-style: bold;
        color: $accent;
        margin-bottom: 1;
        text-align: center;
    }
    .wiz-info {
        color: $text-muted;
        margin-bottom: 1;
    }
    .wiz-error {
        color: $error;
        margin-bottom: 1;
    }
    .wiz-ok {
        color: $success;
    }
    .wiz-warn {
        color: $warning;
    }
    .wiz-section {
        text-style: bold;
        color: $text;
        margin-top: 1;
    }
    .wiz-buttons {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    .wiz-buttons Button {
        margin-left: 1;
    }
    ContentSwitcher {
        height: auto;
    }
    ContentSwitcher > Vertical {
        height: auto;
    }
    RichLog {
        height: 8;
        border: solid $primary-darken-2;
        margin-bottom: 1;
    }
    #scan-log, #fw-scan-log {
        height: 5;
    }
    LoadingIndicator {
        height: 1;
        margin-bottom: 1;
    }
    /* Radio sets and checkboxes sit directly on the box: Textual's default tall
       border would draw a heavy box inside the box and add two rows per widget.
       The focused row is still highlighted by its label. */
    .wiz-box RadioSet, .wiz-box RadioSet:focus,
    .wiz-box ToggleButton, .wiz-box ToggleButton:focus {
        border: none;
        padding: 0;
        background: transparent;
        background-tint: transparent;
    }
    .wiz-box RadioSet, .wiz-box Checkbox {
        width: 1fr;
        height: auto;
    }
    /* Scrollable bodies: sized against the viewport so the buttons below stay
       on screen down to 80x24 (an fr max-height ignores the sibling rows) and
       so a normal terminal shows the whole body without a scrollbar. */
    #naming-fields {
        height: auto;
        max-height: 35vh;
    }
    #context-info {
        height: auto;
        max-height: 55vh;
    }
    #connect-body {
        height: auto;
        max-height: 55vh;
    }
    #configure-body {
        height: auto;
        max-height: 60vh;
    }
    #configure-body .wiz-warn, #configure-body .wiz-info {
        margin-top: 1;
        margin-bottom: 0;
    }
    #connect-body .wiz-section, #configure-body .wiz-section {
        margin-top: 1;
    }
    .wiz-box .wiz-section:first-child {
        margin-top: 0;
    }
    /* The configure step's option labels are long; the wider box keeps them
       on one line at 80 columns without clipping. */
    DeployNewScreen .wiz-box {
        width: 80;
        max-width: 100%;
    }
    ListView {
        height: 7;
        border: solid $primary-darken-2;
        margin-bottom: 1;
    }
    #hub-list, #fw-list {
        height: 7;
        margin-top: 1;
    }
    #existing-diag-list {
        height: 5;
    }
    """

    BINDINGS = [Binding("ctrl+q", "quit", "Quit", priority=True)]

    def __init__(self, env_file: Path) -> None:
        super().__init__()
        self.theme = "flexoki"
        self.env_file = env_file

    async def action_quit(self) -> None:
        self.exit(False)

    def on_mount(self) -> None:
        self.push_screen(WelcomeScreen())


def run_wizard(base_dir: Path, reconfigure: bool = False) -> bool:
    """Return True when configuration is ready, False when setup is cancelled."""
    env_file = base_dir / ".env"

    if not reconfigure and (get_existing_conn_str(env_file) or has_entra_config(env_file)):
        return True

    load_env(env_file)
    return WizardApp(env_file).run() is True


if __name__ == "__main__":
    reconfigure = "--reconfigure" in sys.argv
    run_wizard(Path(__file__).parent.parent, reconfigure=reconfigure)
