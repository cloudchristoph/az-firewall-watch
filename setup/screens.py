from __future__ import annotations

import os
import re
from typing import TYPE_CHECKING, cast

from rich.text import Text
from textual import work
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widget import Widget
from textual.widgets import (
    Button,
    Checkbox,
    ContentSwitcher,
    Input,
    Label,
    ListItem,
    ListView,
    LoadingIndicator,
    RadioButton,
    RadioSet,
    RichLog,
    Static,
)

from helpers import display_safe, escape_rich_markup
from viewer.cache import cache_path

from .operations import (
    DiscoveredHub,
    ExistingEventHubDiag,
    FirewallDiagnostics,
    check_namespace_available,
    cli_ensure_login,
    default_namespace_name,
    deploy_new_hub,
    list_firewall_diagnostics,
    list_subscriptions,
    resolve_sas_conn_str,
    scan_all_firewalls,
    scan_event_hubs,
    validate_namespace_name,
)
from .services import write_env, write_env_entra
from .utils import cli_error_text

if TYPE_CHECKING:
    from .app import WizardApp


_MIN_BODY_ROWS = 3
LISTEN_RULE_DEFAULT = "az-firewall-watch-listen"
SEND_RULE_DEFAULT = "az-firewall-watch-send"
DIAG_NAME_DEFAULT = "az-firewall-watch-diag"
EVENT_HUB_DEFAULT = "firewall-logs"
DIAG_SETTINGS_LIMIT = 5

_NAMESPACE_NAME = re.compile(r"[A-Za-z0-9-]+")


def _plain(value: object) -> Text:
    """*value* as literal text for a Label/Static: no markup is parsed, so an
    Azure name like ``[Prod] Core`` or a CLI error with brackets shows as
    written. Each line is display-sanitised on its own so line breaks stay."""
    return Text("\n".join(display_safe(line) for line in str(value).split("\n")))


def _log_safe(value: object) -> str:
    """*value* made safe to embed in a markup string written to a RichLog."""
    return "\n".join(escape_rich_markup(line) for line in str(value).split("\n"))


def _fqdn(namespace: str) -> str:
    return f"{namespace}.servicebus.windows.net"


def _matches(query: str, *fields: object) -> bool:
    """Case-insensitive substring match of *query* against any of *fields*."""
    needle = query.strip().lower()
    return not needle or any(needle in str(field).lower() for field in fields)


def _policy_context_text() -> Text:
    permissions = (
        "Windows access permissions apply"
        if os.name == "nt" else "file mode 0600 requested on write"
    )
    return _plain(
        "Reads the firewall, its policy and IP groups via Azure Resource Manager "
        "(read-only, Reader role) for the Firewall / Policy / IP Groups tabs and "
        "the evaluation trace. Nothing is written to Azure.\n"
        f"Local cache: {cache_path()} (1 h; {permissions})"
    )


def _fit_body(screen: Screen, body: Widget) -> None:
    """Cap the scrollable *body* at the rows its ``.wiz-box`` can spare.

    The box never grows past its ``max-height``; everything around the body
    (title, error line, buttons, border, padding) must stay on screen, so the
    body gets what is left. A fixed ``vh`` share cannot do that: it is too
    small on a tall terminal (needless scrollbar) and too big on 80x24 once an
    error line shows (buttons pushed out of the box)."""
    if not body.outer_size.height:  # not laid out yet, or on a hidden step
        return
    box = next(
        (node for node in body.ancestors if isinstance(node, Widget) and node.has_class("wiz-box")),
        None,
    )
    limit = box.styles.max_height if box is not None else None
    if box is None or limit is None:
        return
    box_rows = int(limit.resolve(screen.size, screen.size))
    chrome = box.virtual_size.height + box.gutter.height - body.outer_size.height
    target = max(_MIN_BODY_ROWS, box_rows - chrome)
    cur = body.styles.max_height
    if cur is None or not cur.is_cells or int(cur.value) != target:
        body.styles.max_height = target


def _refit(screen: Screen) -> None:
    for body in screen.query(_FitScroll):
        _fit_body(screen, body)


class _FitScroll(VerticalScroll):
    """Scrollable body of a ``.wiz-box`` that keeps itself within the box (see
    :func:`_fit_body`): it refits whenever its own size changes, e.g. when it
    is first laid out or its step becomes visible."""

    def on_resize(self) -> None:
        _fit_body(self.screen, self)


class _ErrorLabel(Label):
    """Error line below a :class:`_FitScroll`. Showing or hiding it changes the
    rows the body may take, so it refits the screen's bodies when it resizes.
    This runs after the layout that changed it, when the box's size is current."""

    def on_resize(self) -> None:
        _refit(self.screen)


class _WizardScreen(Screen):
    """Base screen that exposes a typed accessor for :class:`WizardApp`."""

    INPUT_SUBMIT_BUTTON: str | None = None

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if self.INPUT_SUBMIT_BUTTON is not None:
            event.stop()
            self._press_if_usable(self.INPUT_SUBMIT_BUTTON)

    def _press_if_usable(self, button_id: str) -> None:
        button = self.query_one(f"#{button_id}", Button)
        if button.is_on_screen and not button.disabled:
            button.press()

    @property
    def _wizard_app(self) -> WizardApp:
        return cast("WizardApp", self.app)


class _SafeRadioSet(RadioSet):
    """RadioSet that silently skips non-RadioButton children (e.g. section headers)."""

    def action_toggle_button(self) -> None:
        try:
            super().action_toggle_button()
        except AssertionError:
            pass


class WelcomeScreen(Screen):
    """Main wizard menu."""

    def compose(self):
        with Vertical(classes="wiz-box"):
            yield Static(
                "Azure Firewall Watch — Setup Wizard",
                classes="wiz-title",
            )
            yield Static(
                "How do you want to connect to the Azure Event Hub?",
                classes="wiz-info",
            )
            with _SafeRadioSet(id="welcome-radio"):
                yield Static("Existing Event Hub", classes="wiz-section")
                yield RadioButton(
                    "Discover Event Hub automatically",
                    id="opt-discover",
                    value=True,
                )
                yield RadioButton("Enter existing Event Hub (Entra ID)", id="opt-enter")
                yield RadioButton("Paste SAS connection string", id="opt-paste")
                yield Static("New Event Hub", classes="wiz-section")
                yield RadioButton(
                    "Deploy new Event Hub for an Azure Firewall",
                    id="opt-deploy",
                )
            yield Static(
                "At start-up the viewer asks api.github.com whether a newer release exists; "
                "no logs or credentials are sent. UPDATE_CHECK=off in .env turns that off.",
                classes="wiz-info",
                id="welcome-update-note",
            )
            with Horizontal(classes="wiz-buttons"):
                yield Button("Next →", id="btn-next", variant="primary")
                yield Button("Quit", id="btn-quit", variant="error")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-quit":
            self.app.exit(False)
            return
        if event.button.id == "btn-next":
            radio = self.query_one("#welcome-radio", _SafeRadioSet)
            if radio.pressed_button is None:
                return
            match radio.pressed_button.id:
                case "opt-discover":
                    self.app.push_screen(PickExistingScreen())
                case "opt-deploy":
                    self.app.push_screen(DeployNewScreen())
                case "opt-enter":
                    self.app.push_screen(EnterExistingHubScreen())
                case "opt-paste":
                    self.app.push_screen(PasteConnectionScreen())


class ConfirmCreateRuleScreen(ModalScreen[bool]):
    """Confirmation modal shown before creating a new auth rule."""

    def __init__(self, rule_name: str, namespace: str, event_hub: str) -> None:
        super().__init__()
        self._rule_name = rule_name
        self._namespace = namespace
        self._event_hub = event_hub

    def compose(self):
        with Vertical(classes="wiz-box"):
            yield Static("Confirm environment change", classes="wiz-title")
            yield Static(
                _plain(
                    "No reusable Listen auth rule was found.\n\n"
                    "A new Event Hub authorization rule will be created:\n"
                    f"  Rule: {self._rule_name}\n"
                    f"  Namespace: {self._namespace}\n"
                    f"  Event Hub: {self._event_hub}\n\n"
                    "Do you want to continue?"
                ),
                classes="wiz-info",
            )
            with Horizontal(classes="wiz-buttons"):
                yield Button("Cancel", id="btn-cancel", variant="default")
                yield Button("Create Rule", id="btn-confirm", variant="warning")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-confirm":
            self.dismiss(True)
            return
        self.dismiss(False)

    def on_key(self, event) -> None:
        if event.key in ("escape", "q"):
            self.dismiss(False)


class ConnectOptionsScreen(ModalScreen[tuple[str, bool] | None]):
    """One dialog for the auth method and the policy context of an existing hub.

    Dismisses with ``(auth_method, policy_context)`` or ``None`` on Back."""

    def __init__(
        self,
        initial_auth: str = "entra",
        initial_policy_context: bool = True,
        sas_disabled: bool = False,
    ) -> None:
        super().__init__()
        self._sas_disabled = sas_disabled
        self._initial_sas = initial_auth == "sas" and not sas_disabled
        self._initial_policy_context = initial_policy_context

    def compose(self):
        with Vertical(classes="wiz-box"):
            yield Static("Connection options", classes="wiz-title")
            with _FitScroll(id="connect-body"):
                yield Static("Authentication", classes="wiz-section")
                with RadioSet(id="auth-radio"):
                    yield RadioButton(
                        "Entra ID (recommended, no secrets)",
                        id="opt-entra",
                        value=not self._initial_sas,
                    )
                    yield RadioButton(
                        "SAS auth rule (stored in .env)",
                        id="opt-sas",
                        value=self._initial_sas,
                        disabled=self._sas_disabled,
                    )
                if self._sas_disabled:
                    yield Static(
                        "SAS local authentication is disabled on this namespace.",
                        classes="wiz-warn",
                        id="lbl-sas-disabled",
                    )
                yield Static(
                    "Entra ID uses your Azure CLI login, managed identity etc. and needs "
                    "the 'Azure Event Hubs Data Receiver' role on the namespace or hub.",
                    classes="wiz-info",
                )
                yield Static("Policy context", classes="wiz-section")
                yield Checkbox(
                    "Enable policy context (recommended)",
                    value=self._initial_policy_context,
                    id="chk-policy-context",
                )
                yield Static(_policy_context_text(), classes="wiz-info", id="context-explain")
            with Horizontal(classes="wiz-buttons"):
                yield Button("Back", id="btn-back", variant="default")
                yield Button("Connect →", id="btn-next", variant="primary")

    def on_resize(self) -> None:
        self.call_after_refresh(_refit, self)

    def _choice(self) -> tuple[str, bool]:
        radio = self.query_one("#auth-radio", RadioSet)
        pressed = radio.pressed_button
        auth = "sas" if pressed is not None and pressed.id == "opt-sas" and not self._sas_disabled else "entra"
        return auth, self.query_one("#chk-policy-context", Checkbox).value

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-back":
            self.dismiss(None)
        elif event.button.id == "btn-next":
            self.dismiss(self._choice())

    def on_key(self, event) -> None:
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)


class PolicyContextScreen(ModalScreen[bool | None]):
    """Asks whether the viewer may read firewall metadata via ARM (default: yes)."""

    def compose(self):
        permissions = (
            "Windows access permissions apply"
            if os.name == "nt" else "file mode 0600 requested on write"
        )
        with Vertical(classes="wiz-box"):
            yield Static("Policy context", classes="wiz-title")
            with _FitScroll(id="context-info"):
                yield Static(
                    Text(
                        "Besides reading the Event Hub, the viewer can read the firewall, "
                        "its policy and IP groups via Azure Resource Manager to show the "
                        "Firewall / Policy / IP Groups tabs and the evaluation trace.\n\n"
                        "This means, in addition to the log stream:\n"
                        "  • read-only ARM requests (Reader on firewall, policy, IP groups)\n"
                        "  • Azure CLI token as fallback (az account get-access-token)\n"
                        f"  • local cache, 1 h ({permissions}):\n"
                        f"    {cache_path()}\n\n"
                        "Nothing is written to Azure. Saved to .env as POLICY_CONTEXT=on|off."
                    ),
                    classes="wiz-info",
                )
            with RadioSet(id="context-radio"):
                yield RadioButton("Enable policy context (recommended)", id="opt-context-on", value=True)
                yield RadioButton("Disable — Logs tab only, no ARM access", id="opt-context-off")
            with Horizontal(classes="wiz-buttons"):
                yield Button("Back", id="btn-back", variant="default")
                yield Button("Next →", id="btn-next", variant="primary")

    def on_resize(self) -> None:
        self.call_after_refresh(_refit, self)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-back":
            self.dismiss(None)
            return
        if event.button.id == "btn-next":
            radio = self.query_one("#context-radio", RadioSet)
            if radio.pressed_button is None:
                return
            self.dismiss(radio.pressed_button.id == "opt-context-on")

    def on_key(self, event) -> None:
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)


def _entity_path(conn_str: str) -> str:
    """The non-empty ``EntityPath`` value of *conn_str* (key matched
    case-insensitively), or ``""`` when it is missing or empty."""
    for part in conn_str.split(";"):
        key, sep, value = part.partition("=")
        if sep and key.strip().lower() == "entitypath":
            return value.strip()
    return ""


class PasteConnectionScreen(_WizardScreen):
    """Paste a SAS connection string."""

    INPUT_SUBMIT_BUTTON = "btn-save"

    def compose(self):
        with Vertical(classes="wiz-box"):
            yield Static("Paste Connection String", classes="wiz-title")
            yield Static(
                "Expected format:\n"
                "  Endpoint=sb://<namespace>.servicebus.windows.net/;"
                "  SharedAccessKeyName=<rule>;SharedAccessKey=<key>;EntityPath=<hub>",
                classes="wiz-info",
            )
            yield Input(
                placeholder="Endpoint=sb://...",
                id="inp-conn",
            )
            yield Label("", id="lbl-error", classes="wiz-error")
            with Horizontal(classes="wiz-buttons"):
                yield Button("Back", id="btn-back", variant="default")
                yield Button("Save & Continue", id="btn-save", variant="success")

    def on_mount(self) -> None:
        self.query_one("#lbl-error", Label).display = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-back":
            self.app.pop_screen()
            return
        if event.button.id == "btn-save":
            self._validate_and_save()

    def _validate_and_save(self) -> None:
        raw = self.query_one("#inp-conn", Input).value.strip().strip('"').strip("'").strip()
        err_label = self.query_one("#lbl-error", Label)
        err_label.display = False

        if not raw:
            err_label.update("Connection string must not be empty.")
            err_label.display = True
            return
        if not raw.lower().startswith("endpoint=sb://"):
            err_label.update(
                "Does not look like an Event Hub connection string "
                "(must start with 'Endpoint=sb://')."
            )
            err_label.display = True
            return
        if not _entity_path(raw):
            err_label.update(
                "Connection string must target a specific Event Hub "
                "(must contain 'EntityPath=')."
            )
            err_label.display = True
            return

        self._finish(raw)

    @work(exclusive=True)
    async def _finish(self, raw: str) -> None:
        policy_context = await self.app.push_screen_wait(PolicyContextScreen())
        if policy_context is None:
            return
        write_env(self._wizard_app.env_file, raw, policy_context=policy_context)
        self.app.exit(True)


def normalize_namespace_host(value: str) -> tuple[str, str | None]:
    """Turn the namespace a user typed into a host name.

    Returns ``(host, error)``. A bare name such as ``mynamespace`` becomes
    ``mynamespace.servicebus.windows.net``; a full host name is kept as typed,
    including sovereign clouds (``*.servicebus.usgovcloudapi.net`` etc.). An
    ``sb://`` or ``https://`` prefix and a trailing ``/`` are dropped."""
    ns = value.strip()
    for prefix in ("sb://", "https://"):
        if ns.lower().startswith(prefix):
            ns = ns[len(prefix):]
    ns = ns.rstrip("/")
    if not ns:
        return "", "Namespace must not be empty."
    if any(ch.isspace() for ch in ns) or "/" in ns or ":" in ns:
        return "", "Namespace must not contain spaces, ports or paths."
    if "." not in ns:
        if not _NAMESPACE_NAME.fullmatch(ns):
            return "", "Namespace name may only contain letters, digits and hyphens."
        return _fqdn(ns), None
    if ".servicebus." not in ns.lower():
        return "", "Expected a namespace name or <name>.servicebus.windows.net"
    return ns, None


class EnterExistingHubScreen(_WizardScreen):
    """Enter an existing Event Hub by name, connect with Entra ID."""

    INPUT_SUBMIT_BUTTON = "btn-save"

    def compose(self):
        with Vertical(classes="wiz-box"):
            yield Static("Enter Existing Event Hub", classes="wiz-title")
            yield Static(
                "Uses Entra ID — no secrets stored. Authentication via existing Azure CLI "
                "login, managed identity, environment credentials, etc.\n\n"
                "Prerequisite: Your identity must have the 'Azure Event Hubs Data Receiver' "
                "role on the namespace or hub.",
                classes="wiz-info",
            )
            yield Input(
                placeholder="mynamespace (or mynamespace.servicebus.windows.net)",
                id="inp-ns",
            )
            yield Input(
                placeholder="Event Hub name",
                id="inp-hub",
            )
            yield Label("", id="lbl-error", classes="wiz-error")
            with Horizontal(classes="wiz-buttons"):
                yield Button("Back", id="btn-back", variant="default")
                yield Button("Save & Continue", id="btn-save", variant="success")

    def on_mount(self) -> None:
        self.query_one("#lbl-error", Label).display = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-back":
            self.app.pop_screen()
            return
        if event.button.id == "btn-save":
            self._validate_and_save()

    def _validate_and_save(self) -> None:
        ns, error = normalize_namespace_host(self.query_one("#inp-ns", Input).value)
        hub = self.query_one("#inp-hub", Input).value.strip()
        err_label = self.query_one("#lbl-error", Label)
        err_label.display = False

        if error is None and not hub:
            error = "Event Hub name must not be empty."
        if error is not None:
            err_label.update(error)
            err_label.display = True
            return

        self._finish(ns, hub)

    @work(exclusive=True)
    async def _finish(self, ns: str, hub: str) -> None:
        policy_context = await self.app.push_screen_wait(PolicyContextScreen())
        if policy_context is None:
            return
        write_env_entra(self._wizard_app.env_file, ns, hub, policy_context=policy_context)
        self.app.exit(True)


class PickExistingScreen(_WizardScreen):
    """Discover the Event Hubs of all subscriptions and pick one."""

    INPUT_SUBMIT_BUTTON = "btn-select"

    _items: list[DiscoveredHub]
    _filtered: list[DiscoveredHub]

    def compose(self):
        with Vertical(classes="wiz-box"):
            yield Static("Pick Existing Event Hub", classes="wiz-title")
            with ContentSwitcher(initial="phase-loading"):
                with Vertical(id="phase-loading"):
                    yield Static(
                        "Scanning subscriptions for Event Hubs…",
                        classes="wiz-info",
                        id="lbl-scan-status",
                    )
                    yield RichLog(id="scan-log", highlight=True, markup=True)
                    yield LoadingIndicator(id="scan-spinner")
                    yield Label("", id="lbl-scan-error", classes="wiz-error")
                    with Horizontal(classes="wiz-buttons"):
                        yield Button("Back", id="btn-back-loading", variant="default")

                with Vertical(id="phase-select"):
                    yield Input(
                        placeholder="Filter by hub, namespace, RG or subscription…",
                        id="inp-hub-filter",
                    )
                    yield ListView(id="hub-list")
                    yield Label("", id="lbl-select-error", classes="wiz-error")
                    with Horizontal(classes="wiz-buttons"):
                        yield Button("Back", id="btn-back-select", variant="default")
                        yield Button("Select", id="btn-select", variant="success")

    def on_mount(self) -> None:
        self._items = []
        self._filtered = []
        self._resolving_sas = False
        self.query_one("#lbl-scan-error", Label).display = False
        self.query_one("#lbl-select-error", Label).display = False
        self._run_scan()

    @work(exclusive=True)
    async def _run_scan(self) -> None:
        log = self.query_one("#scan-log", RichLog)
        try:
            await cli_ensure_login(log.write, self.app.suspend, need_user_id=False)
            subs = await list_subscriptions(log.write)
            items = await scan_event_hubs(subs, log.write)
            if not items:
                self._show_error("No Event Hubs found in your accessible subscriptions.")
                return
            await self._show_results(items)
        except Exception as exc:
            self._show_error(str(exc))

    def _show_error(self, message: str) -> None:
        self.query_one("#scan-spinner", LoadingIndicator).display = False
        err = self.query_one("#lbl-scan-error", Label)
        err.update(_plain(message))
        err.display = True

    async def _show_results(self, items: list[DiscoveredHub]) -> None:
        self._items = list(items)
        await self._apply_filter("")
        self.query_one(ContentSwitcher).current = "phase-select"
        self.query_one("#inp-hub-filter", Input).focus()

    async def _apply_filter(self, query: str) -> None:
        self._filtered = [
            hub for hub in self._items
            if _matches(query, hub.event_hub, hub.namespace, hub.rg, hub.sub_name)
        ]
        lv = self.query_one("#hub-list", ListView)
        await lv.clear()
        await lv.extend(
            ListItem(Static(_plain(
                f"{hub.event_hub}  (ns: {hub.namespace}, rg: {hub.rg}, sub: {hub.sub_name})"
            )))
            for hub in self._filtered
        )
        lv.index = 0 if self._filtered else None

    async def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "inp-hub-filter":
            event.stop()
            self.query_one("#lbl-select-error", Label).display = False
            await self._apply_filter(event.value)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.list_view.id == "hub-list":
            event.stop()
            self._confirm_selection()

    def _back_to_select(self) -> None:
        """Leave the SAS resolution phase and show the hub list again."""
        self._resolving_sas = False
        self.workers.cancel_node(self)
        self.query_one("#lbl-select-error", Label).display = False
        self.query_one(ContentSwitcher).current = "phase-select"

    def on_button_pressed(self, event: Button.Pressed) -> None:
        match event.button.id:
            case "btn-back-loading" if self._resolving_sas:
                self._back_to_select()
            case "btn-back-loading" | "btn-back-select":
                self.app.pop_screen()
            case "btn-select":
                self._confirm_selection()

    def _confirm_selection(self) -> None:
        lv = self.query_one("#hub-list", ListView)
        err = self.query_one("#lbl-select-error", Label)
        if lv.index is None or not 0 <= lv.index < len(self._filtered):
            err.update(
                "Please select an Event Hub from the list."
                if self._filtered else "No Event Hub matches the filter."
            )
            err.display = True
            return
        err.display = False
        self._run_confirm(self._filtered[lv.index])

    @work(exclusive=True)
    async def _run_confirm(self, hub: DiscoveredHub) -> None:
        choice = await self.app.push_screen_wait(
            ConnectOptionsScreen(sas_disabled=hub.disable_local_auth)
        )
        if choice is None:
            return
        auth_method, policy_context = choice

        if auth_method == "entra":
            write_env_entra(
                self._wizard_app.env_file, _fqdn(hub.namespace), hub.event_hub,
                policy_context=policy_context,
            )
            self.app.exit(True)
            return

        rule_name = LISTEN_RULE_DEFAULT
        log = self.query_one("#scan-log", RichLog)
        self._resolving_sas = True
        self.query_one("#lbl-scan-status", Static).update("Configuring SAS authorization rule…")
        self.query_one("#lbl-scan-error", Label).display = False
        self.query_one("#scan-spinner", LoadingIndicator).display = True
        self.query_one(ContentSwitcher).current = "phase-loading"

        async def _confirm_create() -> bool:
            return await self.app.push_screen_wait(
                ConfirmCreateRuleScreen(rule_name=rule_name, namespace=hub.namespace, event_hub=hub.event_hub)
            )

        try:
            conn_str = await resolve_sas_conn_str(
                hub.sub_id, hub.rg, hub.namespace, hub.event_hub, rule_name, log.write, _confirm_create
            )
            if not conn_str:
                self._resolving_sas = False
                self.query_one(ContentSwitcher).current = "phase-select"
                return
            log.write("[green]✓[/] Writing .env…")
            write_env(self._wizard_app.env_file, conn_str, policy_context=policy_context)
            log.write("[green]✓[/] Done!")
            self.app.exit(True)
        except Exception as exc:
            self._show_error(f"Failed to configure auth rule: {cli_error_text(exc)}")


class CustomizeNamesScreen(ModalScreen[dict[str, str] | None]):
    """Edit the resource names of a new deployment.

    Dismisses with the updated names (same keys as *values*) or ``None``."""

    FIELDS: tuple[tuple[str, str, str], ...] = (
        ("rg", "inp-rg", "Resource group:"),
        ("ns", "inp-ns-deploy", "Event Hub namespace:"),
        ("eh_name", "inp-eh-name", "Event Hub name:"),
        ("listen_rule", "inp-listen-rule", "Listen auth rule (SAS):"),
        ("send_rule", "inp-send-rule", "Send auth rule (diagnostics):"),
        ("diag_name", "inp-diag-name", "Diagnostic setting:"),
    )

    def __init__(self, values: dict[str, str], auth_method: str = "entra") -> None:
        super().__init__()
        self._values = dict(values)
        self._auth_method = auth_method

    def _visible_fields(self) -> list[tuple[str, str, str]]:
        return [
            field for field in self.FIELDS
            if field[0] != "listen_rule" or self._auth_method == "sas"
        ]

    def compose(self):
        with Vertical(classes="wiz-box"):
            yield Static("Customize names", classes="wiz-title")
            with _FitScroll(id="naming-fields"):
                for key, input_id, label in self._visible_fields():
                    yield Label(label)
                    yield Input(value=self._values.get(key, ""), id=input_id)
            yield _ErrorLabel("", id="lbl-naming-error", classes="wiz-error")
            with Horizontal(classes="wiz-buttons"):
                yield Button("Cancel", id="btn-cancel", variant="default")
                yield Button("Apply", id="btn-apply", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#lbl-naming-error", Label).display = False

    def on_resize(self) -> None:
        self.call_after_refresh(_refit, self)

    def _apply(self) -> None:
        err = self.query_one("#lbl-naming-error", Label)
        err.display = False
        updated = dict(self._values)
        for key, input_id, _label in self._visible_fields():
            updated[key] = self.query_one(f"#{input_id}", Input).value.strip()
            if not updated[key]:
                err.update("All fields are required.")
                err.display = True
                return
        ns_error = validate_namespace_name(updated["ns"])
        if ns_error:
            err.update(_plain(ns_error))
            err.display = True
            return
        self.dismiss(updated)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-apply":
            self._apply()
        elif event.button.id == "btn-cancel":
            self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self._apply()

    def on_key(self, event) -> None:
        if event.key == "escape":
            event.stop()
            self.dismiss(None)


class DeployNewScreen(_WizardScreen):
    """Find the firewall(s), then deploy a new Event Hub + diagnostics for one."""

    _subs: list[dict]
    _firewalls: list[dict]
    _fw_filtered: list[dict]
    _selected_fw: dict
    _fw_diag: FirewallDiagnostics
    _existing_streams: list[ExistingEventHubDiag]
    _target_sub: str
    _target_sub_name: str
    _location: str
    _rg: str
    _ns: str
    _eh_name: str
    _listen_rule: str
    _send_rule: str
    _diag_name: str
    _auth_method: str
    _policy_context: bool
    _include_flow_logs: bool
    _current_user_id: str
    _auto_selected_fw: bool
    _showed_existing_diag: bool
    _progress_origin: str

    def compose(self):
        with Vertical(classes="wiz-box"):
            yield Static("Deploy New Event Hub", classes="wiz-title")
            with ContentSwitcher(initial="step-loading"):
                with Vertical(id="step-loading"):
                    yield Static(
                        "Signing in and looking for Azure Firewalls…",
                        classes="wiz-info",
                        id="lbl-loading-status",
                    )
                    yield RichLog(id="deploy-log", highlight=True, markup=True)
                    yield LoadingIndicator(id="deploy-spinner")
                    yield Label("", id="lbl-deploy-error", classes="wiz-error")
                    with Horizontal(classes="wiz-buttons"):
                        yield Button("Back", id="btn-back-loading", variant="default")

                with Vertical(id="step-firewall"):
                    yield Input(
                        placeholder="Filter by firewall, RG, location or subscription…",
                        id="inp-fw-filter",
                    )
                    yield ListView(id="fw-list")
                    yield Label("", id="lbl-fw-error", classes="wiz-error")
                    with Horizontal(classes="wiz-buttons"):
                        yield Button("Back", id="btn-back-fw", variant="default")
                        yield Button("Next →", id="btn-next-fw", variant="primary")

                with Vertical(id="step-existing-diag"):
                    yield Static("", id="existing-diag-text", classes="wiz-info")
                    yield ListView(id="existing-diag-list")
                    with Horizontal(classes="wiz-buttons"):
                        yield Button("Back", id="btn-back-existing", variant="default")
                        yield Button("Deploy new anyway", id="btn-deploy-anyway", variant="default")
                        yield Button("Connect to existing", id="btn-connect-existing", variant="success")

                with Vertical(id="step-configure"):
                    with _FitScroll(id="configure-body"):
                        yield Static("", id="summary-text")
                        yield Label("", id="lbl-diag-limit-warn", classes="wiz-warn")
                        yield Label("", id="lbl-diag-update-note", classes="wiz-info")
                        yield Static("Authentication", classes="wiz-section")
                        with RadioSet(id="deploy-auth-radio"):
                            yield RadioButton(
                                "Entra ID (recommended, no secrets)", id="opt-deploy-entra", value=True,
                            )
                            yield RadioButton("SAS auth rule (stored in .env)", id="opt-deploy-sas")
                        yield Static("Options", classes="wiz-section")
                        yield Checkbox(
                            "Policy context — read firewall/policy via ARM (local cache)",
                            value=True,
                            id="chk-deploy-context",
                        )
                        yield Checkbox(
                            "Include FlowTrace & FatFlow logs (high volume, troubleshooting)",
                            value=False,
                            id="chk-deploy-flow-logs",
                        )
                    yield _ErrorLabel("", id="lbl-configure-error", classes="wiz-error")
                    with Horizontal(classes="wiz-buttons"):
                        yield Button("Back", id="btn-back-configure", variant="default")
                        yield Button("Customize names…", id="btn-customize-names", variant="default")
                        yield Button("Deploy", id="btn-deploy", variant="success")

                with Vertical(id="step-progress"):
                    yield Static("Deploying…", classes="wiz-info", id="lbl-progress-status")
                    yield RichLog(id="progress-log", highlight=True, markup=True)
                    yield LoadingIndicator(id="progress-spinner")
                    with Horizontal(classes="wiz-buttons"):
                        yield Button("Back", id="btn-back-progress", variant="default")
                        yield Button("Continue to Viewer →", id="btn-continue-progress", variant="success")

    def on_mount(self) -> None:
        self._subs = []
        self._firewalls = []
        self._fw_filtered = []
        self._selected_fw = {}
        self._fw_diag = FirewallDiagnostics(count=0, setting_names=(), event_hub_streams=())
        self._existing_streams = []
        self._auth_method = "entra"
        self._policy_context = True
        self._include_flow_logs = False
        self._current_user_id = ""
        self._auto_selected_fw = False
        self._showed_existing_diag = False
        self._progress_origin = "step-configure"
        self._set_names_from_firewall({"rg": "", "location": "", "sub_id": "", "sub_name": ""})
        for widget_id in (
            "#btn-continue-progress", "#lbl-deploy-error", "#lbl-fw-error",
            "#lbl-configure-error", "#lbl-diag-limit-warn", "#lbl-diag-update-note",
        ):
            self.query_one(widget_id).display = False
        self._run_loading()

    def on_resize(self) -> None:
        self.call_after_refresh(_refit, self)

    # ── step-loading ────────────────────────────────────────────────────────

    @work(exclusive=True)
    async def _run_loading(self) -> None:
        log = self.query_one("#deploy-log", RichLog)
        try:
            _, user_id = await cli_ensure_login(log.write, self.app.suspend)
            self._current_user_id = user_id
            subs = await list_subscriptions(log.write)
            if not subs:
                self._deploy_error("No enabled subscriptions found.")
                return
            self._subs = subs
            fws = await scan_all_firewalls(subs, log.write)
            if not fws:
                self._deploy_error(
                    "No Azure Firewalls found in your accessible subscriptions. "
                    "Deployment requires an existing firewall to determine the region."
                )
                return
            self._firewalls = list(fws)
            if len(self._firewalls) == 1:
                self._auto_selected_fw = True
                self.query_one("#lbl-loading-status", Static).update(
                    _plain(f"Found firewall {self._firewalls[0]['name']}; checking its diagnostic settings…")
                )
                await self._choose_firewall(self._firewalls[0], log)
                return
            self._auto_selected_fw = False
            await self._apply_fw_filter("")
            self.query_one(ContentSwitcher).current = "step-firewall"
            self.query_one("#inp-fw-filter", Input).focus()
        except Exception as exc:
            self._deploy_error(cli_error_text(exc))

    def _deploy_error(self, message: str) -> None:
        self.query_one("#deploy-spinner", LoadingIndicator).display = False
        err = self.query_one("#lbl-deploy-error", Label)
        err.update(_plain(message))
        err.display = True

    # ── step-firewall ───────────────────────────────────────────────────────

    async def _apply_fw_filter(self, query: str) -> None:
        self._fw_filtered = [
            fw for fw in self._firewalls
            if _matches(query, fw["name"], fw["rg"], fw["location"], fw.get("sub_name", ""))
        ]
        lv = self.query_one("#fw-list", ListView)
        await lv.clear()
        await lv.extend(
            ListItem(Static(_plain(
                f"{fw['name']}  (rg: {fw['rg']}, {fw['location']}, sub: {fw.get('sub_name', '')})"
            )))
            for fw in self._fw_filtered
        )
        lv.index = 0 if self._fw_filtered else None

    async def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "inp-fw-filter":
            event.stop()
            self.query_one("#lbl-fw-error", Label).display = False
            await self._apply_fw_filter(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        if event.input.id == "inp-fw-filter":
            self._press_if_usable("btn-next-fw")

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.list_view.id == "fw-list":
            event.stop()
            self._go_firewall()

    def _fw_error(self, message: str) -> None:
        err = self.query_one("#lbl-fw-error", Label)
        err.update(_plain(message))
        err.display = True

    def _go_firewall(self) -> None:
        lv = self.query_one("#fw-list", ListView)
        if lv.index is None or not 0 <= lv.index < len(self._fw_filtered):
            self._fw_error(
                "Please select a firewall from the list."
                if self._fw_filtered else "No firewall matches the filter."
            )
            return
        self.query_one("#lbl-fw-error", Label).display = False
        self._run_choose_firewall(self._fw_filtered[lv.index])

    @work(exclusive=True, group="fw-select")
    async def _run_choose_firewall(self, fw: dict) -> None:
        button = self.query_one("#btn-next-fw", Button)
        button.disabled = True
        try:
            await self._choose_firewall(fw, self.query_one("#deploy-log", RichLog))
        finally:
            button.disabled = False

    async def _choose_firewall(self, fw: dict, log: RichLog) -> None:
        """Remember *fw*, read its diagnostic settings, then show either the
        existing-stream shortcut or the configure step."""
        try:
            diag = await list_firewall_diagnostics(fw["id"])
        except Exception as exc:
            log.write(f"[yellow]![/] Could not read diagnostic settings: {_log_safe(cli_error_text(exc))}")
            diag = FirewallDiagnostics(count=0, setting_names=(), event_hub_streams=())
        self._selected_fw = fw
        self._fw_diag = diag
        self._set_names_from_firewall(fw)
        self._reset_options()
        self._existing_streams = [s for s in diag.event_hub_streams if s.event_hub]
        if self._existing_streams:
            self._showed_existing_diag = True
            await self._populate_existing_diag()
            self.query_one(ContentSwitcher).current = "step-existing-diag"
            self.query_one("#btn-connect-existing", Button).focus()
            return
        self._showed_existing_diag = False
        self._enter_configure()

    # ── step-existing-diag ─────────────────────────────────────────────────

    async def _populate_existing_diag(self) -> None:
        fw_name = self._selected_fw["name"]
        streams = self._existing_streams
        lv = self.query_one("#existing-diag-list", ListView)
        await lv.clear()
        if len(streams) == 1:
            s = streams[0]
            text = (
                f"Firewall {fw_name} already streams its logs to Event Hub "
                f"{s.namespace}/{s.event_hub} (diagnostic setting '{s.setting_name}').\n\n"
                "Connect the viewer to it instead of deploying a new one?"
            )
            lv.display = False
        else:
            text = (
                f"Firewall {fw_name} already streams its logs to {len(streams)} Event Hubs. "
                "Pick one to connect to, or deploy a new one anyway:"
            )
            await lv.extend(
                ListItem(Static(_plain(f"{s.namespace}/{s.event_hub}  (setting: {s.setting_name})")))
                for s in streams
            )
            lv.index = 0
            lv.display = True
        self.query_one("#existing-diag-text", Static).update(_plain(text))

    def _selected_stream(self) -> ExistingEventHubDiag:
        lv = self.query_one("#existing-diag-list", ListView)
        idx = lv.index if lv.display and lv.index is not None else 0
        return self._existing_streams[min(idx, len(self._existing_streams) - 1)]

    @work(exclusive=True)
    async def _connect_existing(self, stream: ExistingEventHubDiag) -> None:
        choice = await self.app.push_screen_wait(ConnectOptionsScreen())
        if choice is None:
            return
        auth_method, policy_context = choice
        if auth_method == "entra":
            write_env_entra(
                self._wizard_app.env_file, _fqdn(stream.namespace), stream.event_hub,
                policy_context=policy_context,
            )
            self.app.exit(True)
            return

        log = self._show_progress("step-existing-diag", "Configuring SAS authorization rule…")
        rule_name = LISTEN_RULE_DEFAULT

        async def _confirm_create() -> bool:
            return await self.app.push_screen_wait(
                ConfirmCreateRuleScreen(rule_name=rule_name, namespace=stream.namespace, event_hub=stream.event_hub)
            )

        try:
            conn_str = await resolve_sas_conn_str(
                stream.sub_id, stream.rg, stream.namespace, stream.event_hub,
                rule_name, log.write, _confirm_create,
            )
        except Exception as exc:
            log.write(f"[red]✗[/] Failed to configure auth rule: {_log_safe(cli_error_text(exc))}")
            self._deploy_stopped(allow_back=True)
            return
        if not conn_str:
            self.query_one(ContentSwitcher).current = "step-existing-diag"
            return
        try:
            write_env(self._wizard_app.env_file, conn_str, policy_context=policy_context)
        except Exception as exc:
            log.write(f"[red]✗[/] Writing .env failed: {_log_safe(exc)}")
            self._deploy_stopped(allow_back=True)
            return
        log.write("[green]✓[/] .env written — setup complete!")
        self.app.exit(True)

    # ── step-configure ──────────────────────────────────────────────────────

    def _set_names_from_firewall(self, fw: dict) -> None:
        self._target_sub = fw.get("sub_id", "")
        self._target_sub_name = fw.get("sub_name", "")
        self._location = fw.get("location", "")
        self._rg = fw.get("rg", "")
        self._ns = default_namespace_name(self._location) if self._location else ""
        self._eh_name = EVENT_HUB_DEFAULT
        self._listen_rule = LISTEN_RULE_DEFAULT
        self._send_rule = SEND_RULE_DEFAULT
        self._diag_name = DIAG_NAME_DEFAULT

    def _reset_options(self) -> None:
        """Default auth method and options for a newly selected firewall."""
        self._auth_method = "entra"
        self._policy_context = True
        self._include_flow_logs = False
        self.query_one("#opt-deploy-entra", RadioButton).value = True
        self.query_one("#chk-deploy-context", Checkbox).value = True
        self.query_one("#chk-deploy-flow-logs", Checkbox).value = False

    def _enter_configure(self) -> None:
        """Show the configure step (summary, auth method and options)."""
        self.query_one("#lbl-configure-error", Label).display = False
        self._refresh_summary()
        self.query_one(ContentSwitcher).current = "step-configure"
        self.query_one("#btn-deploy", Button).focus()

    def _using_existing_rg(self) -> bool:
        return bool(self._selected_fw) and self._rg.lower() == self._selected_fw["rg"].lower()

    def _updates_existing_diag(self) -> bool:
        return self._diag_name.lower() in [name.lower() for name in self._fw_diag.setting_names]

    def _refresh_summary(self) -> None:
        fw_name = self._selected_fw.get("name", "")
        rows = [
            f"Subscription  : {self._target_sub_name}",
            f"Firewall      : {fw_name} → diagnostics will be configured",
            f"Location      : {self._location}",
            f"Resource group: {self._rg}" + (" → using existing" if self._using_existing_rg() else ""),
            f"Namespace     : {self._ns}",
            f"Event Hub     : {self._eh_name}",
            "Tier          : Basic (1 TU, 24h retention, ~$10/mo)",
        ]
        if self._auth_method == "sas":
            rows.append(f"Listen rule   : {self._listen_rule}")
        rows += [
            f"Send rule     : {self._send_rule}",
            f"Diag setting  : {self._diag_name}",
        ]
        self.query_one("#summary-text", Static).update(_plain("\n".join(rows)))

        updates = self._updates_existing_diag()
        warn = self.query_one("#lbl-diag-limit-warn", Label)
        if self._fw_diag.count >= DIAG_SETTINGS_LIMIT and not updates:
            warn.update(_plain(
                f"! {fw_name} already has {self._fw_diag.count}/{DIAG_SETTINGS_LIMIT} diagnostic "
                "settings (Azure limit). Remove one first, or reuse an existing setting name "
                "via Customize names…"
            ))
            warn.display = True
        else:
            warn.display = False
        note = self.query_one("#lbl-diag-update-note", Label)
        if updates:
            note.update(_plain(
                f"The existing diagnostic setting '{self._diag_name}' on {fw_name} will be updated."
            ))
            note.display = True
        else:
            note.display = False

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        if event.radio_set.id == "deploy-auth-radio":
            event.stop()
            self._auth_method = "sas" if event.pressed.id == "opt-deploy-sas" else "entra"
            self._refresh_summary()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        match event.checkbox.id:
            case "chk-deploy-context":
                self._policy_context = event.value
            case "chk-deploy-flow-logs":
                self._include_flow_logs = event.value

    def _name_values(self) -> dict[str, str]:
        return {
            "rg": self._rg,
            "ns": self._ns,
            "eh_name": self._eh_name,
            "listen_rule": self._listen_rule,
            "send_rule": self._send_rule,
            "diag_name": self._diag_name,
        }

    def _apply_names(self, values: dict[str, str] | None) -> None:
        if values is None:
            return
        self._rg = values["rg"]
        self._ns = values["ns"]
        self._eh_name = values["eh_name"]
        self._listen_rule = values["listen_rule"]
        self._send_rule = values["send_rule"]
        self._diag_name = values["diag_name"]
        self.query_one("#lbl-configure-error", Label).display = False
        self._refresh_summary()

    def _configure_error(self, message: str) -> None:
        err = self.query_one("#lbl-configure-error", Label)
        err.update(_plain(message))
        err.display = True

    def _back_from_configure(self) -> None:
        if self._showed_existing_diag:
            self.query_one(ContentSwitcher).current = "step-existing-diag"
        elif not self._auto_selected_fw:
            self.query_one(ContentSwitcher).current = "step-firewall"
        else:
            self.app.pop_screen()

    def _back_from_existing(self) -> None:
        if self._auto_selected_fw:
            self.app.pop_screen()
        else:
            self.query_one(ContentSwitcher).current = "step-firewall"

    @work(exclusive=True, group="precheck")
    async def _precheck_and_deploy(self) -> None:
        self.query_one("#lbl-configure-error", Label).display = False
        ns_error = validate_namespace_name(self._ns)
        if ns_error:
            self._configure_error(ns_error)
            return
        button = self.query_one("#btn-deploy", Button)
        button.disabled = True
        try:
            available, reason = await check_namespace_available(self._target_sub, self._ns)
        except Exception as exc:
            available, reason = False, f"Could not check the namespace name: {cli_error_text(exc)}"
        finally:
            button.disabled = False
        if not available:
            self._configure_error(reason or f"The namespace name '{self._ns}' is not available.")
            return
        self._show_progress("step-configure", "Deploying…")
        self._run_deploy()

    # ── step-progress ───────────────────────────────────────────────────────

    def _show_progress(self, origin: str, status: str) -> RichLog:
        self._progress_origin = origin
        self.query_one("#lbl-progress-status", Static).update(status)
        log = self.query_one("#progress-log", RichLog)
        log.clear()
        self.query_one("#progress-spinner", LoadingIndicator).display = True
        self.query_one("#btn-continue-progress", Button).display = False
        self.query_one("#btn-back-progress", Button).disabled = True
        self.query_one(ContentSwitcher).current = "step-progress"
        return log

    def _deploy_stopped(self, *, allow_back: bool) -> None:
        self.query_one("#progress-spinner", LoadingIndicator).display = False
        self.query_one("#btn-back-progress", Button).disabled = not allow_back

    @work(exclusive=True)
    async def _run_deploy(self) -> None:
        log = self.query_one("#progress-log", RichLog)
        warnings: list[str] = []
        try:
            conn_str = await deploy_new_hub(
                sub_id=self._target_sub,
                rg=self._rg,
                ns=self._ns,
                location=self._location,
                eh_name=self._eh_name,
                listen_rule=self._listen_rule,
                send_rule=self._send_rule,
                diag_name=self._diag_name,
                fw=self._selected_fw,
                auth_method=self._auth_method,
                current_user_id=self._current_user_id,
                using_existing_rg=self._using_existing_rg(),
                log=log.write,
                include_flow_logs=self._include_flow_logs,
                warnings=warnings,
            )
        except Exception as exc:
            log.write(f"[red]✗[/] Deployment failed: {_log_safe(cli_error_text(exc))}")
            self._deploy_stopped(allow_back=True)
            return

        try:
            if self._auth_method == "entra":
                write_env_entra(
                    self._wizard_app.env_file,
                    _fqdn(self._ns),
                    self._eh_name,
                    policy_context=self._policy_context,
                )
            else:
                write_env(self._wizard_app.env_file, conn_str, policy_context=self._policy_context)
        except Exception as exc:
            log.write(
                "[red]✗[/] Azure resources were deployed, but writing .env failed: "
                f"{_log_safe(exc)}"
            )
            self._deploy_stopped(allow_back=True)
            return

        if not warnings:
            log.write("[green]✓[/] .env written — setup complete!")
            self.app.exit(True)
            return

        log.write("[yellow]![/] Deployment finished with warnings:")
        for warning in warnings:
            log.write(f"  • {_log_safe(warning)}")
        log.write("[yellow]![/] .env written with warnings above — review manual steps before continuing.")
        self._deploy_stopped(allow_back=False)
        button = self.query_one("#btn-continue-progress", Button)
        button.display = True
        button.focus()

    # ── buttons ─────────────────────────────────────────────────────────────

    def on_button_pressed(self, event: Button.Pressed) -> None:
        match event.button.id:
            case "btn-back-loading" | "btn-back-fw":
                self.app.pop_screen()
            case "btn-next-fw":
                self._go_firewall()
            case "btn-back-existing":
                self._back_from_existing()
            case "btn-deploy-anyway":
                self._enter_configure()
            case "btn-connect-existing":
                self._connect_existing(self._selected_stream())
            case "btn-back-configure":
                self._back_from_configure()
            case "btn-customize-names":
                self.app.push_screen(
                    CustomizeNamesScreen(self._name_values(), auth_method=self._auth_method),
                    callback=self._apply_names,
                )
            case "btn-deploy":
                self._precheck_and_deploy()
            case "btn-back-progress":
                self.query_one(ContentSwitcher).current = self._progress_origin
            case "btn-continue-progress":
                self.app.exit(True)
