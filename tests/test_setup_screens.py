"""Headless runs of the setup wizard screens (setup/screens.py).

Azure CLI orchestration functions are replaced at the ``setup.screens``
import site so the wizard can be driven end-to-end without Azure.
"""
from __future__ import annotations

import asyncio
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from textual.widgets import (
    Button,
    Checkbox,
    ContentSwitcher,
    Input,
    Label,
    ListView,
    LoadingIndicator,
    RadioButton,
    RadioSet,
    RichLog,
    Static,
)

import setup.screens as screens
from setup.app import WizardApp
from setup.operations import DiscoveredHub, ExistingEventHubDiag, FirewallDiagnostics
from setup.screens import (
    ConfirmCreateRuleScreen,
    ConnectOptionsScreen,
    CustomizeNamesScreen,
    DeployNewScreen,
    EnterExistingHubScreen,
    PasteConnectionScreen,
    PickExistingScreen,
    PolicyContextScreen,
    WelcomeScreen,
)
from setup.services import get_existing_conn_str, has_entra_config

CONN = "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=l;SharedAccessKey=K;EntityPath=h"
FW = {
    "name": "fw-hub", "rg": "rg-hub", "location": "germanywestcentral",
    "id": "/subscriptions/s1/resourceGroups/rg-hub/providers/Microsoft.Network/azureFirewalls/fw-hub",
    "sub_id": "s1", "sub_name": "Sub One",
}
FW2 = {
    "name": "fw-spoke", "rg": "rg-spoke", "location": "westeurope",
    "id": "/subscriptions/s2/resourceGroups/rg-spoke/providers/Microsoft.Network/azureFirewalls/fw-spoke",
    "sub_id": "s2", "sub_name": "Sub Two",
}
DEFAULT_NS = "ehns-fwlogs-gwc-001"
NO_DIAG = FirewallDiagnostics(count=0, setting_names=(), event_hub_streams=())
STREAM = ExistingEventHubDiag(
    setting_name="to-sentinel", sub_id="s9", rg="rg-logs", namespace="ehns-old", event_hub="fw-stream",
)
STREAM2 = ExistingEventHubDiag(
    setting_name="to-siem", sub_id="s8", rg="rg-siem", namespace="ehns-siem", event_hub="siem-hub",
)


# ── helpers ──────────────────────────────────────────────────────────────────

async def wait_until(pilot, cond: Callable[[], bool], timeout: float = 5.0) -> None:
    loop = asyncio.get_event_loop()
    deadline = loop.time() + timeout
    while not cond():
        if loop.time() > deadline:
            raise AssertionError("condition not met within timeout")
        await pilot.pause(0.05)


def _env_values(env_file: Path) -> dict[str, str]:
    return dict(
        line.split("=", 1)
        for line in env_file.read_text(encoding="utf-8").splitlines()
        if "=" in line and not line.startswith("#")
    )


def _visible_error(screen, label_id: str) -> str:
    lbl = screen.query_one(label_id, Label)
    return str(lbl.content) if lbl.display else ""


def _log_text(log: RichLog) -> str:
    return "\n".join("".join(seg.text for seg in strip) for strip in log.lines)


def _calls(state, name: str) -> list:
    return [c for c in state["calls"] if isinstance(c, tuple) and c[0] == name]


def _deploy_kwargs(state) -> dict:
    return _calls(state, "deploy")[0][1]


async def _pick_radio(pilot, screen, button_id: str) -> None:
    screen.query_one(button_id).value = True
    await pilot.pause()


async def _pass_policy_context(app, pilot, enable: bool = True) -> None:
    """The paste / enter flows ask about policy context right before .env is written."""
    await wait_until(pilot, lambda: isinstance(app.screen, PolicyContextScreen))
    await pilot.pause()
    if not enable:
        await _pick_radio(pilot, app.screen, "#opt-context-off")
    await pilot.click("#btn-next")


async def _connect_options(app, pilot, auth: str = "entra", policy_context: bool = True) -> None:
    """Answer the combined auth + policy context dialog."""
    await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
    await pilot.pause()
    if auth == "sas":
        await _pick_radio(pilot, app.screen, "#opt-sas")
    app.screen.query_one("#chk-policy-context", Checkbox).value = policy_context
    await pilot.pause()
    await pilot.click("#btn-next")


@pytest.fixture
def env_file(tmp_path: Path) -> Path:
    return tmp_path / ".env"


@pytest.fixture
def fake_ops(monkeypatch):
    """Replace every Azure-CLI-backed operation used by the screens."""
    state: dict[str, Any] = {
        "user": ("me@example.com", "oid-123"),
        "subs": [{"id": "s1", "name": "Sub One"}],
        "hubs": [DiscoveredHub("s1", "Sub One", "rg-a", "ns-a", "firewall-logs")],
        "firewalls": [FW],
        "diag": NO_DIAG,
        "ns_available": (True, ""),
        "sas_conn": CONN,
        "deploy_conn": CONN,
        "calls": [],
    }

    async def cli_ensure_login(log, suspend, *, need_user_id=True):
        state["calls"].append("login")
        state["need_user_id"] = need_user_id
        log("[green]✓[/] Logged in")
        if isinstance(state["user"], Exception):
            raise state["user"]
        return state["user"]

    async def list_subscriptions(log):
        state["calls"].append("subs")
        return state["subs"]

    async def scan_event_hubs(subs, log):
        state["calls"].append("hubs")
        return state["hubs"]

    async def scan_all_firewalls(subs, log):
        state["calls"].append(("firewalls", tuple(s["id"] for s in subs)))
        if isinstance(state["firewalls"], Exception):
            raise state["firewalls"]
        return state["firewalls"]

    async def list_firewall_diagnostics(fw_id):
        state["calls"].append(("diag", fw_id))
        if isinstance(state["diag"], Exception):
            raise state["diag"]
        return state["diag"]

    async def check_namespace_available(sub_id, ns):
        state["calls"].append(("ns_check", sub_id, ns))
        if isinstance(state["ns_available"], Exception):
            raise state["ns_available"]
        return state["ns_available"]

    async def resolve_sas_conn_str(sub_id, rg, ns, eh, rule_name, log, confirm_create):
        state["calls"].append(("resolve_sas", sub_id, rg, ns, eh, rule_name))
        if state.get("sas_needs_confirm"):
            if not await confirm_create():
                return ""
        if isinstance(state["sas_conn"], Exception):
            raise state["sas_conn"]
        return state["sas_conn"]

    async def deploy_new_hub(**kwargs):
        state["calls"].append(("deploy", kwargs))
        if isinstance(state["deploy_conn"], Exception):
            raise state["deploy_conn"]
        warnings = kwargs.get("warnings")
        if warnings is not None:
            warnings.extend(state.get("deploy_warnings", []))
        return state["deploy_conn"]

    for name, fn in (
        ("cli_ensure_login", cli_ensure_login),
        ("list_subscriptions", list_subscriptions),
        ("scan_event_hubs", scan_event_hubs),
        ("scan_all_firewalls", scan_all_firewalls),
        ("list_firewall_diagnostics", list_firewall_diagnostics),
        ("check_namespace_available", check_namespace_available),
        ("resolve_sas_conn_str", resolve_sas_conn_str),
        ("deploy_new_hub", deploy_new_hub),
    ):
        monkeypatch.setattr(screens, name, fn)
    # The real default carries a random suffix; a fixed one keeps asserts simple.
    monkeypatch.setattr(screens, "default_namespace_name", lambda location: DEFAULT_NS)
    return state


# ── Welcome ──────────────────────────────────────────────────────────────────

async def test_welcome_defaults_to_discover(env_file):
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, WelcomeScreen)
        radio = app.screen.query_one("#welcome-radio", RadioSet)
        assert radio.pressed_button is not None
        assert radio.pressed_button.id == "opt-discover"


async def test_welcome_labels_name_each_path(env_file):
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        labels = {
            rb.id: str(rb.label) for rb in app.screen.query(RadioButton)
        }
        assert labels == {
            "opt-discover": "Discover Event Hub automatically",
            "opt-enter": "Enter existing Event Hub (Entra ID)",
            "opt-paste": "Paste SAS connection string",
            "opt-deploy": "Deploy new Event Hub for an Azure Firewall",
        }


@pytest.mark.parametrize(
    "option, target",
    [
        ("opt-discover", PickExistingScreen),
        ("opt-enter", EnterExistingHubScreen),
        ("opt-paste", PasteConnectionScreen),
        ("opt-deploy", DeployNewScreen),
    ],
)
async def test_welcome_next_opens_selected_screen(env_file, fake_ops, option, target):
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await _pick_radio(pilot, app.screen, f"#{option}")
        await pilot.click("#btn-next")
        await pilot.pause()
        assert isinstance(app.screen, target)


async def test_welcome_quit_exits_without_env(env_file):
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await pilot.click("#btn-quit")
        await pilot.pause()
        assert app._exit
        assert app.return_value is False
    assert not env_file.exists()


async def test_welcome_keyboard_walks_past_section_headers(env_file, fake_ops):
    """The radio set holds two Static headers between its buttons. Textual
    puts the keyboard cursor on the first child at mount, which here is the
    "Existing Event Hub" header, so the very first Enter lands on a Static.
    That must not crash the wizard (what _SafeRadioSet is for), and walking
    down must reach the last button behind the second header."""
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        radio = app.screen.query_one("#welcome-radio", RadioSet)
        radio.focus()
        await pilot.pause()
        assert radio._selected == 0  # the header, not the pre-selected "Discover"
        await pilot.press("enter")
        await pilot.pause()
        assert radio.pressed_button is not None and radio.pressed_button.id == "opt-discover"
        await pilot.press("down", "down", "down", "down", "down")  # discover, enter, paste, header, deploy
        await pilot.press("enter")
        await pilot.pause()
        assert radio.pressed_button is not None and radio.pressed_button.id == "opt-deploy"
        await pilot.click("#btn-next")
        await pilot.pause()
        assert isinstance(app.screen, DeployNewScreen)


# ── Paste connection string ──────────────────────────────────────────────────

class TestPasteConnection:
    async def _open(self, app, pilot):
        await pilot.pause()
        await app.push_screen(PasteConnectionScreen())
        await pilot.pause()

    @pytest.mark.parametrize(
        "value, fragment",
        [
            ("", "must not be empty"),
            ("Endpoint=https://nope", "Endpoint=sb://"),
            ("Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKey=K", "EntityPath="),
            ("Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKey=K;EntityPath=", "EntityPath="),
            ("Endpoint=sb://ns.servicebus.windows.net/;EntityPath=;SharedAccessKey=K", "EntityPath="),
        ],
    )
    async def test_validation_errors(self, env_file, value, fragment):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-conn", Input).value = value
            await pilot.click("#btn-save")
            await pilot.pause()
            assert fragment in _visible_error(app.screen, "#lbl-error")
            assert not app._exit
        assert not env_file.exists()

    async def test_valid_string_is_written_verbatim(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-conn", Input).value = f"  {CONN}  "
            await pilot.click("#btn-save")
            await _pass_policy_context(app, pilot)
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        assert get_existing_conn_str(env_file) == CONN
        assert _env_values(env_file)["POLICY_CONTEXT"] == "on"

    @pytest.mark.parametrize("value", [f'"{CONN}"', f"'{CONN}'", f'  "{CONN}"  '])
    async def test_surrounding_quotes_are_stripped(self, env_file, value):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-conn", Input).value = value
            await pilot.click("#btn-save")
            await _pass_policy_context(app, pilot)
            await wait_until(pilot, lambda: app._exit)
        assert get_existing_conn_str(env_file) == CONN

    async def test_keys_are_matched_case_insensitively(self, env_file):
        value = "endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=l;SharedAccessKey=K;entitypath=h"
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-conn", Input).value = value
            await pilot.click("#btn-save")
            await _pass_policy_context(app, pilot)
            await wait_until(pilot, lambda: app._exit)
        assert env_file.exists()

    async def test_policy_context_can_be_disabled(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-conn", Input).value = CONN
            await pilot.click("#btn-save")
            await _pass_policy_context(app, pilot, enable=False)
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        assert _env_values(env_file)["POLICY_CONTEXT"] == "off"

    async def test_policy_context_back_keeps_wizard_open(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-conn", Input).value = CONN
            await pilot.click("#btn-save")
            await wait_until(pilot, lambda: isinstance(app.screen, PolicyContextScreen))
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, PasteConnectionScreen)
            assert not app._exit
        assert not env_file.exists()

    async def test_back_returns_to_welcome(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            await pilot.click("#btn-back")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)


# ── Enter existing hub (Entra) ───────────────────────────────────────────────

class TestEnterExistingHub:
    async def _open(self, app, pilot):
        await pilot.pause()
        await app.push_screen(EnterExistingHubScreen())
        await pilot.pause()

    @pytest.mark.parametrize(
        "ns, hub, fragment",
        [
            ("", "h", "Namespace must not be empty"),
            ("my ns", "h", "must not contain spaces"),
            ("ns.servicebus.windows.net:5671", "h", "ports or paths"),
            ("ns_under", "h", "letters, digits and hyphens"),
            ("ns.example.com", "h", "servicebus.windows.net"),
            ("ns", "", "Event Hub name must not be empty"),
            ("ns.servicebus.windows.net", "", "Event Hub name must not be empty"),
        ],
    )
    async def test_validation_errors(self, env_file, ns, hub, fragment):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-ns", Input).value = ns
            app.screen.query_one("#inp-hub", Input).value = hub
            await pilot.click("#btn-save")
            await pilot.pause()
            assert fragment in _visible_error(app.screen, "#lbl-error")
        assert not env_file.exists()

    async def test_valid_input_writes_entra_env(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-ns", Input).value = "lab.servicebus.windows.net"
            app.screen.query_one("#inp-hub", Input).value = "firewall-logs"
            await pilot.click("#btn-save")
            await _pass_policy_context(app, pilot)
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        assert has_entra_config(env_file)
        assert _env_values(env_file)["POLICY_CONTEXT"] == "on"
        text = env_file.read_text(encoding="utf-8")
        assert "EVENT_HUB_NAMESPACE=lab.servicebus.windows.net" in text
        assert "EVENT_HUB_NAME=firewall-logs" in text

    @pytest.mark.parametrize("typed, expected", [
        ("lab", "lab.servicebus.windows.net"),
        ("  lab-01  ", "lab-01.servicebus.windows.net"),
        ("sb://lab.servicebus.windows.net/", "lab.servicebus.windows.net"),
        ("lab.servicebus.usgovcloudapi.net", "lab.servicebus.usgovcloudapi.net"),
        ("lab.servicebus.chinacloudapi.cn", "lab.servicebus.chinacloudapi.cn"),
    ])
    async def test_namespace_is_normalized(self, env_file, typed, expected):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-ns", Input).value = typed
            app.screen.query_one("#inp-hub", Input).value = "firewall-logs"
            await pilot.click("#btn-save")
            await _pass_policy_context(app, pilot)
            await wait_until(pilot, lambda: app._exit)
        assert _env_values(env_file)["EVENT_HUB_NAMESPACE"] == expected

    async def test_placeholder_mentions_bare_name(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            placeholder = app.screen.query_one("#inp-ns", Input).placeholder
            assert placeholder.startswith("mynamespace (or ")

    async def test_policy_context_back_keeps_wizard_open(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            app.screen.query_one("#inp-ns", Input).value = "lab.servicebus.windows.net"
            app.screen.query_one("#inp-hub", Input).value = "firewall-logs"
            await pilot.click("#btn-save")
            await wait_until(pilot, lambda: isinstance(app.screen, PolicyContextScreen))
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, EnterExistingHubScreen)
            assert not app._exit
        assert not env_file.exists()

    async def test_back_returns_to_welcome(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open(app, pilot)
            await pilot.click("#btn-back")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)


# ── Connection options modal ─────────────────────────────────────────────────

class TestConnectOptionsScreen:
    async def _ask(self, app, pilot, action: Callable[[], Any], **kwargs):
        result: list = []
        app.push_screen(ConnectOptionsScreen(**kwargs), callback=result.append)
        await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
        await pilot.pause()
        await action()
        await wait_until(pilot, lambda: bool(result))
        return result[0]

    async def test_defaults_are_entra_with_policy_context(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            assert await self._ask(app, pilot, lambda: pilot.click("#btn-next")) == ("entra", True)

    async def test_sas_without_policy_context(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()

            async def _choose():
                await _pick_radio(pilot, app.screen, "#opt-sas")
                app.screen.query_one("#chk-policy-context", Checkbox).value = False
                await pilot.pause()
                await pilot.click("#btn-next")

            assert await self._ask(app, pilot, _choose) == ("sas", False)

    async def test_initial_values_are_shown(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            result = await self._ask(
                app, pilot, lambda: pilot.click("#btn-next"),
                initial_auth="sas", initial_policy_context=False,
            )
            assert result == ("sas", False)

    async def test_sas_disabled_forces_entra(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            app.push_screen(ConnectOptionsScreen(initial_auth="sas", sas_disabled=True))
            await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
            await pilot.pause()
            s = app.screen
            assert s.query_one("#opt-sas", RadioButton).disabled
            assert s.query_one("#opt-entra", RadioButton).value
            note = s.query_one("#lbl-sas-disabled", Static)
            assert "SAS local authentication is disabled" in str(note.content)

    async def test_sas_disabled_returns_entra(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()

            async def _try_sas():
                await pilot.click("#opt-sas")  # disabled: no effect
                await pilot.click("#btn-next")

            assert await self._ask(app, pilot, _try_sas, sas_disabled=True) == ("entra", True)

    @pytest.mark.parametrize("how", ["button", "escape", "q"])
    async def test_back_returns_none(self, env_file, how):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()

            async def _back():
                if how == "button":
                    await pilot.click("#btn-back")
                else:
                    await pilot.press(how)

            assert await self._ask(app, pilot, _back) is None

    @pytest.mark.parametrize("platform", ["nt", "posix"])
    async def test_explanation_shows_literal_cache_path(self, env_file, monkeypatch, platform):
        from types import SimpleNamespace

        path = Path("/cache/[red]/custom-cache.json")
        monkeypatch.setattr(screens, "cache_path", lambda: path)
        monkeypatch.setattr(screens, "os", SimpleNamespace(name=platform))
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await app.push_screen(ConnectOptionsScreen())
            await pilot.pause()
            info = app.screen.query_one("#context-explain", Static)
            assert str(path) in info.render().plain
            expected = "Windows access permissions apply" if platform == "nt" else "file mode 0600 requested on write"
            assert expected in info.render().plain

# ── Policy context modal ─────────────────────────────────────────────────────

class TestPolicyContextScreen:
    async def _ask(self, app, pilot, action: Callable[[], Any]):
        result: list = []
        app.push_screen(PolicyContextScreen(), callback=result.append)
        await wait_until(pilot, lambda: isinstance(app.screen, PolicyContextScreen))
        await pilot.pause()
        await action()
        await wait_until(pilot, lambda: bool(result))
        return result[0]

    @pytest.mark.parametrize("how", ["button", "escape", "q"])
    async def test_back_returns_none(self, env_file, how):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()

            async def _back():
                if how == "button":
                    await pilot.click("#btn-back")
                else:
                    await pilot.press(how)

            assert await self._ask(app, pilot, _back) is None

    async def test_next_returns_the_choice(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            assert await self._ask(app, pilot, lambda: pilot.click("#btn-next")) is True

            async def _off():
                await _pick_radio(pilot, app.screen, "#opt-context-off")
                await pilot.click("#btn-next")

            assert await self._ask(app, pilot, _off) is False


# ── Confirm rule creation modal ──────────────────────────────────────────────

class TestConfirmCreateRuleScreen:
    @pytest.mark.parametrize("key", ["escape", "q"])
    async def test_close_keys_decline(self, env_file, key):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            result: list = []
            app.push_screen(
                ConfirmCreateRuleScreen(rule_name="r", namespace="ns", event_hub="h"),
                callback=result.append,
            )
            await wait_until(pilot, lambda: isinstance(app.screen, ConfirmCreateRuleScreen))
            await pilot.pause()
            await pilot.press(key)
            await wait_until(pilot, lambda: bool(result))
            assert result == [False]

    async def test_names_render_literally(self, env_file):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            app.push_screen(ConfirmCreateRuleScreen(rule_name="[b]r", namespace="ns-[x]", event_hub="[/h]"))
            await wait_until(pilot, lambda: isinstance(app.screen, ConfirmCreateRuleScreen))
            await pilot.pause()
            text = " ".join(st.render().plain for st in app.screen.query(Static))
            assert "[b]r" in text and "ns-[x]" in text and "[/h]" in text


# ── Pick existing hub (discover) ─────────────────────────────────────────────

THREE_HUBS = [
    DiscoveredHub("s1", "Sub One", "rg-a", "ns-a", "firewall-logs"),
    DiscoveredHub("s1", "Sub One", "rg-b", "ns-b", "app-events"),
    DiscoveredHub("s2", "Prod Sub", "rg-c", "ns-c", "audit"),
]


class TestPickExisting:
    async def _open_and_scan(self, app, pilot):
        await pilot.pause()
        await app.push_screen(PickExistingScreen())
        await wait_until(pilot, lambda: app.screen.query_one(ContentSwitcher).current == "phase-select")
        await pilot.pause()

    async def _select_first(self, app, pilot, auth: str = "entra", policy_context: bool = True):
        app.screen.query_one("#hub-list", ListView).index = 0
        await pilot.click("#btn-select")
        await _connect_options(app, pilot, auth, policy_context)

    async def test_scan_lists_hubs_with_fast_login(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            lv = app.screen.query_one("#hub-list", ListView)
            assert len(lv.children) == 1
            assert lv.index == 0
            assert fake_ops["calls"] == ["login", "subs", "hubs"]
            assert fake_ops["need_user_id"] is False

    async def test_filter_narrows_the_list(self, env_file, fake_ops):
        fake_ops["hubs"] = THREE_HUBS
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            s = app.screen
            lv = s.query_one("#hub-list", ListView)
            assert len(lv.children) == 3
            for query, expected in (
                ("AUDIT", ["audit"]),         # hub name, case-insensitive
                ("ns-b", ["app-events"]),     # namespace
                ("rg-a", ["firewall-logs"]),  # resource group
                ("prod", ["audit"]),          # subscription name
                ("", ["firewall-logs", "app-events", "audit"]),
            ):
                s.query_one("#inp-hub-filter", Input).value = query
                await wait_until(pilot, lambda expected=expected: [h.event_hub for h in s._filtered] == expected)
                await pilot.pause()
                assert len(lv.children) == len(expected)
                assert lv.index == 0

    async def test_filter_then_select_uses_filtered_hub(self, env_file, fake_ops):
        fake_ops["hubs"] = THREE_HUBS
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            s = app.screen
            s.query_one("#inp-hub-filter", Input).value = "audit"
            await wait_until(pilot, lambda: len(s._filtered) == 1)
            await pilot.pause()
            await pilot.click("#btn-select")
            await _connect_options(app, pilot)
            await wait_until(pilot, lambda: app._exit)
        assert _env_values(env_file)["EVENT_HUB_NAME"] == "audit"
        assert _env_values(env_file)["EVENT_HUB_NAMESPACE"] == "ns-c.servicebus.windows.net"

    async def test_filter_without_match_shows_hint(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            s = app.screen
            s.query_one("#inp-hub-filter", Input).value = "zzz"
            await wait_until(pilot, lambda: not s._filtered)
            await pilot.pause()
            assert s.query_one("#hub-list", ListView).index is None
            await pilot.click("#btn-select")
            await pilot.pause()
            assert "No Event Hub matches" in _visible_error(s, "#lbl-select-error")
            assert not isinstance(app.screen, ConnectOptionsScreen)

    async def test_enter_in_filter_selects_highlighted(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            app.screen.query_one("#inp-hub-filter", Input).focus()
            await pilot.press("enter")
            await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))

    async def test_enter_on_list_selects(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            app.screen.query_one("#hub-list", ListView).focus()
            await pilot.press("enter")
            await _connect_options(app, pilot)
            await wait_until(pilot, lambda: app._exit)
        assert has_entra_config(env_file)

    async def test_scan_without_hubs_shows_error(self, env_file, fake_ops):
        fake_ops["hubs"] = []
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            await app.push_screen(PickExistingScreen())
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-scan-error")))
            assert "No Event Hubs found" in _visible_error(app.screen, "#lbl-scan-error")

    async def test_cli_missing_shows_error(self, env_file, fake_ops):
        fake_ops["user"] = RuntimeError("Azure CLI not found.\n  macOS: brew install azure-cli")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            await app.push_screen(PickExistingScreen())
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-scan-error")))
            assert "Azure CLI not found" in _visible_error(app.screen, "#lbl-scan-error")

    async def test_select_without_choice_shows_hint(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            app.screen.query_one("#hub-list", ListView).index = None
            await pilot.click("#btn-select")
            await pilot.pause()
            assert "select an Event Hub" in _visible_error(app.screen, "#lbl-select-error")

    async def test_select_with_entra_writes_env(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await self._select_first(app, pilot, policy_context=False)
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        text = env_file.read_text(encoding="utf-8")
        assert "EVENT_HUB_NAMESPACE=ns-a.servicebus.windows.net" in text
        assert "POLICY_CONTEXT=off" in text
        assert "EVENT_HUB_NAME=firewall-logs" in text
        assert not _calls(fake_ops, "resolve_sas")

    async def test_one_dialog_instead_of_two(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await self._select_first(app, pilot)
            await wait_until(pilot, lambda: app._exit)
            assert not isinstance(app.screen, PolicyContextScreen)

    async def test_disabled_local_auth_disables_sas(self, env_file, fake_ops):
        fake_ops["hubs"] = [DiscoveredHub("s1", "Sub One", "rg-a", "ns-a", "firewall-logs", disable_local_auth=True)]
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            app.screen.query_one("#hub-list", ListView).index = 0
            await pilot.click("#btn-select")
            await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
            await pilot.pause()
            assert app.screen.query_one("#opt-sas", RadioButton).disabled
            assert app.screen.query("#lbl-sas-disabled")

    async def test_select_with_sas_resolves_and_writes_env(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await self._select_first(app, pilot, auth="sas")
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        assert get_existing_conn_str(env_file) == CONN
        assert _env_values(env_file)["POLICY_CONTEXT"] == "on"
        resolve = _calls(fake_ops, "resolve_sas")[0]
        assert resolve[1:] == ("s1", "rg-a", "ns-a", "firewall-logs", "az-firewall-watch-listen")

    async def test_sas_rule_creation_prompt_can_be_declined(self, env_file, fake_ops):
        fake_ops["sas_needs_confirm"] = True
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await self._select_first(app, pilot, auth="sas")
            await wait_until(pilot, lambda: isinstance(app.screen, ConfirmCreateRuleScreen))
            await pilot.pause()
            text = " ".join(str(s.content) for s in app.screen.query(Static))
            assert "az-firewall-watch-listen" in text and "ns-a" in text
            await pilot.click("#btn-cancel")
            await wait_until(pilot, lambda: isinstance(app.screen, PickExistingScreen))
            await pilot.pause()
            assert app.screen.query_one(ContentSwitcher).current == "phase-select"
            assert not app._exit
        assert not env_file.exists()

    async def test_sas_rule_creation_prompt_confirmed(self, env_file, fake_ops):
        fake_ops["sas_needs_confirm"] = True
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await self._select_first(app, pilot, auth="sas")
            await wait_until(pilot, lambda: isinstance(app.screen, ConfirmCreateRuleScreen))
            await pilot.pause()
            await pilot.click("#btn-confirm")
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        assert get_existing_conn_str(env_file) == CONN

    async def test_sas_failure_shows_error(self, env_file, fake_ops):
        fake_ops["sas_conn"] = RuntimeError("keys list failed")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await self._select_first(app, pilot, auth="sas")
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-scan-error")))
            assert "keys list failed" in _visible_error(app.screen, "#lbl-scan-error")
            status = str(app.screen.query_one("#lbl-scan-status", Static).content)
            assert "Configuring SAS authorization rule" in status
        assert not env_file.exists()

    async def test_sas_cli_failure_names_the_reason(self, env_file, fake_ops):
        fake_ops["sas_conn"] = subprocess.CalledProcessError(
            1, ["/usr/bin/az", "eventhubs", "eventhub", "authorization-rule", "create"],
            stderr="ERROR: (AuthorizationFailed) The client does not have authorization.\n",
        )
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await self._select_first(app, pilot, auth="sas")
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-scan-error")))
            error = _visible_error(app.screen, "#lbl-scan-error")
            assert "az eventhubs eventhub authorization-rule failed" in error
            assert "does not have authorization" in error

    @pytest.mark.parametrize("how", ["button", "escape"])
    async def test_options_back_returns_to_list(self, env_file, fake_ops, how):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            app.screen.query_one("#hub-list", ListView).index = 0
            await pilot.click("#btn-select")
            await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
            await pilot.pause()
            if how == "button":
                await pilot.click("#btn-back")
            else:
                await pilot.press("escape")
            await wait_until(pilot, lambda: isinstance(app.screen, PickExistingScreen))
            await pilot.pause()
            assert app.screen.query_one(ContentSwitcher).current == "phase-select"
            assert not app._exit
            assert not _calls(fake_ops, "resolve_sas")
        assert not env_file.exists()

    async def test_back_after_sas_failure_returns_to_list(self, env_file, fake_ops):
        fake_ops["sas_conn"] = RuntimeError("keys list failed")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await self._select_first(app, pilot, auth="sas")
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-scan-error")))
            await pilot.pause()
            await pilot.click("#btn-back-loading")
            await pilot.pause()
            assert isinstance(app.screen, PickExistingScreen)
            assert app.screen.query_one(ContentSwitcher).current == "phase-select"
            assert not _visible_error(app.screen, "#lbl-select-error")
            # a retry re-shows the spinner and hides the old error
            fake_ops["sas_conn"] = CONN
            await pilot.pause(0.5)  # a Button ignores clicks while its press effect runs
            await self._select_first(app, pilot, auth="sas")
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        assert get_existing_conn_str(env_file) == CONN

    async def test_select_hint_cleared_after_valid_selection(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            app.screen.query_one("#hub-list", ListView).index = None
            await pilot.click("#btn-select")
            await pilot.pause()
            assert _visible_error(app.screen, "#lbl-select-error")
            app.screen.query_one("#hub-list", ListView).index = 0
            await pilot.pause(0.5)  # a Button ignores clicks while its press effect runs
            await pilot.click("#btn-select")
            await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
            await pilot.pause()
            await pilot.click("#btn-back")
            await wait_until(pilot, lambda: isinstance(app.screen, PickExistingScreen))
            await pilot.pause()
            assert not _visible_error(app.screen, "#lbl-select-error")

    async def test_bracketed_names_render_literally(self, env_file, fake_ops):
        fake_ops["hubs"] = [DiscoveredHub("s1", "[Prod] Core", "rg-[x]", "ns-a", "[bold]hub")]
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            item = app.screen.query_one("#hub-list", ListView).children[0]
            rendered = item.query_one(Static).render().plain
            assert "[Prod] Core" in rendered
            assert "[bold]hub" in rendered
            assert "rg-[x]" in rendered

    async def test_bracketed_error_renders_literally(self, env_file, fake_ops):
        fake_ops["user"] = RuntimeError("failed: [red]boom[/] [/x]")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            await app.push_screen(PickExistingScreen())
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-scan-error")))
            await pilot.pause()
            lbl = app.screen.query_one("#lbl-scan-error", Label)
            assert "[red]boom[/] [/x]" in lbl.render().plain

    async def test_back_from_list_returns_to_welcome(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await self._open_and_scan(app, pilot)
            await pilot.click("#btn-back-select")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)

    async def test_back_from_failed_scan_returns_to_welcome(self, env_file, fake_ops):
        fake_ops["hubs"] = []
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 40)) as pilot:
            await pilot.pause()
            await app.push_screen(PickExistingScreen())
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-scan-error")))
            await pilot.click("#btn-back-loading")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)


# ── Deploy new hub ───────────────────────────────────────────────────────────

def _step(app) -> str | None:
    return app.screen.query_one(ContentSwitcher).current if isinstance(app.screen, DeployNewScreen) else None


async def _open_deploy(app, pilot, step: str) -> DeployNewScreen:
    await pilot.pause()
    await app.push_screen(DeployNewScreen())
    s = app.screen
    assert isinstance(s, DeployNewScreen)
    await wait_until(pilot, lambda: _step(app) == step)
    await pilot.pause()
    return s


def _summary(s) -> str:
    return s.query_one("#summary-text", Static).render().plain


class TestDeployLoading:
    async def test_single_firewall_skips_to_configure(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-configure")
            assert fake_ops["calls"][:3] == ["login", "subs", ("firewalls", ("s1",))]
            assert ("diag", FW["id"]) in fake_ops["calls"]
            assert fake_ops["need_user_id"] is True
            assert app.screen._auto_selected_fw is True

    async def test_firewalls_scanned_across_all_subscriptions(self, env_file, fake_ops):
        fake_ops["subs"] = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
        fake_ops["firewalls"] = [FW, FW2]
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-firewall")
            assert ("firewalls", ("s1", "s2")) in fake_ops["calls"]
            assert s._auto_selected_fw is False
            lv = s.query_one("#fw-list", ListView)
            assert len(lv.children) == 2
            assert lv.index == 0
            assert not _calls(fake_ops, "diag")

    async def test_no_subscriptions_shows_error(self, env_file, fake_ops):
        fake_ops["subs"] = []
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await pilot.pause()
            await app.push_screen(DeployNewScreen())
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-deploy-error")))
            assert "No enabled subscriptions" in _visible_error(app.screen, "#lbl-deploy-error")
            assert not app.screen.query_one("#deploy-spinner", LoadingIndicator).display

    async def test_no_firewalls_shows_error_and_back_returns_to_welcome(self, env_file, fake_ops):
        fake_ops["firewalls"] = []
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await pilot.pause()
            await app.push_screen(DeployNewScreen())
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-deploy-error")))
            assert "No Azure Firewalls found" in _visible_error(app.screen, "#lbl-deploy-error")
            assert not app.screen.query_one("#deploy-spinner", LoadingIndicator).display
            await pilot.click("#btn-back-loading")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)

    async def test_firewall_scan_failure_shows_error(self, env_file, fake_ops):
        fake_ops["firewalls"] = RuntimeError("AuthorizationFailed on Sub One")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await pilot.pause()
            await app.push_screen(DeployNewScreen())
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-deploy-error")))
            assert "AuthorizationFailed" in _visible_error(app.screen, "#lbl-deploy-error")

    async def test_login_failure_shows_error(self, env_file, fake_ops):
        fake_ops["user"] = RuntimeError("Azure CLI not found.\n  macOS: brew install azure-cli")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await pilot.pause()
            await app.push_screen(DeployNewScreen())
            await wait_until(pilot, lambda: bool(_visible_error(app.screen, "#lbl-deploy-error")))
            assert "Azure CLI not found" in _visible_error(app.screen, "#lbl-deploy-error")
            assert not app.screen.query_one("#deploy-spinner", LoadingIndicator).display
            assert _step(app) == "step-loading"
            assert "subs" not in fake_ops["calls"]
            await pilot.click("#btn-back-loading")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)

    async def test_diagnostics_failure_does_not_block(self, env_file, fake_ops):
        fake_ops["diag"] = RuntimeError("monitor list failed")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            assert s._fw_diag.count == 0


class TestDeployFirewallStep:
    @pytest.fixture(autouse=True)
    def _two_firewalls(self, fake_ops):
        fake_ops["subs"] = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
        fake_ops["firewalls"] = [FW, FW2]

    async def test_filter_narrows_the_list(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-firewall")
            lv = s.query_one("#fw-list", ListView)
            for query, expected in (
                ("SPOKE", ["fw-spoke"]),        # name
                ("rg-hub", ["fw-hub"]),         # resource group
                ("westeurope", ["fw-spoke"]),   # location
                ("sub one", ["fw-hub"]),        # subscription
                ("", ["fw-hub", "fw-spoke"]),
            ):
                s.query_one("#inp-fw-filter", Input).value = query
                await wait_until(pilot, lambda expected=expected: [f["name"] for f in s._fw_filtered] == expected)
                await pilot.pause()
                assert len(lv.children) == len(expected)
                assert lv.index == 0

    async def test_filter_then_next_picks_filtered_firewall(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-firewall")
            s.query_one("#inp-fw-filter", Input).value = "spoke"
            await wait_until(pilot, lambda: len(s._fw_filtered) == 1)
            await pilot.pause()
            await pilot.click("#btn-next-fw")
            await wait_until(pilot, lambda: _step(app) == "step-configure")
            assert s._selected_fw == FW2
            assert s._target_sub == "s2"
            assert "Sub Two" in _summary(s)
            assert ("diag", FW2["id"]) in fake_ops["calls"]

    async def test_filter_without_match_shows_hint(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-firewall")
            s.query_one("#inp-fw-filter", Input).value = "nothing-here"
            await wait_until(pilot, lambda: not s._fw_filtered)
            await pilot.pause()
            await pilot.click("#btn-next-fw")
            await pilot.pause()
            assert "No firewall matches" in _visible_error(s, "#lbl-fw-error")
            assert _step(app) == "step-firewall"

    async def test_next_without_selection_stays(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-firewall")
            s.query_one("#fw-list", ListView).index = None
            await pilot.click("#btn-next-fw")
            await pilot.pause()
            assert _step(app) == "step-firewall"
            assert "select a firewall" in _visible_error(s, "#lbl-fw-error")
            assert not _calls(fake_ops, "diag")

    async def test_enter_on_list_selects(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-firewall")
            s.query_one("#fw-list", ListView).focus()
            await pilot.press("down", "enter")
            await wait_until(pilot, lambda: _step(app) == "step-configure")
            assert s._selected_fw == FW2

    async def test_enter_in_filter_selects(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-firewall")
            s.query_one("#inp-fw-filter", Input).focus()
            await pilot.press("enter")
            await wait_until(pilot, lambda: _step(app) == "step-configure")
            assert s._selected_fw == FW

    async def test_back_returns_to_welcome(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-firewall")
            await pilot.click("#btn-back-fw")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)

    async def test_back_from_configure_returns_to_firewall_list(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-firewall")
            await pilot.click("#btn-next-fw")
            await wait_until(pilot, lambda: _step(app) == "step-configure")
            await pilot.pause()
            await pilot.click("#btn-back-configure")
            await pilot.pause()
            assert _step(app) == "step-firewall"

    async def test_bracketed_names_render_literally(self, env_file, fake_ops):
        fake_ops["firewalls"] = [{**FW, "name": "fw-[blue]x", "sub_name": "[Prod] Core"}, FW2]
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-firewall")
            fw_item = s.query_one("#fw-list", ListView).children[0]
            rendered = fw_item.query_one(Static).render().plain
            assert "fw-[blue]x" in rendered and "[Prod] Core" in rendered
            await pilot.click("#btn-next-fw")
            await wait_until(pilot, lambda: _step(app) == "step-configure")
            await pilot.pause()
            assert "[Prod] Core" in _summary(s)
            assert "fw-[blue]x" in _summary(s)


class TestDeployExistingDiag:
    @pytest.fixture(autouse=True)
    def _streaming(self, fake_ops):
        fake_ops["diag"] = FirewallDiagnostics(
            count=1, setting_names=("to-sentinel",), event_hub_streams=(STREAM,),
        )

    async def test_shows_existing_stream(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-existing-diag")
            text = s.query_one("#existing-diag-text", Static).render().plain
            assert "ehns-old/fw-stream" in text
            assert "to-sentinel" in text
            assert "fw-hub" in text
            assert not s.query_one("#existing-diag-list", ListView).display

    async def test_stream_without_event_hub_name_is_ignored(self, env_file, fake_ops):
        fake_ops["diag"] = FirewallDiagnostics(
            count=1, setting_names=("x",),
            event_hub_streams=(ExistingEventHubDiag("x", "s1", "rg", "ns", ""),),
        )
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-configure")

    async def test_connect_with_entra_writes_env(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-existing-diag")
            await pilot.click("#btn-connect-existing")
            await _connect_options(app, pilot, policy_context=False)
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        values = _env_values(env_file)
        assert values["EVENT_HUB_NAMESPACE"] == "ehns-old.servicebus.windows.net"
        assert values["EVENT_HUB_NAME"] == "fw-stream"
        assert values["POLICY_CONTEXT"] == "off"
        assert not _calls(fake_ops, "deploy")

    async def test_connect_with_sas_resolves_rule(self, env_file, fake_ops):
        fake_ops["sas_needs_confirm"] = True
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-existing-diag")
            await pilot.click("#btn-connect-existing")
            await _connect_options(app, pilot, auth="sas")
            await wait_until(pilot, lambda: isinstance(app.screen, ConfirmCreateRuleScreen))
            await pilot.pause()
            await pilot.click("#btn-confirm")
            await wait_until(pilot, lambda: app._exit)
        assert get_existing_conn_str(env_file) == CONN
        resolve = _calls(fake_ops, "resolve_sas")[0]
        assert resolve[1:] == ("s9", "rg-logs", "ehns-old", "fw-stream", "az-firewall-watch-listen")
        assert not _calls(fake_ops, "deploy")

    async def test_declined_rule_returns_to_existing_step(self, env_file, fake_ops):
        fake_ops["sas_needs_confirm"] = True
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-existing-diag")
            await pilot.click("#btn-connect-existing")
            await _connect_options(app, pilot, auth="sas")
            await wait_until(pilot, lambda: isinstance(app.screen, ConfirmCreateRuleScreen))
            await pilot.pause()
            await pilot.click("#btn-cancel")
            await wait_until(pilot, lambda: _step(app) == "step-existing-diag")
            assert not app._exit
        assert not env_file.exists()

    async def test_sas_failure_back_returns_to_existing_step(self, env_file, fake_ops):
        fake_ops["sas_conn"] = RuntimeError("keys list failed")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-existing-diag")
            await pilot.click("#btn-connect-existing")
            await _connect_options(app, pilot, auth="sas")
            await wait_until(pilot, lambda: _step(app) == "step-progress")
            await wait_until(pilot, lambda: not s.query_one("#btn-back-progress", Button).disabled)
            await wait_until(pilot, lambda: "keys list failed" in _log_text(s.query_one("#progress-log", RichLog)))
            await pilot.click("#btn-back-progress")
            await pilot.pause()
            assert _step(app) == "step-existing-diag"
        assert not env_file.exists()

    async def test_connect_options_back_stays(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-existing-diag")
            await pilot.click("#btn-connect-existing")
            await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
            await pilot.pause()
            await pilot.press("escape")
            await wait_until(pilot, lambda: _step(app) == "step-existing-diag")
            assert not app._exit

    async def test_deploy_anyway_goes_to_configure_and_back(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-existing-diag")
            await pilot.click("#btn-deploy-anyway")
            await pilot.pause()
            assert _step(app) == "step-configure"
            await pilot.click("#btn-back-configure")
            await pilot.pause()
            assert _step(app) == "step-existing-diag"
            await pilot.click("#btn-deploy-anyway")
            await pilot.pause()
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: app._exit)
        assert _deploy_kwargs(fake_ops)["ns"] == DEFAULT_NS

    async def test_back_with_single_firewall_returns_to_welcome(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-existing-diag")
            await pilot.click("#btn-back-existing")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)

    async def test_back_with_several_firewalls_returns_to_list(self, env_file, fake_ops):
        fake_ops["firewalls"] = [FW, FW2]
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-firewall")
            await pilot.click("#btn-next-fw")
            await wait_until(pilot, lambda: _step(app) == "step-existing-diag")
            await pilot.pause()
            await pilot.click("#btn-back-existing")
            await pilot.pause()
            assert _step(app) == "step-firewall"

    async def test_several_streams_pick_one(self, env_file, fake_ops):
        fake_ops["diag"] = FirewallDiagnostics(
            count=2, setting_names=("to-sentinel", "to-siem"), event_hub_streams=(STREAM, STREAM2),
        )
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-existing-diag")
            lv = s.query_one("#existing-diag-list", ListView)
            assert lv.display
            assert len(lv.children) == 2
            assert lv.index == 0
            assert "2 Event Hubs" in s.query_one("#existing-diag-text", Static).render().plain
            lv.index = 1
            await pilot.pause()
            await pilot.click("#btn-connect-existing")
            await _connect_options(app, pilot)
            await wait_until(pilot, lambda: app._exit)
        assert _env_values(env_file)["EVENT_HUB_NAMESPACE"] == "ehns-siem.servicebus.windows.net"
        assert _env_values(env_file)["EVENT_HUB_NAME"] == "siem-hub"


class TestDeployConfigure:
    async def test_defaults_derive_from_firewall(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            summary = _summary(s)
            for fragment in (
                "Sub One", "fw-hub", "germanywestcentral", "rg-hub → using existing",
                DEFAULT_NS, "firewall-logs", "Basic (1 TU, 24h retention, ~$10/mo)",
                "az-firewall-watch-send", "az-firewall-watch-diag",
            ):
                assert fragment in summary, fragment
            assert "Listen rule" not in summary
            radio = s.query_one("#deploy-auth-radio", RadioSet)
            assert radio.pressed_button is not None and radio.pressed_button.id == "opt-deploy-entra"
            assert s.query_one("#chk-deploy-context", Checkbox).value is True
            assert s.query_one("#chk-deploy-flow-logs", Checkbox).value is False
            assert not s.query_one("#lbl-configure-error", Label).display
            assert not s.query_one("#lbl-diag-limit-warn", Label).display
            assert not s.query_one("#lbl-diag-update-note", Label).display

    async def test_sas_choice_updates_summary_live(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await _pick_radio(pilot, s, "#opt-deploy-sas")
            assert "Listen rule   : az-firewall-watch-listen" in _summary(s)
            await _pick_radio(pilot, s, "#opt-deploy-entra")
            assert "Listen rule" not in _summary(s)

    async def test_deploy_entra_writes_env_and_exits(self, env_file, fake_ops):
        fake_ops["deploy_conn"] = ""
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        assert has_entra_config(env_file)
        assert _env_values(env_file)["EVENT_HUB_NAMESPACE"] == f"{DEFAULT_NS}.servicebus.windows.net"
        assert _env_values(env_file)["POLICY_CONTEXT"] == "on"
        assert ("ns_check", "s1", DEFAULT_NS) in fake_ops["calls"]
        deploy = _deploy_kwargs(fake_ops)
        assert deploy["auth_method"] == "entra"
        assert deploy["include_flow_logs"] is False
        assert deploy["sub_id"] == "s1"
        assert deploy["location"] == "germanywestcentral"

    async def test_deploy_sas_without_policy_context(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await _pick_radio(pilot, s, "#opt-deploy-sas")
            s.query_one("#chk-deploy-context", Checkbox).value = False
            await pilot.pause()
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True
        assert get_existing_conn_str(env_file) == CONN
        assert _env_values(env_file)["POLICY_CONTEXT"] == "off"
        deploy = _deploy_kwargs(fake_ops)
        assert deploy["auth_method"] == "sas"
        assert deploy["current_user_id"] == "oid-123"
        assert deploy["using_existing_rg"] is True
        assert deploy["fw"] == FW
        assert deploy["ns"] == DEFAULT_NS
        assert isinstance(deploy["warnings"], list)

    async def test_flow_logs_checkbox_is_passed_on(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            s.query_one("#chk-deploy-flow-logs", Checkbox).value = True
            await pilot.pause()
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: app._exit)
        assert _deploy_kwargs(fake_ops)["include_flow_logs"] is True

    async def test_back_with_single_firewall_returns_to_welcome(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-back-configure")
            await pilot.pause()
            assert isinstance(app.screen, WelcomeScreen)
        assert not env_file.exists()

    async def test_unavailable_namespace_stays_on_configure(self, env_file, fake_ops):
        fake_ops["ns_available"] = (False, "Namespace name is already taken by [someone].")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: bool(_visible_error(s, "#lbl-configure-error")))
            assert "already taken by [someone]" in s.query_one("#lbl-configure-error", Label).render().plain
            assert _step(app) == "step-configure"
            assert not s.query_one("#btn-deploy", Button).disabled
            assert not _calls(fake_ops, "deploy")
            # a new name clears the error and deploys
            fake_ops["ns_available"] = (True, "")
            await pilot.click("#btn-customize-names")
            await wait_until(pilot, lambda: isinstance(app.screen, CustomizeNamesScreen))
            await pilot.pause()
            app.screen.query_one("#inp-ns-deploy", Input).value = "ehns-mine-42"
            await pilot.click("#btn-apply")
            await wait_until(pilot, lambda: app.screen is s)
            await pilot.pause()
            assert not _visible_error(s, "#lbl-configure-error")
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: app._exit)
        assert _deploy_kwargs(fake_ops)["ns"] == "ehns-mine-42"

    async def test_availability_check_error_stays_on_configure(self, env_file, fake_ops):
        fake_ops["ns_available"] = RuntimeError("az eventhubs failed")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: bool(_visible_error(s, "#lbl-configure-error")))
            assert "az eventhubs failed" in _visible_error(s, "#lbl-configure-error")
            assert not _calls(fake_ops, "deploy")

    async def test_deploy_disabled_while_checking(self, env_file, fake_ops, monkeypatch):
        gate = asyncio.Event()

        async def slow_check(sub_id, ns):
            await gate.wait()
            return False, "taken"

        monkeypatch.setattr(screens, "check_namespace_available", slow_check)
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: s.query_one("#btn-deploy", Button).disabled)
            gate.set()
            await wait_until(pilot, lambda: not s.query_one("#btn-deploy", Button).disabled)
            assert "taken" in _visible_error(s, "#lbl-configure-error")

    async def test_diag_limit_warning(self, env_file, fake_ops):
        fake_ops["diag"] = FirewallDiagnostics(
            count=5, setting_names=("a", "b", "c", "d", "e"), event_hub_streams=(),
        )
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            warn = s.query_one("#lbl-diag-limit-warn", Label)
            assert warn.display
            assert "5/5" in warn.render().plain
            assert warn.has_class("wiz-warn")

    async def test_existing_diag_name_is_updated_not_warned(self, env_file, fake_ops):
        fake_ops["diag"] = FirewallDiagnostics(
            count=5, setting_names=("a", "b", "c", "d", "AZ-Firewall-Watch-Diag"), event_hub_streams=(),
        )
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            assert not s.query_one("#lbl-diag-limit-warn", Label).display
            note = s.query_one("#lbl-diag-update-note", Label)
            assert note.display
            assert "will be updated" in note.render().plain

    async def test_deploy_failure_keeps_wizard_open(self, env_file, fake_ops):
        fake_ops["deploy_conn"] = RuntimeError("quota exceeded")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: _step(app) == "step-progress")
            await wait_until(pilot, lambda: not s.query_one("#btn-back-progress", Button).disabled)
            assert not app._exit
            assert not s.query_one("#progress-spinner", LoadingIndicator).display
            await pilot.click("#btn-back-progress")
            await pilot.pause()
            assert _step(app) == "step-configure"
            assert "Sub One" in _summary(s)
        assert not env_file.exists()

    async def test_deploy_failure_names_the_cli_reason(self, env_file, fake_ops):
        """A failed az call must tell the user why, not only that it returned 1."""
        fake_ops["deploy_conn"] = subprocess.CalledProcessError(
            1, ["/usr/bin/az", "eventhubs", "eventhub", "create"],
            stderr="ERROR: (MessagingGatewayBadRequest) retention not valid for the Basic tier.\nCode: X\n",
        )
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-deploy")
            log = s.query_one("#progress-log", RichLog)
            # The log renders its writes on its next refresh; wait for the line.
            await wait_until(pilot, lambda: "Deployment failed" in _log_text(log))
            text = _log_text(log)
            assert "az eventhubs eventhub create failed" in text
            assert "not valid for the Basic tier" in text
            assert "returned non-zero exit status" not in text

    async def test_retry_after_failed_deploy_resets_progress(self, env_file, fake_ops):
        fake_ops["deploy_conn"] = RuntimeError("quota exceeded")
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await _pick_radio(pilot, s, "#opt-deploy-sas")
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: _step(app) == "step-progress")
            await wait_until(pilot, lambda: not s.query_one("#btn-back-progress", Button).disabled)
            await pilot.click("#btn-back-progress")
            await pilot.pause()
            gate = asyncio.Event()

            async def slow_deploy(**kwargs):
                await gate.wait()
                return CONN

            screens.deploy_new_hub = slow_deploy  # monkeypatch restores it
            await pilot.pause(0.5)  # a Button ignores clicks while its press effect runs
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: _step(app) == "step-progress")
            assert s.query_one("#progress-spinner", LoadingIndicator).display
            assert s.query_one("#btn-back-progress", Button).disabled
            assert not s.query_one("#btn-continue-progress", Button).display
            assert not s.query_one("#progress-log", RichLog).lines
            gate.set()
            await wait_until(pilot, lambda: app._exit)
        assert get_existing_conn_str(env_file) == CONN

    async def test_deploy_warnings_wait_for_continue(self, env_file, fake_ops):
        fake_ops["deploy_warnings"] = ["Diagnostic setting failed: [Forbidden] no access"]
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: s.query_one("#btn-continue-progress", Button).display)
            log = s.query_one("#progress-log", RichLog)
            await wait_until(pilot, lambda: "review manual steps" in _log_text(log))
            assert "[Forbidden] no access" in _log_text(log)
            assert not app._exit
            assert env_file.exists()  # .env is already written
            assert not s.query_one("#progress-spinner", LoadingIndicator).display
            assert s.query_one("#btn-back-progress", Button).disabled
            await pilot.click("#btn-continue-progress")
            await wait_until(pilot, lambda: app._exit)
            assert app.return_value is True

    async def test_env_write_failure_is_not_a_deploy_failure(self, env_file, fake_ops, monkeypatch):
        def boom(*args, **kwargs):
            raise PermissionError("read-only file system")

        monkeypatch.setattr(screens, "write_env_entra", boom)
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await _open_deploy(app, pilot, "step-configure")
            await pilot.click("#btn-deploy")
            log = s.query_one("#progress-log", RichLog)
            await wait_until(pilot, lambda: "writing .env failed" in _log_text(log))
            assert "Deployment failed" not in _log_text(log)
            assert "read-only file system" in _log_text(log)
            assert not s.query_one("#btn-back-progress", Button).disabled
            assert not app._exit


class TestCustomizeNames:
    async def _open_modal(self, app, pilot, auth: str = "entra") -> DeployNewScreen:
        s = await _open_deploy(app, pilot, "step-configure")
        if auth == "sas":
            await _pick_radio(pilot, s, "#opt-deploy-sas")
        await pilot.click("#btn-customize-names")
        await wait_until(pilot, lambda: isinstance(app.screen, CustomizeNamesScreen))
        await pilot.pause()
        return s

    async def test_entra_hides_listen_rule(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await self._open_modal(app, pilot)
            m = app.screen
            assert not m.query("#inp-listen-rule")
            assert m.query_one("#inp-rg", Input).value == "rg-hub"
            assert m.query_one("#inp-ns-deploy", Input).value == DEFAULT_NS
            assert m.query_one("#inp-eh-name", Input).value == "firewall-logs"
            assert m.query_one("#inp-send-rule", Input).value == "az-firewall-watch-send"
            assert m.query_one("#inp-diag-name", Input).value == "az-firewall-watch-diag"

    async def test_sas_shows_listen_rule(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await self._open_modal(app, pilot, auth="sas")
            app.screen.query_one("#inp-listen-rule", Input).value = "my-listen"
            await pilot.click("#btn-apply")
            await wait_until(pilot, lambda: app.screen is s)
            await pilot.pause()
            assert "Listen rule   : my-listen" in _summary(s)
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: app._exit)
        assert _deploy_kwargs(fake_ops)["listen_rule"] == "my-listen"

    async def test_apply_updates_summary_and_deploy(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await self._open_modal(app, pilot)
            m = app.screen
            m.query_one("#inp-rg", Input).value = "rg-brand-new"
            m.query_one("#inp-eh-name", Input).value = "logs-2"
            m.query_one("#inp-diag-name", Input).value = "diag-2"
            await pilot.click("#btn-apply")
            await wait_until(pilot, lambda: app.screen is s)
            await pilot.pause()
            summary = _summary(s)
            assert "rg-brand-new" in summary and "using existing" not in summary
            assert "logs-2" in summary and "diag-2" in summary
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: app._exit)
        deploy = _deploy_kwargs(fake_ops)
        assert deploy["rg"] == "rg-brand-new"
        assert deploy["using_existing_rg"] is False
        assert deploy["eh_name"] == "logs-2"
        assert deploy["diag_name"] == "diag-2"
        assert deploy["listen_rule"] == "az-firewall-watch-listen"

    async def test_existing_rg_match_is_case_insensitive(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await self._open_modal(app, pilot)
            app.screen.query_one("#inp-rg", Input).value = "RG-HUB"
            await pilot.click("#btn-apply")
            await wait_until(pilot, lambda: app.screen is s)
            await pilot.pause()
            assert "using existing" in _summary(s)
            await pilot.click("#btn-deploy")
            await wait_until(pilot, lambda: app._exit)
        assert _deploy_kwargs(fake_ops)["using_existing_rg"] is True

    async def test_empty_field_is_rejected(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await self._open_modal(app, pilot)
            app.screen.query_one("#inp-eh-name", Input).value = "  "
            await pilot.click("#btn-apply")
            await pilot.pause()
            assert isinstance(app.screen, CustomizeNamesScreen)
            assert "All fields are required" in _visible_error(app.screen, "#lbl-naming-error")

    async def test_invalid_namespace_is_rejected(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            await self._open_modal(app, pilot)
            app.screen.query_one("#inp-ns-deploy", Input).value = "1bad"
            await pilot.click("#btn-apply")
            await pilot.pause()
            assert isinstance(app.screen, CustomizeNamesScreen)
            assert "must be 6 to 50" in _visible_error(app.screen, "#lbl-naming-error")

    async def test_enter_in_field_applies(self, env_file, fake_ops):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await self._open_modal(app, pilot)
            field = app.screen.query_one("#inp-eh-name", Input)
            field.value = "via-enter"
            field.focus()
            await pilot.press("enter")
            await wait_until(pilot, lambda: app.screen is s)
            await pilot.pause()
            assert "via-enter" in _summary(s)

    @pytest.mark.parametrize("how", ["button", "escape"])
    async def test_cancel_keeps_names(self, env_file, fake_ops, how):
        app = WizardApp(env_file)
        async with app.run_test(size=(100, 50)) as pilot:
            s = await self._open_modal(app, pilot)
            app.screen.query_one("#inp-rg", Input).value = "rg-other"
            if how == "button":
                await pilot.click("#btn-cancel")
            else:
                await pilot.press("escape")
            await wait_until(pilot, lambda: app.screen is s)
            await pilot.pause()
            assert s._rg == "rg-hub"
            assert _step(app) == "step-configure"


# ── 80x24 layout ─────────────────────────────────────────────────────────────

def _fully_visible(app, widget) -> bool:
    """True when *widget* lies entirely inside the terminal and its screen's
    visible region (not clipped by a parent)."""
    region = widget.region
    screen = app.screen.region
    geometry = app.screen.find_widget(widget)
    return (
        widget.display
        and region.height > 0
        and region.y >= 0
        and region.bottom <= screen.bottom
        and region.right <= screen.right
        and widget.is_on_screen
        # a parent that clips the widget (a box shorter than its content) leaves
        # less visible than its region
        and geometry.region.intersection(geometry.clip).size == region.size
    )


def _assert_buttons_visible(app, buttons, context) -> None:
    for button_id in buttons:
        button = app.screen.query_one(button_id, Button)
        assert _fully_visible(app, button), (context, button_id, button.region)


@pytest.mark.parametrize("step, buttons", [
    ("step-loading", ["#btn-back-loading"]),
    ("step-firewall", ["#btn-back-fw", "#btn-next-fw"]),
    ("step-firewall-error", ["#btn-back-fw", "#btn-next-fw"]),
    ("step-existing-diag", ["#btn-back-existing", "#btn-deploy-anyway", "#btn-connect-existing"]),
    ("step-existing-diag-many", ["#btn-back-existing", "#btn-deploy-anyway", "#btn-connect-existing"]),
    ("step-configure", ["#btn-back-configure", "#btn-customize-names", "#btn-deploy"]),
    ("step-configure-warn", ["#btn-back-configure", "#btn-customize-names", "#btn-deploy"]),
    ("step-progress", ["#btn-back-progress"]),
])
async def test_deploy_steps_buttons_visible_on_80x24(env_file, fake_ops, step, buttons):
    fake_ops["firewalls"] = [FW, FW2, {**FW, "name": "fw-3"}]
    if step.startswith("step-existing-diag"):
        streams = (STREAM, STREAM2) if step.endswith("-many") else (STREAM,)
        fake_ops["diag"] = FirewallDiagnostics(count=len(streams), setting_names=(), event_hub_streams=streams)
    if step == "step-configure-warn":
        fake_ops["diag"] = FirewallDiagnostics(count=5, setting_names=("a", "b", "c", "d", "e"), event_hub_streams=())
        fake_ops["ns_available"] = (False, "Namespace name is already taken; pick another one via Customize names.")
    app = WizardApp(env_file)
    async with app.run_test(size=(80, 24)) as pilot:
        s = await _open_deploy(app, pilot, "step-firewall")
        if step == "step-firewall-error":
            s.query_one("#inp-fw-filter", Input).value = "no match"
            await wait_until(pilot, lambda: not s._fw_filtered)
            await pilot.click("#btn-next-fw")
            await wait_until(pilot, lambda: bool(_visible_error(s, "#lbl-fw-error")))
        elif step.startswith("step-existing-diag"):
            await pilot.click("#btn-next-fw")
            await wait_until(pilot, lambda: _step(app) == "step-existing-diag")
        elif step.startswith("step-configure"):
            await pilot.click("#btn-next-fw")
            await wait_until(pilot, lambda: _step(app) == "step-configure")
            if step == "step-configure-warn":
                assert s.query_one("#lbl-diag-limit-warn", Label).display
                await pilot.click("#btn-deploy")
                await wait_until(pilot, lambda: bool(_visible_error(s, "#lbl-configure-error")))
                assert _fully_visible(app, s.query_one("#lbl-configure-error", Label))
        elif step != "step-firewall":
            s.query_one(ContentSwitcher).current = step
        await pilot.pause()
        _assert_buttons_visible(app, buttons, step)


async def _settle(pilot) -> None:
    """Let the box fit its scrollable body after a size or visibility change."""
    await pilot.pause()
    await pilot.pause()


async def test_connect_options_sas_disabled_buttons_stay_visible_on_80x24(env_file):
    """The tallest connect variant (extra SAS-disabled warning) still keeps both buttons in the box."""
    app = WizardApp(env_file)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        app.push_screen(ConnectOptionsScreen(sas_disabled=True))
        await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
        await _settle(pilot)
        _assert_buttons_visible(app, ["#btn-back", "#btn-next"], "connect-sas-disabled")
        assert app.screen.query_one("#connect-body").max_scroll_y > 0


async def test_configure_error_line_keeps_buttons_visible_on_80x24(env_file, fake_ops):
    app = WizardApp(env_file)
    async with app.run_test(size=(80, 24)) as pilot:
        s = await _open_deploy(app, pilot, "step-configure")
        s._configure_error("Namespace name is already taken; pick another one via Customize names.")
        await _settle(pilot)
        assert _fully_visible(app, s.query_one("#lbl-configure-error", Label))
        _assert_buttons_visible(app, ["#btn-back-configure", "#btn-customize-names", "#btn-deploy"], "configure")
        s.query_one("#lbl-configure-error", Label).display = False
        await _settle(pilot)
        assert s.query_one("#configure-body").region.height > 9  # the freed row goes back to the body


async def test_customize_names_error_line_keeps_buttons_visible_on_110x34(env_file, fake_ops):
    app = WizardApp(env_file)
    async with app.run_test(size=(110, 34)) as pilot:
        await _open_deploy(app, pilot, "step-configure")
        await pilot.click("#btn-customize-names")
        await wait_until(pilot, lambda: isinstance(app.screen, CustomizeNamesScreen))
        await _settle(pilot)
        app.screen.query_one("#inp-diag-name", Input).value = ""
        await pilot.click("#btn-apply")
        await wait_until(pilot, lambda: app.screen.query_one("#lbl-naming-error", Label).display)
        await _settle(pilot)
        assert _fully_visible(app, app.screen.query_one("#lbl-naming-error", Label))
        _assert_buttons_visible(app, ["#btn-cancel", "#btn-apply"], "customize-error")


# ── 110x34 layout: nothing clipped, no needless scrollbar ────────────────────

async def _open_connect(app, pilot, **kwargs):
    await pilot.pause()
    app.push_screen(ConnectOptionsScreen(**kwargs))
    await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
    await _settle(pilot)
    return "#connect-body", ["#btn-back", "#btn-next"]


async def _open_policy(app, pilot):
    await pilot.pause()
    app.push_screen(PolicyContextScreen())
    await wait_until(pilot, lambda: isinstance(app.screen, PolicyContextScreen))
    await _settle(pilot)
    return "#context-info", ["#btn-back", "#btn-next"]


async def _open_configure(app, pilot, *, sas: bool = False):
    s = await _open_deploy(app, pilot, "step-configure")
    if sas:
        await _pick_radio(pilot, s, "#opt-deploy-sas")
    await _settle(pilot)
    return "#configure-body", ["#btn-back-configure", "#btn-customize-names", "#btn-deploy"]


@pytest.mark.parametrize("size", [(110, 34), (120, 40)])
@pytest.mark.parametrize("opener", [
    lambda app, pilot: _open_connect(app, pilot),
    lambda app, pilot: _open_connect(app, pilot, sas_disabled=True),
    lambda app, pilot: _open_policy(app, pilot),
    lambda app, pilot: _open_configure(app, pilot),
    lambda app, pilot: _open_configure(app, pilot, sas=True),
], ids=["connect", "connect-sas-disabled", "policy-context", "configure", "configure-sas"])
async def test_option_screens_fit_without_scrollbar_on_normal_terminals(env_file, fake_ops, size, opener):
    app = WizardApp(env_file)
    async with app.run_test(size=size) as pilot:
        body_id, buttons = await opener(app, pilot)
        body = app.screen.query_one(body_id)
        assert body.max_scroll_y == 0, (body_id, body.max_scroll_y)
        assert not body.show_vertical_scrollbar
        _assert_buttons_visible(app, buttons, body_id)


async def test_configure_diag_limit_warning_fits_on_110x34(env_file, fake_ops):
    fake_ops["diag"] = FirewallDiagnostics(count=5, setting_names=("a", "b", "c", "d", "e"), event_hub_streams=())
    app = WizardApp(env_file)
    async with app.run_test(size=(110, 34)) as pilot:
        s = await _open_deploy(app, pilot, "step-configure")
        await _settle(pilot)
        assert s.query_one("#lbl-diag-limit-warn", Label).display
        assert s.query_one("#configure-body").max_scroll_y == 0
        _assert_buttons_visible(app, ["#btn-back-configure", "#btn-customize-names", "#btn-deploy"], "warn")


@pytest.mark.parametrize("size", [(80, 24), (110, 34)])
async def test_configure_warning_wraps_inside_the_box(env_file, fake_ops, size):
    """A Label is only as wide as its text unless told otherwise: the long
    diagnostic-limit warning must wrap instead of running off the box."""
    fake_ops["diag"] = FirewallDiagnostics(count=5, setting_names=("a", "b", "c", "d", "e"), event_hub_streams=())
    app = WizardApp(env_file)
    async with app.run_test(size=size) as pilot:
        s = await _open_deploy(app, pilot, "step-configure")
        await _settle(pilot)
        warn = s.query_one("#lbl-diag-limit-warn", Label)
        body = s.query_one("#configure-body")
        assert warn.display
        assert warn.outer_size.height >= 2
        assert warn.region.right <= body.region.right


@pytest.mark.parametrize("size", [(80, 24), (110, 34)])
async def test_checkboxes_and_radios_are_borderless_single_rows(env_file, size):
    """A boxed 3-row checkbox / radio set inside the wizard box is visual clutter."""
    app = WizardApp(env_file)
    async with app.run_test(size=size) as pilot:
        await _open_connect(app, pilot)
        box = app.screen.query_one("#chk-policy-context", Checkbox)
        assert box.outer_size.height == 1
        radio = app.screen.query_one("#auth-radio", RadioSet)
        assert radio.outer_size.height == 2  # one row per option, no border


def test_policy_context_text_wraps_by_itself():
    """Prose carries no hard line breaks: it must soft-wrap to the box width.
    Only the paragraph and the cache line are separated by a newline."""
    lines = screens._policy_context_text().plain.split("\n")
    assert len(lines) == 2
    assert lines[0].startswith("Reads the firewall") and lines[0].endswith("Nothing is written to Azure.")
    assert lines[1].startswith("Local cache: ")


@pytest.mark.parametrize("size", [(80, 24), (110, 34)])
async def test_wizard_prose_has_no_hard_mid_sentence_breaks(env_file, fake_ops, size):
    """A hard ``\n`` inside a sentence leaves ragged one-word lines in the box."""
    app = WizardApp(env_file)
    async with app.run_test(size=size) as pilot:
        for factory in (ConnectOptionsScreen, PolicyContextScreen, EnterExistingHubScreen):
            app.push_screen(factory())
            await pilot.pause()
            for info in app.screen.query(".wiz-info"):
                lines = info.render().plain.split("\n")
                for before, after in zip(lines, lines[1:], strict=False):
                    if before.strip() and after.strip() and after.strip()[0].islower():
                        assert before.rstrip()[-1] in ".:;)", (factory, before, after)
            app.pop_screen()
            await pilot.pause()


async def test_configure_body_scrolls_on_80x24(env_file, fake_ops):
    app = WizardApp(env_file)
    async with app.run_test(size=(80, 24)) as pilot:
        s = await _open_deploy(app, pilot, "step-configure")
        body = s.query_one("#configure-body")
        assert body.max_scroll_y > 0
        flow = s.query_one("#chk-deploy-flow-logs", Checkbox)
        flow.focus()
        await wait_until(pilot, lambda: _fully_visible(app, flow))  # focus scrolls it into view
        await pilot.pause(0.3)  # let the scroll settle before clicking
        await pilot.click("#chk-deploy-flow-logs")
        await pilot.pause()
        assert flow.value is True
        _assert_buttons_visible(app, ["#btn-back-configure", "#btn-deploy"], "configure")


@pytest.mark.parametrize("auth", ["entra", "sas"])
async def test_customize_names_buttons_visible_on_80x24(env_file, fake_ops, auth):
    app = WizardApp(env_file)
    async with app.run_test(size=(80, 24)) as pilot:
        s = await _open_deploy(app, pilot, "step-configure")
        if auth == "sas":
            await _pick_radio(pilot, s, "#opt-deploy-sas")
        await pilot.click("#btn-customize-names")
        await wait_until(pilot, lambda: isinstance(app.screen, CustomizeNamesScreen))
        await pilot.pause()
        _assert_buttons_visible(app, ["#btn-cancel", "#btn-apply"], auth)
        fields = app.screen.query_one("#naming-fields")
        assert fields.max_scroll_y > 0
        diag = app.screen.query_one("#inp-diag-name", Input)
        diag.focus()
        await wait_until(pilot, lambda: _fully_visible(app, diag))
        diag.value = ""
        await pilot.click("#btn-apply")
        await pilot.pause()
        assert _fully_visible(app, app.screen.query_one("#lbl-naming-error", Label))
        _assert_buttons_visible(app, ["#btn-cancel", "#btn-apply"], auth)


async def test_pick_existing_buttons_visible_on_80x24(env_file, fake_ops):
    fake_ops["hubs"] = THREE_HUBS * 4
    app = WizardApp(env_file)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await app.push_screen(PickExistingScreen())
        await wait_until(pilot, lambda: app.screen.query_one(ContentSwitcher).current == "phase-select")
        await pilot.pause()
        s = app.screen
        assert _fully_visible(app, s.query_one("#inp-hub-filter", Input))
        _assert_buttons_visible(app, ["#btn-back-select", "#btn-select"], "select")
        s.query_one("#hub-list", ListView).index = None
        await pilot.click("#btn-select")
        await pilot.pause()
        _assert_buttons_visible(app, ["#btn-back-select", "#btn-select"], "select-error")


@pytest.mark.parametrize("screen_factory, buttons", [
    (WelcomeScreen, ["#btn-next", "#btn-quit"]),
    (PasteConnectionScreen, ["#btn-back", "#btn-save"]),
    (EnterExistingHubScreen, ["#btn-back", "#btn-save"]),
    (ConnectOptionsScreen, ["#btn-back", "#btn-next"]),
    (lambda: ConnectOptionsScreen(sas_disabled=True), ["#btn-back", "#btn-next"]),
    (PolicyContextScreen, ["#btn-back", "#btn-next"]),
])
async def test_wizard_buttons_visible_on_80x24(env_file, screen_factory, buttons):
    app = WizardApp(env_file)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        if screen_factory is not WelcomeScreen:
            screen = screen_factory()
            app.push_screen(screen)
            await wait_until(pilot, lambda: app.screen is screen)
        await pilot.pause()
        _assert_buttons_visible(app, buttons, type(app.screen).__name__)


async def test_connect_options_checkbox_reachable_on_80x24(env_file):
    app = WizardApp(env_file)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        app.push_screen(ConnectOptionsScreen(sas_disabled=True))
        await wait_until(pilot, lambda: isinstance(app.screen, ConnectOptionsScreen))
        await pilot.pause()
        box = app.screen.query_one("#chk-policy-context", Checkbox)
        box.focus()
        await wait_until(pilot, lambda: _fully_visible(app, box))


@pytest.mark.asyncio
async def test_ctrl_q_cancels_wizard(env_file):
    app = WizardApp(env_file)
    async with app.run_test() as pilot:
        await pilot.press("ctrl+q")
        await pilot.pause()
        assert app._exit
        assert app.return_value is False
    assert not env_file.exists()


@pytest.mark.asyncio
async def test_ctrl_q_cancels_wizard_from_focused_input(env_file):
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        await app.push_screen(PasteConnectionScreen())
        await pilot.pause()
        app.screen.query_one("#inp-conn", Input).focus()
        await pilot.pause()
        await pilot.press("ctrl+q")
        await pilot.pause()
        assert app._exit
        assert app.return_value is False
    assert not env_file.exists()


async def test_welcome_tab_focuses_next_before_quit(env_file):
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        app.screen.query_one("#welcome-radio").focus()
        await pilot.press("tab")
        assert app.focused.id == "btn-next"
        await pilot.press("tab")
        assert app.focused.id == "btn-quit"


@pytest.mark.parametrize("screen_type,input_id,values", [
    (PasteConnectionScreen, "inp-conn", {"inp-conn": CONN}),
    (EnterExistingHubScreen, "inp-ns", {"inp-ns": "ns.servicebus.windows.net", "inp-hub": "logs"}),
    (EnterExistingHubScreen, "inp-hub", {"inp-ns": "ns.servicebus.windows.net", "inp-hub": "logs"}),
])
async def test_input_enter_validates_then_continues(env_file, screen_type, input_id, values):
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await app.push_screen(screen_type())
        await pilot.pause()
        app.screen.query_one(f"#{input_id}", Input).focus()
        await pilot.press("enter")
        assert app.screen.query_one("#lbl-error", Label).display
        assert not env_file.exists()
        for field, value in values.items():
            app.screen.query_one(f"#{field}", Input).value = value
        await pilot.press("enter")
        await wait_until(pilot, lambda: isinstance(app.screen, PolicyContextScreen))
        assert not env_file.exists()
        await pilot.click("#btn-next")
        await wait_until(pilot, lambda: app._exit)
    assert env_file.exists()


async def test_disabled_save_cannot_be_submitted(env_file):
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 40)) as pilot:
        await app.push_screen(PasteConnectionScreen())
        await pilot.pause()
        field = app.screen.query_one("#inp-conn", Input)
        field.value = CONN
        field.focus()
        app.screen.query_one("#btn-save", Button).disabled = True
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.screen, PasteConnectionScreen)
        assert not env_file.exists()


@pytest.mark.parametrize("platform", ["nt", "posix"])
async def test_policy_context_shows_literal_resolved_cache_path(env_file, monkeypatch, platform):
    from types import SimpleNamespace

    path = Path("/cache/[red]/custom-cache.json")
    monkeypatch.setattr(screens, "cache_path", lambda: path)
    monkeypatch.setattr(screens, "os", SimpleNamespace(name=platform))
    app = WizardApp(env_file)
    async with app.run_test(size=(100, 50)) as pilot:
        await app.push_screen(PolicyContextScreen())
        await pilot.pause()
        info = app.screen.query_one(".wiz-info", Static)
        assert str(path) in str(info.content)
        assert str(path) in info.render().plain
        if platform == "nt":
            assert "Windows access permissions apply" in str(info.content)
            assert "0600" not in str(info.content)
        else:
            assert "file mode 0600 requested on write" in str(info.content)

