"""setup/operations.py against a scriptable fake Azure CLI."""
from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from typing import Any

import pytest

import setup.operations as ops

FW = {
    "name": "fw-hub", "rg": "rg-hub", "location": "germanywestcentral",
    "id": "/subscriptions/s1/resourceGroups/rg-hub/providers/Microsoft.Network/azureFirewalls/fw-hub",
}


class FakeAz:
    """Records every ``az`` invocation and answers from a list of rules.

    A rule is ``(prefix, result)`` where *prefix* is a tuple of leading CLI
    args and *result* is ``stdout`` (str / JSON-able) or ``(returncode, stdout)``.
    The first matching rule wins; unmatched calls succeed with empty output.
    """

    def __init__(self) -> None:
        self.rules: list[tuple[tuple[str, ...], Any]] = []
        self.calls: list[tuple[str, ...]] = []
        self.errors: dict[tuple[str, ...], str] = {}

    def on(self, *prefix: str, result: Any = "", rc: int = 0, err: str = "") -> FakeAz:
        self.rules.append((prefix, (rc, result)))
        if err:
            self.errors[prefix] = err
        return self

    async def __call__(self, *args: str, capture: bool = True, check: bool = False):
        self.calls.append(args)
        rc, out, stderr = 0, "", ""
        for prefix, (r, o) in self.rules:
            if args[: len(prefix)] == prefix:
                rc, out, stderr = r, o, self.errors.get(prefix, "")
                break
        stdout = out if isinstance(out, str) else json.dumps(out)
        if check and rc != 0:
            raise subprocess.CalledProcessError(rc, ["az", *args], output=stdout, stderr=stderr or "fail")
        return subprocess.CompletedProcess(["az", *args], rc, stdout=stdout, stderr=stderr)

    def called(self, *prefix: str) -> list[tuple[str, ...]]:
        return [c for c in self.calls if c[: len(prefix)] == prefix]


@pytest.fixture
def az(monkeypatch) -> FakeAz:
    fake = FakeAz()
    monkeypatch.setattr(ops, "az_async", fake)
    monkeypatch.setattr(ops, "find_az", lambda: "/usr/bin/az")
    return fake


@pytest.fixture
def log() -> list[str]:
    return []


def _logger(lines: list[str]) -> Callable[[Any], None]:
    return lambda msg: lines.append(str(msg))


# ── login ────────────────────────────────────────────────────────────────────

async def test_ensure_login_when_already_logged_in(az, log):
    az.on("account", "show", result="me@example.com\n")
    az.on("ad", "signed-in-user", "show", result="oid-123\n")
    suspend_calls: list[bool] = []

    class _Suspend:
        def __enter__(self): suspend_calls.append(True)
        def __exit__(self, *a): return False

    user, oid = await ops.cli_ensure_login(_logger(log), lambda: _Suspend())
    assert (user, oid) == ("me@example.com", "oid-123")
    assert suspend_calls == []
    assert any("Logged in as" in line for line in log)


async def test_ensure_login_verifies_live_token(az, log):
    az.on("account", "show", result="me@example.com\n")
    await ops.cli_ensure_login(_logger(log), lambda: None)
    token = az.called("account", "get-access-token")
    assert len(token) == 1
    assert token[0][token[0].index("--resource") + 1] == "https://management.azure.com"


async def test_ensure_login_expired_session_triggers_az_login(az, log, monkeypatch):
    """``account show`` passes from the local cache although the refresh token
    expired; only the live token request notices."""
    az.on("account", "show", result="me@example.com\n")
    state = {"logged_in": False}
    original = az.__call__

    async def _acc(*args, capture=True, check=False):
        if args[:2] == ("account", "get-access-token"):
            az.calls.append(args)
            rc = 0 if state["logged_in"] else 1
            return subprocess.CompletedProcess(args, rc, stdout="", stderr="ERROR: AADSTS70043 expired")
        return await original(*args, capture=capture, check=check)

    monkeypatch.setattr(ops, "az_async", _acc)
    login_cmds: list[list[str]] = []

    def _run(cmd, check=False):
        login_cmds.append(cmd)
        state["logged_in"] = True
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ops.subprocess, "run", _run)
    suspended: list[bool] = []

    class _Suspend:
        def __enter__(self): suspended.append(True)
        def __exit__(self, *a): return False

    user, _ = await ops.cli_ensure_login(_logger(log), lambda: _Suspend())
    assert user == "me@example.com"
    assert login_cmds == [["/usr/bin/az", "login"]]
    assert suspended == [True]
    assert any("session expired" in line for line in log)
    assert len(az.called("account", "show")) == 2  # re-read after login


async def test_ensure_login_not_logged_in_skips_token_check_before_login(az, log, monkeypatch):
    az.on("account", "show", rc=1)
    monkeypatch.setattr(ops.subprocess, "run", lambda cmd, check=False: subprocess.CompletedProcess(cmd, 0))

    class _Suspend:
        def __enter__(self): pass
        def __exit__(self, *a): return False

    await ops.cli_ensure_login(_logger(log), lambda: _Suspend())
    # the failed ``account show`` goes straight to login; no token call precedes it
    assert az.called("account", "get-access-token") == []


async def test_ensure_login_runs_az_login_when_needed(az, log, monkeypatch):
    state = {"logged_in": False}

    async def _acc(*args, capture=True, check=False):
        az.calls.append(args)
        if args[:2] == ("account", "show"):
            if state["logged_in"]:
                return subprocess.CompletedProcess(args, 0, stdout="me@example.com\n", stderr="")
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="Please run 'az login'")
        return await FakeAz.__call__(az, *args, capture=capture, check=check)

    monkeypatch.setattr(ops, "az_async", _acc)
    login_cmds: list[list[str]] = []

    def _run(cmd, check=False):
        login_cmds.append(cmd)
        state["logged_in"] = True
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ops.subprocess, "run", _run)
    suspended: list[bool] = []

    class _Suspend:
        def __enter__(self): suspended.append(True)
        def __exit__(self, *a): return False

    user, oid = await ops.cli_ensure_login(_logger(log), lambda: _Suspend())
    assert user == "me@example.com"
    assert oid == ""  # signed-in-user lookup answered with empty output
    assert login_cmds == [["/usr/bin/az", "login"]]
    assert suspended == [True]


async def test_ensure_login_without_cli_raises(monkeypatch, log):
    monkeypatch.setattr(ops, "find_az", lambda: None)
    with pytest.raises(RuntimeError, match="Azure CLI not found"):
        await ops.cli_ensure_login(_logger(log), lambda: None)


async def test_ensure_login_tolerates_failed_object_id_lookup(az, log):
    """Without the object id the deploy step falls back to a manual role assignment."""
    az.on("account", "show", result="me@example.com\n")
    az.on("ad", "signed-in-user", "show", rc=1, result="")
    user, oid = await ops.cli_ensure_login(_logger(log), lambda: None)
    assert (user, oid) == ("me@example.com", "")


async def test_ensure_login_skips_slow_version_call(az, log):
    az.on("account", "show", result="me@example.com\n")
    az.on("ad", "signed-in-user", "show", result="oid-1\n")
    await ops.cli_ensure_login(_logger(log), lambda: None)
    assert az.called("version") == []


async def test_ensure_login_without_user_id_skips_graph_lookup(az, log):
    az.on("account", "show", result="me@example.com\n")
    user, oid = await ops.cli_ensure_login(_logger(log), lambda: None, need_user_id=False)
    assert (user, oid) == ("me@example.com", "")
    assert az.called("ad") == []


# ── discovery ────────────────────────────────────────────────────────────────

async def test_list_subscriptions(az, log):
    az.on("account", "list", result=[{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}])
    subs = await ops.list_subscriptions(_logger(log))
    assert [s["id"] for s in subs] == ["s1", "s2"]
    assert any("Found 2 subscription" in line for line in log)


async def test_list_subscriptions_on_error_raises_cli_reason(az, log):
    az.on("account", "list", rc=1, err="ERROR: AADSTS70043 session expired")
    with pytest.raises(RuntimeError, match="AADSTS70043 session expired"):
        await ops.list_subscriptions(_logger(log))


def _rg_body(rows: list[dict], skip: str | None = None) -> dict:
    body: dict[str, Any] = {"data": rows}
    if skip:
        body["$skipToken"] = skip
    return body


async def test_scan_event_hubs_uses_resource_graph(az, log):
    az.on("rest", result=_rg_body([
        {"name": "ns-b", "rg": "rg-b", "subId": "S1", "disableLocalAuth": True},
        {"name": "ns-a", "rg": "rg-a", "subId": "s1", "disableLocalAuth": None},
    ]))
    az.on("eventhubs", "eventhub", "list", "--namespace-name", "ns-a", result=["firewall-logs", "other"])
    az.on("eventhubs", "eventhub", "list", "--namespace-name", "ns-b", result=["firewall-logs"])
    subs = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
    items = await ops.scan_event_hubs(subs, _logger(log))
    assert items == [
        ops.DiscoveredHub("s1", "Sub One", "rg-a", "ns-a", "firewall-logs", False),
        ops.DiscoveredHub("s1", "Sub One", "rg-b", "ns-b", "firewall-logs", True),
        ops.DiscoveredHub("s1", "Sub One", "rg-a", "ns-a", "other", False),
    ]
    assert az.called("eventhubs", "namespace", "list") == []  # no per-subscription fallback
    body = json.loads(az.called("rest")[0][az.called("rest")[0].index("--body") + 1])
    assert body["subscriptions"] == ["s1", "s2"]
    assert "microsoft.eventhub/namespaces" in body["query"]


async def test_scan_event_hubs_resource_graph_pagination(az, log, monkeypatch):
    pages = iter([
        _rg_body([{"name": "ns-a", "rg": "rg-a", "subId": "s1"}], skip="tok"),
        _rg_body([{"name": "ns-b", "rg": "rg-b", "subId": "s1"}]),
    ])
    bodies: list[dict] = []

    async def fake(*args: str, capture: bool = True, check: bool = False):
        if args[0] == "rest":
            bodies.append(json.loads(args[args.index("--body") + 1]))
            return subprocess.CompletedProcess(args, 0, stdout=json.dumps(next(pages)), stderr="")
        out = ["hub"] if args[:3] == ("eventhubs", "eventhub", "list") else ""
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(out), stderr="")

    monkeypatch.setattr(ops, "az_async", fake)
    items = await ops.scan_event_hubs([{"id": "s1", "name": "Sub One"}], _logger(log))
    assert [h.namespace for h in items] == ["ns-a", "ns-b"]
    assert "$skipToken" not in bodies[0]["options"]
    assert bodies[1]["options"]["$skipToken"] == "tok"


async def test_scan_event_hubs_falls_back_when_resource_graph_fails(az, log):
    az.on("rest", rc=1, err="ERROR: blocked")
    az.on("eventhubs", "namespace", "list", "--subscription", "s1", result=[
        {"name": "ns-a", "rg": "rg-a", "disableLocalAuth": True},
    ])
    az.on("eventhubs", "namespace", "list", "--subscription", "s2", rc=1)  # no access → skipped
    az.on("eventhubs", "eventhub", "list", "--namespace-name", "ns-a", result=["firewall-logs", "other"])
    subs = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
    items = await ops.scan_event_hubs(subs, _logger(log))
    assert items == [
        ops.DiscoveredHub("s1", "Sub One", "rg-a", "ns-a", "firewall-logs", True),
        ops.DiscoveredHub("s1", "Sub One", "rg-a", "ns-a", "other", True),
    ]


async def test_scan_event_hubs_falls_back_on_unexpected_resource_graph_output(az, log):
    az.on("rest", result={"error": "nope"})
    az.on("eventhubs", "namespace", "list", result=[])
    assert await ops.scan_event_hubs([{"id": "s1", "name": "Sub One"}], _logger(log)) == []
    assert az.called("eventhubs", "namespace", "list")


async def test_scan_event_hubs_empty_resource_graph_result(az, log):
    az.on("rest", result=_rg_body([]))
    assert await ops.scan_event_hubs([{"id": "s1", "name": "Sub One"}], _logger(log)) == []
    assert az.called("eventhubs", "namespace", "list") == []


async def test_scan_event_hubs_raises_when_every_subscription_fails(az, log):
    az.on("eventhubs", "namespace", "list", rc=1, err="ERROR: (AuthorizationFailed) no access")
    subs = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
    with pytest.raises(RuntimeError, match="AuthorizationFailed"):
        await ops.scan_event_hubs(subs, _logger(log))
    assert sum("Skipped" in line for line in log) == 2


async def test_scan_event_hubs_partial_failure_warns_and_continues(az, log):
    az.on("eventhubs", "namespace", "list", "--subscription", "s1", rc=1, err="ERROR: denied")
    az.on("eventhubs", "namespace", "list", "--subscription", "s2", result=[])
    subs = [{"id": "s1", "name": "[bold]Core"}, {"id": "s2", "name": "Sub Two"}]
    assert await ops.scan_event_hubs(subs, _logger(log)) == []
    assert any("Skipped" in line and "denied" in line for line in log)
    assert any("\\[bold]Core" in line for line in log)  # sub name is escaped


async def test_scan_event_hubs_skips_namespace_whose_hubs_cannot_be_listed(az, log):
    az.on("eventhubs", "namespace", "list", result=[
        {"name": "ns-locked", "rg": "rg-a"}, {"name": "ns-open", "rg": "rg-a"},
    ])
    az.on("eventhubs", "eventhub", "list", "--namespace-name", "ns-locked", rc=1)
    az.on("eventhubs", "eventhub", "list", "--namespace-name", "ns-open", result=["firewall-logs"])
    items = await ops.scan_event_hubs([{"id": "s1", "name": "Sub One"}], _logger(log))
    assert items == [ops.DiscoveredHub("s1", "Sub One", "rg-a", "ns-open", "firewall-logs")]


async def test_scan_all_firewalls_uses_resource_graph(az, log):
    az.on("rest", result=_rg_body([
        {"id": "/x/fw-b", "name": "fw-b", "rg": "rg-1", "location": "westeurope", "subId": "S2"},
        {"id": "/x/fw-a", "name": "FW-A", "rg": "rg-2", "location": "uksouth", "subId": "s1"},
    ]))
    subs = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
    fws = await ops.scan_all_firewalls(subs, _logger(log))
    assert fws == [
        {"name": "FW-A", "rg": "rg-2", "location": "uksouth", "id": "/x/fw-a",
         "sub_id": "s1", "sub_name": "Sub One"},
        {"name": "fw-b", "rg": "rg-1", "location": "westeurope", "id": "/x/fw-b",
         "sub_id": "s2", "sub_name": "Sub Two"},
    ]
    assert az.called("network", "firewall", "list") == []


async def test_scan_all_firewalls_falls_back_and_sorts(az, log):
    az.on("rest", rc=1)
    az.on("network", "firewall", "list", "--subscription", "s1", result=[
        {"name": "fw-z", "rg": "r", "location": "l", "id": "/z"},
    ])
    az.on("network", "firewall", "list", "--subscription", "s2", result=[
        {"name": "fw-a", "rg": "r", "location": "l", "id": "/a"},
    ])
    subs = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
    fws = await ops.scan_all_firewalls(subs, _logger(log))
    assert [(f["name"], f["sub_id"], f["sub_name"]) for f in fws] == [
        ("fw-a", "s2", "Sub Two"), ("fw-z", "s1", "Sub One"),
    ]


async def test_scan_all_firewalls_raises_when_every_subscription_fails(az, log):
    az.on("rest", rc=1)
    az.on("network", "firewall", "list", rc=1, err="ERROR: (AuthorizationFailed) cannot list")
    subs = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
    with pytest.raises(RuntimeError, match="AuthorizationFailed"):
        await ops.scan_all_firewalls(subs, _logger(log))


async def test_scan_all_firewalls_one_failing_subscription_is_skipped(az, log):
    az.on("rest", rc=1)
    az.on("network", "firewall", "list", "--subscription", "s1", rc=1, err="ERROR: denied")
    az.on("network", "firewall", "list", "--subscription", "s2", result=[])
    subs = [{"id": "s1", "name": "Sub One"}, {"id": "s2", "name": "Sub Two"}]
    assert await ops.scan_all_firewalls(subs, _logger(log)) == []
    assert any("Skipped" in line for line in log)


# ── existing diagnostics ─────────────────────────────────────────────────────

EH_RULE = (
    "/subscriptions/sub-9/resourceGroups/rg-eh/providers/Microsoft.EventHub"
    "/namespaces/ns-9/authorizationRules/send"
)


async def test_list_firewall_diagnostics_list_and_value_formats(az):
    settings = [
        {"name": "to-eh", "eventHubAuthorizationRuleId": EH_RULE, "eventHubName": " hub1 "},
        {"name": "to-law", "workspaceId": "/subscriptions/x"},
    ]
    expected = ops.FirewallDiagnostics(
        count=2, setting_names=("to-eh", "to-law"),
        event_hub_streams=(ops.ExistingEventHubDiag("to-eh", "sub-9", "rg-eh", "ns-9", "hub1"),),
    )
    az.on("monitor", "diagnostic-settings", "list", result=settings)
    assert await ops.list_firewall_diagnostics(FW["id"]) == expected
    az.rules.clear()
    az.on("monitor", "diagnostic-settings", "list", result={"value": settings})
    assert await ops.list_firewall_diagnostics(FW["id"]) == expected


async def test_list_firewall_diagnostics_is_best_effort(az):
    empty = ops.FirewallDiagnostics(0, (), ())
    az.on("monitor", "diagnostic-settings", "list", rc=1)
    assert await ops.list_firewall_diagnostics(FW["id"]) == empty
    az.rules.clear()
    az.on("monitor", "diagnostic-settings", "list", result="not json")
    assert await ops.list_firewall_diagnostics(FW["id"]) == empty
    az.rules.clear()
    az.on("monitor", "diagnostic-settings", "list", result="")
    assert await ops.list_firewall_diagnostics(FW["id"]) == empty


# ── namespace naming ─────────────────────────────────────────────────────────

def test_default_namespace_name_is_valid_and_random():
    names = {ops.default_namespace_name("germanywestcentral") for _ in range(20)}
    assert len(names) > 1
    for name in names:
        assert name.startswith("ehns-fwlogs-gwc-")
        assert ops.validate_namespace_name(name) is None


@pytest.mark.parametrize("name", ["abcdef", "a" * 50, "ehns-fwlogs-gwc-1a2b", "A1-b2c"])
def test_validate_namespace_name_accepts(name):
    assert ops.validate_namespace_name(name) is None


@pytest.mark.parametrize("name", [
    "", "abcde", "a" * 51, "1abcdef", "-abcdef", "abcdef-", "abc_def", "abc def", "äbcdef",
])
def test_validate_namespace_name_rejects(name):
    assert ops.validate_namespace_name(name)


async def test_check_namespace_available(az):
    az.on("eventhubs", "namespace", "exists", result={"nameAvailable": True})
    assert await ops.check_namespace_available("s1", "ns-x-1") == (True, "")
    az.rules.clear()
    az.on("eventhubs", "namespace", "exists", result={"nameAvailable": False, "message": "taken"})
    assert await ops.check_namespace_available("s1", "ns-x-1") == (False, "taken")
    az.rules.clear()
    az.on("eventhubs", "namespace", "exists", result={"nameAvailable": False, "reason": "Reserved"})
    assert await ops.check_namespace_available("s1", "ns-x-1") == (False, "Reserved")
    az.rules.clear()
    az.on("eventhubs", "namespace", "exists", result={"nameAvailable": False})
    ok, msg = await ops.check_namespace_available("s1", "ns-x-1")
    assert not ok and "ns-x-1" in msg


async def test_check_namespace_available_is_best_effort(az):
    az.on("eventhubs", "namespace", "exists", rc=1)
    assert await ops.check_namespace_available("s1", "ns-x-1") == (True, "")
    az.rules.clear()
    az.on("eventhubs", "namespace", "exists", result="garbage")
    assert await ops.check_namespace_available("s1", "ns-x-1") == (True, "")


async def test_scan_firewalls(az, log):
    az.on("network", "firewall", "list", result=[FW])
    fws = await ops.scan_firewalls("s1", "Sub One", _logger(log))
    assert fws == [FW]


async def test_scan_firewalls_on_error_raises_cli_reason(az, log):
    az.on("network", "firewall", "list", rc=1, err="ERROR: (AuthorizationFailed) cannot list")
    with pytest.raises(RuntimeError, match="AuthorizationFailed"):
        await ops.scan_firewalls("s1", "Sub One", _logger(log))


# ── SAS resolution ───────────────────────────────────────────────────────────

def test_has_listen_rights():
    assert ops._has_listen_rights({"rights": ["Listen"]})
    assert ops._has_listen_rights({"rights": ["Manage", "Send"]})
    assert ops._has_listen_rights({"rights": "Listen"})
    assert not ops._has_listen_rights({"rights": ["Send"]})
    assert not ops._has_listen_rights({})


def test_with_entity_path():
    assert ops._with_entity_path("Endpoint=sb://x/;SharedAccessKey=k", "h") == "Endpoint=sb://x/;SharedAccessKey=k;EntityPath=h"
    assert ops._with_entity_path("Endpoint=sb://x/;SharedAccessKey=k;", "h") == "Endpoint=sb://x/;SharedAccessKey=k;EntityPath=h"
    assert ops._with_entity_path("Endpoint=sb://x/;EntityPath=other", "h") == "Endpoint=sb://x/;EntityPath=other"


async def _no_confirm() -> bool:
    raise AssertionError("confirm_create must not be called")


async def test_resolve_sas_prefers_named_entity_rule(az, log):
    az.on("eventhubs", "eventhub", "authorization-rule", "list", result=[
        {"name": "some-listen", "rights": ["Listen"]},
        {"name": "az-firewall-watch-listen", "rights": ["Listen"]},
    ])
    az.on("eventhubs", "eventhub", "authorization-rule", "keys", "list", result="Endpoint=sb://ns/;SharedAccessKeyName=az-firewall-watch-listen;SharedAccessKey=K\n")
    conn = await ops.resolve_sas_conn_str("s1", "rg", "ns", "h", "az-firewall-watch-listen", _logger(log), _no_confirm)
    assert conn.endswith(";EntityPath=h")
    keys_call = az.called("eventhubs", "eventhub", "authorization-rule", "keys", "list")[0]
    assert "az-firewall-watch-listen" in keys_call


async def test_resolve_sas_uses_any_entity_listen_rule(az, log):
    az.on("eventhubs", "eventhub", "authorization-rule", "list", result=[
        {"name": "send-only", "rights": ["Send"]},
        {"name": "reader", "rights": ["Listen"]},
    ])
    az.on("eventhubs", "eventhub", "authorization-rule", "keys", "list", result="Endpoint=sb://ns/;SharedAccessKeyName=reader;SharedAccessKey=K\n")
    conn = await ops.resolve_sas_conn_str("s1", "rg", "ns", "h", "wanted", _logger(log), _no_confirm)
    assert "SharedAccessKeyName=reader" in conn
    assert "reader" in az.called("eventhubs", "eventhub", "authorization-rule", "keys", "list")[0]


async def test_resolve_sas_falls_back_to_namespace_rule_but_not_root(az, log):
    az.on("eventhubs", "eventhub", "authorization-rule", "list", result=[])
    az.on("eventhubs", "namespace", "authorization-rule", "list", result=[
        {"name": "RootManageSharedAccessKey", "rights": ["Listen", "Manage", "Send"]},
        {"name": "ns-listen", "rights": ["Listen"]},
    ])
    az.on("eventhubs", "namespace", "authorization-rule", "keys", "list", result="Endpoint=sb://ns/;SharedAccessKeyName=ns-listen;SharedAccessKey=K")
    conn = await ops.resolve_sas_conn_str("s1", "rg", "ns", "h", "wanted", _logger(log), _no_confirm)
    assert "SharedAccessKeyName=ns-listen" in conn
    assert conn.endswith(";EntityPath=h")
    assert "ns-listen" in az.called("eventhubs", "namespace", "authorization-rule", "keys", "list")[0]


async def test_resolve_sas_entity_keys_failure_falls_through_to_namespace(az, log):
    """A usable entity rule whose keys cannot be read is not the end: the
    namespace level is tried next, and no rule is created."""
    az.on("eventhubs", "eventhub", "authorization-rule", "list", result=[
        {"name": "reader", "rights": ["Listen"]},
    ])
    az.on("eventhubs", "eventhub", "authorization-rule", "keys", "list", rc=1, result="")
    az.on("eventhubs", "namespace", "authorization-rule", "list", result=[
        {"name": "ns-listen", "rights": ["Listen"]},
    ])
    az.on("eventhubs", "namespace", "authorization-rule", "keys", "list", result="Endpoint=sb://ns/;SharedAccessKeyName=ns-listen;SharedAccessKey=K")
    conn = await ops.resolve_sas_conn_str("s1", "rg", "ns", "h", "wanted", _logger(log), _no_confirm)
    assert "SharedAccessKeyName=ns-listen" in conn
    assert conn.endswith(";EntityPath=h")
    assert az.called("eventhubs", "eventhub", "authorization-rule", "create") == []
    assert any("Using existing Event Hub rule 'reader'" in line for line in log)


async def test_resolve_sas_namespace_keys_failure_leads_to_creation(az, log):
    """Same at the namespace level: a rule whose keys come back empty counts
    as unusable, so the wizard asks to create one."""
    az.on("eventhubs", "eventhub", "authorization-rule", "list", result=[])
    az.on("eventhubs", "namespace", "authorization-rule", "list", result=[
        {"name": "ns-listen", "rights": ["Listen"]},
    ])
    az.on("eventhubs", "namespace", "authorization-rule", "keys", "list", result="\n")
    az.on("eventhubs", "eventhub", "authorization-rule", "keys", "list", result="Endpoint=sb://ns/;SharedAccessKeyName=new;SharedAccessKey=K")
    asked: list[bool] = []

    async def _confirm() -> bool:
        asked.append(True)
        return True

    conn = await ops.resolve_sas_conn_str("s1", "rg", "ns", "h", "new", _logger(log), _confirm)
    assert asked == [True]
    assert len(az.called("eventhubs", "eventhub", "authorization-rule", "create")) == 1
    assert "SharedAccessKeyName=new" in conn


async def test_resolve_sas_creates_rule_after_confirmation(az, log):
    az.on("eventhubs", "eventhub", "authorization-rule", "list", result=[])
    az.on("eventhubs", "namespace", "authorization-rule", "list", result=[
        {"name": "RootManageSharedAccessKey", "rights": ["Listen", "Manage", "Send"]},
    ])
    az.on("eventhubs", "eventhub", "authorization-rule", "keys", "list", result="Endpoint=sb://ns/;SharedAccessKeyName=new;SharedAccessKey=K")
    asked: list[bool] = []

    async def _confirm() -> bool:
        asked.append(True)
        return True

    conn = await ops.resolve_sas_conn_str("s1", "rg", "ns", "h", "new", _logger(log), _confirm)
    assert asked == [True]
    create = az.called("eventhubs", "eventhub", "authorization-rule", "create")
    assert len(create) == 1
    assert "--rights" in create[0] and "Listen" in create[0]
    assert conn.endswith(";EntityPath=h")


async def test_resolve_sas_cancelled_creation_returns_empty(az, log):
    az.on("eventhubs", "eventhub", "authorization-rule", "list", result=[])
    az.on("eventhubs", "namespace", "authorization-rule", "list", result=[])

    async def _decline() -> bool:
        return False

    conn = await ops.resolve_sas_conn_str("s1", "rg", "ns", "h", "new", _logger(log), _decline)
    assert conn == ""
    assert az.called("eventhubs", "eventhub", "authorization-rule", "create") == []
    assert any("canceled" in line for line in log)


async def test_resolve_sas_creation_failure_raises(az, log):
    az.on("eventhubs", "eventhub", "authorization-rule", "list", result=[])
    az.on("eventhubs", "namespace", "authorization-rule", "list", result=[])
    az.on("eventhubs", "eventhub", "authorization-rule", "create", rc=1)

    async def _confirm() -> bool:
        return True

    with pytest.raises(subprocess.CalledProcessError):
        await ops.resolve_sas_conn_str("s1", "rg", "ns", "h", "new", _logger(log), _confirm)


# ── deployment ───────────────────────────────────────────────────────────────

@pytest.fixture
def no_sleep(monkeypatch):
    async def _sleep(_s):
        return None

    monkeypatch.setattr(ops.asyncio, "sleep", _sleep)


def _deploy_kwargs(**overrides):
    kw = dict(
        sub_id="s1", rg="rg-hub", ns="ehns-fwlogs-gwc-001", location="germanywestcentral",
        eh_name="firewall-logs", listen_rule="az-firewall-watch-listen",
        send_rule="az-firewall-watch-send", diag_name="az-firewall-watch-diag",
        fw=FW, auth_method="sas", current_user_id="oid-123", using_existing_rg=True,
    )
    kw.update(overrides)
    return kw


def _deploy_rules(az: FakeAz) -> FakeAz:
    az.on("eventhubs", "eventhub", "authorization-rule", "keys", "list", result="Endpoint=sb://ns/;SharedAccessKeyName=l;SharedAccessKey=K;EntityPath=firewall-logs\n")
    az.on("eventhubs", "namespace", "authorization-rule", "show", result="/subscriptions/s1/.../authorizationRules/az-firewall-watch-send\n")
    az.on("monitor", "diagnostic-settings", "categories", "list", result=[
        "AZFWNetworkRule", "AZFWApplicationRule", "AZFWFlowTrace",
        "AZFWNetworkRuleAggregation", "AZFWDnsAdditional", "AzureFirewallNetworkRule",
    ])
    return az


async def test_deploy_sas_creates_resources_in_order(az, log, no_sleep):
    _deploy_rules(az)
    conn = await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs())

    assert conn.startswith("Endpoint=sb://")
    heads = [c[:3] for c in az.calls]
    assert ("group", "create", "--subscription") not in heads  # existing RG reused
    assert heads.index(("eventhubs", "namespace", "create")) < heads.index(("eventhubs", "eventhub", "create"))
    assert heads.index(("eventhubs", "eventhub", "create")) < heads.index(("eventhubs", "eventhub", "authorization-rule"))
    assert any(c[:2] == ("monitor", "diagnostic-settings") and c[2] == "create" for c in az.calls)

    ns_create = az.called("eventhubs", "namespace", "create")[0]
    assert "--sku" in ns_create and "Basic" in ns_create
    # Basic accepts at most one day of retention; the CLI default (seven days) fails the create.
    hub_create = az.called("eventhubs", "eventhub", "create")[0]
    assert hub_create[hub_create.index("--retention-time-in-hours") + 1] == "24"
    assert hub_create[hub_create.index("--cleanup-policy") + 1] == "Delete"
    assert "--minimum-tls-version" in ns_create and "1.2" in ns_create
    assert "project=az-firewall-watch" in ns_create

    diag = [c for c in az.calls if c[:3] == ("monitor", "diagnostic-settings", "create")][0]
    logs_json = diag[diag.index("--logs") + 1]
    cats = [entry["category"] for entry in json.loads(logs_json)]
    # standard categories only by default: no flow logs, no aggregation logs
    assert cats == ["AZFWNetworkRule", "AZFWApplicationRule"]
    assert any("Not enabling" in line and "AZFWNetworkRuleAggregation" in line for line in log)
    assert "--event-hub-rule" in diag
    assert any("logs will start flowing" in line for line in log)


async def test_deploy_creates_resource_group_when_new(az, log, no_sleep):
    _deploy_rules(az)
    await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs(rg="rg-new", using_existing_rg=False))
    group = az.called("group", "create")
    assert len(group) == 1
    assert "rg-new" in group[0] and "germanywestcentral" in group[0]


async def test_deploy_reuses_existing_resource_group_instead_of_recreating(az, log, no_sleep):
    """``az group create`` would overwrite the tags of a group that exists."""
    _deploy_rules(az).on("group", "exists", result="true\n")
    await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs(rg="rg-typed", using_existing_rg=False))
    assert az.called("group", "exists")
    assert az.called("group", "create") == []
    assert any("Using existing resource group" in line for line in log)


async def test_deploy_sas_connection_string_gets_entity_path(az, log, no_sleep):
    _deploy_rules(az).rules.insert(0, (
        ("eventhubs", "eventhub", "authorization-rule", "keys", "list"),
        (0, "Endpoint=sb://ns/;SharedAccessKeyName=l;SharedAccessKey=K\n"),
    ))
    conn = await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs())
    assert conn.endswith(";EntityPath=firewall-logs")


async def test_deploy_entra_assigns_role_and_returns_no_secret(az, log, no_sleep):
    _deploy_rules(az)
    conn = await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs(auth_method="entra"))

    assert conn == ""
    assert az.called("eventhubs", "eventhub", "authorization-rule", "create") == []  # no Listen rule
    role = az.called("role", "assignment", "create")
    assert len(role) == 1
    assert "oid-123" in role[0]
    assert "a638d3c7-ab3a-418d-83e6-5f17a39d4fde" in role[0]  # Data Receiver role id
    scope = role[0][role[0].index("--scope") + 1]
    assert scope.endswith("/namespaces/ehns-fwlogs-gwc-001/eventhubs/firewall-logs")
    assert any("Data Receiver role assigned" in line for line in log)
    # the 30s wait is a handful of lines, not one per second
    assert len([line for line in log if "propagate" in line or "Propagation" in line]) <= 3


async def test_deploy_entra_without_user_id_asks_for_manual_assignment(az, log, no_sleep):
    _deploy_rules(az)
    warnings: list[str] = []
    await ops.deploy_new_hub(
        log=_logger(log), warnings=warnings,
        **_deploy_kwargs(auth_method="entra", current_user_id=""),
    )
    assert az.called("role", "assignment", "create") == []
    assert any("assign manually" in line for line in log)
    assert warnings == ["The Data Receiver role must be assigned manually (current user unknown)."]


async def test_deploy_entra_role_failure_is_reported_not_raised(az, log, no_sleep):
    _deploy_rules(az).on("role", "assignment", "create", rc=1, err="ERROR: (AuthorizationFailed) [no] rights")
    warnings: list[str] = []
    await ops.deploy_new_hub(log=_logger(log), warnings=warnings, **_deploy_kwargs(auth_method="entra"))
    assert any("Could not assign role automatically" in line for line in log)
    assert any("AuthorizationFailed" in line and "\\[no]" in line for line in log)
    assert warnings == ["The Data Receiver role could not be assigned automatically."]


async def test_deploy_entra_role_already_assigned_is_success(az, log, no_sleep):
    _deploy_rules(az).on(
        "role", "assignment", "create", rc=1,
        err="ERROR: (RoleAssignmentExists) The role assignment already exists.",
    )
    warnings: list[str] = []
    await ops.deploy_new_hub(log=_logger(log), warnings=warnings, **_deploy_kwargs(auth_method="entra"))
    assert warnings == []
    assert any("already assigned" in line for line in log)
    assert not any("Could not assign role" in line for line in log)


async def test_deploy_diagnostics_fallback_categories_when_lookup_fails(az, log, no_sleep):
    _deploy_rules(az).rules.insert(0, ((("monitor", "diagnostic-settings", "categories", "list")), (1, "")))
    await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs())
    diag = [c for c in az.calls if c[:3] == ("monitor", "diagnostic-settings", "create")][0]
    cats = [e["category"] for e in json.loads(diag[diag.index("--logs") + 1])]
    assert cats == list(ops.STANDARD_CATEGORIES)
    assert "AZFWDnsProxy" not in cats  # not a real category
    assert not any("Aggregation" in c for c in cats)


async def test_deploy_only_known_categories_stays_quiet(az, log, no_sleep):
    _deploy_rules(az).rules.insert(0, (
        ("monitor", "diagnostic-settings", "categories", "list"),
        (0, ["AZFWNetworkRule", "AZFWApplicationRule"]),
    ))
    await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs())
    diag = [c for c in az.calls if c[:3] == ("monitor", "diagnostic-settings", "create")][0]
    cats = [e["category"] for e in json.loads(diag[diag.index("--logs") + 1])]
    assert cats == ["AZFWNetworkRule", "AZFWApplicationRule"]
    assert not any("Not enabling" in line for line in log)


async def test_deploy_diagnostics_failure_logs_manual_instructions(az, log, no_sleep):
    _deploy_rules(az).on("monitor", "diagnostic-settings", "create", rc=1, err="ERROR: quota exceeded")
    warnings: list[str] = []
    await ops.deploy_new_hub(log=_logger(log), warnings=warnings, **_deploy_kwargs())
    assert any("Configure manually" in line and "quota exceeded" in line for line in log)
    assert warnings == ["Diagnostic settings could not be configured automatically."]


async def test_deploy_namespace_failure_raises(az, log, no_sleep):
    _deploy_rules(az).on("eventhubs", "namespace", "create", rc=1)
    with pytest.raises(subprocess.CalledProcessError):
        await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs())
    assert az.called("eventhubs", "eventhub", "create") == []


async def test_deploy_include_flow_logs_adds_flow_categories(az, log, no_sleep):
    _deploy_rules(az)
    await ops.deploy_new_hub(log=_logger(log), include_flow_logs=True, **_deploy_kwargs())
    diag = [c for c in az.calls if c[:3] == ("monitor", "diagnostic-settings", "create")][0]
    cats = [e["category"] for e in json.loads(diag[diag.index("--logs") + 1])]
    assert cats == ["AZFWNetworkRule", "AZFWApplicationRule", "AZFWFlowTrace"]


async def test_deploy_flow_logs_fallback_categories_when_lookup_fails(az, log, no_sleep):
    _deploy_rules(az).rules.insert(0, (("monitor", "diagnostic-settings", "categories", "list"), (1, "")))
    await ops.deploy_new_hub(log=_logger(log), include_flow_logs=True, **_deploy_kwargs())
    diag = [c for c in az.calls if c[:3] == ("monitor", "diagnostic-settings", "create")][0]
    cats = [e["category"] for e in json.loads(diag[diag.index("--logs") + 1])]
    assert cats == list(ops.VIEWER_CATEGORIES)


async def test_deploy_registers_unregistered_event_hub_provider(az, log, no_sleep):
    _deploy_rules(az).on("provider", "show", result="NotRegistered\n")
    await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs())
    assert az.called("provider", "register")
    heads = [c[:2] for c in az.calls]
    assert heads.index(("provider", "register")) < heads.index(("eventhubs", "namespace"))
    assert any("Registering Microsoft.EventHub" in line for line in log)
    assert any("provider registered" in line for line in log)


async def test_deploy_skips_registration_when_provider_registered(az, log, no_sleep):
    _deploy_rules(az).on("provider", "show", result="Registered\n")
    await ops.deploy_new_hub(log=_logger(log), **_deploy_kwargs())
    assert az.called("provider", "register") == []
