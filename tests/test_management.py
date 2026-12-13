"""Orchestration of cache + ARM fetches (viewer/management.py) with everything faked."""
from __future__ import annotations

import asyncio
import ssl
import time
from typing import Any

import pytest

import viewer.management as mgmt
from viewer.arm import ArmError
from viewer.azure_resources import FirewallInfo, FirewallPolicyInfo, IpGroupInfo, SubnetInfo
from viewer.cache import CachedSnapshot

FW_ID = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw"
FW = FirewallInfo(id=FW_ID, name="fw", subscription_id="s", resource_group="rg", location="gwc",
                  subnet_ids=["/sn1", "/sn2"], policy_id="/p")
POLICY = FirewallPolicyInfo(id="/p", name="pol", sku_tier="Premium")
GROUPS = {"/g": IpGroupInfo(id="/g", name="grp", location="gwc", ip_addresses=["10.0.0.0/8"])}


class FakeSession:
    instances: list[FakeSession] = []

    def __init__(self, **kw: Any) -> None:
        self.kw = kw   # the real session gets a connector with certifi's TLS context
        FakeSession.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        connector = self.kw.get("connector")
        if connector is not None:
            await connector.close()
        return False


class FakeCredential:
    instances: list[FakeCredential] = []

    def __init__(self, **_kw: Any) -> None:
        self.closed = False
        FakeCredential.instances.append(self)

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
def world(monkeypatch):
    """Fake every collaborator; returns a dict to tweak behaviour and inspect calls."""
    state: dict[str, Any] = {
        "cached": None, "saved": [], "invalidated": [], "calls": [],
        "firewall": FW, "policy": POLICY, "groups": GROUPS, "cidrs": ["10.2.0.0/26"],
    }
    FakeCredential.instances = []

    def load(fw_id):
        state["calls"].append(("load", fw_id))
        return state["cached"]

    def save(fw_id, snap):
        state["saved"].append((fw_id, snap))
        if isinstance(state.get("save_error"), Exception):
            raise state["save_error"]

    def invalidate(fw_id):
        state["invalidated"].append(fw_id)

    async def fetch_firewall(arm, fw_id):
        state["calls"].append(("firewall", fw_id))
        if isinstance(state["firewall"], Exception):
            raise state["firewall"]
        return state["firewall"]

    async def fetch_policy(arm, pid):
        state["calls"].append(("policy", pid))
        if isinstance(state["policy"], Exception):
            raise state["policy"]
        return state["policy"]

    async def fetch_ip_groups(arm, ids):
        state["calls"].append(("groups", ids))
        if isinstance(state["groups"], Exception):
            raise state["groups"]
        return state["groups"]

    async def fetch_subnets(arm, ids):
        state["calls"].append(("cidrs", ids))
        return [SubnetInfo(id=sid, name=sid.rsplit("/", 1)[-1], cidrs=list(state["cidrs"]))
                for sid in ids[:1]] if state["cidrs"] else []

    async def fetch_nat_gateways(arm, subnets):
        state["calls"].append(("natgw", [s.id for s in subnets]))
        return state.get("nat_gateways") or []

    async def fetch_maintenance(arm, fw_id):
        state["calls"].append(("maint", fw_id))
        if isinstance(state.get("maintenance"), Exception):
            raise state["maintenance"]
        return state.get("maintenance", [])  # None passes through: "list not readable"

    async def fetch_public_ips(arm, ids):
        state["calls"].append(("pips", ids))
        if isinstance(state.get("pips"), Exception):
            raise state["pips"]
        return state.get("pips") or {}

    async def fetch_diagnostic_settings(arm, fw_id):
        state["calls"].append(("diag", fw_id))
        if isinstance(state.get("diag"), Exception):
            raise state["diag"]
        return state.get("diag") or []

    for name, fn in (("load", load), ("save", save), ("invalidate", invalidate),
                     ("fetch_firewall", fetch_firewall), ("fetch_policy", fetch_policy),
                     ("fetch_ip_groups", fetch_ip_groups), ("fetch_subnets", fetch_subnets),
                     ("fetch_nat_gateways", fetch_nat_gateways), ("fetch_maintenance", fetch_maintenance),
                     ("fetch_public_ips", fetch_public_ips), ("fetch_diagnostic_settings", fetch_diagnostic_settings)):
        monkeypatch.setattr(mgmt, name, fn)
    monkeypatch.setattr(mgmt, "collect_ip_group_ids", lambda policy: ["/g"])
    monkeypatch.setattr(mgmt.aiohttp, "ClientSession", FakeSession)
    monkeypatch.setattr(mgmt, "create_credential", FakeCredential)
    return state


async def test_fresh_cache_hit_skips_arm(world):
    world["cached"] = CachedSnapshot(firewall=FW, policy=POLICY, fetched_at=time.time())
    snap = await mgmt.load_management_data(FW_ID)
    assert snap is world["cached"]
    assert world["calls"] == [("load", FW_ID)]
    assert FakeCredential.instances == []


async def test_stale_cache_triggers_full_fetch_and_save(world):
    world["cached"] = CachedSnapshot(firewall=FW, policy=POLICY, fetched_at=time.time() - 10 ** 6)
    snap = await mgmt.load_management_data(FW_ID)
    assert snap is not world["cached"]
    assert snap.firewall is FW and snap.policy is POLICY
    assert snap.ip_groups == GROUPS and snap.subnet_cidrs == ["10.2.0.0/26"]
    assert time.time() - snap.fetched_at < 5
    names = [c[0] for c in world["calls"]]
    assert names[:2] == ["load", "firewall"] and names[-1] == "groups"
    # the extras run alongside the policy fetch; the NAT gateway lookup follows the subnets
    assert sorted(names[2:-1]) == ["cidrs", "diag", "maint", "natgw", "pips", "policy"]
    assert world["saved"][0][0] == FW_ID
    assert world["invalidated"] == []
    assert FakeCredential.instances[0].closed


async def test_unreadable_maintenance_list_is_flagged_on_the_snapshot(world):
    world["cached"] = None
    world["maintenance"] = None  # fetch_maintenance could not read the assignment list
    snap = await mgmt.load_management_data(FW_ID)
    assert snap is not None
    assert snap.maintenance == [] and snap.maintenance_readable is False


async def test_force_invalidates_and_skips_cache_read(world):
    world["cached"] = CachedSnapshot(firewall=FW, policy=POLICY, fetched_at=time.time())
    snap = await mgmt.load_management_data(FW_ID, force=True)
    assert world["invalidated"] == [FW_ID]
    assert ("load", FW_ID) not in world["calls"]
    assert snap.policy is POLICY


async def test_firewall_fetch_failure_returns_none_and_closes_credential(world):
    world["firewall"] = ArmError(403, "AuthorizationFailed", "denied")
    assert await mgmt.load_management_data(FW_ID) is None
    assert world["saved"] == []
    assert FakeCredential.instances[0].closed


async def test_firewall_fetch_failure_names_its_reason(world):
    """The caller gets the ArmError text, so the interface can say what failed
    (a TLS verification failure, a 403, an unreachable host) instead of the
    bare "no ARM access" the 0.6.0 binary showed."""
    world["firewall"] = ArmError(0, "Transport", "Cannot connect to host management.azure.com:443 ssl:True "
                                 "[SSLCertVerificationError: certificate verify failed]")
    errors: list[str] = []
    assert await mgmt.load_management_data(FW_ID, errors=errors) is None
    assert len(errors) == 1 and "certificate verify failed" in errors[0] and "Transport" in errors[0]


async def test_arm_session_carries_the_certifi_context(world):
    """The fix for the 0.6.0 binary is the connector on the session; a bare
    ClientSession() would pass every other test and fail again in the bundle."""
    FakeSession.instances.clear()
    assert await mgmt.load_management_data(FW_ID) is not None
    connector = FakeSession.instances[-1].kw["connector"]
    context = connector._ssl
    assert isinstance(context, ssl.SSLContext) and context.cert_store_stats()["x509_ca"] > 100


def test_arm_ssl_context_trusts_certifi(monkeypatch):
    """A frozen binary has no system CA store; the ARM context must carry
    certifi's bundle on its own, not rely on OpenSSL's default paths."""
    monkeypatch.setenv("SSL_CERT_FILE", "/dev/null")
    monkeypatch.setenv("SSL_CERT_DIR", "/nonexistent")
    ctx = mgmt.arm_ssl_context()
    assert ctx.cert_store_stats()["x509_ca"] > 100


async def test_policy_failure_is_tolerated(world):
    world["policy"] = ArmError(404, "NotFound", "gone")
    snap = await mgmt.load_management_data(FW_ID)
    assert snap is not None and snap.policy is None
    assert snap.ip_groups == {}  # no policy → no IP groups looked up
    assert ("groups", ["/g"]) not in world["calls"]


async def test_ip_group_failure_is_tolerated(world):
    world["groups"] = ArmError(403, "AuthorizationFailed", "denied")
    snap = await mgmt.load_management_data(FW_ID)
    assert snap is not None and snap.policy is POLICY and snap.ip_groups == {}


async def test_public_ips_and_diagnostics_are_fetched_and_tolerated(world):
    from viewer.azure_resources import DiagnosticSetting, IpConfig
    fw = FirewallInfo(id=FW_ID, name="fw", subscription_id="s", resource_group="rg", location="gwc",
                      ip_configs=[IpConfig(name="c0", private_ip="10.2.0.4", public_ip_id="/pip0")],
                      management_ip=IpConfig(name="m", public_ip_id="/pipm"))
    world["firewall"] = fw
    world["pips"] = {"/pip0": "72.144.131.50"}
    world["diag"] = [DiagnosticSetting(name="d", event_hub="ns/hub", categories=["AZFWNetworkRule"])]
    snap = await mgmt.load_management_data(FW_ID)
    assert ("pips", ["/pip0", "/pipm"]) in world["calls"] and ("diag", FW_ID) in world["calls"]
    assert snap.firewall.ip_configs[0].public_ip_address == "72.144.131.50"
    assert snap.firewall.management_ip.public_ip_address == ""          # not resolvable → empty
    assert snap.diagnostics[0].event_hub == "ns/hub"

    world["cached"] = None
    world["pips"] = ArmError(403, "AuthorizationFailed", "no")
    world["diag"] = ArmError(403, "AuthorizationFailed", "no")
    snap = await mgmt.load_management_data(FW_ID, force=True)
    assert snap is not None and snap.diagnostics == []                   # both are optional extras


async def test_firewall_without_policy(world):
    world["firewall"] = FirewallInfo(id=FW_ID, name="fw", subscription_id="s", resource_group="rg", location="gwc")
    snap = await mgmt.load_management_data(FW_ID)
    assert snap.policy is None and snap.ip_groups == {}
    assert not any(c[0] == "policy" for c in world["calls"])


async def test_cache_write_failure_does_not_lose_snapshot(world):
    world["save_error"] = OSError("read-only")
    snap = await mgmt.load_management_data(FW_ID)
    assert snap is not None and snap.firewall is FW


async def test_credential_construction_failure_still_fetches(world, monkeypatch):
    class _Boom:
        def __init__(self, **_kw):
            raise RuntimeError("no identity libs")

    monkeypatch.setattr(mgmt, "create_credential", _Boom)
    snap = await mgmt.load_management_data(FW_ID)  # ArmClient handles the az-CLI fallback itself
    assert snap is not None and snap.firewall is FW


@pytest.mark.parametrize("failure", [False, True])
async def test_supplied_credential_is_shared_and_never_closed(world, monkeypatch, failure):
    credential = FakeCredential()
    seen = []
    real_client = mgmt.ArmClient

    def client(identity, session):
        seen.append(identity)
        return real_client(identity, session)

    monkeypatch.setattr(mgmt, "ArmClient", client)
    if failure:
        world["firewall"] = ArmError(403, "AuthorizationFailed", "denied")
    result = await mgmt.load_management_data(FW_ID, credential=credential)
    assert (result is None) is failure
    assert seen == [credential]
    assert len(FakeCredential.instances) == 1
    assert not credential.closed


async def test_cancellation_drains_arm_children_before_closing_owned_credential(world, monkeypatch):
    started, finished = asyncio.Event(), asyncio.Event()

    async def subnets(arm, ids):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0)
            assert not FakeCredential.instances[0].closed
            finished.set()

    async def policy(arm, policy_id):
        await started.wait()
        await asyncio.Event().wait()

    monkeypatch.setattr(mgmt, "fetch_subnets", subnets)
    monkeypatch.setattr(mgmt, "fetch_policy", policy)
    task = asyncio.create_task(mgmt.load_management_data(FW_ID))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert finished.is_set()
    assert FakeCredential.instances[0].closed


async def test_discover_firewall_for_hub_matches_via_resource_graph(monkeypatch):
    from viewer.azure_resources import DiagnosticSetting

    fw_a = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-a"
    fw_b = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-b"

    class _FakeArm:
        def __init__(self, _cred, _session):
            pass

        async def post(self, path, api_version, *, json_body, params=None):
            assert path == "/providers/Microsoft.ResourceGraph/resources"
            return {"data": [{"id": fw_a}, {"id": "https://evil.example/not-a-fw"}, {"id": fw_b}]}

    async def _fake_diags(_arm, fid):
        if fid == fw_a:
            return [DiagnosticSetting(name="d1", event_hub="other-ns/logs")]
        return [DiagnosticSetting(name="d2", event_hub="lab-ns/firewall-logs")]

    monkeypatch.setattr(mgmt, "ArmClient", _FakeArm)
    monkeypatch.setattr(mgmt, "fetch_diagnostic_settings", _fake_diags)
    monkeypatch.setattr(mgmt.aiohttp, "ClientSession", FakeSession)

    cred = FakeCredential()
    found = await mgmt.discover_firewall_for_hub("lab-ns.servicebus.windows.net", "firewall-logs", credential=cred)
    assert found == fw_b
    assert not cred.closed


async def test_discover_firewall_for_hub_returns_none_on_arm_error(monkeypatch):
    class _FailingArm:
        def __init__(self, _cred, _session):
            pass

        async def post(self, *_a, **_kw):
            raise ArmError(403, "AuthorizationFailed", "denied")

    monkeypatch.setattr(mgmt, "ArmClient", _FailingArm)
    monkeypatch.setattr(mgmt.aiohttp, "ClientSession", FakeSession)
    assert await mgmt.discover_firewall_for_hub("lab-ns.servicebus.windows.net", "firewall-logs", credential=FakeCredential()) is None
