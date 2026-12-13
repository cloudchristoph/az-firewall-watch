"""On-disk metadata cache (viewer/cache.py)."""
from __future__ import annotations

import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

import viewer.cache as cache
from viewer.azure_resources import (
    FirewallInfo,
    FirewallPolicyInfo,
    IpGroupInfo,
    Rule,
    RuleCollection,
    RuleCollectionGroup,
)

FW_ID = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw"


@pytest.fixture
def cache_file(tmp_path: Path, monkeypatch) -> Path:
    path = tmp_path / "cache.json"
    monkeypatch.setattr(cache, "cache_path", lambda: path)
    return path


def _snapshot(fetched_at: float | None = None) -> cache.CachedSnapshot:
    fw = FirewallInfo(id=FW_ID, name="fw", subscription_id="s", resource_group="rg", location="gwc",
                      sku_tier="Premium", private_ips=["10.2.0.4"], subnet_ids=["/sn"], policy_id="/p")
    policy = FirewallPolicyInfo(id="/p", name="pol", sku_tier="Premium", threat_intel_mode="Alert", rule_collection_groups=[
        RuleCollectionGroup(id="/g", name="rcg", priority=100, rule_collections=[
            RuleCollection(name="rc", priority=200, action="Allow", rule_collection_type="Filter", rules=[
                Rule(name="r", rule_type="NetworkRule", source_ip_groups=["/ipg"], destination_ports=["443"], protocols=["TCP"]),
            ]),
        ]),
    ])
    groups = {"/ipg": IpGroupInfo(id="/ipg", name="grp", location="gwc", ip_addresses=["10.3.0.0/16"])}
    return cache.CachedSnapshot(firewall=fw, policy=policy, ip_groups=groups, subnet_cidrs=["10.2.0.0/26"],
                                fetched_at=time.time() if fetched_at is None else fetched_at)


def test_round_trip_preserves_everything(cache_file):
    snap = _snapshot()
    cache.save(FW_ID, snap)
    loaded = cache.load(FW_ID)
    assert loaded is not None
    assert loaded.firewall == snap.firewall
    assert loaded.policy == snap.policy
    assert loaded.ip_groups == snap.ip_groups
    assert loaded.subnet_cidrs == ["10.2.0.0/26"]
    assert loaded.fetched_at == snap.fetched_at
    assert loaded.is_fresh()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_cache_file_is_private(cache_file):
    cache.save(FW_ID, _snapshot())
    assert stat.S_IMODE(os.stat(cache_file).st_mode) == 0o600


def test_multiple_firewalls_share_one_file(cache_file):
    cache.save(FW_ID, _snapshot())
    cache.save("/other", _snapshot())
    data = json.loads(cache_file.read_text())
    assert set(data["entries"]) == {FW_ID, "/other"}
    assert data["_version"] == cache._CACHE_VERSION


def test_missing_and_unknown_entries(cache_file):
    assert cache.load(FW_ID) is None
    cache.save("/other", _snapshot())
    assert cache.load(FW_ID) is None


def test_corrupt_file_is_ignored(cache_file):
    cache_file.write_text("{not json")
    assert cache.load(FW_ID) is None
    cache.save(FW_ID, _snapshot())  # overwrites the corrupt file
    assert cache.load(FW_ID) is not None


def test_version_mismatch_is_ignored_and_reset(cache_file):
    cache_file.write_text(json.dumps({"_version": 999, "entries": {FW_ID: {"firewall": {}}}}))
    assert cache.load(FW_ID) is None
    cache.save(FW_ID, _snapshot())
    assert json.loads(cache_file.read_text())["_version"] == cache._CACHE_VERSION


@pytest.mark.parametrize("content", [
    "[]",                                                       # valid JSON, wrong shape
    "42",
    json.dumps({"_version": cache._CACHE_VERSION, "entries": []}),   # entries not a mapping
    json.dumps({"_version": cache._CACHE_VERSION, "entries": {FW_ID: "x"}}),  # entry not a dict
])
def test_malformed_but_valid_json_is_a_miss_and_reset(cache_file, content):
    cache_file.write_text(content)
    assert cache.load(FW_ID) is None
    cache.invalidate(FW_ID)  # must not raise
    cache.save(FW_ID, _snapshot())  # resets the store instead of crashing the refresh
    assert cache.load(FW_ID) is not None
    data = json.loads(cache_file.read_text())
    assert data["_version"] == cache._CACHE_VERSION and list(data["entries"]) == [FW_ID]


def test_invalidate_tolerates_unwritable_file(cache_file, monkeypatch):
    cache.save(FW_ID, _snapshot())

    def _boom(self, *a, **kw):
        raise OSError("read-only")

    monkeypatch.setattr(Path, "write_text", _boom)
    cache.invalidate(FW_ID)  # must not raise; a forced refresh continues
    assert cache.load(FW_ID) is not None  # entry still on disk, that is acceptable


def test_round_trip_keeps_firewall_details_and_diagnostics(cache_file):
    from viewer.azure_resources import DiagnosticSetting, IpConfig
    snap = _snapshot()
    snap.firewall.ip_configs = [IpConfig(name="c0", private_ip="10.2.0.4", public_ip_id="/pip", public_ip_name="pip", public_ip_address="1.2.3.4")]
    snap.firewall.management_ip = IpConfig(name="mgmt", subnet_id="/mgmt")
    snap.firewall.zones = ["1", "2"]
    snap.firewall.tags = {"env": "lab"}
    snap.policy.dns_proxy = True
    snap.policy.idps_mode = "Deny"
    snap.diagnostics = [DiagnosticSetting(name="d", event_hub="ns/hub", categories=["AZFWNetworkRule"])]
    cache.save(FW_ID, snap)
    back = cache.load(FW_ID)
    assert back is not None
    assert back.firewall.ip_configs[0].public_ip_address == "1.2.3.4" and back.firewall.management_ip.name == "mgmt"
    assert back.firewall.zones == ["1", "2"] and back.firewall.tags == {"env": "lab"}
    assert back.policy.dns_proxy and back.policy.idps_mode == "Deny"
    assert back.diagnostics[0].event_hub == "ns/hub" and back.diagnostics[0].categories == ["AZFWNetworkRule"]


def test_ttl(cache_file):
    old = _snapshot(fetched_at=time.time() - cache.DEFAULT_TTL_SECONDS - 5)
    assert not old.is_fresh()
    assert old.age_seconds() > cache.DEFAULT_TTL_SECONDS
    assert old.is_fresh(ttl=10 ** 9)


def test_unreadable_parent_survives_the_cache(cache_file):
    snap = _snapshot()
    snap.policy.base_policy_id = snap.policy.parent_unreadable = "/parent"
    cache.save(FW_ID, snap)
    assert cache.load(FW_ID).policy.unread_parent() == "/parent"


def test_policy_less_snapshot(cache_file):
    snap = _snapshot()
    snap.policy = None
    cache.save(FW_ID, snap)
    loaded = cache.load(FW_ID)
    assert loaded is not None and loaded.policy is None


def test_invalidate_removes_only_that_entry(cache_file):
    cache.save(FW_ID, _snapshot())
    cache.save("/other", _snapshot())
    cache.invalidate(FW_ID)
    assert cache.load(FW_ID) is None
    assert cache.load("/other") is not None
    cache.invalidate("/never-there")  # no error
    cache_file.unlink()
    cache.invalidate(FW_ID)  # no file → no error


def test_malformed_priority_is_a_cache_miss_not_a_crash(cache_file):
    """Copilot review: int('abc') raised ValueError out of load()."""
    entry = {"firewall": {"id": FW_ID, "name": "fw", "subscription_id": "s", "resource_group": "rg", "location": "gwc"},
             "policy": {"id": "/p", "name": "p", "rule_collection_groups": [{"name": "g", "priority": "abc", "rule_collections": []}]},
             "fetched_at": 1.0}
    cache_file.write_text(json.dumps({"_version": cache._CACHE_VERSION, "entries": {FW_ID: entry}}))
    assert cache.load(FW_ID) is None


def test_hydrate_tolerates_missing_optional_fields(cache_file):
    entry = {"firewall": {"id": FW_ID, "name": "fw", "subscription_id": "s", "resource_group": "rg", "location": "gwc"},
             "policy": {"id": "/p", "name": "p", "rule_collection_groups": [{"name": "g", "rule_collections": [{"name": "rc", "rules": [{"name": "r"}]}]}]},
             "fetched_at": 1.0}
    cache_file.write_text(json.dumps({"_version": cache._CACHE_VERSION, "entries": {FW_ID: entry}}))
    loaded = cache.load(FW_ID)
    assert loaded is not None
    assert loaded.policy.rule_collection_groups[0].rule_collections[0].rules[0].name == "r"
    assert loaded.subnet_cidrs == [] and loaded.ip_groups == {}


def test_cache_dir_is_the_platform_cache_directory(monkeypatch):
    """platformdirs picks the per-user cache directory; no author segment,
    the app name alone (``.../az-firewall-watch``)."""
    seen = {}

    def _user_cache_dir(appname, appauthor=None, **kw):
        seen.update(appname=appname, appauthor=appauthor)
        return "/tmp/somewhere/az-firewall-watch"

    monkeypatch.setattr(cache, "user_cache_dir", _user_cache_dir)
    assert cache.cache_dir() == cache.Path("/tmp/somewhere/az-firewall-watch")
    assert seen == {"appname": "az-firewall-watch", "appauthor": False}


def test_cache_dir_is_not_the_old_dotfile_in_home():
    """0.6.0 wrote ~/.az-firewall-watch; the OS cache directory is elsewhere."""
    directory = cache.cache_dir()
    assert directory != cache.Path.home() / ".az-firewall-watch"
    assert "az-firewall-watch" in directory.parts          # .../az-firewall-watch or .../az-firewall-watch/Cache
    assert directory.is_absolute()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_cache_directory_is_private(monkeypatch, tmp_path):
    monkeypatch.setattr(cache, "user_cache_dir", lambda *a, **kw: str(tmp_path / "Caches" / "az-firewall-watch"))
    path = cache.cache_path()
    assert path == tmp_path / "Caches" / "az-firewall-watch" / "cache.json"
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700


def test_cache_path_falls_back_when_cache_dir_unwritable(monkeypatch, tmp_path):
    def _unwritable(*_a, **_kw):
        raise OSError("read-only")

    monkeypatch.setattr(cache, "user_cache_dir", _unwritable)
    monkeypatch.setattr(cache, "BASE_DIR", tmp_path)
    assert cache.cache_path() == tmp_path / ".azfw-cache.json"


def test_find_firewall_for_hub_matches_exact_newest_and_stale_entries(cache_file):
    from viewer.azure_resources import DiagnosticSetting

    fw_old = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-old"
    fw_new = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-new"
    fw_ns_only = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-ns"

    snap_old = _snapshot()
    snap_old.fetched_at = 100.0  # stale, still usable to find the firewall ID
    snap_old.diagnostics = [DiagnosticSetting(name="d", event_hub="lab-ns/firewall-logs")]
    cache.save(fw_old, snap_old)

    snap_new = _snapshot()
    snap_new.fetched_at = 500.0
    snap_new.diagnostics = [DiagnosticSetting(name="d", event_hub="LAB-NS/FIREWALL-LOGS")]
    cache.save(fw_new, snap_new)

    snap_ns = _snapshot()
    snap_ns.fetched_at = 999.0
    snap_ns.diagnostics = [DiagnosticSetting(name="d", event_hub="lab-ns/")]
    cache.save(fw_ns_only, snap_ns)

    # Exact namespace/hub match wins over newer namespace-only entry; newest exact wins.
    assert cache.find_firewall_for_hub("lab-ns.servicebus.windows.net", "firewall-logs") == fw_new
    # Namespace-only fallback works when no exact hub name matches.
    assert cache.find_firewall_for_hub("lab-ns.servicebus.windows.net", "other-hub") == fw_ns_only
    # Unrelated namespace returns None.
    assert cache.find_firewall_for_hub("other-ns.servicebus.windows.net", "firewall-logs") is None
