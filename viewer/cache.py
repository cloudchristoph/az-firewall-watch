"""On-disk JSON cache for Azure management-plane data."""
from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field, is_dataclass
from pathlib import Path
from typing import Any

from platformdirs import user_cache_dir

from .arm import is_firewall_resource_id
from .azure_resources import (
    DiagnosticSetting,
    FirewallInfo,
    FirewallPolicyInfo,
    HttpHeader,
    IpConfig,
    IpGroupInfo,
    MaintenanceWindow,
    NatGatewayInfo,
    Rule,
    RuleCollection,
    RuleCollectionGroup,
    SubnetInfo,
)
from .config import BASE_DIR

# One hour: the evaluation trace explains the *cached* policy, so a long TTL
# would explain yesterday's rules. Ctrl+R refreshes on demand.
DEFAULT_TTL_SECONDS = 60 * 60
# v5: subnets with NAT gateways, maintenance windows, explicit proxy ports,
# auto-learn SNAT, autoscale, HTTP header insertion
# v6: parent_unreadable. A v5 policy with a base policy but no parent looks like
# a complete chain, so the trace would claim a default deny it cannot prove.
# v7: dns_proxy is None when the policy does not set it. A v6 False can mean
# "absent", which would hide an inherited proxy behind a stated "off".
_CACHE_VERSION = 7


@dataclass
class CachedSnapshot:
    firewall: FirewallInfo
    policy: FirewallPolicyInfo | None
    ip_groups: dict[str, IpGroupInfo] = field(default_factory=dict)
    subnet_cidrs: list[str] = field(default_factory=list)
    fetched_at: float = 0.0
    diagnostics: list[DiagnosticSetting] = field(default_factory=list)
    subnets: list[SubnetInfo] = field(default_factory=list)
    nat_gateways: list[NatGatewayInfo] = field(default_factory=list)
    maintenance: list[MaintenanceWindow] = field(default_factory=list)
    maintenance_readable: bool = True   # False: the assignment list could not be read (unknown, not none)

    def age_seconds(self) -> float:
        return max(0.0, time.time() - self.fetched_at)

    def is_fresh(self, ttl: float = DEFAULT_TTL_SECONDS) -> bool:
        return self.age_seconds() < ttl


def cache_dir() -> Path:
    """The per-user cache directory the platform reserves for exactly this:
    ``~/Library/Caches/az-firewall-watch`` on macOS, ``~/.cache/az-firewall-watch``
    on Linux (XDG), ``%LOCALAPPDATA%\\az-firewall-watch\\Cache`` on Windows.
    Private to the user, left alone by iCloud and OneDrive, and recognised
    as a cache by the tools that clean one. The file can carry inserted
    header values, so it belongs neither next to the binary nor in a temp
    directory that is world-readable on some systems."""
    return Path(user_cache_dir("az-firewall-watch", appauthor=False))


def cache_path() -> Path:
    """Resolve the cache file path; falls back to ``BASE_DIR`` if the cache
    directory cannot be created."""
    try:
        directory = cache_dir()
        directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(directory, 0o700)  # the file is 0600; keep the directory private too
        except OSError:
            pass
        return directory / "cache.json"
    except OSError:
        return BASE_DIR / ".azfw-cache.json"


def _empty_store() -> dict[str, Any]:
    return {"_version": _CACHE_VERSION, "entries": {}}


def _read_store(path: Path) -> dict[str, Any] | None:
    """Read the cache file; ``None`` when unreadable, the wrong version, or not
    dict-shaped (valid JSON that is a list, or ``entries`` that is not a mapping)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("_version") != _CACHE_VERSION:
        return None
    if not isinstance(data.get("entries"), dict):
        return None
    return data


def load(firewall_id: str) -> CachedSnapshot | None:
    path = cache_path()
    if not path.exists():
        return None
    data = _read_store(path)
    if data is None:
        return None
    entry = data["entries"].get(firewall_id)
    if not isinstance(entry, dict):
        return None
    try:
        return _hydrate(entry)
    except (TypeError, KeyError, ValueError):
        # malformed or older entry (e.g. non-numeric priority) → treat as a miss
        return None


def find_firewall_for_hub(namespace: str, hub: str) -> str | None:
    """Return the most recently cached firewall ID that streams to *namespace*/*hub*.

    Matches against the ``diagnostics[].event_hub`` field already stored in
    ``cache.json`` (``"<ns_short>/<hub>"``), including stale entries so a
    quiet or stopped firewall can still be refreshed from ARM before any
    Event Hub record arrives. Exact namespace+hub matches win over a
    namespace-only setting (``"<ns_short>/"``).
    """
    ns_short = namespace.split(".", 1)[0].strip().lower()
    hub_lower = hub.strip().lower()
    if not ns_short or not hub_lower:
        return None
    path = cache_path()
    if not path.exists():
        return None
    data = _read_store(path)
    if data is None:
        return None

    exact_target = f"{ns_short}/{hub_lower}"
    ns_only_target = f"{ns_short}/"
    best_exact: tuple[float, str] | None = None
    best_ns_only: tuple[float, str] | None = None

    for fw_id, entry in data["entries"].items():
        if not is_firewall_resource_id(fw_id) or not isinstance(entry, dict):
            continue
        try:
            fetched_at = float(entry.get("fetched_at") or 0.0)
        except (TypeError, ValueError):
            fetched_at = 0.0
        for diag in entry.get("diagnostics") or ():
            if not isinstance(diag, dict):
                continue
            target = str(diag.get("event_hub") or "").strip().lower()
            if target == exact_target:
                if best_exact is None or fetched_at >= best_exact[0]:
                    best_exact = (fetched_at, fw_id)
            elif target == ns_only_target:
                if best_ns_only is None or fetched_at >= best_ns_only[0]:
                    best_ns_only = (fetched_at, fw_id)

    if best_exact is not None:
        return best_exact[1]
    return best_ns_only[1] if best_ns_only is not None else None


def save(firewall_id: str, snapshot: CachedSnapshot) -> None:
    path = cache_path()
    # A malformed or outdated file is reset rather than allowed to break a refresh.
    existing = (_read_store(path) if path.exists() else None) or _empty_store()
    existing["entries"][firewall_id] = _serialize(snapshot)
    # Create the temp file private from the start (0600) so the cache is never
    # world-readable, not even for the instant before os.replace().
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(existing, indent=2, default=_json_default))
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)  # in case the file pre-existed with wider permissions
    except OSError:
        pass


def invalidate(firewall_id: str) -> None:
    path = cache_path()
    if not path.exists():
        return
    data = _read_store(path)
    if data is None:
        return  # nothing usable to invalidate
    entries = data["entries"]
    if firewall_id in entries:
        del entries[firewall_id]
        try:
            path.write_text(json.dumps(data, indent=2, default=_json_default), encoding="utf-8")
        except OSError:
            pass  # a read-only cache must not block a forced refresh; save() will retry later


def _json_default(obj: Any) -> Any:
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _serialize(snap: CachedSnapshot) -> dict[str, Any]:
    # Two kinds of sensitive text reach this file, and they are treated
    # differently on purpose. The policy's PAC file link arrives already
    # stripped of its query string (azure_resources._strip_query): a SAS URL is
    # a bearer credential, and in a file it grants whoever finds it access they
    # would not otherwise have. The inserted HTTP header values are stored in
    # full: the identity that wrote this cache can read them from ARM at any
    # time, so the file adds no access, and it is 0600 in a 0700 directory.
    # The views are where the values stay hidden until asked for.
    return {
        "firewall": asdict(snap.firewall),
        "policy": asdict(snap.policy) if snap.policy else None,
        "ip_groups": {k: asdict(v) for k, v in snap.ip_groups.items()},
        "subnet_cidrs": list(snap.subnet_cidrs),
        "fetched_at": snap.fetched_at,
        "diagnostics": [asdict(d) for d in snap.diagnostics],
        "subnets": [asdict(s) for s in snap.subnets],
        "nat_gateways": [asdict(n) for n in snap.nat_gateways],
        "maintenance": [asdict(m) for m in snap.maintenance],
        "maintenance_readable": snap.maintenance_readable,
    }


def _hydrate_rule(raw: dict[str, Any]) -> Rule:
    # tolerate cache entries written by older versions (missing keys)
    fields = {k: v for k, v in raw.items() if k in Rule.__dataclass_fields__}
    fields["http_headers"] = [HttpHeader(**h) for h in (fields.get("http_headers") or []) if isinstance(h, dict)]
    return Rule(**fields)


def _hydrate_policy(pol_raw: dict[str, Any] | None) -> FirewallPolicyInfo | None:
    if not pol_raw:
        return None
    rcg_list: list[RuleCollectionGroup] = []
    for g in pol_raw.get("rule_collection_groups") or []:
        rcs: list[RuleCollection] = []
        for rc in g.get("rule_collections") or []:
            rules = [_hydrate_rule(r) for r in (rc.get("rules") or [])]
            rcs.append(RuleCollection(
                name=rc.get("name", ""),
                priority=int(rc.get("priority") or 0),
                action=rc.get("action", ""),
                rule_collection_type=rc.get("rule_collection_type", ""),
                rules=rules,
            ))
        rcg_list.append(RuleCollectionGroup(
            id=g.get("id", ""),
            name=g.get("name", ""),
            priority=int(g.get("priority") or 0),
            rule_collections=rcs,
        ))
    simple = {k: v for k, v in pol_raw.items()
              if k in FirewallPolicyInfo.__dataclass_fields__ and k not in ("rule_collection_groups", "parent")}
    return FirewallPolicyInfo(
        **simple,
        rule_collection_groups=rcg_list,
        parent=_hydrate_policy(pol_raw.get("parent")),
    )


def _hydrate(entry: dict[str, Any]) -> CachedSnapshot:
    fw_raw = dict(entry["firewall"])
    fw_raw["ip_configs"] = [IpConfig(**c) for c in (fw_raw.get("ip_configs") or [])]
    mgmt = fw_raw.get("management_ip")
    fw_raw["management_ip"] = IpConfig(**mgmt) if isinstance(mgmt, dict) else None
    fw = FirewallInfo(**{k: v for k, v in fw_raw.items() if k in FirewallInfo.__dataclass_fields__})
    policy = _hydrate_policy(entry.get("policy"))
    groups = {k: IpGroupInfo(**v) for k, v in (entry.get("ip_groups") or {}).items()}
    return CachedSnapshot(
        firewall=fw,
        policy=policy,
        ip_groups=groups,
        subnet_cidrs=list(entry.get("subnet_cidrs") or []),
        fetched_at=float(entry.get("fetched_at") or 0.0),
        diagnostics=[DiagnosticSetting(**d) for d in (entry.get("diagnostics") or [])],
        subnets=[SubnetInfo(**s) for s in (entry.get("subnets") or [])],
        nat_gateways=[NatGatewayInfo(**n) for n in (entry.get("nat_gateways") or [])],
        maintenance=[MaintenanceWindow(**m) for m in (entry.get("maintenance") or [])],
        maintenance_readable=bool(entry.get("maintenance_readable", True)),
    )
