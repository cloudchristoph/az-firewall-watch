"""Orchestrates management-plane fetch: cache lookup, ARM fetch, cache write.

Kept separate from :mod:`viewer.app` so the worker logic is testable and the
app stays focused on UI.
"""
from __future__ import annotations

import asyncio
import ssl
import time
from typing import Any

import aiohttp
import certifi

from .arm import ArmClient, ArmError, is_firewall_resource_id
from .azure_resources import (
    collect_ip_group_ids,
    fetch_diagnostic_settings,
    fetch_firewall,
    fetch_ip_groups,
    fetch_maintenance,
    fetch_nat_gateways,
    fetch_public_ips,
    fetch_subnets,
    subnet_cidrs,
)
from .azure_resources import (
    fetch_policy_chain as fetch_policy,  # policy plus inherited parent chain
)
from .cache import CachedSnapshot, invalidate, load, save
from .credentials import create_credential


def arm_ssl_context() -> ssl.SSLContext:
    """The TLS context for ARM calls, trusting certifi's CA bundle.

    A frozen binary ships its own OpenSSL whose default certificate paths
    point at the build machine, so the system store is empty there and every
    HTTPS call fails verification. The Event Hub client and azure-identity
    use certifi on their own; aiohttp does not, hence this context. The
    0.6.0 binary showed exactly that: Event Hub connected, ARM "no access".
    The system's own roots are loaded on top wherever they exist, so a
    corporate proxy with a private CA in the machine's store keeps working.
    """
    context = ssl.create_default_context(cafile=certifi.where())
    try:
        context.load_default_certs()
    except OSError:
        pass   # no system store (the frozen binary's case): certifi alone
    return context


async def load_management_data(firewall_id: str, *, force: bool = False,
                               errors: list[str] | None = None,
                               credential: Any | None = None) -> CachedSnapshot | None:
    """Return a cached or freshly-fetched snapshot for ``firewall_id``.

    Returns ``None`` if no credential is available or ARM is unreachable; the
    reason goes into ``errors`` when the caller passes a list, so the
    interface can say what failed instead of "no access". On cache hit (and
    not ``force``), returns immediately without ARM calls. A supplied credential
    remains owned by the caller; a locally created one is closed before returning.
    """
    if not force:
        cached = load(firewall_id)
        if cached is not None and cached.is_fresh():
            return cached

    if force:
        invalidate(firewall_id)

    # Try to acquire a credential; fall through to None (ArmClient handles
    # `az` CLI fallback transparently).
    owns_credential = credential is None
    if owns_credential:
        try:
            credential = create_credential()
        except Exception:
            credential = None

    tasks: list[asyncio.Task] = []
    try:
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=arm_ssl_context())) as session:
            arm = ArmClient(credential, session)
            try:
                try:
                    firewall = await fetch_firewall(arm, firewall_id)
                except ArmError as exc:
                    if errors is not None:
                        errors.append(str(exc))
                    return None

                subnet_task = asyncio.create_task(fetch_subnets(arm, firewall.subnet_ids))
                pip_ids = [c.public_ip_id for c in firewall.ip_configs if c.public_ip_id]
                if firewall.management_ip and firewall.management_ip.public_ip_id:
                    pip_ids.append(firewall.management_ip.public_ip_id)
                pip_task = asyncio.create_task(fetch_public_ips(arm, pip_ids))
                diag_task = asyncio.create_task(fetch_diagnostic_settings(arm, firewall_id))
                maint_task = asyncio.create_task(fetch_maintenance(arm, firewall_id))
                tasks.extend((subnet_task, pip_task, diag_task, maint_task))
                policy = None
                if firewall.policy_id:
                    try:
                        policy = await fetch_policy(arm, firewall.policy_id)
                    except ArmError:
                        policy = None

                subnets = await subnet_task
                # A NAT gateway on a firewall subnet changes which public address
                # outbound traffic leaves with; its public IPs are resolved like
                # the firewall's own (one optional GET each).
                nat_gateways = await fetch_nat_gateways(arm, subnets)
                # Distinct ids only, and none the firewall lookup already covers:
                # every one of these is an optional GET.
                nat_pip_ids = list(dict.fromkeys(
                    pid for gw in nat_gateways for pid in gw.public_ip_ids if pid and pid not in pip_ids))
                try:
                    addresses = await pip_task
                except ArmError:
                    addresses = {}
                if nat_pip_ids:
                    # Separate from the firewall's own lookup: a failure here must
                    # not blank the firewall's addresses that were already read.
                    try:
                        addresses.update(await fetch_public_ips(arm, nat_pip_ids))
                    except ArmError:
                        pass
                for cfg in firewall.ip_configs + ([firewall.management_ip] if firewall.management_ip else []):
                    cfg.public_ip_address = addresses.get(cfg.public_ip_id, "")
                for gw in nat_gateways:
                    # One entry per public IP, in id order; an unreadable one stays ""
                    # so the view can name it as unresolved instead of the list
                    # silently looking complete with the readable ones only.
                    gw.public_ip_addresses = [addresses.get(pid, "") for pid in gw.public_ip_ids]
                try:
                    diagnostics = await diag_task
                except ArmError:
                    diagnostics = []
                try:
                    maintenance = await maint_task
                except ArmError:
                    maintenance = None
                # None: the assignment list could not be read, which the tab must
                # report as unknown rather than as "no window".
                maintenance_readable = maintenance is not None

                ip_groups: dict = {}
                if policy is not None:
                    gids = collect_ip_group_ids(policy)
                    try:
                        ip_groups = await fetch_ip_groups(arm, gids)
                    except ArmError:
                        ip_groups = {}

                snap = CachedSnapshot(
                    firewall=firewall,
                    policy=policy,
                    ip_groups=ip_groups,
                    subnet_cidrs=subnet_cidrs(subnets),
                    fetched_at=time.time(),
                    diagnostics=diagnostics,
                    subnets=subnets,
                    nat_gateways=nat_gateways,
                    maintenance=maintenance or [],
                    maintenance_readable=maintenance_readable,
                )
                try:
                    save(firewall_id, snap)
                except OSError:
                    pass
                return snap
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        if owns_credential and credential is not None:
            try:
                await credential.close()
            except Exception:
                pass


def _extract_resource_graph_ids(resp: dict[str, Any]) -> list[str]:
    """Pull valid Azure Firewall resource IDs from an ARM Resource Graph response."""
    data = resp.get("data")
    candidates: list[str] = []
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                candidates.append(row["id"])
    elif isinstance(data, dict):
        cols = [c.get("name") for c in (data.get("columns") or []) if isinstance(c, dict)]
        if "id" in cols:
            idx = cols.index("id")
            for row in data.get("rows") or []:
                if isinstance(row, list) and idx < len(row) and isinstance(row[idx], str):
                    candidates.append(row[idx])
    return [fw_id for fw_id in candidates if is_firewall_resource_id(fw_id)]


async def discover_firewall_for_hub(
    namespace: str,
    hub: str,
    *,
    credential: Any | None = None,
) -> str | None:
    """Best-effort ARM discovery of the Azure Firewall streaming to *namespace*/*hub*.

    Queries Azure Resource Graph for Azure Firewalls and checks their diagnostic
    settings in parallel. Lets the viewer load the Firewall / Policy / IP Groups
    tabs even before the first Event Hub record arrives (e.g. for a stopped or
    quiet firewall). Returns ``None`` on any ARM error or when no firewall matches.
    """
    ns_short = namespace.split(".", 1)[0].strip().lower()
    hub_lower = hub.strip().lower()
    if not ns_short or not hub_lower:
        return None

    owns_credential = credential is None
    if owns_credential:
        try:
            credential = create_credential()
        except Exception:
            credential = None

    exact_target = f"{ns_short}/{hub_lower}"
    ns_only_target = f"{ns_short}/"

    try:
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=arm_ssl_context())) as session:
            arm = ArmClient(credential, session)
            try:
                resp = await arm.post(
                    "/providers/Microsoft.ResourceGraph/resources",
                    "2021-03-01",
                    json_body={
                        "query": "Resources | where type =~ 'microsoft.network/azurefirewalls' | project id | limit 50",
                        "options": {"resultFormat": "objectArray"},
                    },
                )
            except ArmError:
                return None

            fw_ids = _extract_resource_graph_ids(resp)
            if not fw_ids:
                return None

            sem = asyncio.Semaphore(5)

            async def _check(fw_id: str) -> tuple[str, int]:
                async with sem:
                    try:
                        diags = await fetch_diagnostic_settings(arm, fw_id)
                    except ArmError:
                        return fw_id, 0
                rank = 0
                for diag in diags:
                    target = diag.event_hub.strip().lower()
                    if target == exact_target:
                        return fw_id, 2
                    if target == ns_only_target:
                        rank = 1
                return fw_id, rank

            results = await asyncio.gather(*(_check(fid) for fid in fw_ids))
            exact = next((fid for fid, rank in results if rank == 2), None)
            if exact is not None:
                return exact
            return next((fid for fid, rank in results if rank == 1), None)
    finally:
        if owns_credential and credential is not None:
            try:
                await credential.close()
            except Exception:
                pass
