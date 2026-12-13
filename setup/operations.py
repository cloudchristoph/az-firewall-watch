"""Azure CLI orchestration helpers for the setup wizard.

All functions are pure-async (no Textual imports) and accept a ``log``
callback so the TUI can stream progress messages in real-time.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
import subprocess
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from helpers import escape_rich_markup

from .utils import az_async, cli_result_error, find_az, location_short

# Structured log categories the viewer understands. Only these are enabled in
# the diagnostic setting the wizard creates: the *Aggregation categories
# (Policy Analytics) and AZFWDnsAdditional would only add Event Hub volume.
# The two flow-log categories are verbose and only enabled on request.
STANDARD_CATEGORIES: tuple[str, ...] = (
    "AZFWNetworkRule", "AZFWApplicationRule", "AZFWNatRule",
    "AZFWThreatIntel", "AZFWIdpsSignature", "AZFWDnsQuery",
    "AZFWFqdnResolveFailure",
)
FLOW_LOG_CATEGORIES: tuple[str, ...] = (
    "AZFWFlowTrace", "AZFWFatFlow",
)
VIEWER_CATEGORIES: tuple[str, ...] = STANDARD_CATEGORIES + FLOW_LOG_CATEGORIES
Log = Callable[[Any], Any]

_RESOURCE_GRAPH_URL = (
    "https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
    "?api-version=2021-03-01"
)
_EVENT_HUB_NS_QUERY = (
    "Resources | where type =~ 'microsoft.eventhub/namespaces' "
    "| project name, rg=resourceGroup, subId=subscriptionId, "
    "disableLocalAuth=properties.disableLocalAuth"
)
_FIREWALL_QUERY = (
    "Resources | where type =~ 'microsoft.network/azurefirewalls' "
    "| project id, name, rg=resourceGroup, location, subId=subscriptionId"
)
_SCAN_CONCURRENCY = 5

_EH_AUTH_RULE_RE = re.compile(
    r"/subscriptions/(?P<sub_id>[^/]+)/resourceGroups/(?P<rg>[^/]+)"
    r"/providers/Microsoft\.EventHub/namespaces/(?P<ns>[^/]+)/",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DiscoveredHub:
    sub_id: str
    sub_name: str
    rg: str
    namespace: str
    event_hub: str
    disable_local_auth: bool = False


@dataclass(frozen=True)
class ExistingEventHubDiag:
    setting_name: str
    sub_id: str
    rg: str
    namespace: str
    event_hub: str


@dataclass(frozen=True)
class FirewallDiagnostics:
    count: int
    setting_names: tuple[str, ...]
    event_hub_streams: tuple[ExistingEventHubDiag, ...]



def _log_safe(value: str) -> str:
    """Escape Rich markup line by line so multi-line CLI errors keep their line breaks."""
    return "\n".join(escape_rich_markup(line) for line in value.split("\n"))


# ---------------------------------------------------------------------------
# Login / subscription helpers
# ---------------------------------------------------------------------------

async def cli_ensure_login(
    log: Log,
    suspend: Callable[[], Any],
    *,
    need_user_id: bool = True,
) -> tuple[str, str]:
    """Verify the Azure CLI is installed and the user is logged in.

    Performs ``az login`` (suspending the TUI) if necessary.

    Returns ``(username, object_id)``.  *object_id* is an empty string if
    *need_user_id* is false or the signed-in-user lookup fails.

    Raises :class:`RuntimeError` if the CLI is not found.
    Raises :class:`subprocess.CalledProcessError` if ``az login`` fails.
    """
    az = find_az()
    if not az:
        raise RuntimeError(
            "Azure CLI not found.\n"
            "  macOS:   brew install azure-cli\n"
            "  Ubuntu:  curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash\n"
            "  Windows: winget install Microsoft.AzureCLI"
        )

    # ``account show`` only reads the local profile cache, so an expired
    # session still passes it; a live ARM token proves the login really works.
    acc = await az_async("account", "show", "--query", "user.name", "-o", "tsv")
    needs_login = acc.returncode != 0
    if not needs_login:
        token = await az_async(
            "account", "get-access-token",
            "--resource", "https://management.azure.com", "--output", "none",
        )
        needs_login = token.returncode != 0
    if needs_login:
        log("[yellow]![/] Not logged in or session expired — starting az login…")
        with suspend():
            subprocess.run([az, "login"], check=True)
        acc = await az_async("account", "show", "--query", "user.name", "-o", "tsv")

    username = acc.stdout.strip()
    log(f"[green]✓[/] Logged in as [bold]{escape_rich_markup(username)}[/]")

    if not need_user_id:
        return username, ""
    oid_result = await az_async(
        "ad", "signed-in-user", "show", "--query", "id", "-o", "tsv"
    )
    user_id = (
        oid_result.stdout.strip()
        if oid_result.returncode == 0 and oid_result.stdout.strip()
        else ""
    )
    return username, user_id


async def list_subscriptions(log: Log) -> list[dict]:
    """Return all enabled subscriptions as ``[{id, name}, …]``.

    Raises :class:`RuntimeError` with the CLI's reason if the listing fails.
    """
    result = await az_async(
        "account", "list",
        "--query", "[?state=='Enabled'].{id:id, name:name}",
        "-o", "json",
    )
    if result.returncode != 0:
        raise RuntimeError(cli_result_error(result))
    subs: list[dict] = json.loads(result.stdout) if result.stdout.strip() else []
    log(f"[cyan]i[/] Found {len(subs)} subscription(s)")
    return subs


# ---------------------------------------------------------------------------
# Discovery helpers
# ---------------------------------------------------------------------------

async def _resource_graph(query: str, subs: list[dict]) -> list[dict] | None:
    """Run *query* across *subs* through Azure Resource Graph.

    Returns the rows, or ``None`` when Resource Graph is unavailable (CLI
    error, blocked provider, unexpected output) so the caller can fall back to
    per-subscription listing.
    """
    rows: list[dict] = []
    skip_token: str | None = None
    while True:
        options: dict[str, Any] = {"resultFormat": "objectArray", "$top": 1000}
        if skip_token:
            options["$skipToken"] = skip_token
        payload = {
            "query": query,
            "subscriptions": [s["id"] for s in subs],
            "options": options,
        }
        result = await az_async(
            "rest", "--method", "post",
            "--url", _RESOURCE_GRAPH_URL,
            "--body", json.dumps(payload),
            "-o", "json",
        )
        if result.returncode != 0 or not (result.stdout or "").strip():
            return None
        try:
            body = json.loads(result.stdout)
        except ValueError:
            return None
        if not isinstance(body, dict) or "data" not in body:
            return None
        data = body["data"]
        if isinstance(data, dict):  # table format: {"columns": [...], "rows": [...]}
            cols = [c.get("name") for c in data.get("columns") or []]
            data = [dict(zip(cols, row, strict=False)) for row in data.get("rows") or []]
        if not isinstance(data, list):
            return None
        rows.extend(r for r in data if isinstance(r, dict))
        skip_token = body.get("$skipToken") or None
        if not skip_token:
            return rows


async def _list_per_subscription(
    subs: list[dict],
    log: Log,
    args_for: Callable[[str], tuple[str, ...]],
    describe: str,
) -> list[tuple[dict, list[dict]]]:
    """Run one listing command per subscription, five at a time.

    Subscriptions that cannot be listed are skipped as long as another one
    works; if every subscription fails, raises :class:`RuntimeError` with the
    last CLI reason instead of reporting an empty result.
    """
    sem = asyncio.Semaphore(_SCAN_CONCURRENCY)

    async def one(sub: dict) -> tuple[dict, subprocess.CompletedProcess]:
        async with sem:
            log(f"[cyan]i[/] Scanning {describe} in {escape_rich_markup(sub['name'])}…")
            return sub, await az_async(*args_for(sub["id"]))

    results = await asyncio.gather(*(one(s) for s in subs))
    out: list[tuple[dict, list[dict]]] = []
    failed = 0
    last_error = ""
    for sub, res in results:
        if res.returncode != 0:
            failed += 1
            last_error = cli_result_error(res)
            log(
                f"[yellow]![/] Skipped {escape_rich_markup(sub['name'])}: "
                f"{_log_safe(last_error)}"
            )
            continue
        try:
            parsed = json.loads(res.stdout) if res.stdout.strip() else []
        except ValueError:
            parsed = []
        out.append((sub, [r for r in (parsed or []) if isinstance(r, dict)]))
    if failed and not out:
        raise RuntimeError(last_error)
    return out


def _sub_names(subs: list[dict]) -> dict[str, tuple[str, str]]:
    """Map lower-cased subscription id to ``(id, name)`` as the caller spelled it."""
    return {s["id"].lower(): (s["id"], s["name"]) for s in subs}


async def scan_event_hubs(
    subs: list[dict],
    log: Log,
) -> list[DiscoveredHub]:
    """Scan *subs* for all accessible Event Hubs.

    Namespaces come from a single Resource Graph query, falling back to a
    parallel per-subscription listing when Resource Graph is unavailable. The
    hubs of all namespaces are then listed in parallel.

    Subscriptions that cannot be listed are skipped as long as another one
    works; if every subscription fails, raises :class:`RuntimeError` with the
    last CLI reason instead of reporting an empty result.
    """
    if not subs:
        return []
    names = _sub_names(subs)
    log(f"[cyan]i[/] Searching {len(subs)} subscription(s) for Event Hub namespaces…")

    # (sub_id, sub_name, rg, namespace, disable_local_auth)
    namespaces: list[tuple[str, str, str, str, bool]] = []
    rows = await _resource_graph(_EVENT_HUB_NS_QUERY, subs)
    if rows is not None:
        for row in rows:
            sub_id, sub_name = names.get(
                str(row.get("subId", "")).lower(), (str(row.get("subId", "")), ""),
            )
            if not row.get("name") or not row.get("rg"):
                continue
            namespaces.append((
                sub_id, sub_name, row["rg"], row["name"], bool(row.get("disableLocalAuth")),
            ))
    else:
        listed = await _list_per_subscription(
            subs, log,
            lambda sub_id: (
                "eventhubs", "namespace", "list",
                "--subscription", sub_id,
                "--query",
                "[].{name:name, rg:resourceGroup, disableLocalAuth:disableLocalAuth}",
                "-o", "json",
            ),
            "Event Hub namespaces",
        )
        for sub, ns_rows in listed:
            for ns_info in ns_rows:
                if not ns_info.get("name") or not ns_info.get("rg"):
                    continue
                namespaces.append((
                    sub["id"], sub["name"], ns_info["rg"], ns_info["name"],
                    bool(ns_info.get("disableLocalAuth")),
                ))

    sem = asyncio.Semaphore(_SCAN_CONCURRENCY)

    async def hubs_of(ns_info: tuple[str, str, str, str, bool]) -> list[DiscoveredHub]:
        sub_id, sub_name, rg, ns, local_auth_off = ns_info
        async with sem:
            eh_result = await az_async(
                "eventhubs", "eventhub", "list",
                "--namespace-name", ns,
                "--resource-group", rg,
                "--subscription", sub_id,
                "--query", "[].name",
                "-o", "json",
            )
        if eh_result.returncode != 0:
            return []
        try:
            hub_names = json.loads(eh_result.stdout) if eh_result.stdout.strip() else []
        except ValueError:
            return []
        return [
            DiscoveredHub(
                sub_id=sub_id, sub_name=sub_name, rg=rg, namespace=ns,
                event_hub=eh, disable_local_auth=local_auth_off,
            )
            for eh in (hub_names or [])
            if isinstance(eh, str)
        ]

    hubs = [h for group in await asyncio.gather(*(hubs_of(n) for n in namespaces)) for h in group]
    hubs.sort(key=lambda h: (h.event_hub.lower(), h.namespace.lower(), h.sub_name.lower()))
    for h in hubs:
        log(
            f"[green]✓[/] {escape_rich_markup(h.event_hub)}  "
            f"(ns: {escape_rich_markup(h.namespace)}, rg: {escape_rich_markup(h.rg)})"
        )
    return hubs


async def scan_all_firewalls(
    subs: list[dict],
    log: Log,
) -> list[dict]:
    """List Azure Firewalls across *subs*.

    Uses one Resource Graph query, falling back to a parallel per-subscription
    listing. Returns ``{name, rg, location, id, sub_id, sub_name}`` dicts sorted
    by firewall then subscription name. Raises :class:`RuntimeError` with the
    CLI's reason if every subscription fails on the fallback path.
    """
    if not subs:
        return []
    names = _sub_names(subs)
    log(f"[cyan]i[/] Searching {len(subs)} subscription(s) for Azure Firewalls…")

    firewalls: list[dict] = []
    rows = await _resource_graph(_FIREWALL_QUERY, subs)
    if rows is not None:
        for row in rows:
            raw_sub = str(row.get("subId", ""))
            sub_id, sub_name = names.get(raw_sub.lower(), (raw_sub, ""))
            firewalls.append({
                "name": row.get("name", ""), "rg": row.get("rg", ""),
                "location": row.get("location", ""), "id": row.get("id", ""),
                "sub_id": sub_id, "sub_name": sub_name,
            })
    else:
        listed = await _list_per_subscription(
            subs, log,
            lambda sub_id: (
                "network", "firewall", "list",
                "--subscription", sub_id,
                "--query", "[].{name:name, rg:resourceGroup, location:location, id:id}",
                "-o", "json",
            ),
            "Azure Firewalls",
        )
        for sub, fw_rows in listed:
            for fw in fw_rows:
                firewalls.append({
                    "name": fw.get("name", ""), "rg": fw.get("rg", ""),
                    "location": fw.get("location", ""), "id": fw.get("id", ""),
                    "sub_id": sub["id"], "sub_name": sub["name"],
                })
    firewalls.sort(key=lambda fw: (str(fw["name"]).lower(), str(fw["sub_name"]).lower()))
    return firewalls


async def scan_firewalls(
    sub_id: str,
    sub_name: str,
    log: Log,
) -> list[dict]:
    """List Azure Firewalls in *sub_id*.

    Returns a list of ``{name, rg, location, id}`` dicts.
    Raises :class:`RuntimeError` with the CLI's reason if the listing fails.
    """
    log(f"[cyan]i[/] Scanning for firewalls in {escape_rich_markup(sub_name)}…")
    result = await az_async(
        "network", "firewall", "list",
        "--subscription", sub_id,
        "--query", "[].{name:name, rg:resourceGroup, location:location, id:id}",
        "-o", "json",
    )
    if result.returncode != 0:
        raise RuntimeError(cli_result_error(result))
    return json.loads(result.stdout) if result.stdout.strip() else []


async def list_firewall_diagnostics(fw_id: str) -> FirewallDiagnostics:
    """Inspect the diagnostic settings already on a firewall (best effort).

    Any failure yields an empty result rather than an error: this only
    informs the user, it never blocks the wizard.
    """
    empty = FirewallDiagnostics(count=0, setting_names=(), event_hub_streams=())
    result = await az_async(
        "monitor", "diagnostic-settings", "list", "--resource", fw_id, "-o", "json",
    )
    if result.returncode != 0 or not (result.stdout or "").strip():
        return empty
    try:
        data = json.loads(result.stdout)
    except ValueError:
        return empty
    if isinstance(data, dict):
        data = data.get("value")
    if not isinstance(data, list):
        return empty
    settings = [s for s in data if isinstance(s, dict)]

    streams: list[ExistingEventHubDiag] = []
    for s in settings:
        match = _EH_AUTH_RULE_RE.search(str(s.get("eventHubAuthorizationRuleId") or ""))
        if not match:
            continue
        streams.append(ExistingEventHubDiag(
            setting_name=str(s.get("name") or ""),
            sub_id=match.group("sub_id"),
            rg=match.group("rg"),
            namespace=match.group("ns"),
            event_hub=(s.get("eventHubName") or "").strip(),
        ))
    return FirewallDiagnostics(
        count=len(settings),
        setting_names=tuple(s["name"] for s in settings if s.get("name")),
        event_hub_streams=tuple(streams),
    )


# ---------------------------------------------------------------------------
# Namespace naming
# ---------------------------------------------------------------------------

def default_namespace_name(location: str) -> str:
    """Suggest a namespace name; the random suffix keeps the global name unique."""
    return f"ehns-fwlogs-{location_short(location)}-{secrets.token_hex(2)}"


def validate_namespace_name(name: str) -> str | None:
    """Return a short reason if *name* breaks Event Hub namespace naming rules."""
    if not 6 <= len(name) <= 50:
        return "Namespace name must be 6 to 50 characters long."
    if not re.fullmatch(r"[A-Za-z0-9-]+", name):
        return "Namespace name may only contain letters, digits and hyphens."
    if not re.match(r"[A-Za-z]", name):
        return "Namespace name must start with a letter."
    if not re.search(r"[A-Za-z0-9]$", name):
        return "Namespace name must end with a letter or digit."
    return None


async def check_namespace_available(sub_id: str, ns: str) -> tuple[bool, str]:
    """Ask Azure whether *ns* is free. Best effort: unknown counts as available."""
    result = await az_async(
        "eventhubs", "namespace", "exists",
        "--subscription", sub_id, "--name", ns, "-o", "json",
    )
    if result.returncode == 0 and (result.stdout or "").strip():
        try:
            data = json.loads(result.stdout)
        except ValueError:
            return True, ""
        if isinstance(data, dict) and "nameAvailable" in data:
            if data["nameAvailable"]:
                return True, ""
            return False, (
                data.get("message") or data.get("reason")
                or f"Namespace '{ns}' is not available."
            )
    return True, ""


# ---------------------------------------------------------------------------
# SAS connection-string resolution
# ---------------------------------------------------------------------------

def _has_listen_rights(rule: dict) -> bool:
    rights = rule.get("rights") or []
    if isinstance(rights, str):
        rights = [rights]
    return "Listen" in rights or "Manage" in rights


def _with_entity_path(raw: str, eh: str) -> str:
    if "EntityPath=" in raw:
        return raw
    sep = "" if raw.endswith(";") else ";"
    return f"{raw}{sep}EntityPath={eh}"


async def resolve_sas_conn_str(
    sub_id: str,
    rg: str,
    ns: str,
    eh: str,
    rule_name: str,
    log: Log,
    confirm_create: Callable[[], Awaitable[bool]],
) -> str:
    """Resolve a SAS connection string for *eh* using a three-step strategy:

    1. Reuse an existing entity-level rule that has Listen/Manage rights.
    2. Fall back to an existing namespace-level rule (excluding
       ``RootManageSharedAccessKey``).
    3. Offer to create a new entity-level rule (calls *confirm_create* first).

    Returns the connection string, or ``""`` if the user cancels creation.
    Raises on unrecoverable CLI errors (``check=True`` paths).
    """
    log(f"[cyan]i[/] Looking up auth rule '{escape_rich_markup(rule_name)}'…")
    conn_str = ""

    # 1) Entity-level rules
    entity_result = await az_async(
        "eventhubs", "eventhub", "authorization-rule", "list",
        "--subscription", sub_id, "--resource-group", rg,
        "--namespace-name", ns, "--eventhub-name", eh,
        "-o", "json",
    )
    entity_rules: list[dict] = (
        json.loads(entity_result.stdout)
        if entity_result.returncode == 0 and entity_result.stdout.strip()
        else []
    )
    preferred = next(
        (r for r in entity_rules if r.get("name") == rule_name and _has_listen_rights(r)),
        None,
    )
    chosen = preferred or next((r for r in entity_rules if _has_listen_rights(r)), None)
    if chosen:
        name = chosen["name"]
        log(f"[green]✓[/] Using existing Event Hub rule '{escape_rich_markup(name)}'")
        keys = await az_async(
            "eventhubs", "eventhub", "authorization-rule", "keys", "list",
            "--subscription", sub_id, "--resource-group", rg,
            "--namespace-name", ns, "--eventhub-name", eh,
            "--name", name, "--query", "primaryConnectionString", "-o", "tsv",
        )
        if keys.returncode == 0 and keys.stdout.strip():
            conn_str = _with_entity_path(keys.stdout.strip(), eh)

    # 2) Namespace-level rules
    if not conn_str:
        ns_result = await az_async(
            "eventhubs", "namespace", "authorization-rule", "list",
            "--subscription", sub_id, "--resource-group", rg,
            "--namespace-name", ns,
            "-o", "json",
        )
        ns_rules: list[dict] = (
            json.loads(ns_result.stdout)
            if ns_result.returncode == 0 and ns_result.stdout.strip()
            else []
        )
        preferred_ns = next(
            (r for r in ns_rules if r.get("name") == rule_name and _has_listen_rights(r)),
            None,
        )
        chosen_ns = preferred_ns or next(
            (
                r for r in ns_rules
                if r.get("name") != "RootManageSharedAccessKey" and _has_listen_rights(r)
            ),
            None,
        )
        if chosen_ns:
            name = chosen_ns["name"]
            log(f"[green]✓[/] Using existing namespace rule '{escape_rich_markup(name)}'")
            keys = await az_async(
                "eventhubs", "namespace", "authorization-rule", "keys", "list",
                "--subscription", sub_id, "--resource-group", rg,
                "--namespace-name", ns,
                "--name", name, "--query", "primaryConnectionString", "-o", "tsv",
            )
            if keys.returncode == 0 and keys.stdout.strip():
                conn_str = _with_entity_path(keys.stdout.strip(), eh)

    # 3) Create a new entity-level rule (with confirmation)
    if not conn_str:
        if not await confirm_create():
            log("[yellow]![/] Rule creation canceled by user")
            return ""
        log(
            "[yellow]![/] No reusable Listen rule found — creating "
            f"'{escape_rich_markup(rule_name)}'…"
        )
        await az_async(
            "eventhubs", "eventhub", "authorization-rule", "create",
            "--subscription", sub_id, "--resource-group", rg,
            "--namespace-name", ns, "--eventhub-name", eh,
            "--name", rule_name, "--rights", "Listen", "--output", "none",
            check=True,
        )
        keys = await az_async(
            "eventhubs", "eventhub", "authorization-rule", "keys", "list",
            "--subscription", sub_id, "--resource-group", rg,
            "--namespace-name", ns, "--eventhub-name", eh,
            "--name", rule_name, "--query", "primaryConnectionString", "-o", "tsv",
            check=True,
        )
        conn_str = _with_entity_path(keys.stdout.strip(), eh)
        log("[green]✓[/] Auth rule created")

    return conn_str


# ---------------------------------------------------------------------------
# Full deployment
# ---------------------------------------------------------------------------

async def deploy_new_hub(
    sub_id: str,
    rg: str,
    ns: str,
    location: str,
    eh_name: str,
    listen_rule: str,
    send_rule: str,
    diag_name: str,
    fw: dict,
    auth_method: str,
    current_user_id: str,
    using_existing_rg: bool,
    log: Log,
    warnings: list[str] | None = None,
    *,
    include_flow_logs: bool = False,
) -> str:
    """Deploy an Event Hub namespace + hub, configure diagnostics, and (for
    Entra ID) assign the Data Receiver RBAC role.

    Returns the SAS primary connection string for ``auth_method='sas'``,
    or ``""`` for ``auth_method='entra'``.

    Non-fatal failures (diagnostic settings, role assignment) are logged with
    the CLI's reason and, if *warnings* is given, a short summary of each is
    appended to it so the caller can show them after the log scrolls.

    Raises on Azure CLI errors (``check=True`` paths).
    """
    tags = ["project=az-firewall-watch", "managed-by=az-cli"]
    safe_rg = escape_rich_markup(rg)
    safe_ns = escape_rich_markup(ns)
    safe_eh = escape_rich_markup(eh_name)

    def warn(summary: str) -> None:
        if warnings is not None:
            warnings.append(summary)

    # Resource group. ``az group create`` replaces the tags of an existing
    # group (and needs subscription-level write access), so an existing one
    # is only ever reused, never re-created.
    if not using_existing_rg:
        exists_res = await az_async(
            "group", "exists", "--subscription", sub_id, "--name", rg, "-o", "tsv",
        )
        using_existing_rg = (
            exists_res.returncode == 0 and exists_res.stdout.strip().lower() == "true"
        )
    if using_existing_rg:
        log(f"[cyan]i[/] Using existing resource group '{safe_rg}'")
    else:
        log(f"[cyan]i[/] Creating resource group '{safe_rg}'…")
        await az_async(
            "group", "create",
            "--subscription", sub_id,
            "--name", rg, "--location", location,
            "--tags", *tags, "--output", "none",
            check=True,
        )
    log("[green]✓[/] Resource group ready")

    # The resource provider is not registered in fresh subscriptions, and the
    # namespace create fails with an unhelpful error until it is.
    prov = await az_async(
        "provider", "show", "--subscription", sub_id,
        "--namespace", "Microsoft.EventHub",
        "--query", "registrationState", "-o", "tsv",
    )
    if prov.returncode == 0 and prov.stdout.strip().lower() == "notregistered":
        log("[cyan]i[/] Registering Microsoft.EventHub resource provider…")
        await az_async(
            "provider", "register", "--subscription", sub_id,
            "--namespace", "Microsoft.EventHub", "--wait", "--output", "none",
            check=True,
        )
        log("[green]✓[/] Microsoft.EventHub provider registered")

    # Namespace
    log(f"[cyan]i[/] Creating namespace '{safe_ns}' (Basic SKU)…")
    await az_async(
        "eventhubs", "namespace", "create",
        "--subscription", sub_id,
        "--name", ns, "--resource-group", rg, "--location", location,
        "--sku", "Basic", "--minimum-tls-version", "1.2",
        "--tags", *tags, "--output", "none",
        check=True,
    )
    log("[green]✓[/] Namespace ready")

    # Event Hub. The retention is spelled out because the CLI's default (seven
    # days since 2.6x) is above what the Basic tier accepts, and the create
    # then fails with MessagingGatewayBadRequest; one day is the tier's maximum
    # and plenty for a live viewer.
    log(f"[cyan]i[/] Creating Event Hub '{safe_eh}'…")
    await az_async(
        "eventhubs", "eventhub", "create",
        "--subscription", sub_id,
        "--name", eh_name, "--namespace-name", ns,
        "--resource-group", rg, "--partition-count", "1",
        "--cleanup-policy", "Delete", "--retention-time-in-hours", "24",
        "--output", "none",
        check=True,
    )
    log("[green]✓[/] Event Hub ready")

    # SAS: Listen rule + connection string
    conn_str = ""
    if auth_method == "sas":
        log(f"[cyan]i[/] Creating Listen rule '{escape_rich_markup(listen_rule)}'…")
        await az_async(
            "eventhubs", "eventhub", "authorization-rule", "create",
            "--subscription", sub_id,
            "--resource-group", rg, "--namespace-name", ns,
            "--eventhub-name", eh_name, "--name", listen_rule,
            "--rights", "Listen", "--output", "none",
            check=True,
        )
        log("[green]✓[/] Listen rule created")
        keys = await az_async(
            "eventhubs", "eventhub", "authorization-rule", "keys", "list",
            "--subscription", sub_id,
            "--resource-group", rg, "--namespace-name", ns,
            "--eventhub-name", eh_name, "--name", listen_rule,
            "--query", "primaryConnectionString", "-o", "tsv",
            check=True,
        )
        conn_str = _with_entity_path(keys.stdout.strip(), eh_name)

    # Send rule (used by diagnostics)
    log(f"[cyan]i[/] Creating Send rule '{escape_rich_markup(send_rule)}'…")
    await az_async(
        "eventhubs", "namespace", "authorization-rule", "create",
        "--subscription", sub_id,
        "--resource-group", rg, "--namespace-name", ns,
        "--name", send_rule, "--rights", "Send",
        "--output", "none",
        check=True,
    )
    log("[green]✓[/] Send rule created")

    send_rule_result = await az_async(
        "eventhubs", "namespace", "authorization-rule", "show",
        "--subscription", sub_id,
        "--resource-group", rg, "--namespace-name", ns,
        "--name", send_rule, "--query", "id", "-o", "tsv",
        check=True,
    )
    send_rule_id = send_rule_result.stdout.strip()

    # Diagnostics
    log("[cyan]i[/] Discovering diagnostic log categories…")
    cats_result = await az_async(
        "monitor", "diagnostic-settings", "categories", "list",
        "--resource", fw["id"],
        "--query", "value[?categoryType=='Logs'].name",
        "-o", "json",
    )
    target_cats = VIEWER_CATEGORIES if include_flow_logs else STANDARD_CATEGORIES
    available_cats: list[str] = []
    if cats_result.returncode == 0 and cats_result.stdout.strip():
        all_cats: list[str] = json.loads(cats_result.stdout) or []
        available_cats = [c for c in target_cats if c in all_cats]
        unknown = [c for c in all_cats if c.startswith("AZFW") and c not in target_cats]
        if unknown:
            log(
                "[cyan]i[/] Not enabling categories the viewer does not display: "
                f"{escape_rich_markup(', '.join(unknown))}"
            )
    if not available_cats:
        available_cats = list(target_cats)
    diag_logs = json.dumps([{"category": c, "enabled": True} for c in available_cats])

    log(f"[cyan]i[/] Configuring diagnostic settings '{escape_rich_markup(diag_name)}'…")
    diag_result = await az_async(
        "monitor", "diagnostic-settings", "create",
        "--name", diag_name,
        "--resource", fw["id"],
        "--event-hub", eh_name,
        "--event-hub-rule", send_rule_id,
        "--logs", diag_logs,
        "--output", "none",
    )
    if diag_result.returncode == 0:
        log("[green]✓[/] Diagnostic settings configured — logs will start flowing shortly")
    else:
        reason = _log_safe(cli_result_error(diag_result))
        log(
            f"[yellow]![/] Could not configure diagnostics automatically: {reason}\n"
            f"    Configure manually in Azure Portal:\n"
            f"    Firewall '{escape_rich_markup(fw['name'])}' → Diagnostic settings → Add\n"
            f"    → Stream to Event Hub → ns: {safe_ns}, hub: {safe_eh}"
        )
        warn("Diagnostic settings could not be configured automatically.")

    # Entra ID: assign Data Receiver role + propagation wait
    if auth_method == "entra":
        eh_scope = (
            f"/subscriptions/{sub_id}/resourceGroups/{rg}"
            f"/providers/Microsoft.EventHub/namespaces/{ns}/eventhubs/{eh_name}"
        )
        safe_scope = escape_rich_markup(eh_scope)
        log("[cyan]i[/] Assigning 'Azure Event Hubs Data Receiver' role…")
        if current_user_id:
            rbac_result = await az_async(
                "role", "assignment", "create",
                "--assignee-object-id", current_user_id,
                "--assignee-principal-type", "User",
                "--role", "a638d3c7-ab3a-418d-83e6-5f17a39d4fde",
                "--scope", eh_scope,
                "--output", "none",
            )
            if rbac_result.returncode == 0:
                log("[green]✓[/] Data Receiver role assigned")
                await _wait_for_propagation(log)
            elif _role_already_assigned(rbac_result):
                log("[green]✓[/] Data Receiver role already assigned")
            else:
                reason = _log_safe(cli_result_error(rbac_result))
                log(
                    f"[yellow]![/] Could not assign role automatically: {reason}\n"
                    "    Assign manually:\n"
                    "    Role: 'Azure Event Hubs Data Receiver'\n"
                    f"    Scope: {safe_scope}"
                )
                warn("The Data Receiver role could not be assigned automatically.")
        else:
            log(
                "[yellow]![/] Could not determine current user — assign manually:\n"
                "    Role: 'Azure Event Hubs Data Receiver'\n"
                f"    Scope: {safe_scope}"
            )
            warn("The Data Receiver role must be assigned manually (current user unknown).")

    return conn_str


def _role_already_assigned(result: subprocess.CompletedProcess) -> bool:
    stderr = result.stderr if isinstance(result.stderr, str) else ""
    return "RoleAssignmentExists" in stderr or "already exists" in stderr.lower()


async def _wait_for_propagation(log: Log, seconds: int = 30, step: int = 10) -> None:
    """Wait for a fresh role assignment to take effect, logging only a few
    lines: the wizard's log pane is short and a per-second countdown would
    scroll earlier warnings out of view."""
    log(f"[cyan]i[/] Waiting {seconds}s for permissions to propagate…")
    for _ in range(seconds // step):
        await asyncio.sleep(step)
    log("[green]✓[/] Propagation wait complete")
