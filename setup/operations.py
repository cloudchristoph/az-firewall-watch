"""Azure CLI orchestration helpers for the setup wizard.

All functions are pure-async (no Textual imports) and accept a ``log``
callback so the TUI can stream progress messages in real-time.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
from collections.abc import Awaitable, Callable
from typing import Any

from helpers import escape_rich_markup

from .utils import az_async, cli_result_error, find_az

# (sub_id, sub_name, resource_group, namespace, event_hub)
HubItem = tuple[str, str, str, str, str]

# Structured log categories the viewer understands. Only these are enabled in
# the diagnostic setting the wizard creates — the *Aggregation categories
# (Policy Analytics) and AZFWDnsAdditional would only add Event Hub volume.
VIEWER_CATEGORIES: tuple[str, ...] = (
    "AZFWNetworkRule", "AZFWApplicationRule", "AZFWNatRule",
    "AZFWThreatIntel", "AZFWIdpsSignature", "AZFWDnsQuery",
    "AZFWFqdnResolveFailure", "AZFWFlowTrace", "AZFWFatFlow",
)
Log = Callable[[Any], Any]


def _log_safe(value: str) -> str:
    """Escape Rich markup line by line so multi-line CLI errors keep their line breaks."""
    return "\n".join(escape_rich_markup(line) for line in value.split("\n"))


# ---------------------------------------------------------------------------
# Login / subscription helpers
# ---------------------------------------------------------------------------

async def cli_ensure_login(
    log: Log,
    suspend: Callable[[], Any],
) -> tuple[str, str]:
    """Verify the Azure CLI is installed and the user is logged in.

    Performs ``az login`` (suspending the TUI) if necessary.

    Returns ``(username, object_id)``.  *object_id* may be an empty string
    if the signed-in-user lookup fails.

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

    result = await az_async("version", "--query", '"azure-cli"', "-o", "tsv")
    version = result.stdout.strip() if result.returncode == 0 else "unknown"
    log(f"[green]✓[/] Azure CLI {version}")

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

async def scan_event_hubs(
    subs: list[dict],
    log: Log,
) -> list[HubItem]:
    """Scan *subs* for all accessible Event Hubs.

    Returns a list of ``(sub_id, sub_name, rg, namespace, event_hub)`` tuples.
    Subscriptions that cannot be listed are skipped as long as another one
    works; if every subscription fails, raises :class:`RuntimeError` with the
    last CLI reason instead of reporting an empty result.
    """
    items: list[HubItem] = []
    succeeded = 0
    last_error = ""
    failed = 0
    for sub in subs:
        sub_id, sub_name = sub["id"], sub["name"]
        safe_sub = escape_rich_markup(sub_name)
        log(f"[cyan]i[/] Scanning {safe_sub}…")
        ns_result = await az_async(
            "eventhubs", "namespace", "list",
            "--subscription", sub_id,
            "--query", "[].{name:name, rg:resourceGroup}",
            "-o", "json",
        )
        if ns_result.returncode != 0:
            failed += 1
            last_error = cli_result_error(ns_result)
            log(f"[yellow]![/] Skipped {safe_sub}: {_log_safe(last_error)}")
            continue
        succeeded += 1
        for ns_info in (json.loads(ns_result.stdout) or []):
            ns, rg = ns_info["name"], ns_info["rg"]
            eh_result = await az_async(
                "eventhubs", "eventhub", "list",
                "--namespace-name", ns,
                "--resource-group", rg,
                "--subscription", sub_id,
                "--query", "[].name",
                "-o", "json",
            )
            if eh_result.returncode != 0:
                continue
            for eh in (json.loads(eh_result.stdout) or []):
                items.append((sub_id, sub_name, rg, ns, eh))
                log(
                    f"[green]✓[/] {escape_rich_markup(eh)}  "
                    f"(ns: {escape_rich_markup(ns)}, rg: {escape_rich_markup(rg)})"
                )
    if not items and failed and not succeeded:
        raise RuntimeError(last_error)
    return items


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
    available_cats: list[str] = []
    if cats_result.returncode == 0 and cats_result.stdout.strip():
        all_cats: list[str] = json.loads(cats_result.stdout) or []
        available_cats = [c for c in VIEWER_CATEGORIES if c in all_cats]
        unknown = [c for c in all_cats if c.startswith("AZFW") and c not in VIEWER_CATEGORIES]
        if unknown:
            log(
                "[cyan]i[/] Not enabling categories the viewer does not display: "
                f"{escape_rich_markup(', '.join(unknown))}"
            )
    if not available_cats:
        available_cats = list(VIEWER_CATEGORIES)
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
