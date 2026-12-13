"""Azure Event Hub streaming worker for the viewer TUI.

The :func:`run_stream` coroutine connects to the configured Event Hub
(SAS or Entra ID), checks data-plane permissions in the background via the ARM
Permissions API when using Entra ID, and dispatches parsed records
back into the app's pending queue.
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from dialogs import ConnectingDialog, ErrorDialog, StatusBar
from fw_parser import parse_record
from helpers import _parse_eventhub_endpoint, display_safe

from .arm import is_firewall_resource_id

if TYPE_CHECKING:
    from textual.screen import Screen

    from .app import FirewallLogApp


# Keywords that indicate a configuration error rather than a transient fault.
_AUTH_KEYWORDS = (
    "unauthorized", "authentication", "forbidden",
    "401", "403", "invalid signature", "saskey",
)
# Initial connection: three attempts with these delays, then an error dialog
# (a first-time failure is most likely a configuration problem).
_BACKOFF = [2, 5, 10]
_MAX_ATTEMPTS = 3
# After a connection has been established once, a drop is treated as
# transient: reconnect indefinitely, backing off up to the last delay.
_RECONNECT_BACKOFF = [2, 5, 10, 30, 60]


def _run_in_daemon_thread(function: Callable[[], Any], name: str = "eventhub-access-check") -> asyncio.Future:
    """Run blocking work off the loop without holding up shutdown.

    Threads of the default executor are joined when ``asyncio.run()`` ends, so
    an abandoned ``urlopen`` there kept the process alive after quitting until
    its timeout ran out. A cancelled caller stops waiting at once; the daemon
    thread finishes on its own and its result is dropped.
    """
    loop = asyncio.get_running_loop()
    result: asyncio.Future = loop.create_future()

    def deliver(value: Any, error: BaseException | None) -> None:
        if result.done():
            return
        if error is not None:
            result.set_exception(error)
        else:
            result.set_result(value)

    def run() -> None:
        value: Any = None
        error: BaseException | None = None
        try:
            value = function()
        except BaseException as exc:
            error = exc
        try:
            loop.call_soon_threadsafe(deliver, value, error)
        except RuntimeError:
            pass  # the loop is closed: nobody is waiting any more

    threading.Thread(target=run, name=name, daemon=True).start()
    return result


async def _verify_data_plane_access(
    credential, eh_namespace: str, eh_name: str, *, allowed: Callable[[], bool] | None = None,
) -> None:
    """Probe ARM Permissions API to check the identity can receive from this hub.

    The check runs at the hub's own scope, not the namespace's: permissions
    granted higher up (namespace, resource group, subscription) are inherited
    and show up there too, while a role assigned on the hub alone, which is
    what the setup wizard does and what least privilege asks for, is invisible
    one level up and used to be reported as missing.

    Raises :class:`PermissionError` when the role is missing.  Silently
    returns when the ARM check itself fails (best-effort).
    """
    import urllib.request as _urllib_req

    if allowed is not None and not allowed():
        return

    _arm_token = (
        await credential.get_token("https://management.azure.com/.default")
    ).token
    if allowed is not None and not allowed():
        return
    _arm_auth = {"Authorization": f"Bearer {_arm_token}"}

    # 1. Resolve namespace resource ID via Azure Resource Graph.
    _ns_short = eh_namespace.split(".")[0]
    _rg_req = _urllib_req.Request(
        "https://management.azure.com/providers/"
        "Microsoft.ResourceGraph/resources"
        "?api-version=2021-03-01",
        data=json.dumps({
            "query": (
                "Resources"
                " | where type =~ 'microsoft.eventhub/namespaces'"
                f" | where name =~ '{_ns_short}'"
                " | project id | limit 1"
            )
        }).encode(),
        headers={**_arm_auth, "Content-Type": "application/json"},
        method="POST",
    )
    def read_if_allowed(request):
        # The thread may start after the user disabled context. An already
        # running HTTP request cannot be recalled, but no later request
        # should begin after the decision changes.
        if allowed is not None and not allowed():
            return b"{}"
        return _urllib_req.urlopen(request, timeout=10).read()

    if allowed is not None and not allowed():
        return
    _rg_resp = json.loads(
        await _run_in_daemon_thread(lambda: read_if_allowed(_rg_req))
    )
    if allowed is not None and not allowed():
        return
    _rg_rows = _rg_resp.get("data") or []
    if not _rg_rows:
        return  # could not resolve — skip the check

    _ns_id: str = (
        _rg_rows[0]["id"] if isinstance(_rg_rows[0], dict) else _rg_rows[0][0]
    )

    # 2. Check effective data-plane permissions at the hub's scope.
    _perm_req = _urllib_req.Request(
        f"https://management.azure.com{_ns_id}/eventhubs/{eh_name}"
        "/providers/Microsoft.Authorization/permissions"
        "?api-version=2022-04-01",
        headers=_arm_auth,
        method="GET",
    )
    if allowed is not None and not allowed():
        return
    _data_actions: list[str] = []
    for _entry in json.loads(
        await _run_in_daemon_thread(lambda: read_if_allowed(_perm_req))
    ).get("value", []):
        _data_actions.extend(_entry.get("dataActions", []))
    if allowed is not None and not allowed():
        return
    if not any(
        # RG/subscription-inherited assignments use wildcard form like
        # "Microsoft.EventHub/*/receive/action"
        ("eventhub" in _a.lower() and "receive" in _a.lower())
        or _a.lower() in ("*", "microsoft.eventhub/*")
        for _a in _data_actions
    ):
        raise PermissionError(
            f"Missing 'Azure Event Hubs Data Receiver' "
            f"(or 'Data Owner') role on hub '{eh_name}' or namespace '{_ns_short}'."
        )


async def _receive_with_access_check(client, on_event, position, credential, namespace, hub, app: FirewallLogApp) -> None:
    """Receive immediately; stop the receiver if ARM confirms a missing role.

    ARM failures remain best effort. Both tasks are drained before the client
    is closed or another connection attempt starts, including on cancellation.
    An ARM request already on the wire then completes in its daemon thread
    (bounded by its timeout, with only a bearer string and no client) and its
    answer is dropped; it does not hold up quitting.
    """
    if credential is None:
        await client.receive(on_event=on_event, starting_position=position)
        return

    async def check_access() -> None:
        if not await app.wait_for_arm_permission():
            return
        async def verify_allowed() -> None:
            # The task may start after a disable action in the same loop turn.
            if await app.wait_for_arm_permission():
                await _verify_data_plane_access(credential, namespace, hub, allowed=app.arm_access_allowed)

        verification = asyncio.create_task(verify_allowed())
        disabled = asyncio.create_task(app.wait_for_arm_disabled())
        try:
            done, _ = await asyncio.wait((verification, disabled), return_when=asyncio.FIRST_COMPLETED)
            if disabled not in done and await app.wait_for_arm_permission():
                await verification
        except PermissionError:
            raise
        except Exception:
            pass
        finally:
            for task in (verification, disabled):
                if not task.done():
                    task.cancel()
            await asyncio.gather(verification, disabled, return_exceptions=True)

    receiver = asyncio.create_task(client.receive(on_event=on_event, starting_position=position))
    check = asyncio.create_task(check_access())
    try:
        done, _ = await asyncio.wait((receiver, check), return_when=asyncio.FIRST_COMPLETED)
        if check in done:
            await check
            await receiver
        else:
            # Prefer an already-confirmed permission failure over a simultaneous
            # disconnect so it cannot start an endless reconnect cycle.
            if check.done():
                await check
            await receiver
    finally:
        for task in (receiver, check):
            if not task.done():
                task.cancel()
        await asyncio.gather(receiver, check, return_exceptions=True)


def resolve_start_position(value: str | None) -> str:
    """Map EVENT_HUB_START_POSITION to the SDK's starting_position.

    ``latest`` → ``"@latest"`` (only new events), ``earliest`` → ``"-1"``
    (beginning of retention), both case-insensitive and also accepted in the
    SDK spellings ``@latest`` / ``@earliest``; anything else is passed through
    unchanged so a raw offset or sequence number can be used. An empty or
    missing value means ``latest``.
    """
    raw = (value or "").strip()
    normalised = raw.lower()
    if normalised in ("", "latest", "@latest"):
        return "@latest"
    if normalised in ("earliest", "@earliest", "-1"):
        return "-1"
    return raw


# ── splash vs. other dialogs ─────────────────────────────────────────────────
# The connecting splash is transient, while dialogs such as the update notice
# or the policy-context notice want an answer. They may end up in either order on
# the screen stack (the notice is pushed on mount, the splash from the worker
# once the SDK import is done). Both helpers below keep the splash *below*
# those dialogs: they pop everything above a point, do their job, and push each
# dialog that knows how to ``recreate()`` itself again as a fresh instance with
# the callback stored in its ``repush_callback`` attribute (set by whoever pushed
# it), so it stays visible and its answer still lands.


async def _pop_dialogs_above(app: FirewallLogApp, is_anchor: Callable[[Screen], bool]) -> list[tuple[Any, Any]]:
    """Pop screens until ``is_anchor(app.screen)``; return (screen, callback) topmost first."""
    popped: list[tuple[Any, Any]] = []
    while not is_anchor(app.screen):
        screen = app.screen
        popped.append((screen, getattr(screen, "repush_callback", None)))
        await app.pop_screen()
    return popped


async def _repush_dialogs(app: FirewallLogApp, popped: list[tuple[Any, Any]]) -> None:
    for screen, callback in reversed(popped):
        recreate = getattr(screen, "recreate", None)
        if recreate is not None:
            fresh = recreate()
            fresh.repush_callback = callback  # survives the next lift as well
            await app.push_screen(fresh, callback=callback)


async def _show_splash(app: FirewallLogApp, splash: ConnectingDialog) -> None:
    """Push the splash directly above the main screen, beneath any open dialog."""
    from textual.app import ScreenStackError

    try:
        base = app.screen_stack[0]
        lifted = await _pop_dialogs_above(app, lambda s: s is base)
        await app.push_screen(splash)
        await _repush_dialogs(app, lifted)
    except ScreenStackError:
        pass


async def _remove_splash(app: FirewallLogApp) -> None:
    """Remove the ConnectingDialog wherever it sits in the screen stack.

    Popping blindly would close whichever dialog is on top and leave the splash
    behind. Screen-stack errors are ignored because the stack may already be
    torn down when the worker is cancelled during app shutdown.
    """
    from textual.app import ScreenStackError

    try:
        if not any(isinstance(s, ConnectingDialog) for s in app.screen_stack):
            return
        lifted = await _pop_dialogs_above(app, lambda s: isinstance(s, ConnectingDialog))
        await app.pop_screen()  # the splash itself
        await _repush_dialogs(app, lifted)
    except ScreenStackError:
        pass


def _error_hint(exc: Exception, use_entra: bool) -> str:
    if isinstance(exc, PermissionError):
        return (
            "Assign the role in the Azure portal (namespace → Access control (IAM))\n"
            "or via Azure CLI:\n"
            "  az role assignment create "
            "--assignee <your-id> "
            "--role 'Azure Event Hubs Data Receiver' "
            "--scope <namespace-resource-id>"
        )
    if use_entra:
        return (
            "Entra ID authentication was rejected.\n"
            "Ensure your identity has the 'Azure Event Hubs Data Receiver' role\n"
            "on the Event Hub namespace or entity, then restart the app."
        )
    return (
        "The credentials in your connection string were rejected.\n"
        "Restart the app with  --reconfigure  to update the settings."
    )


def _safe_error_text(exc: BaseException) -> str:
    """Exception text for the toast, tooltip and error dialog. It can quote
    server or network data, so control characters go; line breaks stay,
    the error dialog reads the text line by line."""
    return "\n".join(display_safe(line) for line in str(exc).splitlines())


async def run_stream(app: FirewallLogApp) -> None:
    """Connect to Event Hub and stream events; reconnects automatically on error."""
    from azure.eventhub.aio import EventHubConsumerClient

    conn_str = os.environ.get("EVENT_HUB_CONNECTION_STRING", "")
    eh_namespace = os.environ.get("EVENT_HUB_NAMESPACE", "")  # fully qualified, e.g. mynamespace.servicebus.windows.net
    eh_name = os.environ.get("EVENT_HUB_NAME", "")
    consumer_group = os.environ.get("EVENT_HUB_CONSUMER_GROUP", "$Default")
    start_pos = os.environ.get("EVENT_HUB_START_POSITION", "latest")
    position = resolve_start_position(start_pos)
    use_entra = bool(eh_namespace and eh_name)

    status = app.query_one("#status", StatusBar)

    if not conn_str and not use_entra:
        msg = (
            "No Event Hub credentials configured. Set either "
            "EVENT_HUB_NAMESPACE + EVENT_HUB_NAME (for Entra ID) or "
            "EVENT_HUB_CONNECTION_STRING (for SAS key) in .env"
        )
        status.eh_state, status.eh_detail, status.eh_error = "unconfigured", "no credentials in .env", msg
        app.notify(msg, title="Event Hub", severity="error", timeout=30)
        return

    # Resolve display values for the connecting dialog.
    if use_entra:
        namespace = eh_namespace
        hub = eh_name
    else:
        namespace, hub = _parse_eventhub_endpoint(conn_str)

    attempt = 0
    last_exc: Exception | None = None
    connected_once = False  # switches to endless reconnects after first success

    # Show the connecting splash and keep a flag so we know when to dismiss it.
    _dialog = ConnectingDialog(namespace, hub)
    await _show_splash(app, _dialog)
    _splash_shown = True

    while connected_once or attempt < _MAX_ATTEMPTS:
        app.sub_title = "Live Log Monitor  |  " + ("reconnecting..." if connected_once else "connecting...")
        status.eh_state = "reconnecting" if connected_once else "connecting"
        status.eh_detail = ""

        try:
            # Build the client — prefer Entra ID when namespace+hub are set.
            if use_entra:
                _credential = app.get_credential()
                client = EventHubConsumerClient(
                    fully_qualified_namespace=eh_namespace,
                    eventhub_name=eh_name,
                    consumer_group=consumer_group,
                    credential=_credential,
                    load_balancing_interval=1,
                    retry_total=0,
                )
            else:
                _credential = None
                client = EventHubConsumerClient.from_connection_string(
                    conn_str,
                    consumer_group=consumer_group,
                    load_balancing_interval=1,
                    retry_total=0,
                )
            async with client:
                # Probe the connection before starting the long-running receive().
                # get_partition_ids() is a one-shot call without an internal reconnect
                # loop, so it fails fast and visibly when the string is wrong or the
                # namespace is unreachable.
                try:
                    await asyncio.wait_for(client.get_partition_ids(), timeout=15)
                except TimeoutError:
                    raise TimeoutError(
                        "Event Hub did not respond within 15 s — "
                        "check connection string and network"
                    ) from None

                attempt = 0  # reset backoff counter after a successful connect
                connected_once = True
                if _splash_shown:
                    _splash_shown = False
                    await _remove_splash(app)
                if app._received_real_event:
                    status.eh_state, status.eh_detail, status.eh_error = "connected", "", ""
                else:
                    status.eh_state, status.eh_detail, status.eh_error = "connected", "waiting for events", ""
                    app.show_waiting_banner(namespace, hub)
                if not app._fw_name_set:
                    app.sub_title = "Live Log Monitor  |  connected"
                app.request_proactive_firewall_load(namespace, hub)

                async def on_event(_partition_ctx, event) -> None:
                    if event is None or app._paused or not app.is_running:
                        return
                    try:
                        body = json.loads(event.body_as_str())
                    except (ValueError, TypeError):
                        app._skip_pending += 1
                        return
                    # The body is untrusted: anything that is not the
                    # documented {"records": [{...}]} shape is dropped here,
                    # since an exception out of this callback stops the receiver.
                    records = body.get("records") if isinstance(body, dict) else None
                    if not isinstance(records, list):
                        app._skip_pending += 1
                        return
                    has_real = False
                    for rec in records:
                        if not isinstance(rec, dict):
                            app._skip_pending += 1
                            continue
                        rid: str = rec.get("resourceId", "")
                        # Only a well-formed firewall id may reach ARM, never a URL.
                        if is_firewall_resource_id(rid):
                            if not app._fw_name_set:
                                # Diagnostic resourceIds are upper-cased by Azure; the
                                # real name is lost. Lower-case is right for the usual
                                # kebab-case firewall names.
                                app.sub_title = rid.split("/")[-1].lower()
                                app._fw_name_set = True
                            app.request_mgmt_load(rid, from_event=True)
                        try:
                            row = parse_record(rec)
                        except Exception:  # odd field types in a forged record
                            app._skip_pending += 1
                            continue
                        if row is None:
                            continue
                        if "SKIP:" in row.category:
                            app._skip_pending += 1
                        else:
                            app._pending.append(row)
                            has_real = True
                    if has_real:
                        app.hide_waiting_banner(received_event=True)
                        if status.eh_state == "connected" and status.eh_detail == "waiting for events":
                            status.eh_detail = ""

                await _receive_with_access_check(
                    client, on_event, position,
                    _credential if use_entra else None, eh_namespace, eh_name, app,
                )

        except asyncio.CancelledError:
            if not app._closing and app.is_running:
                if _splash_shown:
                    _splash_shown = False
                    await _remove_splash(app)
                app.hide_waiting_banner()
                status.eh_state, status.eh_detail = "stopped", ""
            return

        except Exception as exc:
            last_exc = exc
            app._fw_name_set = False  # allow subtitle refresh on next connect
            # The error text is too long for the bar: tooltip plus a toast,
            # the bar itself only carries the state and the countdown. Set
            # before the short-circuit below, so a terminal error shows too.
            status.eh_error = _safe_error_text(exc)

            # Auth / configuration errors will not fix themselves — skip retries.
            if isinstance(exc, PermissionError) or any(
                kw in str(exc).lower() for kw in _AUTH_KEYWORDS
            ):
                attempt = _MAX_ATTEMPTS
                break

            attempt += 1
            if connected_once:
                # Lost an established connection: keep trying, capped backoff.
                delay = _RECONNECT_BACKOFF[min(attempt, len(_RECONNECT_BACKOFF)) - 1]
                app.sub_title = "Live Log Monitor  |  connection lost"
                status.eh_state = "reconnecting"
                if attempt == 1:
                    app.notify(f"Connection lost: {status.eh_error}", title="Event Hub", severity="warning",
                               markup=False)
                for remaining in range(delay, 0, -1):
                    status.eh_detail = f"attempt {attempt} in {remaining}s"
                    await asyncio.sleep(1)
                continue

            if attempt >= _MAX_ATTEMPTS:
                break

            delay = _BACKOFF[attempt - 1]
            status.eh_state = "retrying"
            if attempt == 1:
                app.notify(f"Connection error: {status.eh_error}", title="Event Hub", severity="warning",
                           markup=False)
            for remaining in range(delay, 0, -1):
                status.eh_detail = f"attempt {attempt}/{_MAX_ATTEMPTS} in {remaining}s"
                await asyncio.sleep(1)

    # ── all attempts exhausted ────────────────────────────────────────────
    if last_exc is not None:
        err_lower = str(last_exc).lower()
        is_cfg_error = isinstance(last_exc, PermissionError) or any(
            kw in err_lower for kw in _AUTH_KEYWORDS
        )
        if is_cfg_error:
            hint = _error_hint(last_exc, use_entra)
        else:
            hint = (
                "The Event Hub namespace could not be reached.\n"
                "Check your network connection and the connection string,\n"
                "then restart the app (optionally with  --reconfigure)."
            )
        # A configuration error stops after the first try; only network
        # trouble actually went through the retries.
        status.eh_state = "failed"
        status.eh_detail = "configuration error, see dialog" if is_cfg_error else f"after {_MAX_ATTEMPTS} attempts, see dialog"
        if _splash_shown:
            _splash_shown = False
            await _remove_splash(app)
        app.hide_waiting_banner()
        await app.push_screen(ErrorDialog(_safe_error_text(last_exc), hint))
