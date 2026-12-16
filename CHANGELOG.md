<!-- markdownlint-disable MD024 -->
# Changelog

All notable changes to **Azure Firewall Watch** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-16

### Added

- **Signed and notarized macOS releases:** the macOS binary (`az-firewall-watch-macos.tar.gz` and the Homebrew cask) is now signed with an Apple Developer ID Application certificate (Hardened Runtime + timestamp) and notarized by Apple, removing the need for `xattr -d com.apple.quarantine` and the cask's postflight quarantine workaround.
- **Python 3.14 support:** tested in CI; running from source on Python < 3.11 now exits with a clear version message from `start.sh`, `start.bat` and `main.py` instead of an `ImportError`.

### Changed

- **Non-blocking waiting state & proactive policy context:** the connecting modal now closes as soon as the Event Hub connection is established, showing an inline *Connected — waiting for first event* banner inside the Logs tab instead of blocking the UI. With policy context enabled, the viewer resolves the firewall proactively (optional `FIREWALL_RESOURCE_ID`, local cache match by `namespace/hub`, or ARM Resource Graph fallback) so Firewall, Policy and IP Groups tabs are usable immediately — including for stopped/deallocated firewalls, which the waiting banner calls out directly.
- **Setup wizard**
  - **Streamlined Event Hub deployment:** discovers firewalls across all subscriptions in one pass (auto-selecting when only one exists), offers a direct connection if the firewall already streams to an Event Hub, and replaces the multi-step naming/auth/context/summary sequence with one configure & review screen plus an optional *Customize names…* modal.
  - **Faster discovery & filtering:** queries Azure Resource Graph first with a parallel Azure CLI fallback, adds live filter boxes and `Enter` selection to hub and firewall lists, and combines authentication and policy context into one *Connection options* dialog (automatically disabling SAS when `disableLocalAuth` is set).
  - **Safer deploy defaults:** generates globally unique namespace names (`ehns-fwlogs-<loc>-<hex>`), validates and checks availability before deploying, registers `Microsoft.EventHub` when needed, shows the Basic tier cost estimate and 5-diagnostic-setting limit warning, and makes high-volume `AZFWFlowTrace` / `AZFWFatFlow` logs opt-in.
  - **Manual entry:** *Enter existing Event Hub (Entra ID)* accepts bare namespace names and sovereign-cloud `.servicebus.*` FQDNs.
- **Minimum Python version raised to 3.11:** Python 3.10 reached end of life in October 2026; running from source now requires 3.11+ (packaged binaries ship with Python 3.12 and are unaffected).

### Fixed

- **Setup wizard**
  - **Azure authentication & discovery:** verifies a live ARM token (`az account get-access-token`) before scanning, triggers `az login` when a cached session has expired, adds a default `180s` timeout to `az` CLI calls, and surfaces CLI errors instead of reporting empty lists.
  - **`--reconfigure` and `.env`:** clears stale credential variables from `os.environ` before reloading `.env`, preserves custom `EVENT_HUB_CONSUMER_GROUP` and `EVENT_HUB_START_POSITION` values, and treats quoted empty values as unset.
  - **Deployment warnings & existing resource groups:** shows the CLI `stderr` reason on diagnostics/RBAC failures, treats `RoleAssignmentExists` as already assigned, keeps propagation logs concise, pauses on *Continue to Viewer →* when warnings occur, and checks `az group exists` (case-insensitively) so tags on existing resource groups are never overwritten.
  - **Navigation, layout & escaping:** fixes *Back* transitions across screens and modals, removes hard mid-sentence wraps and box-in-box borders, sizes scrollable wizard bodies dynamically (no needless scrollbars on normal terminals, buttons stay visible at 80×24), escapes bracketed Azure names and CLI errors, hardens pasted connection-string validation, and aligns *Getting started* with the viewer's runtime role check.
- **Evaluation trace & parser**
  - **Legacy DNAT rows:** now populate the public destination and firewall resource ID like structured `AZFWNatRule` rows (inspired by [ez-azfw-manager](https://github.com/samsmith-MSFT/ez-azfw-manager)).
  - **FQDN wildcards:** `*.contoso.com` no longer matches the apex `contoso.com`, while leading-wildcard `*contoso.com` matches both apex and subdomains. ([#55](https://github.com/cloudchristoph/az-firewall-watch/issues/55))
  - **Network rules with FQDN targets:** answered as *unknown* instead of comparing IP-resolved rules against application-rule host names. ([#56](https://github.com/cloudchristoph/az-firewall-watch/issues/56))
  - **Unreadable parent policies:** warns and renders an unknown placeholder collection instead of falsely concluding *Default Action: Deny* or blaming a stale cache (refreshes local policy cache once). ([#57](https://github.com/cloudchristoph/az-firewall-watch/issues/57))
- **Firewall & Policy tabs**
  - **Inherited DNS proxy settings:** distinguishes *not set* from *off*, follows the parent policy chain, notes Azure's known inheritance quirk, and treats `AZFWDnsQuery` as optional in Event Hub coverage (refreshes local policy cache once). ([#58](https://github.com/cloudchristoph/az-firewall-watch/issues/58))
  - **DNAT rule detail:** shows the translated target (`Translated  <address or FQDN>:<port>`) and notes DNS resolution for FQDN targets. ([#59](https://github.com/cloudchristoph/az-firewall-watch/issues/59))
  - **Stopped (deallocated) firewalls:** detects VNet firewalls with no IP configurations, shows `State  stopped` (omitting `Provisioning: Succeeded`), surfaces a compact stopped-firewall waiting banner without a spinner, and stops misreporting missing public IPs as forced tunneling. ([#60](https://github.com/cloudchristoph/az-firewall-watch/issues/60))
  - **Panel alignment & density:** tightens Firewall and Policy summary column alignment so Instance/Policy rows fit cleanly without wrapping, and summarises availability zones as `zone-redundant (1, 2, 3)` / `zone X` / `regional`.
- **Startup & shutdown**
  - **Update check shutdown:** runs in a daemon thread so quitting no longer waits up to five seconds on a slow GitHub response.
  - **`start.bat` pip upgrade:** invokes `python -m pip` instead of `pip.exe` so self-updates succeed on Windows.

## [0.7.0] - 2026-10-17

### Added

- **winget package.** `winget install cloudchristoph.az-firewall-watch` installs the Windows binary as a portable package and puts `az-firewall-watch` on the `PATH`. A winget install keeps `.env` in `%LOCALAPPDATA%\az-firewall-watch\` because winget owns its install folder, and the update notice names `winget upgrade cloudchristoph.az-firewall-watch`. The manifests are rendered from `packaging/winget/` for `microsoft/winget-pkgs`.
- **Homebrew cask.** `brew install --cask cloudchristoph/tap/az-firewall-watch` installs the release binary on macOS (Apple Silicon) and Linux (x86_64, arm64) and clears the Gatekeeper quarantine flag. The release workflow renders the cask from `packaging/homebrew/` and pushes it to `cloudchristoph/homebrew-tap` on every tag. A Homebrew install keeps `.env` in the user config directory (`~/Library/Application Support/az-firewall-watch/`, `~/.config/az-firewall-watch/`) because `brew upgrade` replaces the versioned Caskroom folder, and the update notice names `brew upgrade --cask az-firewall-watch`. `brew uninstall --zap` deletes that folder (it may hold a SAS key) and moves the cache to the trash. Linux binaries need glibc 2.38 or newer.
- **Checksums and a security-policy guide.** Every release ships `SHA256SUMS.txt` and names the SHA-256 of `az-firewall-watch.exe` in its notes. *Getting started* explains why hardened Windows machines may block the unsigned binary (Defender ASR prevalence rule, App Control, Smart App Control), how administrators allow it by hash, and that running from source avoids it. Verified on a test VM: with the ASR prevalence rule in audit mode, v0.5.0 and v0.5.1 would have been blocked, v0.6.0 and v0.6.1 not.
- **Linux arm64 binary.** Releases now include `az-firewall-watch-linux-arm64.tar.gz`, built on GitHub's `ubuntu-24.04-arm` runner.
- **Windows binary prepared for code signing.** The release workflow can sign `az-firewall-watch.exe` through the SignPath Foundation (free for open source); it stays off until the project is approved and `SIGNPATH_ENABLED` is set. The exe now carries `ProductName` and `ProductVersion` (generated from `version.txt` by `scripts/version_info.py`), which SignPath pins, and `docs/code-signing.md` holds the code signing policy and privacy statement the programme requires. Started from the report that Defender's ASR rules block new unsigned releases (#21, #26).
- **Build provenance.** Every release attests its binaries with GitHub artifact attestations; `gh attestation verify az-firewall-watch.exe --repo cloudchristoph/az-firewall-watch` shows that a file was built by this repository's release workflow.
- **The update check can be turned off.** `UPDATE_CHECK=off` in `.env` or `--no-update-check` skips the start-up request to `api.github.com`, the only host the viewer contacts that you did not configure. The setup wizard mentions it on its first screen and writes the switch, commented out, into `.env`.
- **CIDR and IPv6-aware address filters.** The Source and Dest / FQDN filters accept a prefix (`10.3.0.0/16`, `fd10:2::/32`) and keep only rows whose address lies inside it, for IPv4 and IPv6; a CIDR never matches an FQDN or the other address family. A full IPv6 address matches in any spelling (`fd10::10` finds `fd10:0:0:0:0:0:0:10`), and a fragment such as `::10` is compared against the compressed form as well as the logged text. Plain substrings behave as before. This closes the *IPv6 is parsed and matched, but not filtered* limitation from 0.6.0.
- **Real IPv6 records as test fixtures.** `tests/fixtures/ipv6/` holds 138 records captured from the dual-stack lab firewall's two Event Hubs, strings verbatim, and `tests/test_ipv6_samples.py` runs every one of them through the parser, the flow builder, the filters and the instance labels.
- **IPv6 coverage for the structured parser and the trace.** Tests pin down that `AZFWNetworkRule` and `AZFWDnsQuery` rows with IPv6 addresses parse correctly (and `AZFWFlowTrace` / `AZFWFatFlow` would, although the preview never emits IPv6 there), and that the trace matches IPv6 flows against IPv6 prefixes in rules and IP groups, reports a flow of the other address family as a clean miss, sends an IPv6 destination through the address check rather than the FQDN branch, and answers *n/a* for an address it cannot parse. Verified headless on the captured records: Source column width with mixed v4/v6 rows, a CIDR filter, and the trace dialog on an IPv6 `NetworkRule` row. Not reproducible offline and left open: an `AzFw.<n>` label on the firewall's own IPv6 address, because no captured record carries it.

### Fixed

- **The pip cache key follows the lock files.** CI and the release build install from the hash-locked `requirements-*.lock.txt` files, so `cache-dependency-path` now names those instead of the human-edited inputs, and a lock-only bump (for example from Dependabot) refreshes the cache.
- **Entra ID connections no longer wait for the optional ARM access check before receiving events.** With policy context enabled, the check runs alongside the receiver; a missing Data Receiver role still stops the connection and shows the permissions error. ARM tokens and requests, including the access check, wait for the policy-context decision and are skipped when it is disabled. Closing the first-run prompt with Escape or q declines policy context; Keep enabled or Enter grants access. Event Hub streaming and policy-context loads share an application-owned credential with an in-memory token cache, avoiding repeated Azure CLI token requests for the same scope until shortly before expiry. Tokens are not written to disk, and the existing credential chain remains available. ([#31](https://github.com/cloudchristoph/az-firewall-watch/issues/31))
- **Quitting setup now exits the application.** The wizard's Quit button and `Ctrl+Q` no longer start the viewer after cancellation, including during `--reconfigure`. Completing setup still opens the viewer. ([#29](https://github.com/cloudchristoph/az-firewall-watch/issues/29))
- **The ARM token fallback can launch the Azure CLI on Windows.** It now runs the executable path found on the system, including `az.CMD` paths containing spaces, instead of trying to launch the bare `az` command. ([#30](https://github.com/cloudchristoph/az-firewall-watch/issues/30))
- **Wizard inputs respond to Enter, and Next comes before Quit in the welcome screen's focus order.** Submitting an input uses the screen's existing validation and primary action. ([#27](https://github.com/cloudchristoph/az-firewall-watch/issues/27))
- **Connection failures are easier to read.** Startup retries show a single warning toast; the final dialog puts the actionable hint first and removes repeated SDK error descriptions while retaining distinct details. ([#28](https://github.com/cloudchristoph/az-firewall-watch/issues/28))
- **The policy context prompt shows the actual cache file path.** The permissions hint follows the operating system and no longer claims POSIX mode 0600 on Windows. ([#25](https://github.com/cloudchristoph/az-firewall-watch/issues/25))
- **Structured `AZFWNetworkRule` rows with IPv6 addresses were unusable.** A dual-stack firewall writes `SourceIp` and `DestinationIp` there as `[fd10:0003:0005:0001:0000:0000:0000:0004]`, bracketed and fully expanded, while `AZFWDnsQuery` writes the same address as `fd10:3:5:1::4`. The parser passed the brackets through, so the destination failed the address check and the trace evaluated the row's `targetFqdns` instead of its address ranges (a confident wrong verdict), a CIDR filter never matched, the `AzFw.<n>` label never appeared, and the table showed a 41-character string. Every address the parser emits is now normalised to one spelling: brackets off, IPv6 compressed, IPv4 and FQDNs untouched. Legacy messages get the same treatment, and a legacy network-rule deny without any rule now says *Default Action* like its structured twin, so both Event Hubs describe one flow with one string; the fixture test compares the two captures record for record. Found with real records; the legacy spelling question is settled at the same time: Azure always brackets IPv6 in `properties.msg`.
- **Legacy network-rule messages from dual-stack firewalls carry a `Policy:` sentence** that the parser ignored, so the rule path lacked the policy name that the structured format has. It is read now, and the rule info of both formats is identical.

### Security

- **The ARM token only goes to Azure Resource Manager.** The firewall id came from the `resourceId` of the first Event Hub record, checked only for the substring `/AZUREFIREWALLS/`, and the ARM client sent its bearer token to any `http(s)` URL it was given. Anyone allowed to send to the Event Hub could therefore make the viewer hand the user's ARM token, with all of the user's Azure rights, to a host of their choice, and steer further requests through forged responses. The client now accepts only ARM paths and `https://management.azure.com` URLs, `nextLink` included, and refuses anything else before a token is requested; the firewall id must be a complete Azure Firewall resource id (`is_firewall_resource_id` in `viewer/arm.py`). Found by a Claude Security scan.
- **A malformed event no longer stops the log stream.** An event body that was not an object with a `records` list, or a record that was not an object, raised out of the Event Hub callback and closed the partition receiver; with `earliest` or a fixed offset the same event could stall it again and again. Such events are now skipped and counted.
- **ARM text can no longer inject markup into the views.** Tag values, names and other free text from Azure were escaped for Rich, but the Firewall, Policy, IP Groups, detail and trace views parse Textual markup, which Rich's escape does not cover. A tag value such as `[/x` stopped the viewer on every start while the tag existed, and crafted values could render clickable actions or terminal hyperlinks. Every external value now goes through an escape that matches the parser it ends up in, and a forged destination port in the log table is shown as text.
- **Control and escape sequences from log fields no longer reach the terminal.** FQDNs, URLs, rule names and every other string field of a log record, and text from Azure in the views, could carry ESC sequences that the terminal would execute (clipboard writes, cursor moves, hyperlinks). Control characters, C1 codes and bidi overrides are replaced with a visible `�` when a record is parsed and when Azure text is displayed. Ordinary values are unchanged.
- **Builds install exactly the dependencies that were reviewed.** The release binaries and CI installed the newest PyPI release within each `>=` range, without hashes, so a compromised package would have run in the build and shipped inside the binaries. CI and the release build now install from `requirements-*.lock.txt`, hash-locked for every supported Python version and operating system, with `pip install --require-hashes`; the `requirements*.txt` files stay the place to edit dependencies (see `docs/development.md`). The weekly `pip-audit` checks the release lock on Linux, Windows and macOS.
- **Workflow actions are pinned to commit SHAs.** A moved tag can no longer swap the code an action runs. Dependabot now proposes weekly updates for the actions and the lock files, grouped per ecosystem.
- **The release workflow runs with read-only defaults.** Only the tag-gated release job may write to the repository, dry runs and builds get `contents: read`, SignPath signing runs for tags only, and checkouts no longer leave the job token in `.git/config` (`persist-credentials: false`, except the tap checkout that pushes the cask).
- **The wizard's `.env` was readable by other local users on macOS and Linux.** It is now written with mode 0600, and an existing `.env` is tightened the next time the viewer saves a setting, since a SAS connection string is a secret. Found while testing the Homebrew cask.

## [0.6.1] - 2026-09-14

### Fixed

- **The release binary could not reach Azure Resource Manager.** The 0.6.0 binary connected to the Event Hub and then reported *Context unavailable · no ARM access* on the very account that works from source. A frozen binary ships its own OpenSSL, whose default certificate paths point at the build machine, so its system CA store is empty; the Event Hub client and azure-identity bring certifi's bundle themselves, the ARM calls went through aiohttp with the system context and failed every certificate check. ARM calls and the release check now use a TLS context built on certifi. Found by Christoph on the first run of the binary, reproduced from source with an empty CA store.
- **The reason for an unavailable context is shown, not swallowed.** *no ARM access* covered a TLS failure, a missing Reader role and an unreachable host alike. The Firewall tab now shows the exact error in place of its blocks, with what to check and that `Ctrl` + `R` retries; the status bar says *see Firewall tab* and carries the error as its tooltip.

### Changed

- **The cache moved to the operating system's per-user cache directory.** `~/Library/Caches/az-firewall-watch/` on macOS, `~/.cache/az-firewall-watch/` on Linux, `%LOCALAPPDATA%\az-firewall-watch\Cache\` on Windows (via `platformdirs`), same file name and modes as before. That is the directory the platform reserves for exactly this: private to the user, left alone by iCloud and OneDrive, recognised as a cache by the tools that clean one. Next to the binary was never an option (Downloads and Program Files are shared and often read-only, and the file can carry inserted header values), a temp directory is cleaned at the system's whim. `~/.az-firewall-watch/` from earlier releases is no longer read and can be deleted.
- **Policy and IP Groups tabs hide while the context is unavailable.** They only ever showed placeholders in that state. They come back the moment a load succeeds.

## [0.6.0] - 2026-09-13

0.5.1 took back the verdicts the trace had no grounds for. This release goes after the next category: places where the viewer knew something and said nothing. Almost every item below is one more field from an ARM call the viewer already makes, read into the Firewall and Policy tabs, and every one of them replaces an answer that looked complete and was not. Nothing here writes to Azure, and nothing needs more than Reader; where Azure only offers a POST action for a piece of information, the tab says the information is not readable from here rather than fetching it.

### Added

- **Explicit proxy with its ports and PAC file.** The Policy block used to say `on` or `off`. It now names the HTTP and HTTPS ports, or the single port Azure allows for both, and whether the firewall serves a PAC file and on which port. The PAC file URL is shown and cached without its query string: Azure stores it as a SAS URL, and the token has no business in a cache file or a `Ctrl+S` screenshot. Application-rule rows that came in through the proxy carry `IsExplicitProxyRequest` in the log; the detail dialog shows the flag (with `IsTlsInspected`), and the trace's port criterion names it. The open question whether such a row records the proxy port or the real destination port was settled against real records: proxied HTTP and proxied CONNECT, logged seconds apart from the transparent request to the same target, all carry the destination port (`80`, `443`), so the port compares like on any other row.
- **Auto-learn SNAT and its Route Server.** With `autoLearnPrivateRanges` enabled the configured SNAT ranges are not the effective ones: the firewall learns them every 30 minutes by BGP from an associated Azure Route Server, and the viewer used to show the configured list as if it were the whole truth. The Policy block now shows the auto-learn state, the Route Server the firewall is associated with (from `additionalProperties`, the only place ARM keeps it), and the one misconfiguration worth a warning: auto-learn on, but no Route Server on the firewall, so nothing is ever learned. The learned prefixes themselves stay off screen on purpose; listing them is a POST action, and this tool only reads. The block also says what the docs say: private ranges apply to network rules only, application rules are always SNATed. The default is named correctly as RFC 1918 and RFC 6598.
- **NAT gateway on the firewall subnet.** The Networking block listed the firewall's public IPs and thereby answered "which address does the far end see" wrongly whenever a NAT gateway sits on the subnet: traffic routed straight to the internet then leaves with the gateway's public IPs, while DNAT and the firewall's management traffic stay on the firewall's own. The viewer reads no route tables, so both lines say what they cannot know: a route to an NVA or a virtual network gateway bypasses the NAT gateway, and with forced tunneling internet-bound traffic need not leave with any firewall public IP at all. The subnet is read anyway for the `AzFw.<n>` rendering; its `natGateway` reference is one field more, followed by an optional `GET` on the gateway for its public IPs. A Virtual WAN hub firewall gets *not supported* rather than an empty line, an unreadable gateway is named as unreadable.
- **Scaling.** `autoscaleConfiguration` distinguishes three states the portal shows as one page: no configuration (service default, autoscaling up to 20 capacity units), a prescaled range with autoscaling inside it, and minimum equal to maximum, which means a fixed capacity with autoscaling off. The third is the one people overlook, so it is the one in yellow. Basic does not scale and says so.
- **Customer-controlled maintenance window.** When an instance goes away for maintenance the firewall resets existing connections, and the RST burst in the log looks like an incident. The Instance block now reads the `Microsoft.Maintenance` assignment under the firewall and its configuration, and shows the daily window with duration and time zone as Azure wrote them, with the caveat the docs attach: the window covers guest OS and service updates, while host updates and urgent security fixes can fall outside it. An unregistered provider means there is nothing to read, not an error; an assignment list that cannot be read is reported as unknown rather than as no window; a configuration that cannot be read is named as assigned but unreadable. The expiration is shown with its time, and a window counts as expired only once a full local day has passed, because Azure writes the expiration in the window's own time zone and the viewer does not resolve Windows zone names.
- **HTTP header insertion on application rules.** A rule that inserts headers writes into other people's traffic, and the Policy tab showed it as if it did nothing of the sort. The rule detail now lists the inserted headers by name (`httpHeadersToInsert`, verified against a real policy: the entries are `headerName` and `headerValue`), together with the rule's TLS inspection and a line that says where the headers really land: HTTP only on Standard and Basic, HTTP only on Premium as long as the rule does not terminate TLS, HTTP and inspected HTTPS otherwise. The line names only traffic the rule can match: an HTTPS-only rule that cannot be inspected inserts into nothing, and says so rather than "HTTP only". Header values can carry tokens and tenant ids, so they are hidden behind `v` and hidden again on every refresh; the trace names the inserted headers under the rule, never the values.
- **The property bag as proper rows.** The Instance block used to dump `additionalProperties` as `EnableFatFlowLogging=true`. The switches Azure keeps there now have rows of their own: *Fat flow logging* (off when not set, which is Azure's default, and the usual reason the FatFlow category never shows up), plus *Active FTP*, *DNS flow trace* and the classic DNS proxy and SNAT settings when present. Keys the viewer does not know stay visible under *Additional*, so nothing is lost.
- **The management configuration no longer implies forced tunneling.** A management IP configuration is what forced tunneling needs and what the Basic SKU requires, not proof that a route tunnels anything, and the viewer reads no route tables. The Networking block says so instead of *forced tunneling*.
- **The firewall's own reason on rule-less application-rule rows.** An application-rule row that no rule matched carried an empty Rule Info column, while the same case on a network rule showed the log's `ActionReason` (usually `Default Action`). Both show it now.
- The metadata cache moves to version 5 and is fetched once more on first start; the required roles are unchanged (Reader, plus Reader on the NAT gateway and the maintenance configuration for their two optional lines).
- The firewall, policy and IP-group reads use ARM API version `2024-03-01` instead of `2024-01-01`. That is the first version that returns `autoscaleConfiguration`; with the old pin a prescaled firewall would have read as *service default*, which is a wrong statement of exactly the kind this release is meant to end. Policies and IP groups are unchanged between the two versions.
- 953 tests (583 in 0.5.1); every new fact has tests for the field being present, absent and unreadable, the explicit-proxy and TLS-inspection cases are modelled on the lab's real records, and the row detail dialog is rendered at three terminal sizes in both modes. The setup wizard has a test for every Back, Cancel and error branch, and an optional live suite (`tests/live/test_live_wizard.py`, see the development notes) drives all six of its paths against a real subscription, the deploy path included, and removes what it created.

### Changed

- **Status bar rebuilt around three sources.** The bar used to mix the Event Hub connection, the event counters and the ARM-backed policy context in two free-text fields, so *Connected* did not say connected to what, and a quiet connection looked the same as one that delivers nothing. It now has one segment per source, each with a glyph (`●` fine, `◐` in progress, `○` off or idle, `✖` needs you), a label and a state word: `▶ LIVE │ ● EH connected │ ● Events receiving · 1079/5113 shown · last 2s ago │ ● Context loaded 35m ago`. The new **Events** segment reports *waiting*, *receiving* or *idle* with the time since the last record, which is the fastest way to spot switched-off diagnostic settings or a wrong consumer group. On a narrow terminal the details go first, then the labels.
- **Context segment shows state, not stock data.** The policy tier and the number of IP groups left the bar; they never change during a session and already live in the Firewall, Policy and IP Groups tabs. What stays is whether the context is loaded and how old the cached policy is, now spelled out as `loaded 35m ago` instead of a bare `cache 35m`. The bar ages the cache itself at render time, so the age can no longer stick at an old value.
- **Hints moved out of the bar.** One-off messages (*Nothing to refresh yet*, *Policy context is off*, a failed refresh, connection error texts) are notifications now, and the last Event Hub error is the bar's tooltip. Before, such a hint overwrote the context segment and stayed there until the next re-fetch. The reason for a missing trace sits in the dialog, see *Fixed*.
- **One word for the ARM data: policy context.** `Ctrl` + `R` is *Refresh context* (was *Refresh metadata*), the status bar's segment is *Context*, and the dialog's note says *policy context* where it said *firewall metadata*. Same key, same behaviour; *metadata* is gone as a word the user reads.
- **The row detail dialog was rebuilt around the logged rule.** It used to be two things glued together: every field of the record on the left, and on the right a tree in which every line had the same weight, every collection carried a `nearest miss` suffix, and the rule the firewall actually logged sat somewhere in the middle. Now the header says what happened (connection, protocol and logged action; with policy context a second line with the trace's outcome and the cache age), the fields sit in groups (*Connection*, *Inspection*, *Groups*, *Rule*) with local and UTC time on one line, and the tree opens focused: the logged rule selected and in view, the collections rejected before it folded into `n preceding collections   all ✗`, the ones never reached into `n not evaluated`, and a `?` anywhere inside a fold keeps that fold open. Tree lines are status, priority and name; the criteria moved to a detail under the tree that follows the selection and shows every check with the observed value and the rule's expectation, whole names included. Header values of an inserting rule stay in the Policy tab. The dialog works the same without policy context: then it is the fields, the reason there is no trace, and `Esc close`.
- **Keys in the dialog.** `Enter` folds and unfolds a node and nothing else; it used to open the Policy tab from an unfolded rule, which made the second press a surprise. `p` opens the selected rule in the Policy tab, `a` toggles between the focused and the full tree, `Shift` + `↑` / `↓` scroll the selection detail under the tree without leaving it, `Esc` and `q` close, and so does `Enter` on a row without a trace, where it had nothing else to do. The footer lists the keys that apply and keeps a compact Close button for the mouse; it never takes the focus.
- **The frame carries the verdict.** The dialog's border is green, red or yellow for the logged allow, deny or dnat, with the action and the rule in its title tab (`ALLOW · allow-web`), so the outcome is read before a single line inside. The header's second line then says where the rule sits (`✓ matched in group » collection`) rather than repeating the name. Fields, tree and selection detail sit in titled frames (*Fields*, *Policy evaluation*, *Selection*); the selection frame keeps one height per trace instead of growing and shrinking with the cursor, and on short terminals the frames fold to their top rule. The log table stays visible behind the dialog, one step further back.
- **Small terminals.** Below 120 columns the fields and the trace become two tabs inside the dialog (*Fields* / *Policy trace*, `Tab` switches, the trace tab opens first); below 40 rows the selection detail gives its rows to the tree, below 30 it keeps only its name lines. The header's outcome line is measured against the dialog's width: when it would wrap it drops the group and collection, then the cache age, and keeps the rule name. The tree keeps its selected line in view through every layout change, and every pane scrolls on its own. At 80×24 the trace was unusable before and is readable now; the screenshots in the PR show all three sizes in both modes.
- **The Firewall tab reads as columns.** Every row of the Instance and Policy blocks used to trail its detail three spaces behind the value, so the details started wherever the value happened to end. A state word (`on`, `off`, `Alert`, `default`, `autoscaling`) now sits in a column of its own and every detail starts in the same place; a value too long for that column keeps its line and the detail moves under it. The Networking table puts the private and public addresses first and the configuration name last, since the name is a label and the addresses are what one came for.
- **Logging as a matrix, with one coverage line.** The block used to list diagnostic settings by name with a count of categories, and a *Not to Event Hub* line below. It is now a matrix of categories against targets (Event Hub, Log Analytics, Storage), the viewer's categories first, with the setting names in a legend, and a single **Event Hub coverage** line for the hub this viewer reads from: green *complete*, or yellow *incomplete* with the missing names. Missing means missing for this firewall: no IDPS log is expected without Premium and IDPS on, no DNS log without the proxy, no fat flow log without the switch, no threat intel log with the mode off. Flow trace depends on a subscription feature registration the viewer does not read, so it is named when absent and never counted. An empty threat intelligence mode counts as on (Azure's default is Alert), only an explicit Off takes the category out.
- **Quieter colours.** A miss is the normal case for most rules, so `✗` is dim rather than red; `?` stays the loudest mark, not-evaluated collections are dimmer still, the selection is a light bar rather than the saturated primary. `deny` stays loud, `allow` quiet, and the legend renders through the same path as the tree so the colours agree. The dialog's own frame is thin and `$panel` instead of blue.

### Fixed

- **The reason for a missing trace sits in the dialog, not in the status bar.** Opening a FlowTrace, FatFlow, DNS or IDPS row used to write *no policy evaluation for FatFlow rows* into the status bar, where it replaced the policy and cache state and stayed there until the next refresh, and where it read as if the firewall had skipped the policy. The dialog now says it itself, under the row's fields: *No rule decision in this log*, with what that category records instead (FatFlow the top flows by rate, FlowTrace the handshake and flags, DNS proxy rows the query and its answer, IDPS a signature hit). A row opened before the policy context is loaded says *Policy trace not available* the same way; a loaded context without a policy (unreadable, or a firewall on classic rules) says that instead of *not loaded yet*, since waiting changes nothing there. The status bar keeps its Context segment.
- **A DNAT rule against a named destination misses on the destination, not the port.** An application-rule row names its destination; a DNAT rule matches traffic addressed to the firewall's own public IP. The trace could not compare a name with that address, marked the destination as not in the log, and blamed the port instead (`nearest miss: port`), sending the reader to look at a port that was never the point. The destination is now the miss, with the reason: `www.example.com is a name; DNAT matches 72.144.131.50`.
- **The `Rule Def.` line is gone from the row detail dialog.** It squeezed the whole rule into one ad-hoc sentence (`Http, Https  80, 443  from … to *`), wrapped badly, and repeated what the trace beside it shows criterion by criterion; the full definition is one `p` away in the Policy tab. The one thing it carried that the trace did not, the names of inserted HTTP headers, now sits under the rule in the trace tree.
- **One yellow for every `?`.** The trace tree renders its labels as Rich text through the terminal's colour theme, while the header and legend took the colour names literally, so the legend's `?` (and `✓`, `✗`) had different colours from the tree's. All three now take the same path. The `allow` tag in the tree is a quiet green instead of plain grey, so the collection's action is readable without competing with the loud `deny`.
- **Values in the plain detail dialog stay on one line.** The threshold that moves a long value under its label was sized for the narrow pane beside the trace and applied to the 84-column dialog as well, where a flow like `10.2.0.5:9684 → 142.251.14.102:443` wrapped for no reason. The threshold now follows the layout.
- **A TLS-inspected HTTPS request no longer misses an HTTPS-only rule.** The firewall logs an inspected request as the decrypted inner one: `Protocol` is `HTTP/1.1` and `IsTlsInspected` is true, while an uninspected request says `HTTPS`. The trace compared the bare `HTTP` against the rule's `Https` and marked the protocol as a miss, which on the very rule that terminates TLS was a confident wrong verdict. With the flag the trace treats the row as HTTPS and says so (`HTTPS (TLS inspected, logged as HTTP/1.1)`). Found on real records during the 0.6.0 lab pass; the legacy `properties.msg` format has no such flag, so an HTTP row there gets a `?` on the protocol wherever an inspected HTTPS request would have decided differently, instead of a confident reading either way.
- **The wizard's deploy path works again with a current Azure CLI.** `az eventhubs eventhub create` has defaulted to seven days of retention for a while, and the Basic namespace the wizard creates accepts at most one day, so the deployment stopped at *Creating Event Hub* with `MessagingGatewayBadRequest` and left the namespace behind. The wizard now asks for one day explicitly (the tier's maximum, and enough for a live viewer). Found by driving the wizard against a real subscription; every path it offers (discover with Entra ID and with an existing or newly created SAS rule, enter, paste, deploy with Entra ID and with SAS) now has a live test that creates and removes its own resources.
- **A Data Receiver role on the hub alone no longer counts as missing.** Before connecting with Entra ID the viewer asks ARM which data actions the identity has, and it asked at the namespace. A role assigned on the hub itself, which is what the wizard's deploy path does and what least privilege asks for, is not visible one level up, so a freshly deployed hub ended in *Missing 'Azure Event Hubs Data Receiver' role* although receiving would have worked. The check now runs at the hub's scope, where assignments from the namespace, the resource group and the subscription are inherited and show up as well. The message names both scopes.
- **A failed `az` call in the wizard says why.** Deployment and rule creation used to report `Command [...] returned non-zero exit status 1` and nothing else, because the CLI's reason sits in stderr. The wizard now shows that `ERROR:` line, so a quota, a permission or a bad name is readable on screen instead of having to be reproduced by hand.
- **No traceback from the row timer on quit.** The one-second flush that moves received rows into the table could tick once more while the viewer was shutting down, after the table had been removed, and end the session with `NoMatches: No nodes match '#log-table'`. It now checks that the table is still there before it touches anything and leaves the rows pending otherwise.

### Known limitations

- **A rejection without a rule is still not modelled.** Azure drops an application-rule request whose TCP port disagrees with the port in its `Host` header without involving any rule, and the trace still ends such a row in the default deny. The roadmap had this down as a small structural change, but the `AZFWApplicationRule` log carries no column with the `Host` header's port (`Fqdn`, `DestinationPort`, `TargetUrl` and `ActionReason` are what there is), so the mismatch cannot be told from the log, and claiming it without evidence would be a guess. What the viewer can do it now does: show the firewall's own `ActionReason` on such rows. Whether Azure logs the case at all, and with which reason, is open.

## [0.5.1] - 2026-09-08

0.5.0 gave the viewer an opinion: it reads the policy and marks every criterion of every rule on the flow's path as a match, a miss, or not decidable from here. An opinion is only worth having if it is right, and one of its founding principles is that what cannot be evaluated locally is marked `?` and never `✓`.

This release takes back the judgements that broke that promise: three places where the trace claimed a match or a miss it had no grounds for, and the parser bug underneath one of them. None of them looked like an error on screen, which is what made them worth a release of their own rather than a line in the next feature.

Two of the fixes change what the viewer says about a policy it already read, so a rule you looked at yesterday can read differently today. Both are called out below.

### Fixed

- **Address ranges in IP groups were skipped silently.** Azure accepts three notations wherever addresses are listed: a single address `10.0.0.0`, a CIDR block `10.1.0.0/32` and a range `10.2.0.0-10.2.0.31`. The viewer parsed the first two and dropped the third without a word, so a flow whose address the group covered *as a range* was reported as `✗ destination` on the very rule that had matched it. Ranges are evaluated now, endpoints included, in IP groups and in a rule's own address lists, for IPv4 and IPv6 alike.

  A range written straight into a rule's `sourceAddresses` or `destinationAddresses`, without an IP group, was never a wrong verdict: there the same `ValueError` landed in the same bucket as a service tag, so the criterion showed `cannot evaluate: 10.0.1.0-10.0.1.254`. Honest, but needlessly ignorant. **This is the one change in this release that makes the viewer claim more than before**: an address outside such a range is now a miss where it used to be a question mark.
- **An address entry the viewer cannot read is a `?`, not a miss.** The same silent `continue` also swallowed typos. An unreadable entry now names itself and its group in the trace (`cannot evaluate: ipgroup-dmz entry "10.4.0.0-oops"`) instead of quietly shrinking the group; a reversed or mixed-family range counts as unreadable rather than as an empty set, so it can never answer a match question. An entry that does answer the question still wins over one that does not.
- **The legacy log parser cut IPv6 addresses in half.** Azure's `properties.msg` format writes endpoints as plain `host:port`, and the parser split them at the *first* colon, which turns `fd00::1:1234` into `fd00`. A `split_endpoint` / `format_endpoint` pair in `helpers.py` replaces all six split sites (network rule source and destination, NAT rule source and translated address, application rule client, DNS proxy client) and handles both the bracketed and the unbracketed form, since it is not known whether Azure ever brackets an IPv6 host there itself. Addresses render as `[fd00::1]:1234` in the table and the row detail dialog; IPv4 and FQDNs are untouched.
- **An application rule's client address was truncated too.** The sixth split site sat one line above the `rsplit` the other five were modelled on, so it survived every earlier reading of this code. Unlike the destination above, this one never produced a wrong verdict: `fd00` fails to parse, and the source criterion answers `n/a — no address in log`. It is what the table showed, though, and what IP-group membership was looked up with, so an IPv6 client silently belonged to no group.
- **A truncated IPv6 destination was evaluated as an FQDN.** The consequence of the split above: `fd00` does not parse as an address, so the row ran against the rule's `targetFqdns` instead of its address ranges and came back with a verdict that was confident and wrong. With the address intact the destination is evaluated as an address again.
- **Application rules no longer match on the packet's destination IP.** Azure matches an application rule on the `Host` header (HTTP) or the SNI (HTTPS) and *ignores the packet's destination IP* in favour of the address it resolved from the name itself. The trace nevertheless compared the logged IP against the rule's `destinationAddresses`, which could only ever be right by accident. That comparison is gone. Because addresses remain a valid destination type on an application rule, a rule that lists them is now `?` with the reason, rather than a miss: the firewall's own resolution is nowhere in the log, so neither a match nor a miss can be claimed. **This is the second change that alters an existing reading**, and it goes the other way: an application rule with `destinationAddresses` gives up a verdict it should never have offered.

### Known limitations

- **IPv6 is parsed and matched, but not filtered.** Endpoints survive the legacy parser, render as `[fd00::1]:1234`, and the trace matches them against addresses, CIDR blocks and ranges like any IPv4 address. The filter bar is untouched and still compares plain substrings: `fd00::1` also brings in `fd00::17` and `fd00::100`, and it will not find an address Azure wrote out in full as `fd00:0:0:0:0:0:0:1`. That is a missing capability rather than a false statement, so it is not part of this release; dual-stack as a feature is tracked separately.
- **IP groups cannot hold IPv6 in the current Azure preview**, along with application rules, DNAT, IDPS, Explicit Proxy and Threat Intelligence. The viewer evaluates IPv6 entries in an IP group correctly and has tests for it, but no firewall can produce that case today.
- **A port that disagrees with the `Host` header is not modelled.** Azure drops such traffic without attributing it to any rule. The trace has no place for a rejection without a rule, so such a row still ends in the default deny like any other unmatched flow.

## [0.5.0] - 2026-09-07

Until now the viewer showed what the firewall logged and nothing else. A row said *Allow by rcg-net » rc-web » allow-web* and left the rest to you: which other rules the packet passed on the way, why the deny above did not fire, what that IP group actually contains, whether the firewall would have allowed the flow at all if the logged rule were not there.

0.5.0 adds the **policy context**: the viewer reads the firewall, its policy with the inherited parent chain, the referenced IP groups, the public IPs and the diagnostic settings from Azure Resource Manager, keeps them in a local cache, and uses them to explain the rows. Press `Enter` on a row and the dialog shows, next to the row's own fields, the path the flow took through the policy in the order Azure Firewall really uses — Threat Intelligence first, then DNAT, network and application rules by priority — with every criterion of every rule on the way marked as match, miss, or not decidable from here. What the viewer cannot know locally (service tags, FQDN tags, web categories) it marks as unknown rather than guessing. Three new tabs show the firewall, the policy tree and the IP groups; the log rows themselves gain the firewall's own addresses as `AzFw.<n>` and the IP groups a row belongs to.

All of it is one switch, `POLICY_CONTEXT`, on by default: the setup wizard asks before writing `.env`, an existing `.env` triggers a one-time notice, and with the switch off the viewer never leaves the Event Hub — no ARM requests, no Azure CLI token, no cache file, and the Logs tab looks like 0.4.1.

### Added

- **Row detail dialog with the evaluation trace.** `Enter` shows the log entry's fields on the left and, when policy context is loaded, the trace on the right: Threat Intelligence, then DNAT → Network → Application rules, inherited policy first, by priority, stopping at the logged rule. Each rule shows ✓ / ✗ / ? for source, destination, port and protocol; on *no rule matched* rows the nearest misses are marked so the failing criterion is one glance away. Collection actions are coloured tags (`deny` red, `allow` dimmed, `dnat` yellow). `Enter` unfolds a rule, `Enter` on an unfolded rule opens it in the Policy tab, `Space` folds, `a` expands everything. Threat Intelligence rows short-circuit to two lines; FlowTrace, FatFlow, DNS and IDPS rows are observations, not decisions, and get no tree.
- **Firewall tab** — a 2×2 grid: *Instance* (SKU name and tier, zones, provisioning state, resource group, subscription, location, tags, additional properties such as fat-flow logging), *Networking* (every IP configuration — IPv6 ones included — with private IP, public IP name and address, the management IP for forced tunneling, subnets and CIDRs), *Policy* (base policy, rule collection groups, Threat Intelligence mode and allowlist, DNS proxy and servers, IDPS mode with bypass and override counts, TLS inspection CA, SNAT ranges, explicit proxy, child policies) and *Logging* (the firewall's diagnostic settings with targets and category counts, plus the viewer categories that reach no Event Hub — the usual reason a category never shows up). Classic rules attached directly to the firewall are ignored on purpose.
- **Policy tab** — the rule collection groups → collections → rules as a tree, inherited parent policy first, exactly as the firewall evaluates it, with a detail pane per node. Groups open on demand, so large policies stay fast.
- **IP Groups tab** — every group with its member count and usage count and, per group, the rules that reference it; selecting a rule jumps to it in the Policy tab.
- **Enriched log rows.** Addresses inside the firewall's own subnets render as `AzFw.<last octet>` so traffic from the firewall instances (DNS proxy, probes, SNAT return traffic) stands out. The detail dialog adds the IP groups containing source and destination and the logged rule's definition with IP groups resolved to names.
- **`POLICY_CONTEXT` feature flag** (default `on`), also `--policy-context` / `--no-policy-context` per run. The setup wizard asks on every path before writing `.env`, shows the choice in the Deploy summary, and writes the key with a two-line comment explaining what it switches on. A `.env` from 0.4.x has no such key, so the viewer shows a one-time notice that says what policy context does and offers to disable it; the answer is saved to `.env`, and nothing reaches ARM before it is given.
- **Metadata cache** at `~/.az-firewall-watch/cache.json` (mode `0600`, 1 h TTL), falling back to `.azfw-cache.json` next to the binary when the home directory is not writable. It keeps itself current: a log row naming a rule the cached policy does not know triggers a re-fetch (at most every five minutes), a minute timer refreshes the cache age in the status bar and re-fetches once the TTL is over, and `Ctrl+R` forces one at any time.
- **Status bar segment** `Policy: Premium · 11 IP groups · cache 3m` next to the untouched connection status; the title shows the firewall's real, case-preserved name from ARM instead of the upper-cased one from the diagnostic records.
- **ARM client** on `DefaultAzureCredential` with a fallback to a token from the Azure CLI (`az account get-access-token`), so policy context also works when the Event Hub is read with a SAS connection string. The identity needs **Reader** on the firewall, its policy (and base policy), the IP groups and the public IPs; nothing is ever written. Every read beyond the firewall itself is optional: without ARM access the status bar says *metadata unavailable*; without rights on a public IP or the diagnostic settings only those details are missing.
- **Category presets** in the filter dropdown — *Decisions* (rules, Threat Intelligence, IDPS), *Traffic* (FlowTrace, FatFlow) and *DNS* — so a flood of FlowTrace or DNS rows is one pick away from gone, without another switch. Picking *DNS* turns the Hide-DNS toggle off for you.
- **Optional live integration tests** (`tests/live`, gated by `AZFW_LIVE_*` environment variables) against a real firewall and Event Hub; **ruff and mypy** as a lint job in CI, configured in `pyproject.toml`.
- 378 test functions (207 in 0.4.1; 527 cases with parametrisation).

### Changed

- **Row detail dialog.** Labels follow the category: *Flag*, *Rate*, *Response*, *Result* instead of *Action*; *Query type*, *Client*, *Query* for DNS rows; *Threat*, *Error* and the IDPS signature split into *Severity*, *Signature*, *Class*, *Description* instead of *More Info*. Source and destination show the address alone and the ports on one line (`47972 → 443`), so long FQDNs no longer break mid-word. FlowTrace and FatFlow rows show the connection client → server and the packet direction (SYN and SYN-ACK are certain, otherwise the ephemeral-port side is taken as the client). DNAT rows show the public destination the client hit, the ports and the translated target. Timestamps are trimmed to seconds, long values get their own line, the Close button is small and right-aligned.
- **Info column** for FlowTrace rows shows the packet direction (`server → client`) instead of Azure's boilerplate `Log Additional TCP Log`; for FatFlow rows the direction instead of `Top flow by bandwidth`. The IDPS signature is `SEV:2 · 2032081 · Potentially Bad Traffic · …`.
- **Filter bar** sits inside the Logs tab now that there are tabs, so the tab strip never moves. `q` is advertised in the footer; `Ctrl+Q` remains the alias that also works inside inputs.
- **Firewall FQDN-resolution failures** are also recognised under the Log Analytics table name `AZFWInternalFqdnResolutionFailure` (the diagnostic category stays `AZFWFqdnResolveFailure`).
- `aiohttp` is now an explicit runtime dependency (used by the ARM client).
- **Documentation restructured.** The README is now a landing page (what it does, how it works, quick start, doc index); the details moved into `docs/`: [getting-started](docs/getting-started.md), [using-the-viewer](docs/using-the-viewer.md), [policy-context](docs/policy-context.md), [configuration](docs/configuration.md), [log-categories](docs/log-categories.md), [event-hub](docs/event-hub.md) and [development](docs/development.md). `POLICY_CONTEXT` is documented in one place, the required Azure roles are collected in a single table, and the command-line options are documented at all.

### Fixed

- **Threat Intelligence rows for HTTP/HTTPS hits had an empty destination**: the firewall puts the name into `Fqdn` and leaves `DestinationIp` empty. The FQDN is shown now, like on application-rule rows.
- **Threat Intelligence and IDPS actions arrived lower-case** (`alert`, `deny`) and were the only ones rendered that way; they are capitalised like every other action.

### Known limitations

- **One firewall per session.** The policy context is loaded for the first firewall `resourceId` seen on the stream; a hub whose Event Hub carries several firewalls gets the first one's context for every row.
- **Not everything can be evaluated locally.** Service tags (`AzureMonitor`, …), FQDN tags, web categories, target URLs, the built-in infrastructure FQDNs and IP groups the identity cannot read are shown as `?`, never as a match or a miss. Network rules with FQDN targets are compared by name only when the log row itself carries an FQDN.
- **The trace explains the cached policy.** Rules changed after the last fetch are explained as they were; a log row naming an unknown rule triggers a re-fetch, and a warning in the trace says when the logged rule is missing from the cache.
- **Classic rules** attached directly to the firewall (outside a policy) are ignored, in the trace and on the Firewall tab.
- **No IPv6 support in the log parser yet.** IPv6 addresses in structured rows are shown as logged, but the legacy log parser splits `host:port` at the first colon and the filters compare substrings; a plan is in `docs/ipv6-plan.md`.

## [0.4.1] - 2026-09-05

Patch release for three findings from the GitHub Copilot review of 0.4.0.

### Fixed

- Legacy `AzureFirewallDNSResolutionFailureLog` messages without an `Error …` part crashed the parser and were counted as parse errors.
- The row index used by the detail dialog grew without bound when a restrictive filter kept rows out of the table for a long session; it now only holds rows that are actually in the table.
- `EVENT_HUB_START_POSITION` is case-insensitive (`LATEST`, `Earliest`), and any other value is passed to the SDK unchanged so a raw offset or sequence number can be used.

## [0.4.0] - 2026-09-05

New log categories (`FlowTrace`, `FatFlow`, `DnsFailure`), automatic reconnects, a much cheaper table refresh, a full test suite with CI, and a batch of bugs the tests and a lab firewall surfaced — including `earliest` never delivering events and `Escape`/`q` misbehaving in dialogs.

### Added

- **`FlowTrace` and `FatFlow` categories.** `AZFWFlowTrace` rows show the TCP flag (`SYN-ACK`, `FIN`, `RST`, `INVALID`, …) in the Action column with the log reason as rule info; `AZFWFatFlow` rows show the flow rate in Mbit/s. Both need the corresponding logging enabled on the firewall and the category in the diagnostic setting.
- **`DnsFailure` category** for FQDN resolution failures (`AZFWFqdnResolveFailure` and legacy `AzureFirewallDNSResolutionFailureLog`). These were shown as `AppRule`; they are the firewall's own DNS lookups for FQDNs in network/DNAT rules failing, so they now have their own category that the *Hide DNS* toggle does not suppress.
- **Test suite** (`tests/`, pytest) covering the structured and legacy log parser, the filter logic, rendering helpers, the Event Hub streaming worker (fake client), the GitHub update check, the dialogs, and headless Textual runs of the viewer and the whole setup wizard with the Azure CLI mocked out. Run with `pytest` after installing `requirements-dev.txt`.
- **CI workflow** `.github/workflows/test.yml` that runs the suite on Linux (Python 3.10–3.13), Windows and macOS for every push and pull request.

### Changed

- **Wizard deployment enables only the categories the viewer displays** (`VIEWER_CATEGORIES`): the three `*Aggregation` categories for Policy Analytics and `AZFWDnsAdditional` are skipped, with a note in the deployment log, since they would only add Event Hub volume.
- **Firewall name in the title bar is lower-cased.** Azure upper-cases resource IDs in diagnostic records, so `FW-HUB-GWC` becomes `fw-hub-gwc`, which matches the usual kebab-case naming.
- **Endless reconnect after a connection drop.** Once a connection has been established, a later failure (network blip, Event Hub maintenance, link detach) no longer ends in the error dialog after three attempts. The viewer keeps reconnecting with a capped backoff (2 s → 5 s → 10 s → 30 s → 60 s) and shows *Connection lost … reconnect attempt N in Ns* in the status bar until it is back. The three-attempt limit still applies to the initial connection, and authentication errors still stop immediately.
- **Incremental table updates.** New events are appended to the table and re-ordered in place instead of clearing and re-adding every row each second. With 5,000 visible rows a tick dropped from ~330 ms to ~45 ms (Python + render). The buffer merge is now O(n) instead of a full re-sort. Full rebuilds still happen on filter changes, when a second firewall policy appears (rule-info rendering changes), and periodically to trim the table back to the row limit.
- `load_env` (UTF-8 with latin-1 fallback) now lives once in `helpers.py`; the wizard and the viewer share it.

### Fixed

- **`EVENT_HUB_START_POSITION=earliest` delivered nothing.** The SDK expects `"-1"` for the beginning of the stream; the app passed `"@earliest"`, which the SDK treated as a raw offset that matched no event. Found while testing against a lab firewall.
- **Legacy `AzureFirewallDNSResolutionFailureLog` records** (category `AzureFirewallNetworkRule`) were counted as parse errors. They are now rendered like their structured counterpart `AZFWFqdnResolveFailure`: category `DnsFailure`, action `ResolveFail`, with FQDN, error text and the policy » rule collection group » rule collection » rule path.
- **Parser consistency.** Structured `AZFWDnsQuery` names no longer carry the trailing dot (`ifconfig.me.` → `ifconfig.me`, matching the legacy parser), and rows without ports (ICMP) show `-` instead of an empty port.
- **Deployment fallback categories** no longer list the non-existent `AZFWDnsProxy`; `AZFWFqdnResolveFailure` is included instead.
- **`Escape` now closes dialogs.** The app-level *Clear Filters* binding was registered with priority, which Textual resolves before modal screens — so `Escape` never reached the Detail, Update, Error or Connecting dialog. The binding is now a regular one; it still clears the filters from the main screen, including while a filter input is focused.
- **Local time on Python 3.10.** Azure timestamps carry seven fractional-second digits, which `datetime.fromisoformat` only accepts from Python 3.11 on; on 3.10 the Time column silently fell back to the raw UTC string. Fractions are now trimmed before parsing.
- **`q` inside the detail dialog no longer quits the app.** After the dialog closed, the key event bubbled on to the app's quit binding. Dialog key handlers now stop the event. Likewise `Escape` in a dialog no longer clears the filters underneath.

## [0.3.0] - 2026-05-30

This release adds passwordless Entra ID authentication, better Azure Firewall log parsing, a more polished live viewer experience, and a full Textual setup wizard.

### Added

- **Entra ID (passwordless) authentication** via `DefaultAzureCredential`, alongside the existing SAS connection string flow. Huge thanks to [@kyjones03](https://github.com/kyjones03) for providing this.
- **Full Textual setup wizard** replacing the old line-based prompts, with a grouped Welcome screen, confirmation dialogs, and a dedicated auth-method screen for choosing between Entra ID and SAS.
- **New Event Hub deployment improvements** — the wizard can create Event Hub resources, configure Azure Firewall diagnostic settings, and for Entra ID flows attempt to assign the *Azure Event Hubs Data Receiver* role.
- **Auth-rule discovery** — when SAS auth is picked, the wizard scans for a reusable Listen auth rule and only offers to create a new one, after explicit confirmation, if none exists.
- **`AZFWFqdnResolveFailure` parser** — resolution failures are surfaced as `AppRule` rows with action `ResolveFail`, including the failed FQDN and error message.
- **Hide DNS toggle** in the filter bar, enabled by default, to suppress noisy `DnsQuery` rows
- **Screenshot binding** — `Ctrl+S` saves an SVG snapshot of the current TUI view.
- **Visible-row counter** in the status bar that activates whenever a filter is in effect; the *Skipped* counter is hidden when nothing was skipped.
- **Styled rule-info segments** — Policy » RuleCollectionGroup » RuleCollection » Rule is rendered with progressively stronger styling for easier scanning.
- **New default theme** and a distinctive color for `DnsQuery` rows.

### Changed

- Legacy `AzureFirewallDnsProxy` log records are now normalized to the `DnsQuery` category so users see a single display name regardless of diagnostic mode.
- **Viewer extracted into its own `viewer/` package** with dedicated modules for the app, configuration, streaming, and update checks.
- **Setup wizard restructured** into a dedicated `setup/` package with separate modules for screens, Azure operations, services, and utilities.
- `Ctrl+P` is now reserved for **Pause/Resume**; the built-in command palette binding was removed so the shortcut also works while a filter input is focused.
- Build and runtime dependency minimums were updated to the versions required by the new wizard, viewer, and Entra ID support.

### Fixed

- DNS proxy `action` values now correctly show the DNS response code, such as `NOERROR` or `NXDOMAIN`, instead of unrelated trailing query data.
- Legacy parser data extraction was reworked for `AzureFirewallNetworkRule`, `AzureFirewallApplicationRule`, `AzureFirewallNatRule`, and `AzureFirewallDnsProxy`.
- Status-bar `visible_count` is now reset when the log table is cleared, avoiding stale `Events (filtered): N/0` output.
- Screen stack handling is now correct when the streaming worker is cancelled or fails while the *Update available* dialog is shown above the connecting splash.
- Streaming no longer leaks `DefaultAzureCredential` instances on exception paths.
- `AsyncioRequestsTransport` is used for the Entra ID credential to avoid event-loop conflicts.
- Resource Graph response parsing was fixed for the ARM permission check, and receive-permission matching now includes parent-scope role assignments.
- Several UI regressions were fixed, including row sorting, table row handling, auto-scroll behavior, clear-filter behavior, header-row selection, and the update-check naming collision with Textual’s internal `flush` method.

## [0.2.1] - 2026-05-11

### Added

- **Update check on startup** — the app checks for a newer GitHub release on launch and shows a dialog linking to the release page.
- **Version display in title bar** — the current version is read from `version.txt` and shown in the TUI title.

### Changed

- `helpers.py` and `dialogs.py` extracted from `main.py` for better maintainability.

### Fixed

- Windows crash when `.env` was saved with cp1252 encoding instead of UTF-8.

[Full diff](https://github.com/cloudchristoph/az-firewall-watch/compare/v0.2.0...v0.2.1)

## [0.2.0] - 2026-05-09

### Added

- **Row detail dialog** — press `Enter` on any log row to see all parsed fields (time UTC + local, category, protocol, source, destination, action, firewall policy, rule collection group, rule collection, rule, extra info).
- **Category colour coding** — NetworkRule, AppRule, NATRule, DnsQuery, IDPS and ThreatIntel each get a distinct colour in the table.
- **Port filter** — new filter input for destination port next to the existing filters.
- **Pause / resume** — shortcut changed to `Ctrl+P` (works even when a filter input is focused); the status bar is also clickable to toggle pause, and the paused state is shown with a distinct background colour.
- **Connection dialog** — shows namespace and hub name (never the key); keeps the spinner running after a successful probe and dismisses automatically once the first real log event arrives.
- **Error dialog** — distinguishes auth errors (bad credentials) from network errors with specific hints.

### Changed

- DnsQuery rows now show the query type (`A`, `AAAA`, `MX`, …) in the Protocol column and port `53` in the Port column.
- `»` separator used consistently across all rule types in the Policy column.
- Time column shows local time in `YYYY-MM-DD HH:MM:SS` format instead of the raw UTC ISO string.
- Status bar shows `Connected` instead of perpetual `Connected — waiting for events`.

[Full diff](https://github.com/cloudchristoph/az-firewall-watch/compare/v0.1.0...v0.2.0)

## [0.1.0] - 2026-05-09

### Added

- Initial public release: streaming TUI for Azure Firewall logs from Event Hubs with filtering, search, and prebuilt binaries for Linux (x86_64), macOS (Apple Silicon) and Windows.

[Full diff](https://github.com/cloudchristoph/az-firewall-watch/commits/v0.1.0)

[Unreleased]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/cloudchristoph/az-firewall-watch/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/cloudchristoph/az-firewall-watch/releases/tag/v0.3.0
[0.2.1]: https://github.com/cloudchristoph/az-firewall-watch/releases/tag/v0.2.1
[0.2.0]: https://github.com/cloudchristoph/az-firewall-watch/releases/tag/v0.2.0
[0.1.0]: https://github.com/cloudchristoph/az-firewall-watch/releases/tag/v0.1.0
