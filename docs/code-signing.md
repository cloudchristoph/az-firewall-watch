# Code signing policy

## Windows

The Windows binary of Azure Firewall Watch will be signed with a certificate issued to
the SignPath Foundation, which provides free code signing for open source projects.
Signing starts with the first release after the project is approved; until then the
binary is unsigned (see [Blocked by your organisation's security policy?](getting-started.md#blocked-by-your-organisations-security-policy)).

> Free code signing provided by [SignPath.io](https://signpath.io), certificate by
> [SignPath Foundation](https://signpath.org).

## macOS

The macOS binary (`az-firewall-watch` inside `az-firewall-watch-macos.tar.gz`) is signed
with an Apple Developer ID Application certificate (with Hardened Runtime and a secure
timestamp) and notarized by Apple during the `Release binaries` workflow. Gatekeeper
verifies the notarization ticket online on first launch, so no quarantine workaround is
needed.

## What is signed

- `az-firewall-watch.exe` from a GitHub release (Windows, via SignPath Foundation once
  approved; winget installs this file).
- `az-firewall-watch` inside `az-firewall-watch-macos.tar.gz` (macOS Apple Silicon,
  signed with Developer ID and notarized by Apple; the Homebrew cask installs this file
  on macOS).
- The Linux archives (`az-firewall-watch-linux.tar.gz` and
  `az-firewall-watch-linux-arm64.tar.gz`) are not signed.

Every binary is built from this repository by the `Release binaries` workflow on
GitHub-hosted runners. Every release also carries
[build provenance attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
for all binaries, so you can check that a file was built by this repository's workflow:

```bash
gh attestation verify az-firewall-watch.exe --repo cloudchristoph/az-firewall-watch
```

## Roles

| Role      | Who                                                      | Does                                      |
| --------- | -------------------------------------------------------- | ----------------------------------------- |
| Author    | [cloudchristoph](https://github.com/cloudchristoph)      | changes the code                          |
| Reviewer  | [cloudchristoph](https://github.com/cloudchristoph)      | reviews pull requests                     |
| Approver  | [cloudchristoph](https://github.com/cloudchristoph)      | approves every signing request by hand    |

Everyone with a role uses multi-factor authentication on GitHub and SignPath.

## Privacy

Azure Firewall Watch reads logs from your own Event Hub and, for the policy context, from
Azure Resource Manager, with the credentials you sign in with. It talks to these hosts only:

- your Event Hub namespace and the Microsoft Entra sign-in endpoints, to stream logs;
- `management.azure.com`, to read firewall, policy and IP group definitions;
- `api.github.com`, to check whether a newer release exists (no logs or credentials are sent).

The update check is the only request to a host you did not configure. It asks for the
latest release and sends only a `User-Agent` with the app version; GitHub sees your IP
address, as with any web request. The setup wizard
says so on its first screen, and `UPDATE_CHECK=off` in `.env` or `--no-update-check`
turns it off (see [Configuration](configuration.md)).

Apart from that release check, it sends nothing to the author or to any other third party,
and no logs, resource definitions or credentials leave your machine. On its own, the app
writes two things:

- the `.env` with your connection settings: next to the binary, or in the user config
  directory when winget or Homebrew installed it (`%LOCALAPPDATA%\az-firewall-watch\`,
  `~/Library/Application Support/az-firewall-watch/`, `~/.config/az-firewall-watch/`);
- a cache of ARM responses in the operating system's per-user cache directory (on Windows
  `%LOCALAPPDATA%\az-firewall-watch\Cache`).

On request it also saves a screenshot of the screen (`Ctrl+S`) as an SVG file to your
Downloads folder. Delete any of these at any time. The binary makes no other system changes and needs no
installer: delete the file, or run `winget uninstall cloudchristoph.az-firewall-watch` or
`brew uninstall --cask --zap az-firewall-watch`.
