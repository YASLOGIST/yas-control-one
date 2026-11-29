# YAS Control One Portable v0.9.0

One install, one standard tool interface, explicit consent for all actions.

**This public repository contains the portable CLI only — no user's keys, device settings, passwords, or company-internal source.**

## Install

Requires **Python 3.9+**. macOS / Linux also requires `curl`. No `sudo` or paid plan is required.

### macOS and Linux

```sh
curl -fsSL https://raw.githubusercontent.com/YASLOGIST/yas-control-one/main/install.sh | sh
```

Then open a new Terminal if needed and run `yasctl version`. Installer refuses to overwrite an existing `yasctl` unless the user deliberately sets `YASCTL_OVERWRITE=1`. If another application already owns that name, review the existing installation before replacing it.

### Windows PowerShell

```powershell
irm https://raw.githubusercontent.com/YASLOGIST/yas-control-one/main/install.ps1 | iex
```

Requires the Python launcher (`py -3`) or `python` in PATH. Installer adds a user-level `yasctl.cmd` to the PATH for new PowerShell/Terminal windows. Windows support still requires real-device acceptance testing.

## Connect an AI

```sh
yasctl config
yasctl mcp
```

`yasctl config` prints a local **MCP stdio** configuration. Paste it into any AI application that supports launching local MCP servers. Restart that application to refresh tools.

A cloud ChatGPT chat, an AI app without MCP/tool-call support, or a phone model does **not** automatically gain a connection to a local device by merely installing this CLI. It requires a supported integration or an explicitly configured bridge. This tool does **not** open a public listening port.

Available tools:
- `yas_devices`: list enrolled devices.
- `yas_device_status`: read live local or enrolled agent status.
- `yas_submit_command`: local command with interactive consent, or remote command request awaiting device consent.
- `yas_command_result`: poll actual remote result; never assume a submitted command ran.

## AI in the Terminal

Uses a model with **function/tool calling**:

```sh
yasctl ask "Show the current operating system" --model qwen2.5-coder:7b
```

Default provider is local Ollama at `127.0.0.1:11434`. For an OpenAI-compatible API endpoint:

```sh
export OPENAI_API_KEY=...  # Use your private shell session or credential manager
yasctl ask "Inspect the local environment" --provider openai-compatible --model MODEL --endpoint https://YOUR_PROVIDER/v1/chat/completions
```

This is optional; do not upload or commit API keys. Avoid feeding sensitive command outputs to cloud providers without reviewing their handling policies.

## v0.9.0 — Persistent scoped controller trust (30 days by default)

An owner can grant **ongoing** device consent to one exact, already-paired
Ed25519 controller **on the target machine**. This is not global root,
screen-sharing, remote shell or system-level authorization.

\`\`\`sh
# On the iMac itself; the controller key ID comes from the exact bound
# "YAS-Control-One-Approved-<64 hex characters>" SSH key comment:
yasctl trust enable --controller CONTROLLER_ID --days 30 --confirm-owner
yasctl trust status --controller CONTROLLER_ID
yasctl trust disable --controller CONTROLLER_ID

# On the paired MacBook (read-only SSH-pinned query):
yasctl trust status --device imac-secure
\`\`\`

While active, this skips repeating Allow Once **only** for:
- system.inspect and process.list (read-only);
- app.launch for approved app bundle IDs (by default
  com.apple.TextEdit, com.apple.calculator, com.apple.Preview);
- exact non-shell terminal argument arrays for
  \`/usr/bin/id\`, \`/usr/bin/uname -a\`, \`/usr/bin/uptime\`,
  \`/usr/bin/sw_vers\`, or \`/usr/bin/whoami\`.

The grant is pinned to an existing SSH-authorized controller key, target
device identity and user account, expires automatically after 30 days
(adjustable 1–90 days), and can be disabled locally without a prompt.
Each delegated operation must be recorded in a private, mode-0600 audit
log *before execution*. If logging fails, the operation is denied.
Revoking that controller's SSH key makes the grant immediately invalid.

**Always separately approved:** arbitrary terminal commands, app.quit,
process.terminate, unstructured shell requests, privilege changes and all
operations outside the exact app/argv allowlists. The native OS may still
demand its own permissions. A remote agent can read delegation status
but **cannot remotely grant or extend** delegation over its restricted
SSH command channel. Owner authorization of initial grant is explicit
with \`--confirm-owner\`; record it only after the owner authorizes
the change on their own machine.

## v0.8.3 — No-response is not denial

macOS consent now returns an explicit `TIMEOUT` when the 35-second
AppleScript dialog expires. The protected diagnostic audit classifies
this as `EXPIRED` with reason `OSASCRIPT_TIMEOUT`. An actual click
on Deny remains `DENY`; only a deliberate Allow Once may authorize
enrollment. Neither expiry nor denial installs a controller key.

## v0.8.2 — Evidence-backed consent diagnostics

On the target Mac, run \`yasctl pairing-audit\` to inspect the last
25 *sanitized* records from its private mode-0600
\`pairing-audit.jsonl\` file. The log includes stage, reason code and Unix
timestamp, but **never** an invitation token, full public key, command,
host address or raw AppleScript stdout/stderr.

Run \`yasctl consent-check\` locally to exercise exactly the same
foreground owner-dialog code as a pairing request, **without changing**
SSH keys, agents or privileges. This does not count as approving pairing.
Actual pairing still requires a separate Allow Once prompt.

An enrollment now records validation, owner consent outcome, authorization
start and authorization result separately. Thus \`ALLOW_ONCE\` followed
by \`WORKER_INSTALL_FAILURE\` proves the owner clicked successfully but the
agent installation failed. \`OS_TIMEOUT\`, \`DENY\`, \`SCRIPT_ERROR\`
and \`BAD_RESPONSE\` distinguish UI failures without exposing secrets.

The server still returns a generic rejection to an untrusted HTTP
caller. If the private audit cannot record an approval, authorization is
**denied** rather than proceeding silently. Existing legacy SSH
restrictions, command-scoped approval and fallback iMac agent remain
unchanged.

## v0.8.1 — Foreground macOS owner-approval dialogs

Mac owner consent was not reliably visible when a terminal/remote-launched
AppleScript application stayed in the background. The native AppleScript
consent routine now invokes \`activate\` before \`display dialog\`, and
captures the dialog result explicitly. This does **not** approve any
action automatically; the user still must press **Allow Once** before the
35-second local deadline. Denial and timeout remain fail-closed.

## v0.8.0 — Explicit user-level app, process and terminal controls

Typed actions reduce shell ambiguity and provide **observable receipts**:

\`\`\`sh
yasctl capabilities local
yasctl action local --stdin
# Paste: {"kind":"system.inspect"} then Enter. Nothing is put in process argv.
yasctl action local '{"kind":"process.list","limit":20}'
yasctl action DEVICE '{"kind":"app.launch","app_id":"com.apple.Safari"}'
yasctl action DEVICE '{"kind":"app.quit","app_id":"com.apple.Safari"}'
yasctl action DEVICE '{"kind":"process.terminate","pid":1234,"expected":"AppName"}'
yasctl action DEVICE '{"kind":"terminal.argv","argv":["/usr/bin/id"]}'
yasctl action DEVICE '{"kind":"terminal.argv","argv":["/usr/bin/ls","-la"]}' --no-wait
\`\`\`

The native macOS app uses the private \`--stdin\` route automatically, so
the full JSON action payload is not exposed in Terminal process arguments.
The positional JSON form remains available for compatibility; avoid it for
sensitive arguments.

**Scope and protections:** Every action needs owner approval on the
executing device; a remote operation is only PENDING until the owner
accepts and the controller retrieves a DONE receipt. The target worker
does not run a shell for typed operations: argument arrays are passed
directly to the OS. Process TERM signals require a matching current-user
UID and expected executable name; they **never confer root access**.
Application launch/quit replies explicitly distinguish OS *dispatch*
from confirmed application lifecycle. There is no unconditional OS/TCC
permissions grant, no new privileged helper, no new remote SSH shell.

The local Ollama/OpenAI-compatible AI tool router prefers the new
\`yas_typed_action\` for determinism and checks \`state\`, \`exit_code\`,
and \`verification\` before describing outcomes. The unified MCP gateway
exposes \`fleet_yas_structured_action\` only in full mode; read-only
clients may inspect \`fleet_yas_device_capabilities\`.

Current platform scope: macOS and graphical Linux as consent-gated SSH
*targets*; Windows can use the portable controller and local read-only
or user-level argv actions with interactive Terminal approval. macOS
bundle-id app control is most fully supported. Physical new-device pairing
and permission prompts remain separate acceptance gates.

## v0.7.0 — Two-sided, audited device unpairing

A **newly paired** controller can request revocation without acquiring
general-purpose shell permissions on the target:

\`\`\`sh
yasctl unpair DEVICE
yasctl unpair DEVICE --status
\`\`\`

1. The controller writes a private, durable **PENDING** intent **before**
   contacting the target. While this intent remains active, subsequent
   controller-originated commands for that device are blocked.
2. The target's SSH forced command binds each new enrollment to the
   exact Ed25519 controller key ID (SHA-256). A dedicated user-session
   worker prompts the **target device owner** to revoke this specific key.
3. If approved within 120 seconds, the worker removes only the matching
   \`authorized_keys\` line, cancels this controller's pending requests,
   and writes an auditable REVOKED receipt. Other controllers' keys stay.
4. The original authenticated SSH session receives the receipt even after
   its own key is removed. Only after verifying the receipt does the
   controller remove its own per-device registry/known-host entry.
   Its private key is **shared with other enrolled devices and is kept**.

The portable MCP tool \`yas_request_unpair\` also requires a **separate
local confirmation** on the controller, before target-owner consent.
No operation is considered successful based solely on local deletion.

If the SSH connection drops, the key-removal result is **UNCONFIRMED**:
the local registry is preserved and all further commands via this
controller are blocked. An interrupted/failed key rewrite remains
fail-closed. Such cases need owner-assisted reconciliation on the target;
this version does **not** automatically erase keys or declare remote
revocation successful during a network outage.

**Compatibility:** pre-v0.7.0 legacy forced-command keys have no bound
controller ID, and cannot use this new protocol. The existing iMac pilot
link and agent are unchanged. Physical on-device approval of a newly
paired agent is still an acceptance gate; automated tests simulate
owner consent and verify real filesystem changes in isolation.

## Security hardening in v0.6.3

Before transmitting the one-time enrollment secret or sending an SSH controller
key, the controller independently scans the target's Ed25519 SSH host identity
and verifies its SHA-256 fingerprint against the signed-invitation claim.
A mismatch aborts without installing or authorizing a controller. This is
**SSH identity pinning**, not a certificate or proof of trusted ownership:
you must still obtain the invitation from the intended device and approve
pairing on the target.

On the target, requests have a hard deadline. The agent checks that deadline
both *before showing owner consent* and *after consent returns, before running
anything*. If the request expired during a slow prompt, it becomes EXPIRED
and is **never executed**, even if the owner pressed Allow Once.

The old command-scoped iMac integration is intentionally unchanged. This
release affects new portable-agent enrollments and portable-agent requests;
a physical-target owner acceptance test remains necessary.

## One-code device enrollment on macOS and graphical Linux

First, install this same portable CLI on the **target** Mac or graphical Linux workstation. The target must already have Tailscale connected and **Remote Login (SSH)** enabled with its owner's authorization. The installer does not grant administrator rights or enable Remote Login automatically.
**Linux target requirements:** an interactive graphical desktop with \`zenity\`,
a working \`systemctl --user\` (systemd user manager), and SSH server already
enabled by the owner. The Linux agent runs as that ordinary user with a 10-second
systemd timer. Headless/unavailable GUI approval is **denied**. These prerequisites
are not silently installed or elevated by YAS Control One.


On the **target Mac/Linux workstation**, run:

```sh
yasctl invite --name imac
```

This opens a **temporary, Tailscale-bound local invitation service** (3-minute expiry). It displays a one-use `yas1:` code and waits for the device owner to authorize the new controller. The invitation contains a fresh 256-bit secret and the device's SSH host fingerprint. Do not share the code publicly.

On the **controller**, paste the invitation into the **Add Device** field of YAS Control One. For a safer Terminal workflow that keeps the temporary secret out of shell history and the process argument list, run:

```sh
yasctl enroll --stdin
```

Paste the complete `yas1:` code on the next input line and press Enter. The older positional form remains temporarily available for compatibility, but **do not paste pairing secrets directly into the command line** because they can appear in process listings or shell history. GUI clients should pipe the invitation to stdin rather than pass it as a process argument.

On the target, inspect the controller SSH public key and press **Allow Once**. The target then installs a restricted *forced-command* SSH key and a normal-user macOS LaunchAgent or Linux systemd user timer (10-second polling) without root privileges. The controller validates the host fingerprint and the remote agent, and registers the device only after those checks pass. The initial SSH pairing and agent installation therefore require no manual editing of `authorized_keys` or host-key files.

```sh
yasctl devices
yasctl status imac
yasctl run imac 'printf hello'
```

**Every subsequent remote command still requires its own Allow Once on the target.** The one-time pairing approval does not authorize unattended execution. Each request has its own ticket, deadline and result; failure or denial cannot be interpreted as success.

The macOS target's invitation listener binds to its Tailscale IPv4 address (not public LAN); controller HTTP proxy use is disabled for pairing. Tailscale WireGuard provides in-network encryption. A pairing invitation is sensitive: anyone with that code who can reach the device over your tailnet can request enrollment, but the device owner must still approve it locally.

## Manual enrollment fallback

The previous explicit SSH method remains available for already-configured, restricted agents:

```sh
yasctl pair imac --host TAILSCALE_IP --user DEVICE_USERNAME --identity ~/.ssh/YOUR_PRIVATE_KEY --fingerprint SHA256:TRUSTED_HOST_FINGERPRINT
```

This is an advanced fallback, not the normal onboarding route.

## Current acceptance scope

- **Portable CLI:** Python 3.9/3.14 tested on MacBook Pro; six GitHub Actions cross-platform acceptance jobs.
- **MCP:** handshake, tools and safety rejection tested.
- **Remote command protocol:** MacBook Pro → iMac authenticated SSH; submission, GUI approval request and denial tested.
- **MacBook GUI/AI Hands:** available separately in the full local YAS Control One installation.
- **Windows:** installer and CLI provided; full local and remote acceptance **not yet verified**.
- **Device agent onboarding:** consent-gated installer implemented for macOS
and graphical Linux with systemd+zenity. iMac GUI-prompt and explicit denial
were verified on a real device. Linux agent execution and service installation
were unit-tested but not yet accepted on a physical Linux target.
Windows remains a portable controller, not a supported target agent.

## Design

- Python standard library, one `yasctl.pyz` artifact, user-local install.
- Owner terminal prompt for local CLI actions, platform approval for supported MCP GUI sessions.
- Pinned SSH host keys and dedicated per-device identities; no password or remote port forwarding.
- Remote commands are **submitted**, not directly executed; the target device controls approval.
- Default safety behavior is to **deny** when approval is unavailable.

## Verify locally

```sh
python3 -m unittest discover -s tests -v
python3 yasctl.pyz version
```

Code is available for inspection in `src/__main__.py`; tests live under `tests/`. Check the downloaded artifact digest against `yasctl.sha256` before running when using manual downloads.
