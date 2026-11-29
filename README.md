# YAS Control One Portable v0.6.3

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
