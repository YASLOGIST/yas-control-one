# YAS Control One Portable v0.4.0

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

## Device enrollment and execution

Pairing is explicit, authenticated, and separate from installation. The target must already be running a compatible **restricted SSH forced-command agent**, with your owner public key authorized on that device, and its host fingerprint independently verified.

```sh
yasctl pair imac --host TAILSCALE_IP --user DEVICE_USERNAME --identity ~/.ssh/YOUR_PRIVATE_KEY --fingerprint SHA256:TRUSTED_HOST_FINGERPRINT
yasctl devices
yasctl status imac
yasctl run imac 'printf hello'
```

The target agent receives a **pending request**, shows the exact requested command to the local device owner, and requires *Allow Once*. Only then does the agent execute with the device user's existing privileges and return an output/result. Denial, expiration and interrupted states are reported as such.

To poll a ticket explicitly:

```sh
yasctl result imac TICKET_ID
```

No root privileges, credential sharing, automatic SSH host-key trust, system-protection bypass, or unreviewed remote command execution are part of this client. Device-side approval is implemented in the YAS Control One iMac pilot; an installer and verified agent acceptance for arbitrary new macOS/Linux/Windows targets are still outstanding. Do not claim arbitrary-device control until each target is actually enrolled.

## Current acceptance scope

- **Portable CLI:** Python 3.9/3.14 tested on MacBook Pro.
- **MCP:** handshake, tools and safety rejection tested.
- **Remote command protocol:** MacBook Pro → iMac authenticated SSH; submission, GUI approval request and denial tested.
- **MacBook GUI/AI Hands:** available separately in the full local YAS Control One installation.
- **Windows:** installer and CLI provided; full local and remote acceptance **not yet verified**.
- **General remote agent bootstrap:** not included in this public package yet.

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
