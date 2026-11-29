#!/usr/bin/env python3
"""YAS Control One — portable stdlib CLI, MCP gateway, and device router.

Supported on Python 3.9+ (macOS/Linux/Windows).
Local tool execution requires an owner confirmation. Remote command execution
requires device-side explicit consent by the independently installed SSH agent.
Never ships a key, credential, public HTTP listener, or privileged daemon.
"""
import argparse
import base64
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

VERSION = "0.9.0"
PROTOCOL = "2025-11-25"
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}\Z")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,249}\Z")
USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
FP = re.compile(r"SHA256:[A-Za-z0-9+/]{36,48}\Z")
ID = re.compile(r"[a-f0-9]{32}\Z")
BUDGET = 1200
OUTPUT_CAP = 16_000


def config_root():
    explicit = os.getenv("YASCTL_CONFIG_DIR")
    if explicit:
        return Path(explicit).expanduser()
    if os.name == "nt":
        base = Path(os.getenv("LOCALAPPDATA") or Path.home())
        return base / "YASControlOne"
    return Path(os.getenv("XDG_CONFIG_HOME") or (Path.home() / ".config")) / "yas-control-one"


def private_dir(p):
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    if p.is_symlink() or not p.is_dir():
        raise ValueError("unsafe_config_directory")
    if os.name != "nt":
        p.chmod(0o700)


def atomic_json(p, obj):
    private_dir(p.parent)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".yasctl-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            if os.name != "nt":
                os.fchmod(f.fileno(), 0o600)
            json.dump(obj, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load_pairs():
    path = config_root() / "devices.json"
    if not path.exists():
        return {}
    if path.is_symlink():
        raise ValueError("unsafe_device_registry")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or len(data) > 50:
        raise ValueError("invalid_registry")
    return data


def list_devices():
    import revocation_client
    pairs = load_pairs()
    return [{"device": "local", "platform": platform.system(), "mode": "approval-per-command"}] + [
        {"device": name, "host": data["host"], "user": data["user"],
         "transport": "pinned-ssh", "mode": "device-consent",
         "revocation": revocation_client.status(name)["state"]}
        for name, data in sorted(pairs.items())]


def ssh_host_fingerprint(known_file):
    r = subprocess.run(["ssh-keygen", "-lf", str(known_file)],
                       capture_output=True, text=True, timeout=7)
    if r.returncode != 0:
        raise ValueError("host_fingerprint_unavailable")
    found = re.findall(r"SHA256:[A-Za-z0-9+/]+", r.stdout)
    if len(found) != 1:
        raise ValueError("ambiguous_host_key")
    return found[0]


def host_keyscan(host):
    if not HOST.fullmatch(host) or host.startswith("-"):
        raise ValueError("invalid_host")
    r = subprocess.run(["ssh-keyscan", "-T", "7", "-t", "ed25519", host],
                       capture_output=True, text=True, timeout=12)
    candidates = [line for line in r.stdout.splitlines()
                  if line and not line.startswith("#") and " ssh-ed25519 " in line]
    if len(candidates) != 1:
        raise ValueError("host_identity_unavailable")
    return candidates[0] + "\n"


def pair_device(name, host, user, identity, fingerprint):
    if not NAME.fullmatch(name) or name == "local":
        raise ValueError("invalid_device_name")
    if not HOST.fullmatch(host) or host.startswith("-") or not USER.fullmatch(user):
        raise ValueError("invalid_host_or_user")
    if not FP.fullmatch(fingerprint):
        raise ValueError("invalid_host_fingerprint")
    key = Path(identity).expanduser().resolve()
    if not key.is_file():
        raise ValueError("identity_not_found")
    if os.name != "nt" and key.stat().st_mode & 0o077:
        raise ValueError("identity_not_private")
    registry = load_pairs()
    if name in registry:
        raise ValueError("already_paired")
    root = config_root()
    private_dir(root)
    known = root / ("host_" + name + ".known_hosts")
    if known.exists():
        raise ValueError("known_hosts_already_exists")
    line = host_keyscan(host)
    with known.open("x", encoding="utf-8") as f:
        f.write(line)
    if os.name != "nt":
        known.chmod(0o600)
    try:
        if ssh_host_fingerprint(known) != fingerprint:
            raise ValueError("untrusted_host_fingerprint")
        new = {"host": host, "user": user, "key": str(key),
               "known_hosts": str(known), "fingerprint": fingerprint}
        response = ssh_request_with_data(new, "yas-one status")
        if response.get("remote_shell") is not False or response.get("remote_write") is not False:
            raise ValueError("remote_agent_not_restricted")
        registry[name] = new
        atomic_json(root / "devices.json", registry)
        return {"paired": name, "status": response, "device_consent": True}
    except Exception:
        if known.exists():
            known.unlink()
        raise


def ssh_request_with_data(device, command, *, timeout=15):
    key = Path(device["key"])
    known = Path(device["known_hosts"])
    if not key.is_file() or not known.is_file() or known.is_symlink():
        raise ValueError("pairing_files_unavailable")
    if ssh_host_fingerprint(known) != device["fingerprint"]:
        raise ValueError("host_identity_changed")
    args = [
        "ssh", "-F", os.devnull, "-T", "-i", str(key),
        "-o", "UserKnownHostsFile=" + str(known),
        "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no", "-o", "ConnectTimeout=7",
        "-o", "RequestTTY=no", "-o", "ForwardAgent=no",
        "-o", "ClearAllForwardings=yes",
        device["user"] + "@" + device["host"], command
    ]
    try:
        run = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("ssh_unavailable")
    if len(run.stdout) > OUTPUT_CAP or len(run.stderr) > OUTPUT_CAP:
        raise ValueError("response_too_large")
    try:
        body = json.loads(run.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("invalid_device_response")
    if not isinstance(body, dict) or body.get("ok") is not True or run.returncode:
        raise ValueError("device_denied_request")
    return body


def device_request(device, command):
    pairs = load_pairs()
    if device not in pairs:
        raise ValueError("device_not_paired")
    import revocation_client
    if revocation_client.blocked(device):
        raise ValueError("device_revocation_pending_commands_blocked")
    return ssh_request_with_data(pairs[device], command)


def submit(device, command):
    if device == "local":
        return run_local(command)
    if not isinstance(command, str) or not command.strip() or len(command) > BUDGET:
        raise ValueError("invalid_command")
    payload = {"id": uuid.uuid4().hex, "command": command}
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    if len(encoded) > 4096:
        raise ValueError("request_too_large")
    result = device_request(device, "yas-one submit " + encoded)
    if result.get("id") != payload["id"] or result.get("state") != "PENDING":
        raise ValueError("remote_submit_not_acknowledged")
    return result


def action_capabilities(device="local"):
    import structured_actions
    if device == "local":
        return {"ok": True, "device": "local", **structured_actions.capabilities()}
    return device_request(device, "yas-one capabilities")


def submit_action(device, action):
    import structured_actions
    item = structured_actions.validate(action)
    if device == "local":
        if not consent_local(structured_actions.approval_text(item)):
            return {"ok": False, "device": "local", "state": "DENIED",
                    "approval": "OWNER_REQUIRED", "kind": item["kind"]}
        outcome = structured_actions.execute(item)
        return {"ok": outcome["completed"], "device": "local",
                "state": "DONE", "kind": item["kind"],
                "exit_code": outcome["exit_code"], "action_result": outcome,
                "verification": outcome["verification"]}
    ticket = uuid.uuid4().hex
    payload = {"id": ticket, "action": item}
    encoded = base64.urlsafe_b64encode(json.dumps(
        payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
    if len(encoded) > 4096:
        raise ValueError("action_request_too_large")
    result = device_request(device, "yas-one action " + encoded)
    if result.get("id") != ticket or result.get("state") != "PENDING":
        raise ValueError("remote_action_not_acknowledged")
    return result


def poll(device, ticket):
    if device == "local" or not isinstance(ticket, str) or not ID.fullmatch(ticket):
        raise ValueError("invalid_ticket")
    result = device_request(device, "yas-one result " + ticket)
    if result.get("id") != ticket or result.get("state") not in (
        "PENDING", "PROMPTING", "RUNNING", "DONE", "DENIED", "EXPIRED", "INTERRUPTED", "CANCELLED"
    ):
        raise ValueError("remote_result_invalid")
    return result


def wait(device, ticket, seconds=100):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        result = poll(device, ticket)
        if result["state"] in {"DONE", "DENIED", "EXPIRED", "INTERRUPTED", "CANCELLED"}:
            return result
        time.sleep(2)
    return {"ok": False, "device": device, "id": ticket, "state": "UNCONFIRMED_TIMEOUT",
            "execution_verified": False}


def consent_local(command):
    if not isinstance(command, str) or not command.strip() or len(command) > BUDGET:
        return False
    if sys.stdin.isatty():
        print("\nDevice: LOCAL (" + platform.node() + ")\nProposed command:\n" + command)
        return input("Type ALLOW to execute once: ").strip() == "ALLOW"
    if platform.system() == "Darwin":
        script = (
            'on run argv\n'
            'try\n'
            'display dialog (item 1 of argv) with title "YAS Control One - Local Approval" '
            'buttons {"Deny", "Allow Once"} default button "Deny" '
            'cancel button "Deny" giving up after 30\n'
            'if gave up of result then return "DENIED"\n'
            'if button returned of result is "Allow Once" then return "ALLOW"\n'
            'on error\nreturn "DENIED"\nend try\nend run')
        try:
            run = subprocess.run(["osascript", "-e", script, command],
                                 stdin=subprocess.DEVNULL, capture_output=True,
                                 text=True, timeout=38)
            return run.returncode == 0 and run.stdout.strip() == "ALLOW"
        except (OSError, subprocess.TimeoutExpired):
            return False
    if platform.system() == "Linux" and shutil.which("zenity") and os.getenv("DISPLAY"):
        try:
            r = subprocess.run(["zenity", "--question", "--title=YAS Control One",
                                "--text=Approve this local command once?\n" + command[:700]],
                               stdin=subprocess.DEVNULL, timeout=30)
            return r.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False
    # Windows and unsupported/headless desktops fail closed until a native
    # approval interface is available. Interactive Terminal consent still works.
    return False


def run_local(command):
    if not consent_local(command):
        return {"ok": True, "device": "local", "state": "DENIED", "approval": "OWNER_REQUIRED"}
    if platform.system() == "Windows":
        shell = ["cmd.exe", "/d", "/c", command]
    else:
        shell = [os.environ.get("SHELL") or "/bin/sh", "-c", command]
    try:
        run = subprocess.run(shell, cwd=str(Path.home()), stdin=subprocess.DEVNULL,
                             capture_output=True, timeout=25)
        return {"ok": True, "device": "local", "state": "DONE",
                "exit_code": run.returncode,
                "stdout": run.stdout[:OUTPUT_CAP].decode("utf-8", "replace"),
                "stderr": run.stderr[:OUTPUT_CAP].decode("utf-8", "replace")}
    except subprocess.TimeoutExpired:
        return {"ok": True, "device": "local", "state": "DONE",
                "exit_code": 124, "stdout": "", "stderr": "Timed out"}


def mcp_tools():
    device = {"type": "string", "description": "local or a previously paired device name"}
    cmd = {"type": "string", "maxLength": BUDGET}
    ticket = {"type": "string", "pattern": "^[a-f0-9]{32}$"}
    operation = {"type": "object", "properties": {
        "kind": {"type": "string", "enum": [
            "system.inspect", "process.list", "process.terminate",
            "app.launch", "app.quit", "terminal.argv"
        ]},
        "limit": {"type": "integer", "minimum": 1, "maximum": 80},
        "pid": {"type": "integer", "minimum": 2},
        "expected": {"type": "string"},
        "app_id": {"type": "string"},
        "argv": {"type": "array", "items": {"type": "string"}, "maxItems": 18}
    }, "required": ["kind"], "additionalProperties": False}
    return [
        {"name": "yas_devices", "description": "List connected local/SSH-paired devices (not an execution proof)",
         "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
         "annotations": {"readOnlyHint": True}},
        {"name": "yas_submit_command",
         "description": "Submit a user-level command to a device. Local requires interactive approval; remote creates a pending device-side approval ticket. Never claim execution until DONE.",
         "inputSchema": {"type": "object", "properties": {"device": device, "command": cmd},
                         "required": ["device", "command"], "additionalProperties": False}},
        {"name": "yas_command_result", "description": "Read the actual result of a pending remote command ticket.",
         "inputSchema": {"type": "object", "properties": {"device": device, "ticket": ticket},
                         "required": ["device", "ticket"], "additionalProperties": False},
         "annotations": {"readOnlyHint": True}},
        {"name": "yas_device_status", "description": "Read-only live status of the specified SSH-paired device.",
         "inputSchema": {"type": "object", "properties": {"device": device},
                         "required": ["device"], "additionalProperties": False},
         "annotations": {"readOnlyHint": True}},
        {"name": "yas_device_capabilities",
         "description": "Identify available structured user-level controls and required owner approval on an actual device.",
         "inputSchema": {"type": "object", "properties": {"device": device},
                         "required": ["device"], "additionalProperties": False},
         "annotations": {"readOnlyHint": True}},
        {"name": "yas_structured_action",
         "description": "Request a typed terminal argv, process or app action with per-task owner approval. Remote returns PENDING until the target approves and receipt is fetched. Do not equate dispatch with OS-confirmed completion.",
         "inputSchema": {"type": "object",
                         "properties": {"device": device, "action": operation},
                         "required": ["device", "action"], "additionalProperties": False},
         "annotations": {"readOnlyHint": False, "destructiveHint": True}},
        {"name": "yas_request_unpair",
         "description": "Destructive owner-requested revocation. Target owner must explicitly approve. Never treat UNCONFIRMED as success.",
         "inputSchema": {"type": "object", "properties": {"device": device},
                         "required": ["device"], "additionalProperties": False},
         "annotations": {"readOnlyHint": False, "destructiveHint": True}}
    ]


def rpc(message):
    method = message.get("method")
    ident = message.get("id")
    if ident is None:
        return None
    try:
        if method == "initialize":
            result = {"protocolVersion": PROTOCOL,
                      "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "yas-control-one-portable", "version": VERSION}}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": mcp_tools()}
        elif method == "tools/call":
            params = message.get("params") or {}
            args = params.get("arguments") or {}
            name = params.get("name")
            if not isinstance(args, dict):
                raise ValueError("invalid_arguments")
            if name == "yas_devices" and not args:
                value = list_devices()
            elif name == "yas_submit_command" and set(args) == {"device", "command"}:
                value = submit(args["device"], args["command"])
            elif name == "yas_command_result" and set(args) == {"device", "ticket"}:
                value = poll(args["device"], args["ticket"])
            elif name == "yas_device_capabilities" and set(args) == {"device"}:
                value = action_capabilities(args["device"])
            elif name == "yas_structured_action" and set(args) == {"device", "action"}:
                value = submit_action(args["device"], args["action"])
            elif name == "yas_request_unpair" and set(args) == {"device"}:
                from revocation_client import unpair
                if not consent_local("REVOKE REMOTE CONTROLLER ACCESS to "+str(args["device"])):
                    value = {"ok":False,"state":"DENIED_LOCAL",
                             "device":args["device"],"remote_key_removed":False}
                else:
                    value = unpair(args["device"])
            elif name == "yas_device_status" and set(args) == {"device"}:
                if args["device"] == "local":
                    value = {"ok": True, "device": "local", "platform": platform.system()}
                else:
                    value = device_request(args["device"], "yas-one status")
            else:
                raise ValueError("unknown_or_invalid_tool")
            result = {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}],
                      "isError": bool(name in ("yas_request_unpair", "yas_structured_action")
                                      and value.get("ok") is False)}
        else:
            return {"jsonrpc": "2.0", "id": ident,
                    "error": {"code": -32601, "message": "method_not_found"}}
        return {"jsonrpc": "2.0", "id": ident, "result": result}
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError) as error:
        if method == "tools/call":
            return {"jsonrpc": "2.0", "id": ident,
                    "result": {"content": [{"type": "text", "text": "DENIED: " + str(error)[:140]}],
                               "isError": True}}
        return {"jsonrpc": "2.0", "id": ident,
                "error": {"code": -32603, "message": "request_unavailable"}}


def serve_mcp():
    for line in sys.stdin:
        if len(line) > 100_000:
            continue
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                continue
            result = rpc(message)
            if result is not None:
                sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
                sys.stdout.flush()
        except (ValueError, TypeError):
            continue


def ask_ai(prompt, *, model, provider, endpoint=None, key_env="OPENAI_API_KEY", max_turns=6):
    """Connect a tool-capable chat model to the exact same approval-gated router."""
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 10_000:
        raise ValueError("invalid_prompt")
    if not isinstance(model, str) or not model or len(model) > 150:
        raise ValueError("invalid_model")
    if provider not in ("ollama", "openai-compatible"):
        raise ValueError("unsupported_provider")
    if provider == "ollama":
        endpoint = endpoint or "http://127.0.0.1:11434/api/chat"
    else:
        endpoint = endpoint or "https://api.openai.com/v1/chat/completions"
    if not endpoint.startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
        raise ValueError("insecure_remote_model_endpoint")

    tools = [{
        "type": "function", "function": {
            "name": "yas_execute",
            "description": (
                "Propose a command for a named device. No command executes without "
                "owner approval. If remote, device must separately approve."
            ),
            "parameters": {
                "type": "object", "properties": {
                    "device": {"type": "string", "description": "local or paired device name"},
                    "command": {"type": "string", "maxLength": BUDGET}
                }, "required": ["device", "command"], "additionalProperties": False
            }
        }
    }]
    tools.append({
        "type": "function", "function": {
            "name": "yas_typed_action",
            "description": (
                "Prefer this structured, non-shell user-level API for system info, "
                "process inspection, signal, app launch/quit and argument-based commands. "
                "Requires owner approval on each local or target device. "
                "Do not claim success from PENDING or mere dispatch."
            ),
            "parameters": {
                "type": "object", "properties": {
                    "device": {"type": "string"},
                    "action": {"type": "object", "properties": {
                        "kind": {"type": "string", "enum": [
                            "system.inspect", "process.list", "process.terminate",
                            "app.launch", "app.quit", "terminal.argv"]},
                        "limit": {"type": "integer"}, "pid": {"type": "integer"},
                        "expected": {"type": "string"}, "app_id": {"type": "string"},
                        "argv": {"type": "array", "items": {"type": "string"}}
                    }, "required": ["kind"], "additionalProperties": False}
                }, "required": ["device", "action"], "additionalProperties": False
            }
        }
    })
    messages = [
        {"role": "system", "content": (
            "You are YAS Control One. Available devices: " +
            ", ".join(d["device"] for d in list_devices()) + ". " +
            "Prefer yas_typed_action over shell for observable, structured operations. "
            "State every action truthfully. DONE means the operation returned, not "
            "necessarily OS success; inspect exit_code and verification. "
            "PENDING, DENIED, EXPIRED and UNCONFIRMED are not success. "
            "Launch/quit/signal dispatch is not proof the app exited or launched. "
            "Owner approval and device-local consent are mandatory; never bypass them."
        )},
        {"role": "user", "content": prompt}
    ]
    for turn in range(max_turns):
        body = {"model": model, "messages": messages, "tools": tools, "stream": False}
        if provider == "ollama":
            body["options"] = {"temperature": 0.1, "num_ctx": 4096}
        else:
            body["temperature"] = 0.1
        headers = {"Content-Type": "application/json"}
        if provider == "openai-compatible":
            key = os.environ.get(key_env)
            if not key:
                raise ValueError("api_key_missing_in_" + key_env)
            headers["Authorization"] = "Bearer " + key
        request = urllib.request.Request(endpoint, json.dumps(body).encode("utf-8"), headers)
        try:
            with urllib.request.urlopen(request, timeout=100) as stream:
                response = json.loads(stream.read(2_000_000).decode("utf-8"))
        except Exception as exc:
            raise ValueError("model_unreachable_or_invalid_response") from exc
        if provider == "ollama":
            answer = response.get("message", {})
        else:
            answer = (response.get("choices") or [{}])[0].get("message") or {}
        messages.append(answer)
        calls = answer.get("tool_calls") or []
        if not calls:
            text = answer.get("content", "")
            if text:
                print(text)
            return
        for tool in calls[:2]:
            fn = tool.get("function") or {}
            name = fn.get("name")
            raw = fn.get("arguments")
            try:
                arg = json.loads(raw) if isinstance(raw, str) else raw
                if not isinstance(arg, dict) or not isinstance(arg.get("device"), str):
                    raise ValueError("invalid_tool_call")
                device = arg["device"]
                if name == "yas_execute" and set(arg) == {"device", "command"}:
                    command = arg["command"]
                    print("AI proposes command on " + device + ": " + str(command), flush=True)
                    outcome = submit(device, command)
                elif name == "yas_typed_action" and set(arg) == {"device", "action"}:
                    import structured_actions
                    task = structured_actions.validate(arg["action"])
                    print("AI proposes typed operation on " + device + ": " +
                          structured_actions.approval_text(task), flush=True)
                    outcome = submit_action(device, task)
                else:
                    raise ValueError("invalid_tool_call")
                if device != "local" and outcome.get("state") == "PENDING":
                    print("Approval required on " + device + "; awaiting final result.", flush=True)
                    outcome = wait(device, outcome["id"])
                report = json.dumps(outcome, ensure_ascii=False)[:OUTPUT_CAP]
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
                report = json.dumps({"state": "DENIED", "error": str(exc)[:120]})
            print(report, flush=True)
            if provider == "ollama":
                messages.append({"role": "tool", "content": report})
            else:
                messages.append({"role": "tool", "tool_call_id": tool.get("id", ""), "content": report})
    print("Stopped at maximum model turns without assuming any unconfirmed execution.")



def enrollment_invitation(args, stream=None):
    """Consume a one-use secret without passing it on the command line.

    Positional arguments remain temporarily supported for compatibility but
    are visible to other processes. New clients should use --stdin.
    """
    if args.stdin:
        if args.invitation is not None:
            raise ValueError("enroll_choose_stdin_or_argument")
        source = sys.stdin if stream is None else stream
        invitation = source.readline(2001).strip()
    else:
        invitation = args.invitation
    if not isinstance(invitation, str) or not invitation.startswith("yas1:") or len(invitation) > 2000:
        raise ValueError("enroll_invalid_or_missing_invitation")
    return invitation


def cli():
    p = argparse.ArgumentParser(prog="yasctl", description="YAS Control One - portable AI device router")
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("devices")
    sub.add_parser("mcp")
    sub.add_parser("version")
    sub.add_parser("config")
    pairing_audit = sub.add_parser("pairing-audit", help="Review local, sanitized consent and enrollment evidence")
    pairing_audit.add_argument("--limit", type=int, default=25)
    sub.add_parser("consent-check", help="Test local owner-approval GUI without pairing or changing permissions")
    trust=sub.add_parser("trust", help="Manage bounded owner-approved device delegation; no global shell")
    trust.add_argument("operation", choices=("enable","disable","status"))
    trust.add_argument("--controller",help="Exact bound SHA256 Ed25519 controller key ID")
    trust.add_argument("--device",help="For status only: query a currently paired target")
    trust.add_argument("--days",type=int,default=30,help="Expiry, 1–90 days (default 30)")
    trust.add_argument("--apps",default="com.apple.TextEdit,com.apple.calculator,com.apple.Preview",
                       help="Exact approved application bundle IDs")
    trust.add_argument("--confirm-owner",action="store_true",
                       help="Explicit owner authorization for local-only permission grant")
    invite = sub.add_parser("invite", help="On target Mac: generate short-lived, consent-gated Tailscale pairing invitation")
    invite.add_argument("--name", required=True)
    invite.add_argument("--seconds", type=int, default=180)
    enroll = sub.add_parser("enroll", help="On owner controller: redeem one-time device pairing invitation")
    enroll.add_argument("invitation", nargs="?", help="Legacy: token visible in process arguments; prefer --stdin")
    enroll.add_argument("--stdin", action="store_true", help="Read sensitive invitation from stdin, not process arguments")
    agent = sub.add_parser("agent", help="Internal protected macOS target agent")
    agent.add_argument("operation", choices=["serve", "worker"])
    agent.add_argument("controller_id", nargs="?", help="Bound identity injected by forced SSH command")
    ask = sub.add_parser("ask", help="Connect an Ollama/OpenAI-compatible tool-calling model")
    ask.add_argument("prompt")
    ask.add_argument("--model", default="qwen2.5-coder:7b")
    ask.add_argument("--provider", choices=["ollama", "openai-compatible"], default="ollama")
    ask.add_argument("--endpoint")
    ask.add_argument("--key-env", default="OPENAI_API_KEY")
    pair = sub.add_parser("pair")
    pair.add_argument("name")
    pair.add_argument("--host", required=True)
    pair.add_argument("--user", required=True)
    pair.add_argument("--identity", required=True)
    pair.add_argument("--fingerprint", required=True)
    run = sub.add_parser("run")
    run.add_argument("device")
    run.add_argument("command")
    run.add_argument("--no-wait", action="store_true")
    status = sub.add_parser("status")
    status.add_argument("device")
    caps = sub.add_parser("capabilities", help="Read structured controls available on a device")
    caps.add_argument("device", nargs="?", default="local")
    action = sub.add_parser("action", help="Request a typed JSON operation with owner consent")
    action.add_argument("device")
    action.add_argument("json_request", nargs="?", help='Legacy argv JSON; prefer --stdin for private arguments')
    action.add_argument("--stdin", action="store_true", help="Read request JSON on stdin, avoiding process argv exposure")
    action.add_argument("--no-wait", action="store_true")
    unpair = sub.add_parser("unpair", help="Revoke controller key on target with physical owner approval")
    unpair.add_argument("device")
    unpair.add_argument("--status", action="store_true", help="Read local revocation state without a network call")
    result = sub.add_parser("result")
    result.add_argument("device")
    result.add_argument("ticket")
    args = p.parse_args()
    if args.action == "mcp":
        serve_mcp()
        return
    if args.action == "agent":
        from enroll_agent import serve, worker_once
        if args.operation == "serve":
            sys.exit(serve(args.controller_id))
        print(json.dumps(worker_once()))
        return
    if args.action == "invite":
        from enroll_agent import invite as issue_invitation
        if not issue_invitation(args.name, duration=args.seconds):
            sys.exit(2)
        return
    if args.action == "pairing-audit":
        from pairing_audit import recent
        print(json.dumps(recent(args.limit), indent=2, ensure_ascii=False))
        return
    if args.action == "trust":
        import controller_trust
        if args.operation == "status" and args.device:
            if args.controller or args.confirm_owner:
                raise ValueError("remote_trust_status_takes_device_only")
            obj=device_request(args.device,"yas-one trust-status")
            print(json.dumps(obj,indent=2,ensure_ascii=False))
            return
        if args.device or not args.controller:
            raise ValueError("local_trust_requires_controller_id")
        if args.operation=="enable":
            apps=args.apps.split(",")
            value=controller_trust.grant(args.controller,days=args.days,
                                         apps=apps,confirm_owner=args.confirm_owner)
        elif args.operation=="disable":
            value=controller_trust.revoke(args.controller)
        else:
            value=controller_trust.status(args.controller)
        print(json.dumps(value,indent=2,ensure_ascii=False))
        return
    if args.action == "consent-check":
        from enroll_agent import owner_approves
        allowed = owner_approves(
            "YAS CONTROL ONE CONSENT DIAGNOSTIC ONLY.\n"
            "No device key, program, command or permission is changed.\n"
            "Press Allow Once only if this test dialog is visible.",
            pairing=True)
        print(json.dumps({"diagnostic": "local_gui_only",
                          "state": "ALLOW_ONCE" if allowed else "DENIED_OR_ERROR",
                          "pairing_complete": False}))
        if not allowed:
            sys.exit(2)
        return
    if args.action == "enroll":
        from enroll_agent import pair_invite
        invitation = enrollment_invitation(args)
        print(json.dumps(pair_invite(invitation), indent=2, ensure_ascii=False))
        return
    if args.action == "ask":
        ask_ai(args.prompt, model=args.model, provider=args.provider,
               endpoint=args.endpoint, key_env=args.key_env)
        return
    if args.action == "version":
        print("YAS Control One Portable", VERSION)
        return
    if args.action == "devices":
        obj = list_devices()
    elif args.action == "pair":
        obj = pair_device(args.name, args.host, args.user, args.identity, args.fingerprint)
    elif args.action == "run":
        obj = submit(args.device, args.command)
        print(json.dumps(obj, indent=2, ensure_ascii=False), flush=True)
        if args.device != "local" and not args.no_wait:
            obj = wait(args.device, obj["id"])
    elif args.action == "capabilities":
        obj = action_capabilities(args.device)
    elif args.action == "action":
        if args.stdin and args.json_request is not None:
            raise ValueError("action_choose_stdin_or_argument")
        if args.stdin:
            raw = sys.stdin.readline(2501)
            if not raw or len(raw) > 2500:
                raise ValueError("invalid_action_stdin")
        else:
            raw = args.json_request
        try:
            task = json.loads(raw)
        except (TypeError, ValueError):
            raise ValueError("invalid_action_json")
        obj = submit_action(args.device, task)
        print(json.dumps(obj, indent=2, ensure_ascii=False), flush=True)
        if args.device != "local" and not args.no_wait and obj.get("state") == "PENDING":
            obj = wait(args.device, obj["id"])
    elif args.action == "result":
        obj = poll(args.device, args.ticket)
    elif args.action == "unpair":
        from revocation_client import status as unpair_status, unpair as request_unpair
        obj = unpair_status(args.device) if args.status else request_unpair(args.device)
    elif args.action == "status":
        obj = ({"ok": True, "platform": platform.system(), "device": "local"}
               if args.device == "local" else device_request(args.device, "yas-one status"))
    elif args.action == "config":
        print(json.dumps({"mcpServers": {"yas-control-one": {
            "command": sys.executable, "args": [str(Path(sys.argv[0]).resolve()), "mcp"]
        }}}, indent=2))
        return
    else:
        raise ValueError("unknown_command")
    print(json.dumps(obj, indent=2, ensure_ascii=False))
    if isinstance(obj, dict) and (
        obj.get("state") in ("DENIED", "EXPIRED", "INTERRUPTED", "CANCELLED",
                             "UNCONFIRMED", "UNCONFIRMED_TIMEOUT", "FAILED_CLOSED",
                             "LOCAL_CLEANUP_PENDING")
        or (obj.get("state") == "DONE" and obj.get("exit_code", 0) not in (0, None))
        or (obj.get("state") == "DONE" and obj.get("ok", True) is False)
    ):
        sys.exit(2)


if __name__ == "__main__":
    try:
        cli()
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as err:
        print("YASCTL_ERROR: " + str(err), file=sys.stderr)
        sys.exit(1)
