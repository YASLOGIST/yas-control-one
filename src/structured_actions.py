"""YAS Control One typed, evidence-aware user-session actions.

No privilege escalation, shell interpolation, daemon installation, or permanent
permission grant. Every action executes only after explicit owner consent in
the caller. Results describe observed completion vs merely requested changes.
"""
import csv
import copy
import io
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

KINDS = (
    "system.inspect", "process.list", "process.terminate",
    "app.launch", "app.quit", "terminal.argv"
)
READ_ONLY = {"system.inspect", "process.list"}
APP_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){1,15}\Z")
LABEL = re.compile(r"[A-Za-z0-9._ +/\-]{1,160}\Z")
PRIVILEGED = {"sudo", "doas", "su", "pkexec", "runas", "runuser"}
MAX_STDIO = 12_000


def capabilities():
    supported = {"system.inspect", "process.list", "terminal.argv"}
    if platform.system() in ("Darwin", "Linux"):
        supported.update({"process.terminate", "app.launch"})
    if platform.system() == "Darwin":
        supported.add("app.quit")
    return {
        "schema": "yas-control-actions.v1",
        "available": sorted(supported),
        "privilege": "CURRENT_USER_ONLY",
        "approval": "OWNER_ALLOW_ONCE_REQUIRED_FOR_EVERY_ACTION",
        "execution": "NON_SHELL_ARGV",
        "read_only": sorted(READ_ONLY & supported),
        "evidence": "OBSERVED_OR_EXPLICITLY_UNCONFIRMED",
    }


def _clean(value, maximum):
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError("invalid_action_argument")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("control_characters_denied")
    return value


def validate(action):
    if not isinstance(action, dict) or "kind" not in action:
        raise ValueError("invalid_action")
    kind = action["kind"]
    if not isinstance(kind, str) or kind not in KINDS:
        raise ValueError("unsupported_action")
    if kind not in capabilities()["available"]:
        raise ValueError("action_unavailable_on_platform")
    allowed = {
        "system.inspect": {"kind"},
        "process.list": {"kind", "limit"},
        "process.terminate": {"kind", "pid", "expected"},
        "app.launch": {"kind", "app_id"},
        "app.quit": {"kind", "app_id"},
        "terminal.argv": {"kind", "argv"},
    }[kind]
    if set(action) - allowed:
        raise ValueError("unexpected_action_fields")
    if kind == "process.list":
        limit = action.get("limit", 40)
        if type(limit) is not int or not (1 <= limit <= 80):
            raise ValueError("invalid_process_limit")
    elif kind == "process.terminate":
        pid = action.get("pid")
        if type(pid) is not int or not (2 <= pid <= 2_147_483_647):
            raise ValueError("invalid_process_pid")
        name = _clean(action.get("expected"), 160)
        if not LABEL.fullmatch(name):
            raise ValueError("invalid_expected_process")
    elif kind in ("app.launch", "app.quit"):
        app_id = _clean(action.get("app_id"), 128)
        if not APP_ID.fullmatch(app_id):
            raise ValueError("invalid_app_identity")
    elif kind == "terminal.argv":
        argv = action.get("argv")
        if not isinstance(argv, list) or not (1 <= len(argv) <= 18):
            raise ValueError("invalid_process_argv")
        if any(not isinstance(x, str) for x in argv):
            raise ValueError("invalid_process_argv")
        for part in argv:
            _clean(part, 256)
        if sum(len(x) for x in argv) > 560:
            raise ValueError("action_exceeds_owner_consent_preview")
        program = Path(argv[0]).name.lower()
        if program in PRIVILEGED or argv[0].startswith("-"):
            raise ValueError("privilege_escalation_denied")
    # Canonical round-trip prevents mutable caller dicts from changing after
    # the owner approves the displayed operation.
    return copy.deepcopy(action)


def approval_text(action):
    item = validate(action)
    kind = item["kind"]
    if kind == "terminal.argv":
        text = json.dumps(item["argv"], ensure_ascii=True, separators=(",",":"))
    elif kind == "process.terminate":
        text = "pid=" + str(item["pid"]) + " expected=" + item["expected"]
    elif kind in ("app.launch", "app.quit"):
        text = "bundle/desktop id=" + item["app_id"]
    else:
        text = "limit=" + str(item.get("limit", 40)) if kind == "process.list" else "local system only"
    display = "STRUCTURED ACTION: " + kind + "\n" + text + "\nCurrent-user rights only."
    if len(display) > 650:
        raise ValueError("consent_preview_too_large")
    return display


def _run(argv, timeout=12):
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                           cwd=str(Path.home()))
        return {"exit_code": p.returncode,
                "stdout": p.stdout[:MAX_STDIO].decode("utf-8", "replace"),
                "stderr": p.stderr[:MAX_STDIO].decode("utf-8", "replace"),
                "verification": "EXIT_CODE_OBSERVED"}
    except subprocess.TimeoutExpired:
        return {"exit_code": 124, "stdout": "", "stderr": "Process deadline exceeded",
                "verification": "TIMED_OUT_EXIT_UNCONFIRMED"}
    except OSError:
        return {"exit_code": 127, "stdout": "", "stderr": "Executable unavailable",
                "verification": "NOT_EXECUTED"}


def _process_list(limit):
    if platform.system() == "Windows":
        result = _run(["tasklist", "/fo", "csv", "/nh"], timeout=7)
        if result["exit_code"]:
            return result
        reader = csv.reader(io.StringIO(result["stdout"]))
        items = []
        for row in reader:
            if len(row) > 1 and row[1].replace(",", "").strip().isdigit():
                items.append({"pid": int(row[1].replace(",", "")), "name": row[0]})
                if len(items) >= limit:
                    break
    else:
        result = _run(["ps", "-axo", "pid=,comm="], timeout=7)
        if result["exit_code"]:
            return result
        items = []
        for row in result["stdout"].splitlines():
            chunks = row.strip().split(None, 1)
            if len(chunks) == 2 and chunks[0].isdigit():
                items.append({"pid": int(chunks[0]), "name": chunks[1][:170]})
                if len(items) >= limit:
                    break
    return {"exit_code": 0, "stdout": "", "stderr": "",
            "items": items, "count": len(items), "verification": "PROCESS_SNAPSHOT"}


def _terminate(pid, expected):
    if os.geteuid() == 0:
        raise ValueError("root_session_denied")
    if pid in (1, os.getpid(), os.getppid()):
        raise ValueError("protected_process")
    proc = _run(["ps", "-p", str(pid), "-o", "uid=", "-o", "comm="], timeout=4)
    if proc["exit_code"] != 0 or not proc["stdout"].strip():
        return {"exit_code": 3, "stdout": "", "stderr": "Process not found",
                "verification": "NOT_FOUND"}
    fields = proc["stdout"].strip().split(None, 1)
    if len(fields) != 2 or not fields[0].isdigit() or int(fields[0]) != os.getuid():
        raise ValueError("process_not_owned_by_current_user")
    observed = fields[1].strip()
    if expected != observed and expected != Path(observed).name:
        raise ValueError("process_identity_changed")
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return {"exit_code": 3, "stdout": "", "stderr": "Process exited before signal",
                "verification": "NOT_FOUND"}
    except PermissionError:
        return {"exit_code": 13, "stdout": "", "stderr": "OS denied signal",
                "verification": "OS_DENIED"}
    return {"exit_code": 0, "stdout": "", "stderr": "",
            "verification": "TERM_SIGNAL_SENT_EXIT_NOT_CONFIRMED",
            "pid": pid, "observed_name": observed}


def execute(action):
    item = validate(action)
    kind = item["kind"]
    start = time.monotonic()
    if kind == "system.inspect":
        result = {"exit_code": 0, "stdout": "", "stderr": "",
                  "system": {"host": platform.node(), "platform": platform.system(),
                             "release": platform.release(), "python": platform.python_version()},
                  "verification": "LOCAL_PLATFORM_OBSERVED"}
    elif kind == "process.list":
        result = _process_list(item.get("limit", 40))
    elif kind == "process.terminate":
        result = _terminate(item["pid"], item["expected"])
    elif kind == "terminal.argv":
        result = _run(item["argv"], timeout=24)
    elif kind == "app.launch":
        if platform.system() == "Darwin":
            result = _run(["/usr/bin/open", "-b", item["app_id"]], timeout=12)
        else:
            result = _run(["gtk-launch", item["app_id"]], timeout=12)
        if result["exit_code"] == 0:
            result["verification"] = "LAUNCH_REQUEST_ACCEPTED_APP_NOT_CONFIRMED"
    elif kind == "app.quit":
        if platform.system() == "Darwin":
            script = (
                "on run argv\n"
                "tell application id (item 1 of argv) to quit\n"
                "end run")
            result = _run(["/usr/bin/osascript", "-e", script, item["app_id"]], timeout=12)
        else:
            result = {"exit_code": 2, "stdout": "", "stderr": "Use process.terminate for Linux",
                      "verification": "NOT_EXECUTED"}
        if result["exit_code"] == 0:
            result["verification"] = "QUIT_REQUEST_ACCEPTED_EXIT_NOT_CONFIRMED"
    else:
        raise ValueError("unsupported_action")
    result["kind"] = kind
    result["duration_ms"] = round((time.monotonic() - start) * 1000)
    result["completed"] = bool(result.get("exit_code") == 0)
    return result
