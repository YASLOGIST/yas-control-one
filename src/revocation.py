"""Two-sided controller revocation for YAS Control One protected SSH agents.

Security boundary: the controller identity is injected into the forced SSH
command when a key is enrolled, never supplied by SSH_ORIGINAL_COMMAND.
No unpair can bypass local owner approval; uncertainty is fail-closed.
"""
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

ID32 = re.compile(r"[a-f0-9]{32}\Z")
ID64 = re.compile(r"[a-f0-9]{64}\Z")
FINAL = {"REVOKED", "DENIED", "EXPIRED", "FAILED_CLOSED", "INTERRUPTED"}
BLOCKED = {"PENDING", "PROMPTING", "REVOKING", "REVOKED", "FAILED_CLOSED"}


def _agent():
    import enroll_agent
    return enroll_agent


def _base():
    agent = _agent()
    base = agent.root() / "revocations"
    agent.restrict_dir(base)
    return base


def _record_path(ticket):
    if not isinstance(ticket, str) or not ID32.fullmatch(ticket):
        raise ValueError("invalid_revocation_ticket")
    return _base() / (ticket + ".json")


def _read(ticket):
    p = _record_path(ticket)
    fd = os.open(str(p), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        f = os.fstat(fd)
        if not stat.S_ISREG(f.st_mode) or f.st_uid != os.getuid() or (
                stat.S_IMODE(f.st_mode) != 0o600) or f.st_size > 4000:
            raise ValueError("unsafe_revocation_record")
        record = json.loads(os.read(fd, 4001).decode("utf8"))
        if not isinstance(record, dict) or record.get("id") != ticket:
            raise ValueError("invalid_revocation_record")
        if not isinstance(record.get("controller_id"), str) or not ID64.fullmatch(record["controller_id"]):
            raise ValueError("invalid_controller_identity")
        return record
    finally:
        os.close(fd)


def _write(record, *, exclusive=False):
    _agent()._write_json(_record_path(record["id"]), record, exclusive=exclusive)


def _key_comment(controller_id):
    if not isinstance(controller_id, str) or not ID64.fullmatch(controller_id):
        raise ValueError("missing_bound_controller_identity")
    return "YAS-Control-One-Approved-" + controller_id


@contextmanager
def key_file_lock():
    if fcntl is None:
        raise ValueError("target_revocation_requires_posix")
    agent = _agent()
    agent.restrict_dir(agent.root())
    p = agent.root() / "authorized-keys.lock"
    fd = os.open(str(p), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        entry = os.fstat(fd)
        if entry.st_uid != os.getuid() or stat.S_IMODE(entry.st_mode) != 0o600:
            raise ValueError("unsafe_keys_lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _authorized_path():
    home = Path.home()
    ssh = home / ".ssh"
    if ssh.is_symlink() or not ssh.is_dir():
        raise ValueError("unsafe_ssh_dir")
    p = ssh / "authorized_keys"
    if not p.exists() or p.is_symlink():
        raise ValueError("authorized_keys_unavailable")
    s = p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or (
            stat.S_IMODE(s.st_mode) & 0o022):
        raise ValueError("unsafe_authorized_keys")
    return p


def _matching_lines(controller_id):
    p = _authorized_path()
    old = p.read_text(encoding="utf-8")
    if len(old) > 200_000:
        raise ValueError("authorized_keys_oversize")
    label = _key_comment(controller_id)
    matches = [
        line for line in old.splitlines(keepends=True)
        if line.rstrip("\r\n").endswith(" " + label)
    ]
    return p, old, matches


def registered(controller_id):
    if not ID64.fullmatch(controller_id):
        return False
    try:
        _, _, lines = _matching_lines(controller_id)
        return len(lines) == 1
    except (OSError, ValueError):
        return False


def blocked(controller_id):
    if not isinstance(controller_id, str) or not ID64.fullmatch(controller_id):
        return False
    directory = _base()
    for path in directory.glob("*.json"):
        if not ID32.fullmatch(path.stem):
            continue
        try:
            record = _read(path.stem)
            if record["controller_id"] == controller_id and record.get("state") in BLOCKED:
                return True
        except (OSError, ValueError):
            # Fail closed for unparseable revocation records: until repaired,
            # no controller commands should be processed.
            return True
    return False


def _append_audit(record):
    base = _agent().root()
    _agent().restrict_dir(base)
    p = base / "revocation-audit.jsonl"
    fd = os.open(str(p), os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600:
            raise ValueError("unsafe_revocation_audit")
        event = {
            "event": "controller_revoked",
            "controller_id": record["controller_id"],
            "ticket": record["id"],
            "ts": int(time.time()),
        }
        os.write(fd, (json.dumps(event, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def _remove_key(controller_id):
    with key_file_lock():
        p, old, matches = _matching_lines(controller_id)
        if len(matches) != 1:
            raise ValueError("bound_controller_key_not_unique")
        target = matches[0]
        # The marker is created ONLY in new forced-command lines.
        if 'restrict,command="' not in target or (' agent serve '+controller_id+'"') not in target:
            raise ValueError("unbound_controller_key")
        new = old.replace(target, "", 1)
        fd, tmp = tempfile.mkstemp(prefix=".yas-revoke-", dir=str(p.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(new)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        if _key_comment(controller_id) in p.read_text(encoding="utf-8"):
            raise ValueError("revoke_key_still_present")
    return True


def _cancel_commands(controller_id):
    agent = _agent()
    path = agent.root() / "requests"
    agent.restrict_dir(path)
    cancelled = 0
    for p in path.glob("*.json"):
        if not agent.TOKEN_RE.fullmatch(p.stem):
            continue
        entry = agent._read_ticket(p.stem)
        if entry.get("controller_id") == controller_id and entry.get("state") == "PENDING":
            entry["state"] = "CANCELLED"
            agent._write_json(p, entry)
            cancelled += 1
    return cancelled


def begin(ticket, controller_id, device):
    if not ID32.fullmatch(ticket):
        raise ValueError("invalid_revocation_ticket")
    _key_comment(controller_id)
    p = _record_path(ticket)
    if p.exists():
        existing = _read(ticket)
        if existing["controller_id"] != controller_id or existing.get("device") != device:
            raise ValueError("revocation_ticket_collision")
        return existing
    if not registered(controller_id):
        raise ValueError("controller_key_not_registered")
    for existing_path in _base().glob("*.json"):
        if not ID32.fullmatch(existing_path.stem):
            continue
        old = _read(existing_path.stem)
        if old.get("controller_id") == controller_id and old.get("state") in BLOCKED:
            raise ValueError("controller_revocation_already_started")
    now = int(time.time())
    record = {"id": ticket, "controller_id": controller_id,
              "device": device, "state": "PENDING",
              "created": now, "expires": now + 120}
    _write(record, exclusive=True)
    return record


def await_result(ticket, controller_id, *, seconds=54):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        record = _read(ticket)
        if record["controller_id"] != controller_id:
            raise ValueError("revocation_identity_mismatch")
        if record.get("state") in FINAL:
            return record
        time.sleep(0.3)
    return {"id": ticket, "controller_id": controller_id, "state": "UNCONFIRMED_TIMEOUT"}


def worker_once():
    """Called under the protected agent's single worker.lock (no shell commands)."""
    agent = _agent()
    for path in sorted(_base().glob("*.json")):
        if not ID32.fullmatch(path.stem):
            continue
        try:
            r = _read(path.stem)
        except (OSError, ValueError):
            continue
        if r.get("state") == "PROMPTING":
            r["state"] = "INTERRUPTED"
            _write(r)
            return {"worker": "REVOCATION_INTERRUPTED", "id":r["id"]}
        if r.get("state") not in ("PENDING", "REVOKING"):
            continue
        if r["state"] == "REVOKING":
            # A crash after initiating revocation requires review: never
            # auto-retry a destructive key change or re-enable the key.
            return {"worker": "REVOCATION_RECOVERY_REQUIRED", "id":r["id"]}
        if int(time.time()) >= int(r["expires"]):
            r["state"] = "EXPIRED"
            _write(r)
            return {"worker": "REVOCATION_EXPIRED", "id":r["id"]}
        r["state"] = "PROMPTING"
        _write(r)
        approved = agent.owner_approves(
            "REVOKE THIS AI CONTROLLER?\n\n"
            "Controller key ID: " + r["controller_id"][:18] + "...\n"
            "Target device: " + r["device"] + "\n\n"
            "This deletes this controller's SSH authorization ONLY.\n"
            "Other device/controller keys remain unchanged.")
        if int(time.time()) >= int(r["expires"]):
            r["state"] = "EXPIRED"
            _write(r)
            return {"worker": "REVOCATION_EXPIRED", "id":r["id"]}
        if not approved:
            r["state"] = "DENIED"
            _write(r)
            return {"worker": "REVOCATION_DENIED", "id":r["id"]}
        r["state"] = "REVOKING"
        _write(r)
        try:
            _remove_key(r["controller_id"])
            cancelled = _cancel_commands(r["controller_id"])
            _append_audit(r)
            r["state"] = "REVOKED"
            r["cancelled_requests"] = cancelled
            r["revoked_at"] = int(time.time())
            _write(r)
            return {"worker": "REVOKED", "id":r["id"]}
        except (OSError, ValueError):
            r["state"] = "FAILED_CLOSED"
            _write(r)
            return {"worker": "REVOCATION_FAILED_CLOSED", "id":r["id"]}
    return None
