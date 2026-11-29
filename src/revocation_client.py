"""Controller half of two-sided YAS Control One key revocation.

No local deletion is considered proof of remote revocation. Unknown network
outcomes block further commands until owner-assisted reconciliation.
"""
import base64
import hashlib
import json
import os
import stat
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

ACTIVE = {"PENDING", "UNCONFIRMED", "FAILED_CLOSED", "LOCAL_CLEANUP_PENDING"}


def _core():
    import __main__
    return __main__


def _path():
    core = _core()
    base = core.config_root()
    core.private_dir(base)
    return base / "unpair_intents.json"


def _read():
    p = _path()
    if not p.exists():
        return {}
    if p.is_symlink() or not p.is_file():
        raise ValueError("unsafe_unpair_ledger")
    if os.name != "nt":
        meta = p.lstat()
        if meta.st_uid != os.getuid() or stat.S_IMODE(meta.st_mode) != 0o600:
            raise ValueError("unsafe_unpair_ledger")
    value = json.loads(p.read_text(encoding="utf8"))
    if not isinstance(value, dict) or len(value) > 100:
        raise ValueError("invalid_unpair_ledger")
    return value


def _save(states):
    _core().atomic_json(_path(), states)


def status(device):
    if not isinstance(device, str):
        raise ValueError("invalid_device")
    states = _read()
    state = states.get(device)
    if not isinstance(state, dict):
        return {"device": device, "state": "NOT_REQUESTED"}
    return {"device": device, "state": state.get("state", "UNKNOWN"),
            "id": state.get("id"), "updated": state.get("updated")}


def blocked(device):
    return status(device)["state"] in ACTIVE


def _public_key_identity(pub_file):
    core = _core()
    line = pub_file.read_text(encoding="utf8").strip().split()
    if len(line) < 2 or line[0] != "ssh-ed25519":
        raise ValueError("controller_public_key_invalid")
    try:
        binary = base64.b64decode(line[1], validate=True)
    except (ValueError, base64.binascii.Error):
        raise ValueError("controller_public_key_invalid")
    if len(binary) != 51 or binary[:4] != b"\x00\x00\x00\x0b" or (
            binary[4:15] != b"ssh-ed25519") or (
            binary[15:19] != b"\x00\x00\x00 "):
        raise ValueError("controller_public_key_invalid")
    return hashlib.sha256(binary).hexdigest()


def _audit(device, ticket, result):
    core = _core()
    base = core.config_root()
    core.private_dir(base)
    p = base / "unpair_audit.jsonl"
    fd = os.open(str(p), os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (
                os.name != "nt" and (
                    info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600)):
            raise ValueError("unsafe_unpair_audit")
        os.write(fd, (json.dumps({"device": device, "ticket": ticket, "state": result,
                                  "created": int(time.time())}, separators=(",",":"))+"\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def _clean_controller_registration(device, pair):
    core = _core()
    all_pairs = core.load_pairs()
    if device not in all_pairs or all_pairs[device] != pair:
        raise ValueError("pair_record_changed_during_revocation")
    root = core.config_root().resolve()
    known = Path(pair["known_hosts"])
    if known.is_symlink() or known.parent.resolve() != root or not known.name.startswith("host_"+device+"."):
        raise ValueError("unsafe_known_host_cleanup")
    if not known.is_file() or core.ssh_host_fingerprint(known) != pair["fingerprint"]:
        raise ValueError("host_identity_unavailable_during_cleanup")
    # Registry is updated before deleting the per-device known-hosts entry.
    # The key itself is SHARED with other devices and is NEVER deleted here.
    del all_pairs[device]
    core.atomic_json(core.config_root() / "devices.json", all_pairs)
    known.unlink()


@contextmanager
def _unpair_lock():
    """Serialize controller revocations across processes, releasing on crash."""
    p = _path().with_name("unpair.lock")
    fd = os.open(str(p), os.O_RDWR | os.O_CREAT | getattr(os,"O_NOFOLLOW",0), 0o600)
    try:
        meta=os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or (
                os.name!="nt" and (
                    meta.st_uid!=os.getuid() or stat.S_IMODE(meta.st_mode)!=0o600)):
            raise ValueError("unsafe_unpair_lock")
        if os.name == "nt":
            import msvcrt
            if os.fstat(fd).st_size==0:
                os.write(fd,b"1")
            os.lseek(fd,0,os.SEEK_SET)
            try:
                msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
            except OSError:
                raise ValueError("unpair_already_in_progress")
        else:
            import fcntl
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("unpair_already_in_progress")
        try:
            yield
        finally:
            if os.name == "nt":
                os.lseek(fd,0,os.SEEK_SET)
                msvcrt.locking(fd,msvcrt.LK_UNLCK,1)
            else:
                fcntl.flock(fd,fcntl.LOCK_UN)
    finally:
        os.close(fd)


def unpair(device):
    with _unpair_lock():
        return _unpair_locked(device)


def _unpair_locked(device):
    core = _core()
    if not isinstance(device, str) or device == "local":
        raise ValueError("invalid_unpair_device")
    pairs = core.load_pairs()
    if device not in pairs:
        result = status(device)
        if result["state"] == "REVOKED_VERIFIED":
            return {"ok": True, "device": device, "state": "REVOKED_VERIFIED",
                    "verification": "PRIOR_REMOTE_CONFIRMATION"}
        raise ValueError("device_not_paired")
    pair = pairs[device]
    # Verify local controller identity before creating a blocking intent.
    identity = _public_key_identity(Path(pair["key"]).with_suffix(".pub"))
    states = _read()
    current = states.get(device)
    if not isinstance(current, dict) or current.get("state") not in ACTIVE:
        ticket = uuid.uuid4().hex
        current = {"id": ticket, "state": "PENDING", "created": int(time.time())}
        states[device] = current
        _save(states)
    else:
        ticket = current["id"]
    if current["state"] == "LOCAL_CLEANUP_PENDING":
        raise ValueError("manual_reconciliation_required_after_remote_revocation")
    try:
        remote = core.ssh_request_with_data(pair, "yas-one unpair "+ticket, timeout=76)
        if remote.get("id") != ticket or remote.get("device") != device or (
                remote.get("controller_id") != identity):
            raise ValueError("remote_revocation_receipt_mismatch")
        state = remote.get("state")
    except (ValueError, OSError):
        current["state"] = "UNCONFIRMED"
        current["updated"] = int(time.time())
        _save(states)
        _audit(device, ticket, "UNCONFIRMED")
        return {"ok": False, "device": device, "id": ticket, "state": "UNCONFIRMED",
                "execution_blocked": True,
                "note": "Remote revocation not verified; never assume access is removed."}
    if state == "REVOKED":
        current["state"] = "LOCAL_CLEANUP_PENDING"
        current["updated"] = int(time.time())
        _save(states)
        try:
            _clean_controller_registration(device, pair)
            _audit(device, ticket, "REVOKED_VERIFIED")
            current["state"] = "REVOKED_VERIFIED"
            current["updated"] = int(time.time())
            _save(states)
            return {"ok": True, "device": device, "id": ticket,
                    "state": "REVOKED_VERIFIED", "remote_key_removed": True,
                    "local_pair_removed": True}
        except (OSError, ValueError):
            _audit(device, ticket, "LOCAL_CLEANUP_PENDING")
            return {"ok": False, "device": device, "id": ticket,
                    "state": "LOCAL_CLEANUP_PENDING",
                    "execution_blocked": True}
    if state in ("DENIED", "EXPIRED"):
        current["state"] = state
        current["updated"] = int(time.time())
        _save(states)
        _audit(device, ticket, state)
        return {"ok": False, "device": device, "id": ticket, "state": state,
                "remote_key_removed": False}
    current["state"] = "UNCONFIRMED" if state in (
        "PENDING", "PROMPTING", "UNCONFIRMED_TIMEOUT", "REVOKING") else "FAILED_CLOSED"
    current["updated"] = int(time.time())
    _save(states)
    _audit(device, ticket, current["state"])
    return {"ok": False, "device": device, "id": ticket,
            "state": current["state"], "execution_blocked": True}
