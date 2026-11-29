"""Private, sanitized evidence for macOS owner-consent and pairing failures.

Never store invitations, controller public keys, prompt text, CLI arguments,
network addresses, or raw AppleScript stdout/stderr.
"""
import json
import os
import stat
import time

PHASES = frozenset({
    "INVITE", "REQUEST", "CONSENT", "AUTHORIZATION", "RESPONSE"
})
OUTCOMES = frozenset({
    "LISTENING", "VALIDATED", "PROMPT_SHOWN",
    "ALLOW_ONCE", "DENY", "EXPIRED", "SCRIPT_ERROR",
    "OS_TIMEOUT", "MALFORMED_PROMPT", "BAD_RESPONSE",
    "AUTHORIZED", "PAIRING_FAILED", "DELIVERED", "EVIDENCE_FAILED"
})
# Restrict detail to a known set of non-secret reason codes.
DETAILS = frozenset({
    "NONE", "MALFORMED_REQUEST", "INVALID_TOKEN", "INVALID_PUBLIC_KEY",
    "OWNER_NOT_APPROVED", "AGENT_CONFIG_FAILURE",
    "WORKER_INSTALL_FAILURE", "KEY_WRITE_FAILURE",
    "UNEXPECTED_AUTH_ERROR", "UNEXPECTED_HTTP_ERROR",
    "INVALID_DIALOG_RESULT", "OSASCRIPT_NONZERO",
    "OSASCRIPT_TIMEOUT", "INVITE_COMPLETED",
    "APPLE_SCRIPT_ERROR", "AUDIT_FILE_UNAVAILABLE"
})
SCHEMA = "yas-pair-audit.v1"
MAX_SIZE = 256_000


def _file():
    import enroll_agent
    base = enroll_agent.root()
    enroll_agent.restrict_dir(base)
    return base / "pairing-audit.jsonl"


def emit(phase, outcome, detail="NONE"):
    """Emit only enum codes; fail closed if evidence cannot be persisted."""
    if phase not in PHASES or outcome not in OUTCOMES or detail not in DETAILS:
        raise ValueError("invalid_pair_audit_event")
    path = _file()
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (
                os.name != "nt" and (
                    st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600)
                ) or st.st_size >= MAX_SIZE:
            raise ValueError("unsafe_pair_audit")
        record = {
            "schema": SCHEMA, "time": int(time.time()),
            "phase": phase, "outcome": outcome, "reason": detail
        }
        encoded = (json.dumps(record, separators=(",", ":")) + "\n").encode()
        os.write(fd, encoded)
        os.fsync(fd)
    finally:
        os.close(fd)


def recent(limit=25):
    if type(limit) is not int or not 1 <= limit <= 50:
        raise ValueError("invalid_audit_limit")
    path = _file()
    if not path.exists():
        return {"schema": SCHEMA, "events": []}
    if path.is_symlink():
        raise ValueError("unsafe_pair_audit")
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (
                os.name != "nt" and (
                    st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600)
                ) or st.st_size > MAX_SIZE + 512:
            raise ValueError("unsafe_pair_audit")
        raw = os.read(fd, MAX_SIZE + 512).decode("utf8")
    finally:
        os.close(fd)
    result = []
    for line in raw.splitlines()[-limit:]:
        record = json.loads(line)
        if not isinstance(record, dict) or set(record) != {
                "schema", "time", "phase", "outcome", "reason"
                } or record["schema"] != SCHEMA or (
                    record["phase"] not in PHASES or
                    record["outcome"] not in OUTCOMES or
                    record["reason"] not in DETAILS):
            raise ValueError("invalid_pair_audit_entry")
        result.append(record)
    return {"schema": SCHEMA, "events": result}
