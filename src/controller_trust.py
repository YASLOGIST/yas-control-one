"""Scoped persistent controller delegation; never grants shell, root or global access.

The owner explicitly enables it *locally on the target*. It only covers a
small allowlist of typed read-only actions and chosen application launches.
Unstructured commands, app quit and arbitrary PID termination still require
separate approval. Grants expire and are revoked on key unpair.
"""
import json
import os
import re
import stat
import time
from pathlib import Path

SCHEMA="yas-delegation.v1"
ID64=re.compile(r"[a-f0-9]{64}\Z")
MAX_DAYS=90
DEFAULT_APPS=("com.apple.TextEdit","com.apple.calculator","com.apple.Preview")
PERMITTED_APPS=frozenset((
    "com.apple.TextEdit","com.apple.calculator",
    "com.apple.Preview","com.apple.Safari"
))
SAFE_ARGV=(
    ("/usr/bin/id",),
    ("/usr/bin/uname","-a"),
    ("/usr/bin/uptime",),
    ("/usr/bin/sw_vers",),
    ("/usr/bin/whoami",)
)
KINDS=frozenset(("system.inspect","process.list","app.launch","terminal.argv"))
AUDIT_EVENT=frozenset(("GRANTED","REVOKED","DELEGATED_ACTION"))


def _agent():
    import enroll_agent
    return enroll_agent


def _folder():
    agent=_agent()
    base=agent.root()/"delegations"
    agent.restrict_dir(base)
    return base


def _path(controller_id):
    if not isinstance(controller_id,str) or not ID64.fullmatch(controller_id):
        raise ValueError("invalid_bound_controller")
    return _folder()/(controller_id+".json")


def _record(path):
    if path.is_symlink():
        raise ValueError("delegation_symlink_denied")
    fd=os.open(str(path),os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or (
            os.name!="nt" and (s.st_uid!=os.getuid() or
                              stat.S_IMODE(s.st_mode)!=0o600)
        ) or s.st_size>5000:
            raise ValueError("unsafe_delegation_record")
        raw=os.read(fd,5001)
    finally:
        os.close(fd)
    obj=json.loads(raw.decode("utf8"))
    if (not isinstance(obj,dict) or obj.get("schema")!=SCHEMA or
        not isinstance(obj.get("controller_id"),str) or
        not ID64.fullmatch(obj["controller_id"]) or
        type(obj.get("expires")) is not int or
        type(obj.get("created")) is not int or
        type(obj.get("created_by_uid")) is not int or
        not isinstance(obj.get("apps"),list) or
        not obj["apps"] or len(obj["apps"])>len(PERMITTED_APPS) or
        any(not isinstance(app,str) or app not in PERMITTED_APPS
            for app in obj["apps"]) or
        not isinstance(obj.get("device"),str)):
        raise ValueError("invalid_delegation_record")
    return obj


def _audit(event,controller_id,kind="none"):
    if event not in AUDIT_EVENT or not ID64.fullmatch(controller_id):
        raise ValueError("invalid_delegation_audit")
    if kind not in KINDS and kind!="none":
        raise ValueError("invalid_delegated_action")
    folder=_folder()
    path=folder/"delegation-audit.jsonl"
    fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_APPEND|
               getattr(os,"O_NOFOLLOW",0),0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or (
            os.name!="nt" and (s.st_uid!=os.getuid() or
                              stat.S_IMODE(s.st_mode)!=0o600)
        ) or s.st_size>250_000:
            raise ValueError("unsafe_delegation_audit")
        line=json.dumps({"schema":SCHEMA,"event":event,"controller_id":controller_id,
                         "kind":kind,"time":int(time.time())},
                        separators=(",",":")).encode()+b"\n"
        os.write(fd,line)
        os.fsync(fd)
    finally:
        os.close(fd)


def grant(controller_id,*,days=30,apps=None,confirm_owner=False):
    """Called through local CLI on target, never through SSH forced command."""
    if confirm_owner is not True:
        raise ValueError("explicit_owner_authorization_required")
    if type(days) is not int or not 1<=days<=MAX_DAYS:
        raise ValueError("delegation_duration_invalid")
    if not isinstance(controller_id,str) or not ID64.fullmatch(controller_id):
        raise ValueError("invalid_bound_controller")
    import revocation
    if not revocation.registered(controller_id) or revocation.blocked(controller_id):
        raise ValueError("controller_not_currently_registered_and_active")
    chosen=tuple(apps if apps is not None else DEFAULT_APPS)
    if not chosen or len(chosen)>len(PERMITTED_APPS) or len(set(chosen))!=len(chosen):
        raise ValueError("invalid_delegated_apps")
    if any(not isinstance(app,str) or app not in PERMITTED_APPS for app in chosen):
        raise ValueError("application_not_delegatable")
    agent=_agent()
    device=agent._agent_config()["device"]
    now=int(time.time())
    path=_path(controller_id)
    # The owner has to explicitly replace an existing grant, never overwrite.
    if path.exists():
        old=_record(path)
        if old["expires"]>now:
            raise ValueError("active_delegation_already_exists")
    record={"schema":SCHEMA,"controller_id":controller_id,
            "device":device,"created":now,"expires":now+days*86400,
            "created_by_uid":os.getuid() if hasattr(os,"getuid") else 0,
            "apps":list(chosen)}
    # Audit outcome and grant must both be valid, or neither is accepted.
    # A failed audit rolls back the newly created grant immediately.
    agent._write_json(path,record)
    try:
        _audit("GRANTED",controller_id)
    except (OSError,ValueError):
        path.unlink(missing_ok=True)
        raise
    return status(controller_id)


def revoke(controller_id):
    path=_path(controller_id)
    if path.exists():
        # Never allow a broken audit file to prevent immediate revocation.
        # Remove the permission first; report audit trouble explicitly.
        if path.is_symlink():raise ValueError("delegation_symlink_denied")
        path.unlink()
        try:
            _audit("REVOKED",controller_id)
        except (OSError,ValueError):
            return {"controller_id":controller_id,"active":False,
                    "state":"DISABLED_AUDIT_UNAVAILABLE"}
    return {"controller_id":controller_id,"active":False,"state":"DISABLED"}


def status(controller_id):
    if not isinstance(controller_id,str) or not ID64.fullmatch(controller_id):
        raise ValueError("invalid_bound_controller")
    path=_path(controller_id)
    if not path.exists():
        return {"controller_id":controller_id,"active":False,"state":"NOT_GRANTED"}
    record=_record(path)
    if record["controller_id"]!=controller_id:
        raise ValueError("controller_delegation_mismatch")
    import revocation
    valid=record["expires"]>int(time.time())
    registered=revocation.registered(controller_id) and not revocation.blocked(controller_id)
    same_device=(record["device"]==_agent()._agent_config()["device"])
    active=bool(valid and registered and same_device)
    return {
        "controller_id":controller_id,"active":active,
        "state":"ACTIVE" if active else ("EXPIRED" if not valid else "REVOKED_OR_UNAVAILABLE"),
        "device":record["device"],"apps":record["apps"] if active else [],
        "kinds":sorted(KINDS) if active else [],
        "expires":record["expires"],"remaining_seconds":max(0,record["expires"]-int(time.time()))
    }


def allowed(controller_id,action):
    if not isinstance(controller_id,str) or not ID64.fullmatch(controller_id):
        return False
    if not isinstance(action,dict):
        return False
    kind=action.get("kind")
    if kind not in KINDS:
        return False
    try:
        import structured_actions
        item=structured_actions.validate(action)
        st=status(controller_id)
        if not st["active"]:
            return False
        if kind in ("system.inspect","process.list"):
            return True
        if kind=="app.launch":
            return item.get("app_id") in st["apps"]
        if kind=="terminal.argv":
            return tuple(item.get("argv",())) in SAFE_ARGV
        return False
    except (OSError,ValueError,TypeError,KeyError):
        # Unsafe or malformed policy must never yield unattended execution.
        return False


def authorize_unattended(controller_id,action):
    if not allowed(controller_id,action):
        return False
    # Evidence write is a non-optional precondition for unattended execution.
    _audit("DELEGATED_ACTION",controller_id,action["kind"])
    return True
