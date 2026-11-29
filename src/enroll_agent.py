"""YAS Control One — macOS device enrollment and consent-gated forced SSH agent.

Pairing control plane is a *temporary*, Tailscale-bound HTTP listener.
Tailscale WireGuard encrypts the in-network traffic; one-time 256-bit invitation
and a physical Allow Once on target are required. Never publish the invite.
No root, no SSH server configuration changes, no external relay service.
"""
import base64
import html
import shutil
import hashlib
import http.server
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

TOKEN_RE = re.compile(r"^[a-f0-9]{32}$")
PUB_RE = re.compile(r"^(ssh-ed25519) ([A-Za-z0-9+/=]{40,600})(?: [^\r\n]{0,100})?$")
ALLOWED = {"PENDING", "PROMPTING", "RUNNING", "DONE", "DENIED", "EXPIRED", "INTERRUPTED", "CANCELLED"}
EXPIRE_AFTER = 120
MAX_LOG = 7500

def root():
    from __main__ import config_root
    return config_root()

def restrict_dir(p):
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = p.lstat()
    if not stat.S_ISDIR(st.st_mode) or (os.name != "nt" and (
        st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700)):
        raise ValueError("unsafe_agent_dir")

def _private_file(p):
    s = p.lstat()
    if not stat.S_ISREG(s.st_mode) or (os.name != "nt" and (
        s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600)):
        raise ValueError("unsafe_agent_file")

def _write_json(p, obj, *, exclusive=False):
    restrict_dir(p.parent)
    if exclusive:
        fd=os.open(str(p),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w") as f:
            json.dump(obj,f,separators=(",",":"))
            f.flush(); os.fsync(f.fileno())
    else:
        fd,tmp=tempfile.mkstemp(prefix=".yas-agent-",dir=str(p.parent))
        try:
            with os.fdopen(fd,"w") as f:
                if os.name != "nt":
                    os.fchmod(f.fileno(),0o600)
                json.dump(obj,f,separators=(",",":"))
                f.flush();os.fsync(f.fileno())
            os.replace(tmp,p)
        finally:
            if os.path.exists(tmp):os.unlink(tmp)

def _read_ticket(ticket):
    if not TOKEN_RE.fullmatch(ticket):
        raise ValueError("invalid_ticket")
    p=root()/"requests"/(ticket+".json")
    fd=os.open(str(p),os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or stat.S_IMODE(s.st_mode)!=0o600 or s.st_size>20_000:
            raise ValueError("unsafe_request_file")
        obj=json.loads(os.read(fd,20001).decode())
        if obj.get("id")!=ticket:raise ValueError("ticket_mismatch")
        return obj
    finally:
        os.close(fd)

def _agent_config():
    p=root()/"agent.json"
    _private_file(p)
    obj=json.loads(p.read_text())
    if not isinstance(obj,dict) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}",obj.get("device","")):
        raise ValueError("invalid_agent_config")
    return obj

def _decode_payload(encoded):
    if len(encoded)>4096 or not re.fullmatch("[A-Za-z0-9_-]+",encoded):
        raise ValueError("invalid_payload")
    raw=base64.urlsafe_b64decode(encoded+"="*(-len(encoded)%4))
    if len(raw)>2500:raise ValueError("request_oversize")
    return json.loads(raw.decode("utf8"))

def serve(controller_id=None):
    """Read SSH_ORIGINAL_COMMAND only, deny arbitrary SSH shell."""
    os.umask(0o077)
    try:
        value=_agent_config()
        dev=value["device"]
        original=os.environ.get("SSH_ORIGINAL_COMMAND","")
        import revocation
        if controller_id is not None and not revocation.ID64.fullmatch(controller_id):
            raise ValueError("unbound_controller")
        if controller_id and revocation.blocked(controller_id) and not original.startswith("yas-one unpair "):
            raise ValueError("controller_revocation_pending_or_complete")
        if original.startswith("yas-one unpair "):
            if not controller_id:
                raise ValueError("legacy_key_cannot_request_revocation")
            ticket=original[len("yas-one unpair "):]
            revocation.begin(ticket, controller_id, dev)
            record=revocation.await_result(ticket, controller_id)
            response={"ok":True,"device":dev,"id":ticket,
                      "controller_id":controller_id,"state":record["state"]}
            if record["state"]=="REVOKED":
                response["revoked_at"]=record.get("revoked_at")
                response["cancelled_requests"]=record.get("cancelled_requests",0)
        elif original=="yas-one capabilities":
            import structured_actions
            response={"ok":True,"device":dev,**structured_actions.capabilities()}
            if controller_id:
                import controller_trust
                response["delegation"]=controller_trust.status(controller_id)
        elif original=="yas-one trust-status":
            if not controller_id:
                raise ValueError("bound_controller_required")
            import controller_trust
            response={"ok":True,"device":dev,"delegation":controller_trust.status(controller_id)}
        elif original=="yas-one status":
            response={"ok":True,"device":dev,"remote_shell":False,
                      "remote_write":False,"approval":"REQUIRED_ON_DEVICE",
                      "agent":"YAS-PROTECTED-SSH-V1"}
        elif original.startswith("yas-one submit "):
            parsed=_decode_payload(original[len("yas-one submit "):])
            if not isinstance(parsed,dict) or set(parsed)!={"id","command"}:
                raise ValueError("bad_request")
            ticket,command=parsed["id"],parsed["command"]
            if not isinstance(ticket,str) or not TOKEN_RE.fullmatch(ticket):
                raise ValueError("bad_ticket")
            if not isinstance(command,str) or not command.strip() or len(command)>1200:
                raise ValueError("bad_command")
            if "\x00" in command or "\r" in command or re.search(r"(^|[;&|\n\s])(?:sudo|doas)(?:\s|$)",command):
                raise ValueError("privilege_or_control_denied")
            now=int(time.time())
            _write_json(root()/"requests"/(ticket+".json"),
                 {"id":ticket,"created":now,"expires":now+EXPIRE_AFTER,
                  "command":command,"state":"PENDING",
                  "controller_id":controller_id},exclusive=True)
            response={"ok":True,"device":dev,"id":ticket,"state":"PENDING","expires_in":EXPIRE_AFTER,
                      "approval":"REQUIRED_ON_DEVICE"}
        elif original.startswith("yas-one action "):
            import structured_actions
            parsed=_decode_payload(original[len("yas-one action "):])
            if not isinstance(parsed,dict) or set(parsed)!={"id","action"}:
                raise ValueError("bad_action_request")
            ticket, action=parsed["id"],parsed["action"]
            if not isinstance(ticket,str) or not TOKEN_RE.fullmatch(ticket):
                raise ValueError("bad_ticket")
            action=structured_actions.validate(action)
            # Capture intent before returning PENDING. Never execute in
            # the SSH service process; the locked user worker prompts owner.
            now=int(time.time())
            _write_json(root()/"requests"/(ticket+".json"),
                 {"id":ticket,"created":now,"expires":now+EXPIRE_AFTER,
                  "action":action,"state":"PENDING",
                  "controller_id":controller_id},exclusive=True)
            response={"ok":True,"device":dev,"id":ticket,
                      "state":"PENDING","kind":action["kind"],
                      "expires_in":EXPIRE_AFTER,"approval":"REQUIRED_ON_DEVICE"}
        elif original.startswith("yas-one result "):
            ticket=original[len("yas-one result "):]
            entry=_read_ticket(ticket)
            # A different paired controller may NOT poll another owner's
            # ticket, even if it somehow learns the random ticket ID.
            if entry.get("controller_id")!=controller_id:
                raise ValueError("ticket_not_owned_by_controller")
            status=entry.get("state")
            if status not in ALLOWED:raise ValueError("unknown_status")
            response={"ok":True,"device":dev,"id":ticket,"state":status}
            if status=="DONE" and entry.get("approval"):
                response["approval"]=entry["approval"]
            if status=="DONE":
                response.update({"exit_code":entry.get("exit_code"),
                                 "stdout":entry.get("stdout","")[:MAX_LOG],
                                 "stderr":entry.get("stderr","")[:MAX_LOG]})
                if "action_result" in entry:
                    response["action_result"]=entry["action_result"]
                    response["verification"]=entry["action_result"].get("verification")
                    response["kind"]=entry["action_result"].get("kind")
        else:
            raise ValueError("unsupported_operation")
        print(json.dumps(response,ensure_ascii=False))
        return 0
    except (ValueError,OSError,TypeError,KeyError):
        print(json.dumps({"ok":False,"error":"operation_denied"}))
        return 2

def owner_approves(command, *, title="YAS Control One", pairing=False):
    # Never let unattended/headless targets approve commands. A pairing
    # decision must leave sanitized evidence before an SSH key is installed.
    def note(outcome, detail="NONE"):
        if pairing:
            import pairing_audit
            pairing_audit.emit("CONSENT", outcome, detail)
    if not isinstance(command,str) or not command or len(command)>650:
        note("MALFORMED_PROMPT")
        return False
    if sys.platform=="linux":
        if not shutil.which("zenity") or not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
            return False
        try:
            # Escape Pango/markup to display the requested command verbatim.
            message=html.escape(command,quote=True)
            r=subprocess.run(["zenity","--question","--title=YAS Control One | Device Consent",
                 "--text="+message,"--ok-label=Allow Once","--cancel-label=Deny",
                 "--timeout=35"],stdin=subprocess.DEVNULL,capture_output=True,timeout=43)
            approved = r.returncode==0
            note("ALLOW_ONCE" if approved else "DENY")
            return approved
        except subprocess.TimeoutExpired:
            note("OS_TIMEOUT")
            return False
        except OSError:
            note("SCRIPT_ERROR", "OSASCRIPT_NONZERO")
            return False
    if sys.platform!="darwin":
        note("DENY")
        return False
    script=('on run argv\ntry\n'
      'activate\n'
      'set response to display dialog (item 1 of argv) with title "YAS Control One | Owner Approval" '
      'buttons {"Deny", "Allow Once"} default button "Deny" cancel button "Deny" giving up after 35\n'
      'if gave up of response then return "TIMEOUT"\n'
      'if button returned of response is "Allow Once" then return "ALLOW"\n'
      'on error errMessage number errNumber\nreturn "ERROR:" & (errNumber as string)\nend try\nend run')
    try:
        r=subprocess.run(["/usr/bin/osascript","-e",script,command],
                         stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=43)
        reply=r.stdout.strip()
        approved=(r.returncode==0 and reply=="ALLOW")
        if approved:
            note("ALLOW_ONCE")
        elif r.returncode!=0:
            note("SCRIPT_ERROR","OSASCRIPT_NONZERO")
        elif reply=="DENIED":
            note("DENY")
        elif reply=="TIMEOUT":
            note("EXPIRED", "OSASCRIPT_TIMEOUT")
        elif reply.startswith("ERROR:"):
            note("SCRIPT_ERROR","APPLE_SCRIPT_ERROR")
        else:
            note("BAD_RESPONSE","INVALID_DIALOG_RESULT")
        return approved
    except subprocess.TimeoutExpired:
        note("OS_TIMEOUT","OSASCRIPT_TIMEOUT")
        return False
    except OSError:
        note("SCRIPT_ERROR","OSASCRIPT_NONZERO")
        return False

def worker_once():
    """No interrupted task is automatically replayed; macOS user-session agent."""
    if sys.platform not in ("darwin","linux"):
        raise ValueError("agent_worker_requires_macos_or_linux")
    import fcntl
    os.umask(0o077)
    _agent_config()
    restrict_dir(root()/"requests")
    lock=root()/"worker.lock"
    fd=os.open(str(lock),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd);return {"worker":"BUSY"}
    try:
        import revocation
        result=revocation.worker_once()
        if result is not None:
            return result
        for p in (root()/"requests").glob("*.json"):
            if not TOKEN_RE.fullmatch(p.stem):continue
            try:
                r=_read_ticket(p.stem)
                if r.get("state") in ("RUNNING","PROMPTING"):
                    r["state"]="INTERRUPTED";_write_json(p,r)
            except (OSError,ValueError):
                continue
        for p in sorted((root()/"requests").glob("*.json")):
            if not TOKEN_RE.fullmatch(p.stem):continue
            try:r=_read_ticket(p.stem)
            except (OSError,ValueError):continue
            if r.get("state")!="PENDING":continue
            controller_id=r.get("controller_id")
            if controller_id and revocation.blocked(controller_id):
                r["state"]="CANCELLED";_write_json(p,r)
                return {"worker":"CANCELLED","id":p.stem}
            if int(time.time())>=int(r.get("expires",0)):
                r["state"]="EXPIRED";_write_json(p,r)
                return {"worker":"EXPIRED","id":p.stem}
            delegated=False
            if "action" in r and controller_id:
                import controller_trust
                try:
                    delegated=controller_trust.authorize_unattended(controller_id,r["action"])
                except (OSError,ValueError):
                    r["state"]="DENIED";_write_json(p,r)
                    return {"worker":"DELEGATION_AUDIT_UNAVAILABLE","id":p.stem}
            if delegated:
                # Only typed, audited, exact-scope operations skip a new
                # dialog. Arbitrary commands still require Allow Once.
                approved=True
                r["approval"]="SCOPED_DELEGATION"
            else:
                r["state"]="PROMPTING";_write_json(p,r)
                if "action" in r:
                    import structured_actions
                    consent_text=structured_actions.approval_text(r["action"])
                else:
                    consent_text=r["command"]
                approved=owner_approves(consent_text)
                if approved:r["approval"]="ALLOW_ONCE"
            # Approval dialogs can outlive the request TTL. Never execute a
            # command whose deadline passed *while* the owner was deciding.
            if int(time.time())>=int(r.get("expires",0)):
                r["state"]="EXPIRED";_write_json(p,r)
                return {"worker":"EXPIRED","id":p.stem}
            if controller_id and revocation.blocked(controller_id):
                # A revocation may arrive *during* the owner approval dialog.
                # The current ticket is cancelled even after Allow Once.
                r["state"]="CANCELLED";_write_json(p,r)
                return {"worker":"CANCELLED","id":p.stem}
            if delegated:
                # Grant may have expired or been revoked while the queue
                # was being processed; revalidate before action execution.
                if not controller_trust.allowed(controller_id,r["action"]):
                    r["state"]="DENIED";_write_json(p,r)
                    return {"worker":"DELEGATION_REVOKED","id":p.stem}
            if not approved:
                r["state"]="DENIED";_write_json(p,r)
                return {"worker":"DENIED","id":p.stem}
            r["state"]="RUNNING";_write_json(p,r)
            try:
                if "action" in r:
                    import structured_actions
                    # Exact validated action approved by the owner, no shell.
                    observed=structured_actions.execute(r["action"])
                    r["action_result"]=observed
                    r["exit_code"]=observed["exit_code"]
                    r["stdout"]=observed.get("stdout","")[:MAX_LOG]
                    r["stderr"]=observed.get("stderr","")[:MAX_LOG]
                else:
                    shell="/bin/zsh" if sys.platform=="darwin" else "/bin/sh"
                    op=subprocess.run([shell,"-c",r["command"]],cwd=str(Path.home()),
                                      stdin=subprocess.DEVNULL,capture_output=True,timeout=25)
                    r["exit_code"]=op.returncode
                    r["stdout"]=op.stdout[:MAX_LOG].decode("utf8","replace")
                    r["stderr"]=op.stderr[:MAX_LOG].decode("utf8","replace")
            except subprocess.TimeoutExpired:
                r["exit_code"]=124;r["stdout"]="";r["stderr"]="Command timed out after 25s"
            r["state"]="DONE";_write_json(p,r)
            return {"worker":"DONE","id":p.stem}
        return {"worker":"IDLE"}
    finally:
        os.close(fd)

def _tailscale_ipv4():
    paths=["/Applications/Tailscale.app/Contents/MacOS/Tailscale","tailscale"]
    for cli in paths:
        try:
            p=subprocess.run([cli,"status","--json"],capture_output=True,text=True,timeout=7)
            if p.returncode:continue
            v=json.loads(p.stdout)
            for ip in v.get("Self",{}).get("TailscaleIPs",[]):
                try:
                    address=ipaddress.ip_address(ip)
                    if address.version==4 and address in ipaddress.ip_network("100.64.0.0/10"):
                        return str(address)
                except ValueError:continue
        except (OSError,ValueError,subprocess.TimeoutExpired):continue
    raise ValueError("tailscale_ipv4_not_connected")

def _ssh_host_key():
    path=Path("/etc/ssh/ssh_host_ed25519_key.pub")
    if not path.is_file():raise ValueError("sshd_ed25519_host_key_unavailable")
    result=subprocess.run(["/usr/bin/ssh-keygen","-lf",str(path)],
                          capture_output=True,text=True,timeout=4)
    m=re.search(r"SHA256:[A-Za-z0-9+/]+",result.stdout)
    if result.returncode!=0 or not m:raise ValueError("ssh_host_key_unavailable")
    return m.group(0)

def _source_allowed(ip):
    try:return ipaddress.ip_address(ip) in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:return False

def _install_linux_worker(archive, exe):
    """Install a user-owned, periodic systemd timer. No root service or sudo."""
    if not shutil.which("systemctl"):
        raise ValueError("systemd_user_manager_unavailable")
    if not shutil.which("zenity") or not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
        raise ValueError("linux_gui_approval_unavailable")
    # Import GUI session variables so the user service can display consent.
    subprocess.run(["systemctl","--user","import-environment",
                    "DISPLAY","WAYLAND_DISPLAY","DBUS_SESSION_BUS_ADDRESS","XAUTHORITY"],
                   stdin=subprocess.DEVNULL,capture_output=True,timeout=6)
    unitdir=Path.home()/".config/systemd/user"
    unitdir.mkdir(parents=True,exist_ok=True)
    if unitdir.is_symlink():raise ValueError("unsafe_unit_dir")
    service=unitdir/"yas-control-one-agent.service"
    timer=unitdir/"yas-control-one-agent.timer"
    if service.exists() or timer.exists():
        raise ValueError("linux_agent_unit_already_exists")
    # systemd parses quoted ExecStart arguments without invoking a shell.
    launch='ExecStart="'+str(exe).replace('\\','\\\\').replace('"','\\"')+'" "'+str(archive).replace('\\','\\\\').replace('"','\\"')+'" agent worker'
    raw_service=("[Unit]\nDescription=YAS Control One consent-gated device agent\n"
      "[Service]\nType=oneshot\nNoNewPrivileges=yes\n"
      "UMask=0077\n"+launch+"\n")
    raw_timer=("[Unit]\nDescription=Poll YAS Control One approved requests\n"
      "[Timer]\nOnStartupSec=10s\nOnUnitInactiveSec=10s\n"
      "Unit=yas-control-one-agent.service\n[Install]\nWantedBy=timers.target\n")
    created=[]
    try:
        for p,content in ((service,raw_service),(timer,raw_timer)):
            with p.open("x") as f:
                if os.name != "nt":
                    os.fchmod(f.fileno(),0o600)
                f.write(content)
            created.append(p)
        r=subprocess.run(["systemctl","--user","daemon-reload"],
                         capture_output=True,timeout=8)
        if r.returncode:raise ValueError("systemd_reload_failed")
        r=subprocess.run(["systemctl","--user","enable","--now",timer.name],
                         capture_output=True,timeout=8)
        if r.returncode:raise ValueError("systemd_timer_failed")
        r=subprocess.run(["systemctl","--user","is-active","--quiet",timer.name],
                         capture_output=True,timeout=6)
        if r.returncode:raise ValueError("systemd_timer_not_active")
    except (OSError,ValueError,subprocess.TimeoutExpired):
        subprocess.run(["systemctl","--user","disable","--now",timer.name],
                       capture_output=True,timeout=5)
        for p in created:
            if p.exists():p.unlink()
        subprocess.run(["systemctl","--user","daemon-reload"],
                       capture_output=True,timeout=5)
        raise ValueError("linux_agent_install_failed")
    return str(timer)

def _install_worker():
    if sys.platform not in ("darwin","linux"):
        raise ValueError("automatic_device_agent_requires_macos_or_linux")
    import plistlib
    conf=root()/"agent.json"
    _private_file(conf)
    exe=sys.executable
    archive=Path(sys.argv[0]).resolve()
    if archive.suffix!=".pyz":
        raise ValueError("agent_must_run_from_installed_pyz")
    if sys.platform=="linux":
        return _install_linux_worker(archive,exe)
    plist=Path.home()/"Library/LaunchAgents/com.yaslogist.control-one.portable-agent.plist"
    plist.parent.mkdir(exist_ok=True,parents=True)
    if not plist.exists():
        payload={"Label":"com.yaslogist.control-one.portable-agent",
                 "ProgramArguments":[exe,str(archive),"agent","worker"],
                 "RunAtLoad":True,"StartInterval":10,
                 "StandardOutPath":"/dev/null","StandardErrorPath":"/dev/null"}
        raw=plistlib.dumps(payload)
        fd=os.open(str(plist),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f:f.write(raw)
        started=subprocess.run(["/bin/launchctl","bootstrap",f"gui/{os.getuid()}",str(plist)],
                               capture_output=True,timeout=9)
        if started.returncode:
            plist.unlink()
            raise ValueError("user_agent_start_failed")
    verified=subprocess.run(["/bin/launchctl","print",
                             f"gui/{os.getuid()}/com.yaslogist.control-one.portable-agent"],
                            capture_output=True,timeout=5)
    if verified.returncode:
        raise ValueError("user_agent_not_active")
    return str(plist)

def _authorize_controller(pubkey,source_ip,device):
    if not _source_allowed(source_ip):
        raise ValueError("controller_outside_tailnet")
    import revocation
    with revocation.key_file_lock():
        return _authorize_controller_locked(pubkey,source_ip,device)


def _authorize_controller_locked(pubkey,source_ip,device):
    if not _source_allowed(source_ip):
        raise ValueError("controller_outside_tailnet")
    m=PUB_RE.fullmatch(pubkey.strip())
    if not m:raise ValueError("invalid_ssh_public_key")
    payload=m.group(1)+" "+m.group(2)
    try:
        raw_key=base64.b64decode(m.group(2),validate=True)
    except (ValueError,base64.binascii.Error):
        raise ValueError("invalid_controller_public_key")
    controller_id=hashlib.sha256(raw_key).hexdigest()
    ssh=Path.home()/".ssh"
    ssh.mkdir(mode=0o700,exist_ok=True)
    if ssh.is_symlink():raise ValueError("unsafe_ssh_dir")
    ssh.chmod(0o700)
    p=ssh/"authorized_keys"
    if p.is_symlink():raise ValueError("unsafe_authorized_keys")
    old=p.read_text() if p.exists() else ""
    if p.exists() and (p.stat().st_uid!=os.getuid() or not stat.S_ISREG(p.stat().st_mode)):
        raise ValueError("unsafe_authorized_keys")
    if payload in old:raise ValueError("controller_already_authorized")
    archive=Path(sys.argv[0]).resolve()
    if archive.suffix!=".pyz":raise ValueError("agent_archive_not_installed")
    from __main__ import atomic_json
    conf=root()/"agent.json"
    if not conf.exists():
        atomic_json(conf,{"device":device,"created":int(time.time()),"requires_approval":True})
    else:
        setting=_agent_config()
        if setting["device"]!=device:raise ValueError("device_identity_conflict")
    _install_worker()
    command=shlex.quote(sys.executable)+" "+shlex.quote(str(archive))+" agent serve "+controller_id
    command=command.replace("\\","\\\\").replace('"','\\"')
    line='from="'+source_ip+'",restrict,command="'+command+'" '+payload+' YAS-Control-One-Approved-'+controller_id+'\n'
    fd,tmp=tempfile.mkstemp(prefix=".yas-authorized-",dir=str(ssh))
    try:
        with os.fdopen(fd,"w") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(old.rstrip("\n")+("\n" if old.strip() else "")+line)
            f.flush();os.fsync(f.fileno())
        os.replace(tmp,str(p))
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return {"ok":True,"device":device,"restriction":"forced_ssh_only","owner_approved":True}

def invite(name, *, duration=180):
    if sys.platform not in ("darwin","linux"):
        raise ValueError("agent_invite_requires_macos_or_linux")
    if sys.platform=="linux":
        if not shutil.which("systemctl") or not shutil.which("zenity") or not (
                os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
            raise ValueError("linux_target_requires_desktop_zenity_systemd")
    
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}",name):
        raise ValueError("invalid_device_name")
    if duration<60 or duration>300:raise ValueError("invalid_invite_ttl")
    address=_tailscale_ipv4()
    fingerprint=_ssh_host_key()
    token=secrets.token_urlsafe(32)
    start=time.monotonic()
    if not Path(sys.argv[0]).resolve().suffix==".pyz":
        raise ValueError("invite_requires_installed_pyz")
    class Handler(http.server.BaseHTTPRequestHandler):
        completed=False
        attempts=0
        def do_POST(self):
            import pairing_audit
            Handler.attempts+=1
            verified_request=False
            phase="REQUEST"
            try:
                if Handler.completed or Handler.attempts>8 or self.path!="/yas-enroll" or not _source_allowed(self.client_address[0]):
                    raise ValueError("invalid_enroll_request")
                length=int(self.headers.get("Content-Length","0"))
                if length<1 or length>1200:raise ValueError("invalid_length")
                data=json.loads(self.rfile.read(length).decode("utf8"))
                if not isinstance(data,dict) or set(data)!={"token","pubkey"}:
                    raise ValueError("bad_payload")
                if not secrets.compare_digest(data["token"],token):
                    raise ValueError("unauthorized")
                pub=data["pubkey"].strip()
                if not PUB_RE.fullmatch(pub):raise ValueError("invalid_key")
                verified_request=True
                pairing_audit.emit("REQUEST", "VALIDATED")
                phase="CONSENT"
                display=("Pair a new AI controller?\n\nFrom Tailscale "+self.client_address[0]+
                         "\n\nSSH public key:\n"+pub[:115]+
                         "\n\nThis grants command requests ONLY; every execution needs Allow Once.")
                pairing_audit.emit("CONSENT","PROMPT_SHOWN")
                if not owner_approves(display,pairing=True):
                    raise ValueError("owner_denied")
                phase="AUTHORIZATION"
                pairing_audit.emit("AUTHORIZATION","VALIDATED")
                response=_authorize_controller(pub,self.client_address[0],name)
                Handler.completed=True
                # Once authorized, never downgrade an authenticated success
                # to 403 because a nonessential diagnostic write failed.
                try: pairing_audit.emit("AUTHORIZATION","AUTHORIZED")
                except (OSError, ValueError): pass
                self.send_response(200)
            except (ValueError,KeyError,TypeError,OSError) as exc:
                if verified_request:
                    reason="OWNER_NOT_APPROVED" if phase=="CONSENT" else (
                        "WORKER_INSTALL_FAILURE" if str(exc) in (
                            "user_agent_start_failed","user_agent_not_active"
                        ) else "AGENT_CONFIG_FAILURE" if str(exc) in (
                            "device_identity_conflict","unsafe_agent_dir",
                            "unsafe_agent_file"
                        ) else "UNEXPECTED_AUTH_ERROR" if phase=="AUTHORIZATION"
                        else "UNEXPECTED_HTTP_ERROR"
                    )
                    try: pairing_audit.emit("RESPONSE","PAIRING_FAILED",reason)
                    except (OSError,ValueError): pass
                response={"ok":False,"error":"pairing_denied"}
                self.send_response(403)
            raw=json.dumps(response).encode()
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def log_message(self,*args):
            return

    with http.server.HTTPServer((address,0),Handler) as server:
        server.timeout=0.25
        port=server.server_address[1]
        data={"version":1,"device":name,"host":address,"port":port,
              "user":os.environ.get("USER",Path.home().name),
              "fingerprint":fingerprint,"token":token}
        invitation="yas1:"+base64.urlsafe_b64encode(
            json.dumps(data,separators=(",",":")).encode()).decode().rstrip("=")
        print("YAS Control One DEVICE PAIRING",flush=True)
        print("Invitation expires in "+str(duration)+" seconds.",flush=True)
        print("\nCOPY THIS INVITATION INTO THE CONTROLLER:\n"+invitation+"\n",flush=True)
        print("Awaiting request and local Allow Once confirmation…",flush=True)
        while time.monotonic()-start<duration and not Handler.completed and Handler.attempts<=8:
            server.handle_request()
        print("ENROLLMENT "+("SUCCESS" if Handler.completed else "EXPIRED_OR_DENIED"),flush=True)
        return Handler.completed

def verify_offered_host_identity(host, fingerprint, *, keyscan=None):
    """Pin the target's Ed25519 SSH host key BEFORE authorizing any controller.

    An authenticated device owner may approve an enrollment, but a lost
    connection or an identity mismatch must not leave an unused access key.
    This pure preflight computes the OpenSSH SHA256 fingerprint from the
    actual host-key wire bytes and rejects malformed / alternate key types.
    """
    if keyscan is None:
        from __main__ import host_keyscan
        keyscan = host_keyscan
    line = keyscan(host).strip().split()
    if len(line) != 3 or line[1] != "ssh-ed25519":
        raise ValueError("invalid_preflight_host_key")
    try:
        blob = base64.b64decode(line[2], validate=True)
    except (ValueError, base64.binascii.Error):
        raise ValueError("invalid_preflight_host_key")
    # SSH wire: uint32(11), "ssh-ed25519", uint32(32), 32-byte public key.
    if blob[:4] != b"\x00\x00\x00\x0b" or blob[4:15] != b"ssh-ed25519" or (
            blob[15:19] != b"\x00\x00\x00\x20") or len(blob) != 51:
        raise ValueError("invalid_preflight_host_key")
    actual = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    if not secrets.compare_digest(actual, fingerprint):
        raise ValueError("host_identity_mismatch_before_authorization")
    return actual


def pair_invite(code):
    from __main__ import NAME,FP,USER
    if not isinstance(code,str) or not code.startswith("yas1:") or len(code)>2000:
        raise ValueError("invalid_invitation")
    raw=base64.urlsafe_b64decode(code[5:]+"="*(-len(code[5:])%4))
    value=json.loads(raw.decode("utf8"))
    if not isinstance(value,dict) or set(value)!={"version","device","host","port","user","fingerprint","token"}:
        raise ValueError("invalid_invitation_fields")
    name,host=value["device"],value["host"]
    if type(value["version"]) is not int or value["version"]!=1 or (
            not isinstance(name,str) or not NAME.fullmatch(name) or name=="local") or (
            not isinstance(host,str) or not _source_allowed(host)):
        raise ValueError("invalid_invitation_host")
    if type(value["port"]) is not int or not (1024<=value["port"]<=65535):
        raise ValueError("invalid_invitation_port")
    if not isinstance(value["user"],str) or not USER.fullmatch(value["user"]):
        raise ValueError("invalid_invitation_user")
    if not isinstance(value["fingerprint"],str) or not FP.fullmatch(value["fingerprint"]) or (
            not isinstance(value["token"],str) or len(value["token"])<35):
        raise ValueError("invalid_invitation_identity")
    # This must precede key generation, HTTP POST and remote authorized_keys
    # changes. A mismatched SSH identity is a hard refusal.
    verify_offered_host_identity(host,value["fingerprint"])
    from __main__ import config_root,pair_device,load_pairs
    if name in load_pairs():
        raise ValueError("device_already_paired")
    conf=config_root()
    restrict_dir(conf)
    key=conf/"id_ed25519_owner"
    if not key.exists():
        p=subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],
                         capture_output=True,timeout=10)
        if p.returncode:raise ValueError("owner_key_generation_failed")
    _private_file(key)
    pub=key.with_suffix(".pub").read_text().strip()
    if not PUB_RE.fullmatch(pub):
        raise ValueError("invalid_local_public_key")
    url="http://"+host+":"+str(value["port"])+"/yas-enroll"
    payload=json.dumps({"token":value["token"],"pubkey":pub}).encode()
    req=urllib.request.Request(url,data=payload,headers={"Content-Type":"application/json"},
                               method="POST")
    try:
        # This connection MUST stay on the direct Tailscale path; never send
        # one-time token through a configured HTTP proxy.
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req,timeout=55) as r:
            answer=json.loads(r.read(3000).decode())
    except (urllib.error.URLError,ValueError,OSError):
        raise ValueError("pairing_denied_or_unreachable")
    if not isinstance(answer,dict) or answer.get("ok") is not True or answer.get("device")!=name:
        raise ValueError("pairing_not_approved")
    result=pair_device(name,host,value["user"],str(key),value["fingerprint"])
    return {"ok":True,"device":name,"status":"PAIRED","device_consent":True,"verification":result}
