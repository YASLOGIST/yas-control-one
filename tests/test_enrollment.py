"""Device invitation, owner consent and protected-worker acceptance."""
import importlib.util
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

BASE=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/"src"))
import enroll_agent as agent

class EnrollmentTests(unittest.TestCase):
    def test_source_must_be_tailnet(self):
        self.assertTrue(agent._source_allowed("100.70.10.6"))
        self.assertTrue(agent._source_allowed("100.101.20.119"))
        for ip in ("127.0.0.1","192.168.1.5","8.8.8.8","::1","not_an_ip"):
            self.assertFalse(agent._source_allowed(ip))

    def test_forced_command_no_arbitrary_shell(self):
        with tempfile.TemporaryDirectory() as t, patch.object(agent,"root",return_value=pathlib.Path(t)):
            agent._write_json(pathlib.Path(t)/"agent.json",{"device":"testimac"})
            with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"uname -a"}):
                import io
                from contextlib import redirect_stdout
                with redirect_stdout(io.StringIO()) as output:
                    status=agent.serve()
                self.assertEqual(status,2)
                self.assertFalse(json.loads(output.getvalue())["ok"])

    def test_agent_requires_explicit_approval(self):
        if sys.platform not in ("darwin","linux"):self.skipTest("POSIX user-level agent")
        with tempfile.TemporaryDirectory() as t,patch.object(agent,"root",return_value=pathlib.Path(t)):
            p=pathlib.Path(t)
            agent._write_json(p/"agent.json",{"device":"testimac"})
            tid="a"*32
            agent._write_json(p/"requests"/(tid+".json"),
              {"id":tid,"state":"PENDING","created":int(time.time()),
               "expires":int(time.time())+60,"command":"printf SAMPLE"},exclusive=True)
            with patch.object(agent,"owner_approves",return_value=False) as consent, \
                 patch.object(agent.subprocess,"run") as run:
                outcome=agent.worker_once()
                consent.assert_called_once_with("printf SAMPLE")
                run.assert_not_called()
            self.assertEqual(outcome["worker"],"DENIED")
            self.assertEqual(agent._read_ticket(tid)["state"],"DENIED")

    def test_expiration_no_shell(self):
        if sys.platform not in ("darwin","linux"):self.skipTest("POSIX user-level agent")
        with tempfile.TemporaryDirectory() as t,patch.object(agent,"root",return_value=pathlib.Path(t)):
            p=pathlib.Path(t)
            agent._write_json(p/"agent.json",{"device":"testimac"})
            tid="b"*32
            agent._write_json(p/"requests"/(tid+".json"),
              {"id":tid,"state":"PENDING","created":int(time.time())-200,
               "expires":int(time.time())-10,"command":"printf NO"},exclusive=True)
            with patch.object(agent,"owner_approves") as consent:
                result=agent.worker_once()
            self.assertEqual(result["worker"],"EXPIRED")
            consent.assert_not_called()

    def test_worker_success_only_on_simulated_consent(self):
        if sys.platform not in ("darwin","linux"):self.skipTest("POSIX user-level agent")
        with tempfile.TemporaryDirectory() as t,patch.object(agent,"root",return_value=pathlib.Path(t)):
            p=pathlib.Path(t);agent._write_json(p/"agent.json",{"device":"testimac"})
            tid="c"*32
            agent._write_json(p/"requests"/(tid+".json"),
              {"id":tid,"state":"PENDING","created":int(time.time()),
               "expires":int(time.time())+60,"command":"printf SIMULATED_OWNER_CONSENT"},exclusive=True)
            with patch.object(agent,"owner_approves",return_value=True):
                outcome=agent.worker_once()
            self.assertEqual(outcome["worker"],"DONE")
            value=agent._read_ticket(tid)
            self.assertEqual(value["exit_code"],0)
            self.assertIn("SIMULATED_OWNER_CONSENT",value["stdout"])
            self.assertEqual(agent.worker_once()["worker"],"IDLE")

    def test_replay_and_malformed_ticket_rejected(self):
        with tempfile.TemporaryDirectory() as t,patch.object(agent,"root",return_value=pathlib.Path(t)):
            with self.assertRaises(ValueError):agent._read_ticket("../../.ssh/id_ed25519")
            agent._write_json(pathlib.Path(t)/"agent.json",{"device":"testimac"})
            with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"yas-one submit !!!!"}):
                import io
                from contextlib import redirect_stdout
                with redirect_stdout(io.StringIO()) as output:
                    rc=agent.serve()
                self.assertEqual(rc,2)
                self.assertFalse(json.loads(output.getvalue())["ok"])

    def test_linux_consent_denies_without_gui(self):
        with patch.object(sys,"platform","linux"), \
             patch.object(agent.shutil,"which",return_value=None), \
             patch.object(agent.subprocess,"run") as runner:
            self.assertFalse(agent.owner_approves("printf test"))
            runner.assert_not_called()

    def test_linux_approval_escapes_markdown_and_requires_zenity(self):
        import subprocess
        with patch.object(sys,"platform","linux"), \
             patch.dict(os.environ,{"DISPLAY":":0"}), \
             patch.object(agent.shutil,"which",return_value="/usr/bin/zenity"), \
             patch.object(agent.subprocess,"run",return_value=subprocess.CompletedProcess([],0)) as runner:
            self.assertTrue(agent.owner_approves("echo <sensitive>"))
            argv=runner.call_args.args[0]
            self.assertIn("--text=echo &lt;sensitive&gt;",argv)
            self.assertIn("--cancel-label=Deny",argv)
            self.assertNotIn("sudo",argv)

    def test_linux_worker_installer_generates_user_timer_only(self):
        if os.name == "nt":
            self.skipTest("Linux user systemd unit ownership test requires POSIX")
        import subprocess
        with tempfile.TemporaryDirectory() as t:
            home=pathlib.Path(t)
            with patch.object(sys,"platform","linux"), \
                 patch.object(pathlib.Path,"home",return_value=home), \
                 patch.dict(os.environ,{"DISPLAY":":0"}), \
                 patch.object(agent.shutil,"which",return_value="/usr/bin/test"), \
                 patch.object(agent.subprocess,"run",return_value=subprocess.CompletedProcess([],0)) as runner:
                result=agent._install_linux_worker(home/"agent.pyz",pathlib.Path("/usr/bin/python3"))
            service=home/".config/systemd/user/yas-control-one-agent.service"
            timer=home/".config/systemd/user/yas-control-one-agent.timer"
            self.assertEqual(pathlib.Path(result),timer)
            self.assertIn("NoNewPrivileges=yes",service.read_text())
            self.assertIn("agent worker",service.read_text())
            self.assertIn("OnUnitInactiveSec=10s",timer.read_text())
            cmds=[c.args[0] for c in runner.call_args_list]
            self.assertTrue(all(x[0]=="systemctl" and x[1]=="--user" for x in cmds))
            self.assertEqual(service.stat().st_mode&0o777,0o600)
            self.assertEqual(timer.stat().st_mode&0o777,0o600)

    def test_linux_installer_rolls_back_on_inactive_timer(self):
        if os.name == "nt":
            self.skipTest("Linux systemd rollback verification requires POSIX")
        import subprocess
        with tempfile.TemporaryDirectory() as t:
            home=pathlib.Path(t)
            def run(argv,**kwargs):
                failed=(argv[:3]==["systemctl","--user","is-active"])
                return subprocess.CompletedProcess(argv,1 if failed else 0)
            with patch.object(sys,"platform","linux"), \
                 patch.object(pathlib.Path,"home",return_value=home), \
                 patch.dict(os.environ,{"DISPLAY":":0"}), \
                 patch.object(agent.shutil,"which",return_value="/usr/bin/test"), \
                 patch.object(agent.subprocess,"run",side_effect=run):
                with self.assertRaises(ValueError):
                    agent._install_linux_worker(home/"agent.pyz",pathlib.Path("/usr/bin/python3"))
            self.assertFalse((home/".config/systemd/user/yas-control-one-agent.timer").exists())
            self.assertFalse((home/".config/systemd/user/yas-control-one-agent.service").exists())

    def test_one_time_invite_full_http_flow_is_consent_gated(self):
        """Real ephemeral loopback HTTP round trip; never edits SSH or services."""
        if sys.platform == "darwin" and os.getenv("GITHUB_ACTIONS") == "true":
            self.skipTest("Hosted macOS runner disallows ephemeral pairing socket; tested on real Mac and Linux CI")
        import base64
        import io
        import json
        import re
        import threading
        import urllib.request
        import urllib.error
        from contextlib import redirect_stdout, ExitStack
        out=io.StringIO()
        outcome=[]
        public_key="ssh-ed25519 "+"A"*64+" owner-test-key"
        with ExitStack() as stack:
            stack.enter_context(patch.object(sys,"platform","linux"))
            stack.enter_context(patch.dict(os.environ,{"DISPLAY":":0"}))
            stack.enter_context(patch.object(sys,"argv",["/tmp/test-no-device.pyz"]))
            stack.enter_context(patch.object(agent.shutil,"which",return_value="/usr/bin/mock"))
            stack.enter_context(patch.object(agent,"_tailscale_ipv4",return_value="127.0.0.1"))
            stack.enter_context(patch.object(agent,"_ssh_host_key",return_value="SHA256:"+"A"*43))
            stack.enter_context(patch.object(agent,"_source_allowed",
                                              side_effect=lambda ip:ip=="127.0.0.1"))
            consent=stack.enter_context(patch.object(agent,"owner_approves",return_value=True))
            # HTTP-flow test isolates remote I/O; private evidence persistence
            # is verified separately against a real mode-0600 filesystem.
            import pairing_audit
            events=stack.enter_context(patch.object(pairing_audit,"emit"))
            installer=stack.enter_context(patch.object(agent,"_authorize_controller",
                 return_value={"ok":True,"device":"testmac","restriction":"forced_ssh_only",
                               "owner_approved":True}))
            stack.enter_context(redirect_stdout(out))
            thread=threading.Thread(
                target=lambda:outcome.append(agent.invite("testmac",duration=60)),daemon=True)
            thread.start()
            deadline=time.monotonic()+4
            match=None
            while time.monotonic()<deadline:
                match=re.search(r"yas1:[A-Za-z0-9_-]+",out.getvalue())
                if match:break
                time.sleep(0.02)
            self.assertIsNotNone(match,"invite_listening")
            code=match.group(0)
            raw=base64.urlsafe_b64decode(code[5:]+"="*(-len(code[5:])%4))
            invite=json.loads(raw.decode())
            self.assertEqual(invite["device"],"testmac")
            self.assertEqual(invite["host"],"127.0.0.1")
            self.assertGreaterEqual(len(invite["token"]),35)
            url=f"http://127.0.0.1:{invite['port']}/yas-enroll"
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
            wrong=json.dumps({"token":"not-a-valid-invite","pubkey":public_key}).encode()
            with self.assertRaises(urllib.error.HTTPError) as denied:
                opener.open(urllib.request.Request(url,wrong,method="POST"),timeout=3)
            self.assertEqual(denied.exception.code,403)
            consent.assert_not_called()
            approved=json.dumps({"token":invite["token"],"pubkey":public_key}).encode()
            with opener.open(urllib.request.Request(url,approved,method="POST"),timeout=3) as response:
                self.assertTrue(json.loads(response.read().decode())["ok"])
            thread.join(timeout=4)
            self.assertFalse(thread.is_alive(),"temporary_listener_closed_after_pairing")
            self.assertEqual(outcome,[True])
            consent.assert_called_once()
            events.assert_any_call("REQUEST","VALIDATED")
            events.assert_any_call("CONSENT","PROMPT_SHOWN")
            events.assert_any_call("AUTHORIZATION","AUTHORIZED")
            installer.assert_called_once_with(public_key,"127.0.0.1","testmac")

    def test_authorization_never_for_non_tailnet_ip(self):
        with patch.object(agent,"root") as root:
            with self.assertRaises(ValueError):
                agent._authorize_controller("ssh-ed25519 AAAABBBBBCCCC", "198.51.100.1", "imac")
            root.assert_not_called()

if __name__=="__main__":
    unittest.main(verbosity=2)
