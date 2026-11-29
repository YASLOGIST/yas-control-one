"""End-to-end, sanitized evidence for pairing owner consent on macOS."""
import importlib.util
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import patch

BASE=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/"src"))
import enroll_agent as agent
import pairing_audit as audit


class PairAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home=pathlib.Path(self.tmp.name)
        self.guard=patch.object(agent,"root",return_value=self.home)
        self.guard.start()
        self.addCleanup(self.guard.stop)

    def test_private_audit_records_sanitized_only(self):
        audit.emit("REQUEST","VALIDATED")
        audit.emit("CONSENT","ALLOW_ONCE")
        result=audit.recent()
        self.assertEqual([x["outcome"] for x in result["events"]],
                         ["VALIDATED","ALLOW_ONCE"])
        file=self.home/"pairing-audit.jsonl"
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(file.stat().st_mode),0o600)
        data=file.read_text()
        for sensitive in ("yas1:","ssh-ed25519","100.81.","pubkey","/Users/"):
            self.assertNotIn(sensitive,data)
        self.assertEqual(len(audit.recent(limit=1)["events"]),1)

    def test_invalid_details_and_insecure_file_rejected(self):
        for kind,answer,reason in (
            ("REQUEST","VALIDATED","ssh-ed25519 PLAINTEXT"),
            ("CONSENT","ALLOW_ONCE","yas1:EXPOSED"),
            ("EXTRA","ALLOW_ONCE","NONE")):
            with self.assertRaises(ValueError):
                audit.emit(kind,answer,reason)
        file=self.home/"pairing-audit.jsonl"
        if os.name != "nt":
            file.write_text("")
            file.chmod(0o644)
            with self.assertRaisesRegex(ValueError,"unsafe_pair_audit"):
                audit.emit("CONSENT","DENY")
            with self.assertRaisesRegex(ValueError,"unsafe_pair_audit"):
                audit.recent()

    def test_approval_is_logged_before_returning_true(self):
        fake=subprocess.CompletedProcess(["osascript"],0,"ALLOW\n","")
        with patch.object(agent.sys,"platform","darwin"), \
             patch.object(agent.subprocess,"run",return_value=fake):
            self.assertTrue(agent.owner_approves("Test pairing",pairing=True))
        self.assertEqual(audit.recent()["events"][-1]["outcome"],"ALLOW_ONCE")

    def test_denial_unexpected_stdout_and_mac_error_are_distinct(self):
        for answer,expected in (("DENIED\n","DENY"),("TIMEOUT\n","EXPIRED"),
                                ("","BAD_RESPONSE"),("ERROR:-1743\n","SCRIPT_ERROR")):
            with self.subTest(answer=answer):
                response=subprocess.CompletedProcess(["osascript"],0,answer,"")
                with patch.object(agent.sys,"platform","darwin"), \
                     patch.object(agent.subprocess,"run",return_value=response):
                    self.assertFalse(agent.owner_approves("Consent",pairing=True))
                self.assertEqual(audit.recent()["events"][-1]["outcome"],expected)
        self.assertEqual(audit.recent()["events"][-1]["reason"],"APPLE_SCRIPT_ERROR")

    def test_os_timeout_and_nonzero_exit_are_distinct(self):
        with patch.object(agent.sys,"platform","darwin"), \
             patch.object(agent.subprocess,"run",side_effect=subprocess.TimeoutExpired(["osascript"],43)):
            self.assertFalse(agent.owner_approves("Consent",pairing=True))
        self.assertEqual(audit.recent()["events"][-1]["outcome"],"OS_TIMEOUT")
        response=subprocess.CompletedProcess(["osascript"],1,"","sensitive error message")
        with patch.object(agent.sys,"platform","darwin"), \
             patch.object(agent.subprocess,"run",return_value=response):
            self.assertFalse(agent.owner_approves("Consent",pairing=True))
        latest=audit.recent()["events"][-1]
        self.assertEqual(latest["outcome"],"SCRIPT_ERROR")
        self.assertNotIn("sensitive error message",(self.home/"pairing-audit.jsonl").read_text())

    def test_audit_failure_prevents_authorization_even_if_clicked(self):
        response=subprocess.CompletedProcess(["osascript"],0,"ALLOW\n","")
        with patch.object(agent.sys,"platform","darwin"), \
             patch.object(agent.subprocess,"run",return_value=response), \
             patch.object(audit,"emit",side_effect=OSError("cannot audit")):
            with self.assertRaises(OSError):
                agent.owner_approves("Consent",pairing=True)

    @unittest.skipIf(sys.platform=="darwin" and os.getenv("GITHUB_ACTIONS")=="true",
                     "macOS hosted runner blocks ephemeral HTTP pairing ports")
    def test_real_http_flow_distinguishes_allow_from_worker_install_failure(self):
        import base64
        import re
        import threading
        import urllib.error
        import urllib.request
        source=io.StringIO()
        outcomes=[]
        pub="ssh-ed25519 "+"A"*64+" synthetic-test-only"
        with ExitStack() as stack:
            stack.enter_context(patch.object(sys,"platform","linux"))
            stack.enter_context(patch.dict(os.environ,{"DISPLAY":":0"}))
            stack.enter_context(patch.object(sys,"argv",["/tmp/diagnostic-test.pyz"]))
            stack.enter_context(patch.object(agent.shutil,"which",return_value="/usr/bin/test"))
            stack.enter_context(patch.object(agent,"_tailscale_ipv4",return_value="127.0.0.1"))
            stack.enter_context(patch.object(agent,"_ssh_host_key",return_value="SHA256:"+"A"*43))
            stack.enter_context(patch.object(agent,"_source_allowed",
                                             side_effect=lambda x:x=="127.0.0.1"))
            def explicit_approval(_prompt, pairing=False):
                self.assertTrue(pairing)
                audit.emit("CONSENT","ALLOW_ONCE")
                return True
            stack.enter_context(patch.object(agent,"owner_approves",side_effect=explicit_approval))
            second={"ok":True,"device":"testtarget","owner_approved":True}
            authorizer=stack.enter_context(patch.object(agent,"_authorize_controller",
                    side_effect=[ValueError("user_agent_start_failed"),second]))
            stack.enter_context(redirect_stdout(source))
            thread=threading.Thread(
                target=lambda:outcomes.append(agent.invite("testtarget",duration=60)),
                daemon=True)
            thread.start()
            deadline=time.monotonic()+5
            found=None
            while time.monotonic()<deadline:
                found=re.search(r"yas1:[A-Za-z0-9_-]{80,}",source.getvalue())
                if found:break
                time.sleep(0.01)
            self.assertIsNotNone(found)
            text=found.group(0)[5:]
            issued=json.loads(base64.urlsafe_b64decode(text+"="*(-len(text)%4)))
            url="http://127.0.0.1:"+str(issued["port"])+"/yas-enroll"
            req_data=json.dumps({"token":issued["token"],"pubkey":pub}).encode()
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with self.assertRaises(urllib.error.HTTPError) as err:
                opener.open(urllib.request.Request(url,data=req_data,method="POST"),timeout=5)
            self.assertEqual(err.exception.code,403)
            events=audit.recent()["events"]
            self.assertEqual(events[-2]["outcome"],"VALIDATED")
            self.assertEqual(events[-2]["phase"],"AUTHORIZATION")
            self.assertEqual(events[-1]["reason"],"WORKER_INSTALL_FAILURE")
            self.assertEqual([x["outcome"] for x in events].count("ALLOW_ONCE"),1)
            with opener.open(urllib.request.Request(url,data=req_data,method="POST"),
                             timeout=5) as response:
                self.assertTrue(json.loads(response.read().decode())["ok"])
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(outcomes,[True])
            self.assertEqual(authorizer.call_count,2)
            self.assertEqual(audit.recent()["events"][-1]["outcome"],"AUTHORIZED")
            self.assertNotIn("ssh-ed25519",(self.home/"pairing-audit.jsonl").read_text())
            self.assertNotIn(issued["token"],(self.home/"pairing-audit.jsonl").read_text())

    def test_cli_pairing_audit_never_opens_consent_ui(self):
        src=BASE/"src/__main__.py"
        spec=importlib.util.spec_from_file_location("yas_audit_test_cli",src)
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        audit.emit("REQUEST","VALIDATED")
        with patch.object(sys,"argv",["yasctl","pairing-audit","--limit","1"]), \
             patch.object(agent,"owner_approves") as gui:
            out=io.StringIO()
            with redirect_stdout(out):
                mod.cli()
            gui.assert_not_called()
        self.assertEqual(json.loads(out.getvalue())["events"][0]["outcome"],"VALIDATED")

if __name__=="__main__":
    unittest.main(verbosity=2)
