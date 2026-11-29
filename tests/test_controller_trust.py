"""Scoped owner-trusted device operations and fail-closed acceptance tests."""
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

BASE=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/"src"))
import controller_trust as trust
import enroll_agent as agent
import revocation
import structured_actions

OWNER="a"*64
OTHER="b"*64


@unittest.skipIf(os.name=="nt","Target POSIX SSH agent; Windows controller is tested in other suites")
class ScopedControllerTrustTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=pathlib.Path(temp.name)
        self.base.chmod(0o700)
        self.patcher=patch.object(agent,"root",return_value=self.base)
        self.patcher.start();self.addCleanup(self.patcher.stop)
        agent._write_json(self.base/"agent.json",{"device":"imac-secure"})
        self.registered=patch.object(revocation,"registered",side_effect=lambda key:key==OWNER)
        self.registered.start();self.addCleanup(self.registered.stop)
        self.block=patch.object(revocation,"blocked",return_value=False)
        self.block.start();self.addCleanup(self.block.stop)

    def grant(self,days=30):
        return trust.grant(OWNER,days=days,confirm_owner=True)

    def test_owner_explicitly_authorizes_grant_and_expiration(self):
        with self.assertRaisesRegex(ValueError,"explicit_owner_authorization_required"):
            trust.grant(OWNER)
        self.assertFalse((self.base/"delegations"/(OWNER+".json")).exists())
        record=self.grant()
        self.assertEqual(record["state"],"ACTIVE")
        self.assertGreaterEqual(record["remaining_seconds"],29*86400)
        self.assertLessEqual(record["remaining_seconds"],30*86400)
        self.assertEqual(record["apps"],list(trust.DEFAULT_APPS))
        self.assertEqual(stat.S_IMODE((self.base/"delegations"/(OWNER+".json")).stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE((self.base/"delegations/delegation-audit.jsonl").stat().st_mode),0o600)
        self.assertEqual(json.loads((self.base/"delegations/delegation-audit.jsonl").read_text().splitlines()[0])["event"],"GRANTED")

    def test_only_current_registered_ssh_key_can_receive_grant(self):
        for bad in ("".join(["c"]*64), "wrong", OTHER):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                trust.grant(bad,confirm_owner=True)
        self.block.stop()
        with patch.object(revocation,"blocked",return_value=True):
            with self.assertRaisesRegex(ValueError,"controller_not_currently"):
                trust.grant(OWNER,confirm_owner=True)
        self.block.start()

    def test_scope_excludes_all_arbitrary_shell_and_destructive_actions(self):
        self.grant()
        permitted=[
            {"kind":"system.inspect"},
            {"kind":"process.list","limit":80},
            {"kind":"app.launch","app_id":"com.apple.TextEdit"},
            {"kind":"app.launch","app_id":"com.apple.Preview"},
            {"kind":"terminal.argv","argv":["/usr/bin/id"]},
            {"kind":"terminal.argv","argv":["/usr/bin/uname","-a"]},
        ]
        for item in permitted:
            with self.subTest(item=item):
                self.assertTrue(trust.allowed(OWNER,item))
        forbidden=[
            {"kind":"process.terminate","pid":888,"expected":"sleep"},
            {"kind":"app.quit","app_id":"com.apple.TextEdit"},
            {"kind":"app.launch","app_id":"com.apple.Terminal"},
            {"kind":"app.launch","app_id":"com.apple.Notes"},
            {"kind":"terminal.argv","argv":["/bin/zsh","-c","id"]},
            {"kind":"terminal.argv","argv":["/usr/bin/id","-u"]},
            {"kind":"terminal.argv","argv":["/usr/bin/python3","-c","print(1)"]},
            {"kind":"terminal.argv","argv":["/bin/rm","-rf","/tmp/anything"]},
            {"kind":"terminal.argv","argv":["sudo","id"]},
            {"kind":"anything"},
        ]
        for item in forbidden:
            with self.subTest(item=item):
                self.assertFalse(trust.allowed(OWNER,item))
        self.assertFalse(trust.allowed(OTHER,{"kind":"system.inspect"}))
        self.assertFalse(trust.allowed(None,{"kind":"system.inspect"}))

    def test_grant_is_not_global_and_rejects_arbitrary_apps_and_duration(self):
        for days in (0,91,True,1.25):
            with self.subTest(days=days),self.assertRaises(ValueError):
                trust.grant(OWNER,days=days,confirm_owner=True)
        for apps in (["com.apple.Terminal"],["com.apple.TextEdit","com.apple.TextEdit"],[],["*"]):
            with self.subTest(apps=apps),self.assertRaises(ValueError):
                trust.grant(OWNER,apps=apps,confirm_owner=True)
        self.assertFalse((self.base/"delegations"/(OWNER+".json")).exists())

    def test_expiry_and_revocation_fall_back_to_owner_consent(self):
        self.grant(days=1)
        path=self.base/"delegations"/(OWNER+".json")
        original=json.loads(path.read_text())
        original["expires"]=int(time.time())-1
        agent._write_json(path,original)
        self.assertEqual(trust.status(OWNER)["state"],"EXPIRED")
        self.assertFalse(trust.allowed(OWNER,{"kind":"system.inspect"}))
        self.grant()
        with patch.object(revocation,"blocked",return_value=True):
            self.assertFalse(trust.allowed(OWNER,{"kind":"system.inspect"}))
            self.assertEqual(trust.status(OWNER)["state"],"REVOKED_OR_UNAVAILABLE")
        self.assertEqual(trust.revoke(OWNER)["state"],"DISABLED")
        self.assertFalse(trust.allowed(OWNER,{"kind":"system.inspect"}))

    def test_revocation_still_works_when_audit_storage_is_broken(self):
        self.grant()
        with patch.object(trust,"_audit",side_effect=OSError("failed logger")):
            state=trust.revoke(OWNER)
        self.assertEqual(state["state"],"DISABLED_AUDIT_UNAVAILABLE")
        self.assertFalse(trust.allowed(OWNER,{"kind":"system.inspect"}))
        self.assertFalse((self.base/"delegations"/(OWNER+".json")).exists())

    def test_corrupt_or_world_readable_grant_is_never_executed(self):
        self.grant()
        p=self.base/"delegations"/(OWNER+".json")
        p.chmod(0o644)
        self.assertFalse(trust.allowed(OWNER,{"kind":"system.inspect"}))
        p.chmod(0o600)
        p.write_text('{"schema":"invalid"}')
        self.assertFalse(trust.allowed(OWNER,{"kind":"system.inspect"}))
        with self.assertRaises(ValueError):trust.status(OWNER)

    def test_unattended_action_is_sanitized_and_audited(self):
        self.grant()
        self.assertTrue(trust.authorize_unattended(OWNER,{"kind":"system.inspect"}))
        items=[json.loads(x) for x in (self.base/"delegations/delegation-audit.jsonl").read_text().splitlines()]
        self.assertEqual([x["event"] for x in items],["GRANTED","DELEGATED_ACTION"])
        self.assertNotIn("ssh-ed25519",(self.base/"delegations/delegation-audit.jsonl").read_text())

    def test_audit_failure_fails_closed_and_rolls_back_new_grant(self):
        with patch.object(trust,"_audit",side_effect=OSError("audit not writable")):
            with self.assertRaises(OSError):
                self.grant()
        self.assertFalse(trust.status(OWNER)["active"])
        self.grant()
        with patch.object(trust,"_audit",side_effect=OSError("no audit")):
            with self.assertRaises(OSError):
                trust.authorize_unattended(OWNER,{"kind":"system.inspect"})

    def ticket(self,id_char="e",action=None,owner=OWNER):
        t=id_char*32
        agent._write_json(self.base/"requests"/(t+".json"),
            {"id":t,"created":int(time.time()),"expires":int(time.time())+110,
             "state":"PENDING","controller_id":owner,
             "action":action or {"kind":"system.inspect"}},exclusive=True)
        return t

    def test_worker_skips_gui_only_for_exact_scoped_action(self):
        self.grant()
        ticket=self.ticket()
        with patch.object(agent,"owner_approves") as prompt:
            result=agent.worker_once()
            prompt.assert_not_called()
        receipt=agent._read_ticket(ticket)
        self.assertEqual(result["worker"],"DONE")
        self.assertEqual(receipt["state"],"DONE")
        self.assertEqual(receipt["approval"],"SCOPED_DELEGATION")
        self.assertEqual(receipt["exit_code"],0)
        self.assertEqual(receipt["action_result"]["verification"],"LOCAL_PLATFORM_OBSERVED")

    def test_unknown_controller_does_not_inherit_owner_scope(self):
        self.grant()
        self.ticket(owner=OTHER)
        with patch.object(agent,"owner_approves",return_value=False) as prompt:
            result=agent.worker_once()
        self.assertEqual(result["worker"],"DENIED")
        prompt.assert_called_once()

    def test_process_termination_still_requires_explicit_approval(self):
        self.grant()
        t=self.ticket(action={"kind":"process.terminate","pid":54321,"expected":"sleep"})
        with patch.object(agent,"owner_approves",return_value=False) as prompt, \
             patch.object(structured_actions,"execute") as executor:
            result=agent.worker_once()
        self.assertEqual(result["worker"],"DENIED")
        prompt.assert_called_once()
        executor.assert_not_called()
        self.assertEqual(agent._read_ticket(t)["state"],"DENIED")

    def test_revoked_scope_does_not_execute_and_no_auto_retry(self):
        self.grant()
        t=self.ticket()
        with patch.object(trust,"allowed",side_effect=[True,False]):
            with patch.object(agent,"owner_approves") as prompt, \
                 patch.object(structured_actions,"execute") as executor:
                result=agent.worker_once()
        self.assertEqual(result["worker"],"DELEGATION_REVOKED")
        self.assertEqual(agent._read_ticket(t)["state"],"DENIED")
        prompt.assert_not_called()
        executor.assert_not_called()

    def test_malformed_audit_causes_denial_not_unattended_action(self):
        self.grant()
        t=self.ticket()
        with patch.object(trust,"_audit",side_effect=ValueError("corrupt")):
            with patch.object(agent,"owner_approves") as prompt, \
                 patch.object(structured_actions,"execute") as executor:
                result=agent.worker_once()
        self.assertEqual(result["worker"],"DELEGATION_AUDIT_UNAVAILABLE")
        self.assertEqual(agent._read_ticket(t)["state"],"DENIED")
        prompt.assert_not_called()
        executor.assert_not_called()

    def test_remote_forced_command_shows_only_matching_controllers_scope(self):
        self.grant()
        with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"yas-one trust-status"}):
            out=io.StringIO()
            with redirect_stdout(out):
                rc=agent.serve(OWNER)
        self.assertEqual(rc,0)
        self.assertTrue(json.loads(out.getvalue())["delegation"]["active"])
        with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"yas-one trust-status"}):
            out=io.StringIO()
            with redirect_stdout(out):
                rc=agent.serve(OTHER)
        self.assertEqual(rc,0)
        self.assertFalse(json.loads(out.getvalue())["delegation"]["active"])

    def test_cross_controller_ticket_poll_denied(self):
        t=self.ticket()
        with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"yas-one result "+t}):
            out=io.StringIO()
            with redirect_stdout(out):
                rc=agent.serve(OTHER)
        self.assertEqual(rc,2)
        self.assertEqual(json.loads(out.getvalue())["error"],"operation_denied")


if __name__=="__main__":
    unittest.main(verbosity=2)
