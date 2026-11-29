"""Real filesystem isolation tests for two-sided controller key revocation."""
import base64
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import patch

SRC=pathlib.Path(__file__).resolve().parents[1]/"src"
sys.path.insert(0,str(SRC))
import enroll_agent as agent
import revocation
import revocation_client as client
spec=importlib.util.spec_from_file_location("yas_unpair_test_core",SRC/"__main__.py")
yas=importlib.util.module_from_spec(spec)
spec.loader.exec_module(yas)
KEY_A="a"*64
KEY_B="b"*64
TICKET="c"*32

def key_line(controller_id,other=False):
    return ('from="100.80.30.11",restrict,command="python3 /tmp/yasctl.pyz agent serve '
            +controller_id+'" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ'
            +("B" if other else "A")*30+
            " YAS-Control-One-Approved-"+controller_id+"\n")

@unittest.skipIf(os.name == "nt", "Target SSH agent requires POSIX user permissions")
class TargetRevocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home=pathlib.Path(self.tmp.name)
        (self.home/".ssh").mkdir(mode=0o700)
        (self.home/".ssh/authorized_keys").write_text(
            key_line(KEY_A)+key_line(KEY_B,True))
        (self.home/".ssh/authorized_keys").chmod(0o600)
        self.stack=ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(pathlib.Path,"home",return_value=self.home))
        self.stack.enter_context(patch.object(agent,"root",return_value=self.home/"app"))
        agent._write_json(agent.root()/"agent.json",{"device":"testtarget"})
        (agent.root()/"requests").mkdir(mode=0o700)

    def record(self,*,controller=KEY_A,expires=None,state="PENDING",ticket=TICKET):
        now=int(time.time())
        obj={"id":ticket,"device":"testtarget","controller_id":controller,
             "state":state,"created":now,"expires":expires or now+120}
        revocation._write(obj,exclusive=True)
        return obj

    def test_new_pairing_uses_per_controller_forced_ssh_key_binding(self):
        import types
        binary=(bytes.fromhex("0000000b")+b"ssh-ed25519"+
                bytes.fromhex("00000020")+bytes(range(32)))
        encoded=base64.b64encode(binary).decode("ascii")
        key_id=hashlib.sha256(binary).hexdigest()
        expected="YAS-Control-One-Approved-"+key_id
        fake=types.ModuleType("__main__")
        fake.atomic_json=agent._write_json
        with patch.dict(sys.modules,{"__main__":fake}), \
             patch.object(sys,"argv",["/tmp/yasctl-controller-revoke-agent.pyz"]), \
             patch.object(agent,"_install_worker",return_value="/tmp/no-real-launchagent"):
            result=agent._authorize_controller(
                "ssh-ed25519 "+encoded+" trusted-test","100.80.30.11","testtarget")
        self.assertTrue(result["ok"])
        self.assertTrue(result["owner_approved"])
        contents=(self.home/".ssh/authorized_keys").read_text()
        self.assertIn(" agent serve "+key_id+'"',contents)
        self.assertIn(expected,contents)
        self.assertTrue(revocation.registered(key_id))
        self.assertTrue(revocation.registered(KEY_A))
        self.assertTrue(revocation.registered(KEY_B))

    def test_only_requested_bound_authorized_key_is_removed(self):
        self.assertTrue(revocation.registered(KEY_A))
        self.assertTrue(revocation.registered(KEY_B))
        revocation._remove_key(KEY_A)
        content=(self.home/".ssh/authorized_keys").read_text()
        self.assertNotIn("YAS-Control-One-Approved-"+KEY_A,content)
        self.assertIn("YAS-Control-One-Approved-"+KEY_B,content)
        with self.assertRaises(ValueError):
            revocation._remove_key(KEY_A)

    def test_denial_keeps_all_keys_and_creates_auditable_state(self):
        self.record()
        with patch.object(agent,"owner_approves",return_value=False):
            outcome=revocation.worker_once()
        self.assertEqual(outcome["worker"],"REVOCATION_DENIED")
        self.assertEqual(revocation._read(TICKET)["state"],"DENIED")
        self.assertTrue(revocation.registered(KEY_A))
        self.assertTrue(revocation.registered(KEY_B))
        self.assertFalse(revocation.blocked(KEY_A))

    def test_hard_expiry_rejects_even_after_allow_once(self):
        r=self.record()
        clock=int(time.time())
        with patch.object(revocation.time,"time",return_value=clock) as tick:
            def approve(_):
                tick.return_value=clock+121
                return True
            with patch.object(agent,"owner_approves",side_effect=approve):
                outcome=revocation.worker_once()
        self.assertEqual(outcome["worker"],"REVOCATION_EXPIRED")
        self.assertEqual(revocation._read(TICKET)["state"],"EXPIRED")
        self.assertTrue(revocation.registered(KEY_A))

    def test_approved_revocation_cancels_pending_commands(self):
        self.record()
        agent._write_json(agent.root()/"requests"/("d"*32+".json"),
             {"id":"d"*32,"controller_id":KEY_A,"command":"printf SHOULD_NOT_RUN",
              "state":"PENDING","created":int(time.time()),"expires":int(time.time())+120},
             exclusive=True)
        agent._write_json(agent.root()/"requests"/("e"*32+".json"),
             {"id":"e"*32,"controller_id":KEY_B,"command":"printf OTHER",
              "state":"PENDING","created":int(time.time()),"expires":int(time.time())+120},
             exclusive=True)
        with patch.object(agent,"owner_approves",return_value=True):
            result=revocation.worker_once()
        self.assertEqual(result["worker"],"REVOKED")
        saved=revocation._read(TICKET)
        self.assertEqual(saved["state"],"REVOKED")
        self.assertEqual(saved["cancelled_requests"],1)
        self.assertTrue(revocation.blocked(KEY_A))
        self.assertFalse(revocation.blocked(KEY_B))
        self.assertEqual(agent._read_ticket("d"*32)["state"],"CANCELLED")
        self.assertEqual(agent._read_ticket("e"*32)["state"],"PENDING")
        self.assertFalse(revocation.registered(KEY_A))
        self.assertTrue(revocation.registered(KEY_B))
        audit=(agent.root()/"revocation-audit.jsonl").read_text()
        self.assertEqual(json.loads(audit.splitlines()[-1])["controller_id"],KEY_A)

    def test_duplicate_pending_request_rejected_without_new_prompt(self):
        self.record()
        same=revocation.begin(TICKET,KEY_A,"testtarget")
        self.assertEqual(same["state"],"PENDING")
        with self.assertRaisesRegex(ValueError,"already_started"):
            revocation.begin("f"*32,KEY_A,"testtarget")

    def test_interrupted_approval_is_not_auto_retried(self):
        self.record(state="PROMPTING")
        result=revocation.worker_once()
        self.assertEqual(result["worker"],"REVOCATION_INTERRUPTED")
        self.assertEqual(revocation._read(TICKET)["state"],"INTERRUPTED")
        self.assertTrue(revocation.registered(KEY_A))
        self.assertFalse(revocation.blocked(KEY_A))

    def test_unrelated_controller_stays_operational_while_revoke_needs_recovery(self):
        self.record(state="REVOKING")
        agent._write_json(agent.root()/"requests"/("e"*32+".json"),
             {"id":"e"*32,"controller_id":KEY_B,"command":"printf STILL_OPERATING",
              "state":"PENDING","created":int(time.time()),"expires":int(time.time())+120},
             exclusive=True)
        with patch.object(agent,"owner_approves",return_value=True):
            result=agent.worker_once()
        self.assertEqual(result["worker"],"DONE")
        self.assertIn("STILL_OPERATING",agent._read_ticket("e"*32)["stdout"])
        self.assertEqual(revocation._read(TICKET)["state"],"REVOKING")
        self.assertTrue(revocation.blocked(KEY_A))
        self.assertFalse(revocation.blocked(KEY_B))

    def test_failed_key_rewrite_stays_blocked(self):
        self.record()
        with patch.object(agent,"owner_approves",return_value=True), \
             patch.object(revocation,"_remove_key",side_effect=OSError("simulated")):
            result=revocation.worker_once()
        self.assertEqual(result["worker"],"REVOCATION_FAILED_CLOSED")
        self.assertEqual(revocation._read(TICKET)["state"],"FAILED_CLOSED")
        self.assertTrue(revocation.blocked(KEY_A))

    def test_forced_ssh_revocation_receipt_after_target_key_removal(self):
        import threading
        output=io.StringIO()
        states=[]
        def remote_session():
            with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"yas-one unpair "+TICKET}), \
                 redirect_stdout(output):
                states.append(agent.serve(KEY_A))
        thread=threading.Thread(target=remote_session,daemon=True)
        with patch.object(agent,"owner_approves",return_value=True):
            thread.start()
            deadline=time.monotonic()+3
            while time.monotonic()<deadline:
                try:
                    record=revocation._read(TICKET)
                    break
                except FileNotFoundError:
                    time.sleep(0.02)
            else:
                self.fail("forced_ssh_revocation_ticket_not_created")
            self.assertEqual(record["state"],"PENDING")
            self.assertTrue(revocation.blocked(KEY_A))
            worked=agent.worker_once()
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive(),"session_should_complete")
        self.assertEqual(worked["worker"],"REVOKED")
        self.assertEqual(states,[0])
        receipt=json.loads(output.getvalue())
        self.assertEqual(receipt["state"],"REVOKED")
        self.assertEqual(receipt["controller_id"],KEY_A)
        self.assertEqual(receipt["id"],TICKET)
        self.assertFalse(revocation.registered(KEY_A))
        self.assertTrue(revocation.registered(KEY_B))

    def test_legacy_forced_command_cannot_revoke(self):
        with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"yas-one unpair "+TICKET}):
            with redirect_stdout(io.StringIO()) as result:
                exit_code=agent.serve()
        self.assertEqual(exit_code,2)
        self.assertFalse(json.loads(result.getvalue())["ok"])
        self.assertTrue(revocation.registered(KEY_A))

class ControllerRevocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=pathlib.Path(self.tmp.name)
        self.stack=ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(os.environ,{"YASCTL_CONFIG_DIR":str(self.path)}))
        self.stack.enter_context(patch.object(client,"_core",return_value=yas))
        self.name="testmac"
        self.private=self.path/"owner_key"
        self.private.write_text("PRIVATE_TEST_TOKEN")
        self.private.chmod(0o600)
        self.blob=bytes.fromhex("0000000b")+b"ssh-ed25519"+bytes.fromhex("00000020")+bytes(range(32))
        self.public=self.private.with_suffix(".pub")
        self.public.write_text("ssh-ed25519 "+base64.b64encode(self.blob).decode("ascii")+" local")
        self.controller=hashlib.sha256(self.blob).hexdigest()
        self.fp="SHA256:"+"A"*43
        self.known=self.path/"host_testmac.known_hosts"
        self.known.write_text("example.test ssh-ed25519 TESTKEY\n")
        self.known.chmod(0o600)
        self.pair={"host":"example.test","user":"macera","key":str(self.private),
                   "known_hosts":str(self.known),"fingerprint":self.fp}
        yas.atomic_json(self.path/"devices.json",{self.name:self.pair})

    def reply(self,state,wrong=False):
        return {"ok":True,"device":self.name,"id":self.ticket if hasattr(self,"ticket") else "",
                "controller_id":("f"*64 if wrong else self.controller),"state":state}

    def test_verified_remote_revocation_cleans_only_device_registry(self):
        def network(pair,command,timeout=15):
            self.assertEqual(pair,self.pair)
            self.assertEqual(timeout,76)
            self.assertTrue(command.startswith("yas-one unpair "))
            return {"ok":True,"device":self.name,"id":command.split()[-1],
                    "controller_id":self.controller,"state":"REVOKED"}
        with patch.object(yas,"ssh_request_with_data",side_effect=network), \
             patch.object(yas,"ssh_host_fingerprint",return_value=self.fp):
            result=client.unpair(self.name)
        self.assertEqual(result["state"],"REVOKED_VERIFIED")
        self.assertEqual(client.status(self.name)["state"],"REVOKED_VERIFIED")
        self.assertNotIn(self.name,yas.load_pairs())
        self.assertFalse(self.known.exists())
        self.assertTrue(self.private.is_file())
        self.assertEqual(client.unpair(self.name)["state"],"REVOKED_VERIFIED")

    def test_concurrent_controller_unpair_is_rejected_before_network(self):
        with client._unpair_lock():
            with patch.object(yas,"ssh_request_with_data") as outbound:
                with self.assertRaisesRegex(ValueError,"unpair_already_in_progress"):
                    client.unpair(self.name)
                outbound.assert_not_called()

    def test_mcp_unpair_requires_explicit_local_approval(self):
        req={"jsonrpc":"2.0","id":7,"method":"tools/call",
             "params":{"name":"yas_request_unpair","arguments":{"device":self.name}}}
        with patch.object(yas,"consent_local",return_value=False), \
             patch.object(client,"unpair") as remote:
            result=yas.rpc(req)
            remote.assert_not_called()
        value=json.loads(result["result"]["content"][0]["text"])
        self.assertTrue(result["result"]["isError"])
        self.assertEqual(value["state"],"DENIED_LOCAL")
        self.assertIn(self.name,yas.load_pairs())

    def test_network_break_blocks_commands_keeps_keys_and_ticket(self):
        with patch.object(yas,"ssh_request_with_data",side_effect=ValueError("offline")):
            first=client.unpair(self.name)
            second=client.unpair(self.name)
        self.assertEqual(first["state"],"UNCONFIRMED")
        self.assertEqual(first["id"],second["id"])
        self.assertTrue(client.blocked(self.name))
        self.assertIn(self.name,yas.load_pairs())
        self.assertTrue(self.known.exists())
        with self.assertRaisesRegex(ValueError,"revocation_pending"):
            yas.device_request(self.name,"yas-one status")

    def test_remote_denial_retains_keys_and_allows_normal_operations(self):
        def network(pair,command,timeout=15):
            return {"ok":True,"device":self.name,"id":command.split()[-1],
                    "controller_id":self.controller,"state":"DENIED"}
        with patch.object(yas,"ssh_request_with_data",side_effect=network):
            result=client.unpair(self.name)
        self.assertEqual(result["state"],"DENIED")
        self.assertFalse(client.blocked(self.name))
        self.assertTrue(self.known.exists())
        self.assertIn(self.name,yas.load_pairs())

    def test_wrong_device_receipt_is_unconfirmed_not_deleted(self):
        def network(pair,command,timeout=15):
            return {"ok":True,"device":self.name,"id":command.split()[-1],
                    "controller_id":"f"*64,"state":"REVOKED"}
        with patch.object(yas,"ssh_request_with_data",side_effect=network):
            result=client.unpair(self.name)
        self.assertEqual(result["state"],"UNCONFIRMED")
        self.assertTrue(client.blocked(self.name))
        self.assertTrue(self.known.exists())
        self.assertIn(self.name,yas.load_pairs())

if __name__=="__main__":
    unittest.main(verbosity=2)
