"""Security regression coverage: host identity before authorization and expiry before execution."""
import base64
import hashlib
import io
import json
import pathlib
import re
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
import enroll_agent as agent

def host_key_fixture():
    blob=bytes.fromhex("0000000b")+b"ssh-ed25519"+bytes.fromhex("00000020")+bytes(range(32))
    key=base64.b64encode(blob).decode("ascii")
    fp="SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return "100.82.33.44 ssh-ed25519 "+key+"\n",fp

class SecurePairingTests(unittest.TestCase):
    def test_matching_ed25519_identity(self):
        line,fp=host_key_fixture()
        verified=agent.verify_offered_host_identity(
            "100.82.33.44",fp,keyscan=lambda h:line)
        self.assertEqual(verified,fp)

    def test_mismatched_or_malformed_host_key(self):
        line,fp=host_key_fixture()
        with self.assertRaisesRegex(ValueError,"host_identity_mismatch"):
            agent.verify_offered_host_identity(
                "100.82.33.44","SHA256:"+"A"*43,keyscan=lambda h:line)
        for value in ("100.82.33.44 ssh-rsa AAAA\n",
                      "100.82.33.44 ssh-ed25519 AAAA\n",
                      "100.82.33.44 ssh-ed25519 !!!!\n"):
            with self.assertRaises(ValueError):
                agent.verify_offered_host_identity(
                    "100.82.33.44",fp,keyscan=lambda h:value)

    def test_bad_host_cannot_send_pairing_token_or_generate_key(self):
        line,_=host_key_fixture()
        document={"version":1,"device":"imac","host":"100.82.33.44","port":37841,
                  "user":"testowner","fingerprint":"SHA256:"+"A"*43,"token":"A"*44}
        code="yas1:"+base64.urlsafe_b64encode(
            json.dumps(document).encode()).decode().rstrip("=")
        fake=types.ModuleType("__main__")
        fake.NAME=re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}\Z")
        fake.FP=re.compile(r"SHA256:[A-Za-z0-9+/]{36,48}\Z")
        fake.USER=re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
        fake.host_keyscan=lambda h:line
        with patch.dict(sys.modules,{"__main__":fake}), \
             patch.object(agent.urllib.request,"build_opener") as outbound, \
             patch.object(agent.subprocess,"run") as shell:
            with self.assertRaisesRegex(ValueError,"host_identity_mismatch"):
                agent.pair_invite(code)
            outbound.assert_not_called()
            shell.assert_not_called()

    def test_user_validated_before_key_exchange(self):
        _,fp=host_key_fixture()
        document={"version":1,"device":"imac","host":"100.82.33.44","port":37841,
                  "user":"not valid @","fingerprint":fp,"token":"A"*44}
        code="yas1:"+base64.urlsafe_b64encode(
            json.dumps(document).encode()).decode().rstrip("=")
        fake=types.ModuleType("__main__")
        fake.NAME=re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}\Z")
        fake.FP=re.compile(r"SHA256:[A-Za-z0-9+/]{36,48}\Z")
        fake.USER=re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
        with patch.dict(sys.modules,{"__main__":fake}), \
             patch.object(agent,"verify_offered_host_identity") as preflight:
            with self.assertRaisesRegex(ValueError,"invalid_invitation_user"):
                agent.pair_invite(code)
            preflight.assert_not_called()

    def test_expiry_during_owner_prompt_prevents_execution(self):
        if sys.platform not in ("darwin","linux"):
            self.skipTest("POSIX target agent")
        now=int(time.time())
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(agent,"root",return_value=pathlib.Path(temp)):
            root=pathlib.Path(temp)
            agent._write_json(root/"agent.json",{"device":"testtarget"})
            ticket="d"*32
            agent._write_json(root/"requests"/(ticket+".json"),
                {"id":ticket,"state":"PENDING","created":now,
                 "expires":now+10,"command":"printf NEVER_AFTER_TIMEOUT"},exclusive=True)
            with patch.object(agent.time,"time",return_value=now) as clock, \
                 patch.object(agent.subprocess,"run") as shell:
                def consent(_):
                    clock.return_value=now+10
                    return True
                with patch.object(agent,"owner_approves",side_effect=consent):
                    outcome=agent.worker_once()
                shell.assert_not_called()
            self.assertEqual(outcome["worker"],"EXPIRED")
            result=agent._read_ticket(ticket)
            self.assertEqual(result["state"],"EXPIRED")
            self.assertNotIn("exit_code",result)

if __name__=="__main__":
    unittest.main(verbosity=2)
