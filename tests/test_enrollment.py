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
        if sys.platform!="darwin":self.skipTest("macOS user-level agent")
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
        if sys.platform!="darwin":self.skipTest("macOS user-level agent")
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
        if sys.platform!="darwin":self.skipTest("macOS user-level agent")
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

    def test_authorization_never_for_non_tailnet_ip(self):
        with patch.object(agent,"root") as root:
            with self.assertRaises(ValueError):
                agent._authorize_controller("ssh-ed25519 AAAABBBBBCCCC", "198.51.100.1", "imac")
            root.assert_not_called()

if __name__=="__main__":
    unittest.main(verbosity=2)
