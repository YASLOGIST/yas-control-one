"""Typed action policy and forced-SSH approval/receipt security tests."""
import base64
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

BASE=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/"src"))
import enroll_agent as agent
import structured_actions as actions

spec=importlib.util.spec_from_file_location("yas_action_controller",BASE/"src/__main__.py")
core=importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)


class StructuredActionTests(unittest.TestCase):
    def test_capabilities_are_platform_and_owner_scoped(self):
        caps=actions.capabilities()
        self.assertIn("system.inspect",caps["available"])
        self.assertIn("terminal.argv",caps["available"])
        self.assertIn("process.list",caps["read_only"])
        self.assertEqual(caps["privilege"],"CURRENT_USER_ONLY")
        self.assertIn("ALLOW_ONCE",caps["approval"])

    def test_reject_unexpected_fields_controls_and_privilege_hints(self):
        bad=(
            {"kind":"terminal.argv","argv":["sudo","id"]},
            {"kind":"terminal.argv","argv":["/usr/bin/sudo","id"]},
            {"kind":"terminal.argv","argv":["echo","hello\nworld"]},
            {"kind":"terminal.argv","argv":["id"],"root":True},
            {"kind":"terminal.argv","argv":["id"]*19},
            {"kind":"process.terminate","pid":True,"expected":"x"},
            {"kind":"process.list","limit":True},
            {"kind":"process.list","limit":500},
            {"kind":"app.launch","app_id":"../Safari"},
            {"kind":"app.launch","app_id":"com.apple.Safari;rm"},
            {"kind":"terminal.argv","argv":["echo", "\x1b[31mRED"]},
        )
        for action in bad:
            with self.subTest(action=action),self.assertRaises(ValueError):
                actions.validate(action)

    def test_terminal_argv_never_uses_shell_or_interpolates_arguments(self):
        requested={"kind":"terminal.argv","argv":["echo","$(touch BAD)","literal;value"]}
        with patch.object(actions.subprocess,"run") as proc:
            proc.return_value=type("Result",(),{
                "returncode":0,"stdout":b"literal output\n","stderr":b""
            })()
            outcome=actions.execute(requested)
        proc.assert_called_once()
        self.assertEqual(proc.call_args.args[0],requested["argv"])
        self.assertNotIn("shell",proc.call_args.kwargs)
        self.assertEqual(outcome["verification"],"EXIT_CODE_OBSERVED")
        self.assertTrue(outcome["completed"])

    def test_app_launch_reports_dispatch_not_verified_running(self):
        with patch.object(actions.platform,"system",return_value="Darwin"), \
             patch.object(actions,"_run",return_value={
                 "exit_code":0,"stdout":"","stderr":"","verification":"EXIT_CODE_OBSERVED"}) as mock:
            result=actions.execute({"kind":"app.launch","app_id":"com.apple.Safari"})
        self.assertEqual(mock.call_args.args[0],
                         ["/usr/bin/open","-b","com.apple.Safari"])
        self.assertEqual(result["verification"],"LAUNCH_REQUEST_ACCEPTED_APP_NOT_CONFIRMED")

    @unittest.skipIf(os.name == "nt", "Process UID verification requires POSIX APIs")
    def test_process_termination_refuses_name_mismatch(self):
        with patch.object(actions.platform,"system",return_value="Darwin"), \
             patch.object(actions.os,"geteuid",return_value=501), \
             patch.object(actions.os,"getuid",return_value=501), \
             patch.object(actions.os,"getpid",return_value=9001), \
             patch.object(actions.os,"getppid",return_value=9000), \
             patch.object(actions,"_run",return_value={
                 "exit_code":0,"stdout":"501 /Applications/Important.app\n",
                 "stderr":""}), \
             patch.object(actions.os,"kill") as killed:
            with self.assertRaisesRegex(ValueError,"process_identity_changed"):
                actions.execute({"kind":"process.terminate","pid":2342,
                                 "expected":"Wrong.app"})
            killed.assert_not_called()

    def test_preview_is_exact_argv_not_ambiguous_shell_string(self):
        display=actions.approval_text({
            "kind":"terminal.argv","argv":["echo","spaced argument","$(touch NOTHING)"]})
        self.assertIn('"spaced argument"',display)
        self.assertIn('"$(touch NOTHING)"',display)
        original={"kind":"terminal.argv","argv":["echo","safe"]}
        clone=actions.validate(original)
        clone["argv"][1]="unsafe"
        self.assertEqual(original["argv"][1],"safe")

    def test_assistant_prefers_structured_tool_and_requires_observed_receipt(self):
        class Response:
            def __init__(self,payload): self.payload=payload
            def __enter__(self): return self
            def __exit__(self,*_): return False
            def read(self,_): return json.dumps(self.payload).encode()
        proposed={"message":{"role":"assistant","content":"",
            "tool_calls":[{"function":{"name":"yas_typed_action",
                       "arguments":{"device":"local","action":{"kind":"system.inspect"}}}}]}}
        summary={"message":{"role":"assistant","content":"Device information inspected."}}
        captured=[]
        def transport(req,timeout):
            body=json.loads(req.data)
            captured.append(body)
            return Response(proposed if len(captured)==1 else summary)
        with patch.object(core.urllib.request,"urlopen",side_effect=transport), \
             patch.object(core,"consent_local",return_value=True), \
             patch.object(core,"list_devices",return_value=[{"device":"local"}]):
            out=io.StringIO()
            with redirect_stdout(out):
                core.ask_ai("Inspect the local system",model="test",provider="ollama")
        self.assertIn("LOCAL_PLATFORM_OBSERVED",out.getvalue())
        self.assertTrue(any(x["function"]["name"]=="yas_typed_action"
                            for x in captured[0]["tools"]))
        self.assertIn("verification",captured[0]["messages"][0]["content"])

    def test_local_typed_action_requires_owner_approval(self):
        with patch.object(core,"consent_local",return_value=False), \
             patch.object(actions,"execute") as executed:
            value=core.submit_action("local",{"kind":"system.inspect"})
        self.assertEqual(value["state"],"DENIED")
        self.assertFalse(value["ok"])
        executed.assert_not_called()

    def test_local_typed_action_receipt_includes_explicit_verification(self):
        with patch.object(core,"consent_local",return_value=True):
            value=core.submit_action("local",{"kind":"system.inspect"})
        self.assertEqual(value["state"],"DONE")
        self.assertTrue(value["ok"])
        self.assertEqual(value["verification"],"LOCAL_PLATFORM_OBSERVED")

    def test_cli_action_stdin_keeps_payload_out_of_process_argv(self):
        payload=json.dumps({"kind":"terminal.argv","argv":["echo","SECRET_EXAMPLE_NOT_REAL"]})+"\n"
        with patch.object(core.sys,"argv",["yasctl","action","local","--stdin"]), \
             patch.object(core.sys,"stdin",io.StringIO(payload)), \
             patch.object(core,"submit_action",return_value={
                 "ok":True,"device":"local","state":"DONE","exit_code":0,
                 "verification":"EXIT_CODE_OBSERVED"}) as submitted:
            with redirect_stdout(io.StringIO()):
                core.cli()
        submitted.assert_called_once()
        self.assertEqual(submitted.call_args.args[1]["kind"],"terminal.argv")
        self.assertNotIn("SECRET_EXAMPLE_NOT_REAL",
                         repr(["yasctl","action","local","--stdin"]))

    def test_cli_action_rejects_mixed_stdin_argv_input(self):
        with patch.object(core.sys,"argv",["yasctl","action","local","{}","--stdin"]), \
             patch.object(core,"submit_action") as execute:
            with self.assertRaisesRegex(ValueError,"choose_stdin"):
                core.cli()
            execute.assert_not_called()

    def test_wait_timeout_fails_closed_and_does_not_claim_execution(self):
        with patch.object(core,"poll",return_value={
            "ok":True,"device":"testtarget","id":"b"*32,"state":"PENDING"}), \
             patch.object(core.time,"monotonic",side_effect=[0.0,2.0]):
            receipt=core.wait("testtarget","b"*32,seconds=1)
        self.assertEqual(receipt["state"],"UNCONFIRMED_TIMEOUT")
        self.assertFalse(receipt["ok"])
        self.assertFalse(receipt["execution_verified"])

    def test_remote_typed_action_submits_ticket_not_immediate_execution(self):
        with patch.object(core,"device_request",return_value={
            "id":"b"*32,"state":"PENDING","device":"target"}) as outbound, \
             patch.object(core.uuid,"uuid4",return_value=type("I",(),{"hex":"b"*32})()):
            result=core.submit_action("target",{"kind":"process.list","limit":4})
        self.assertEqual(result["state"],"PENDING")
        raw=outbound.call_args.args[1]
        self.assertTrue(raw.startswith("yas-one action "))
        payload=raw.split(" ",2)[-1]
        decoded=json.loads(base64.urlsafe_b64decode(payload+"="*(-len(payload)%4)))
        self.assertEqual(decoded["action"]["kind"],"process.list")
        self.assertEqual(decoded["id"],"b"*32)

    def test_mcp_readonly_capability_advertised_without_exec_rights(self):
        tools=core.mcp_tools()
        names={x["name"]:x for x in tools}
        self.assertIn("yas_device_capabilities",names)
        self.assertTrue(names["yas_device_capabilities"]["annotations"]["readOnlyHint"])
        self.assertFalse(names["yas_structured_action"]["annotations"]["readOnlyHint"])
        self.assertEqual(len(names),7)


@unittest.skipIf(sys.platform not in ("darwin","linux"),"POSIX target agent only")
class TargetActionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.root.chmod(0o700)
        self.patcher=patch.object(agent,"root",return_value=self.root)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        agent._write_json(self.root/"agent.json",{"device":"sampletarget"})

    def _serve(self,action,ticket="d"*32):
        payload=base64.urlsafe_b64encode(json.dumps({
            "id":ticket,"action":action}).encode()).decode().rstrip("=")
        with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"yas-one action "+payload}):
            out=io.StringIO()
            with redirect_stdout(out):
                rc=agent.serve("a"*64)
        return rc,json.loads(out.getvalue())

    def test_malformed_target_action_never_queues(self):
        rc,result=self._serve({"kind":"terminal.argv","argv":["sudo","whoami"]})
        self.assertEqual(rc,2)
        self.assertFalse(result["ok"])
        self.assertFalse((self.root/"requests"/("d"*32+".json")).exists())

    def test_forced_ssh_typed_action_requires_target_approval_and_receipt(self):
        ticket="e"*32
        rc,initial=self._serve({"kind":"system.inspect"},ticket)
        self.assertEqual(rc,0)
        self.assertEqual(initial["state"],"PENDING")
        self.assertEqual(initial["id"],ticket)
        self.assertFalse((self.root/"requests"/(ticket+".json")).stat().st_size==0)
        with patch.object(agent,"owner_approves",return_value=True) as prompt:
            done=agent.worker_once()
        self.assertEqual(done["worker"],"DONE")
        prompt.assert_called_once()
        record=agent._read_ticket(ticket)
        self.assertEqual(record["state"],"DONE")
        self.assertEqual(record["action_result"]["verification"],"LOCAL_PLATFORM_OBSERVED")
        with patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":"yas-one result "+ticket}):
            out=io.StringIO()
            with redirect_stdout(out):
                status=agent.serve("a"*64)
        self.assertEqual(status,0)
        receipt=json.loads(out.getvalue())
        self.assertEqual(receipt["verification"],"LOCAL_PLATFORM_OBSERVED")
        self.assertEqual(receipt["action_result"]["kind"],"system.inspect")

    def test_denied_action_never_runs(self):
        self._serve({"kind":"terminal.argv","argv":["echo","DONOTRUN"]})
        with patch.object(agent,"owner_approves",return_value=False),\
             patch.object(actions,"execute") as proc:
            state=agent.worker_once()
        self.assertEqual(state["worker"],"DENIED")
        proc.assert_not_called()

    def test_revocation_during_consent_cancels_even_after_allow_once(self):
        import revocation
        ticket="b"*32
        self._serve({"kind":"system.inspect"},ticket)
        def owner_clicked_allow(_message):
            revocation._write({
                "id":"c"*32,"controller_id":"a"*64,"device":"sampletarget",
                "state":"PENDING","created":int(time.time()),
                "expires":int(time.time())+60},exclusive=True)
            return True
        with patch.object(agent,"owner_approves",side_effect=owner_clicked_allow), \
             patch.object(actions,"execute") as proc:
            outcome=agent.worker_once()
        self.assertEqual(outcome["worker"],"CANCELLED")
        self.assertEqual(agent._read_ticket(ticket)["state"],"CANCELLED")
        proc.assert_not_called()

    def test_expiry_during_owner_consent_prevents_action_run(self):
        ticket="f"*32
        self._serve({"kind":"system.inspect"},ticket)
        current=int(time.time())
        with patch.object(agent.time,"time",return_value=current) as clock,\
             patch.object(actions,"execute") as proc:
            def timeout(_):
                clock.return_value=current+200
                return True
            with patch.object(agent,"owner_approves",side_effect=timeout):
                state=agent.worker_once()
        self.assertEqual(state["worker"],"EXPIRED")
        proc.assert_not_called()

if __name__=="__main__":
    unittest.main(verbosity=2)
