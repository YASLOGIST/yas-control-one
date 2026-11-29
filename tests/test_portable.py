import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "__main__.py"
spec = importlib.util.spec_from_file_location("yas_portable", SRC)
yas = importlib.util.module_from_spec(spec)
spec.loader.exec_module(yas)

class PortableTests(unittest.TestCase):
    def test_version_registry(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"YASCTL_CONFIG_DIR": tmp}):
            self.assertEqual(yas.VERSION, "0.9.0")
            self.assertEqual(yas.list_devices()[0]["device"], "local")

    def test_secret_pairing_invitation_through_stdin(self):
        import io
        from types import SimpleNamespace
        secret = "yas1:" + "A" * 100
        args = SimpleNamespace(stdin=True, invitation=None)
        self.assertEqual(yas.enrollment_invitation(args, io.StringIO(secret + "\n")), secret)
        self.assertNotIn(secret, ["yasctl", "enroll", "--stdin"])

    def test_secret_pairing_rejects_ambiguous_or_invalid_input(self):
        import io
        from types import SimpleNamespace
        for value in ("", "wrong-secret", "yas1:" + "X" * 2000):
            with self.assertRaises(ValueError):
                yas.enrollment_invitation(SimpleNamespace(stdin=True, invitation=None),
                                          io.StringIO(value + "\n"))
        with self.assertRaisesRegex(ValueError, "enroll_choose_stdin_or_argument"):
            yas.enrollment_invitation(SimpleNamespace(stdin=True, invitation="yas1:legacy"),
                                      io.StringIO("yas1:secret\n"))
        with self.assertRaises(ValueError):
            yas.enrollment_invitation(SimpleNamespace(stdin=False, invitation=None))

    def test_legacy_pairing_argument_kept_for_compatibility(self):
        from types import SimpleNamespace
        secret = "yas1:" + "B" * 70
        self.assertEqual(yas.enrollment_invitation(
            SimpleNamespace(stdin=False, invitation=secret)), secret)

    def test_mcp_handshake_tools(self):
        r = yas.rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(r["result"]["serverInfo"]["name"], "yas-control-one-portable")
        t = yas.rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        self.assertEqual([x["name"] for x in t["result"]["tools"]],
                         ["yas_devices","yas_submit_command","yas_command_result","yas_device_status",
                          "yas_device_capabilities","yas_structured_action","yas_request_unpair"])

    def test_default_local_denied_and_never_executed(self):
        request={"jsonrpc":"2.0","id":3,"method":"tools/call",
                 "params":{"name":"yas_submit_command",
                 "arguments":{"device":"local","command":"printf NEVER_EXECUTE"}}}
        with patch.object(yas,"consent_local",return_value=False), patch.object(yas.subprocess,"run") as run:
            r=yas.rpc(request)
        self.assertEqual(json.loads(r["result"]["content"][0]["text"])["state"],"DENIED")
        run.assert_not_called()

    def test_unknown_device_and_invalid_args_fail(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"YASCTL_CONFIG_DIR":tmp}):
            with self.assertRaises(ValueError):yas.submit("imac","printf TEST")
            with self.assertRaises(ValueError):yas.poll("imac","../secret")
            with self.assertRaises(ValueError):yas.submit("imac","x"*1201)
        response=yas.rpc({"jsonrpc":"2.0","id":4,"method":"tools/call",
                          "params":{"name":"yas_submit_command",
                          "arguments":{"device":"imac","command":"echo", "extra":"x"}}})
        self.assertTrue(response["result"]["isError"])

    def test_pair_pins_host_and_stores_no_private_key(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"YASCTL_CONFIG_DIR":tmp}):
            key=pathlib.Path(tmp)/"owner_id"
            key.write_text("PRIVATE_TEST_KEY_BYTES")
            key.chmod(0o600)
            fp="SHA256:"+"A"*43
            with patch.object(yas,"host_keyscan",return_value="example.test ssh-ed25519 TEST\n"), \
                 patch.object(yas,"ssh_host_fingerprint",return_value=fp), \
                 patch.object(yas,"ssh_request_with_data",return_value={"ok":True,"remote_shell":False,"remote_write":False}):
                pair=yas.pair_device("imac","example.test","testuser",str(key),fp)
            self.assertEqual(pair["paired"],"imac")
            reg=(yas.config_root()/"devices.json")
            self.assertIn("imac",yas.load_pairs())
            self.assertNotIn("PRIVATE_TEST_KEY_BYTES",reg.read_text())
            if os.name != "nt":
                self.assertEqual(reg.stat().st_mode & 0o777,0o600)

    def test_pair_requires_restricted_agent(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"YASCTL_CONFIG_DIR":tmp}):
            key=pathlib.Path(tmp)/"owner_id";key.write_text("TEST");key.chmod(0o600)
            fp="SHA256:"+"A"*43
            with patch.object(yas,"host_keyscan",return_value="example.test ssh-ed25519 TEST\n"), \
                 patch.object(yas,"ssh_host_fingerprint",return_value=fp), \
                 patch.object(yas,"ssh_request_with_data",return_value={"ok":True,"remote_shell":True,"remote_write":True}):
                with self.assertRaises(ValueError):
                    yas.pair_device("imac","example.test","testuser",str(key),fp)
            self.assertFalse((yas.config_root()/"devices.json").exists())

    def test_submit_encodes_ticket_no_direct_run(self):
        with patch.object(yas,"device_request",return_value={"ok":True,"state":"PENDING","id":"a"*32}) as request, \
             patch.object(yas.uuid,"uuid4") as uid:
            uid.return_value.hex="a"*32
            r=yas.submit("imac","printf SAFE")
        self.assertEqual(r["state"],"PENDING")
        self.assertTrue(request.call_args.args[1].startswith("yas-one submit "))

    def test_model_adapter_never_executes_without_consent(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import MagicMock
        class Response:
            def __init__(self, body):
                self.body=body
            def __enter__(self): return self
            def __exit__(self,*a): return False
            def read(self,n): return json.dumps(self.body).encode()
        tool={"message":{"role":"assistant","content":"",
              "tool_calls":[{"function":{"name":"yas_execute",
              "arguments":{"device":"local","command":"printf NEVER_EXECUTE"}}}]}}
        text={"message":{"role":"assistant","content":"The action was denied by the owner."}}
        with patch.object(yas.urllib.request,"urlopen",side_effect=[Response(tool),Response(text)]), \
             patch.object(yas,"consent_local",return_value=False), \
             patch.object(yas,"run_local",wraps=yas.run_local) as local, \
             patch.object(yas,"list_devices",return_value=[{"device":"local"}]):
            with redirect_stdout(io.StringIO()) as output:
                yas.ask_ai("Try the safe command",model="test",provider="ollama")
        local.assert_called_once_with("printf NEVER_EXECUTE")
        self.assertIn("DENIED",output.getvalue())

    def test_provider_requires_secure_endpoint(self):
        with self.assertRaises(ValueError):
            yas.ask_ai("hi", model="test", provider="openai-compatible",
                       endpoint="http://random-public-host.example/v1/chat/completions")

    def test_unsafe_pair_names_fail(self):
        for name in ("local","-admin","../etc","two words"):
            with self.assertRaises(ValueError):
                yas.pair_device(name,"example.test","user","~/fake","SHA256:invalid")

if __name__=="__main__":
    unittest.main(verbosity=2)
