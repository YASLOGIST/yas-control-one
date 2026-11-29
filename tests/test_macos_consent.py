"""macOS consent must be foregrounded without weakening approval checks."""
import pathlib
import sys
import subprocess
import unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
import enroll_agent as agent

class MacConsentForegroundTests(unittest.TestCase):
    def _invoke(self, returncode=0, stdout="ALLOW\n"):
        fake=subprocess.CompletedProcess(args=["osascript"],returncode=returncode,
                                         stdout=stdout,stderr="")
        with patch.object(agent.sys,"platform","darwin"), \
             patch.object(agent.subprocess,"run",return_value=fake) as call:
            allowed=agent.owner_approves("Test owner permission to pair MacBook")
        self.assertEqual(call.call_count,1)
        argv=call.call_args.args[0]
        self.assertEqual(argv[0:2],["/usr/bin/osascript","-e"])
        script=argv[2]
        self.assertTrue(script.startswith("on run argv\ntry\nactivate\n"))
        self.assertIn("set response to display dialog",script)
        self.assertIn("buttons {\"Deny\", \"Allow Once\"}",script)
        self.assertIn("if gave up of response then return \"TIMEOUT\"",script)
        self.assertIn("if button returned of response is \"Allow Once\" then return \"ALLOW\"",script)
        self.assertIn("giving up after 35",script)
        self.assertEqual(call.call_args.kwargs["timeout"],43)
        return allowed,script

    def test_explicit_allow_once_from_foreground_dialog_succeeds(self):
        allowed,_=self._invoke(returncode=0,stdout="ALLOW\n")
        self.assertTrue(allowed)

    def test_denied_or_failed_dialog_does_not_approve(self):
        for code,answer in ((0,"DENIED\n"),(1,"ALLOW\n"),(0,""),(0,"other")):
            with self.subTest(code=code,answer=answer):
                allowed,_=self._invoke(returncode=code,stdout=answer)
                self.assertFalse(allowed)

    def test_long_or_nonstring_prompt_fails_without_dialog(self):
        with patch.object(agent.sys,"platform","darwin"), \
             patch.object(agent.subprocess,"run") as call:
            self.assertFalse(agent.owner_approves("X"*651))
            self.assertFalse(agent.owner_approves(None))
            call.assert_not_called()

    def test_osascript_timeout_is_denied(self):
        with patch.object(agent.sys,"platform","darwin"), \
             patch.object(agent.subprocess,"run",side_effect=subprocess.TimeoutExpired(["osascript"],43)):
            self.assertFalse(agent.owner_approves("Test owner permission"))

    @unittest.skipUnless(sys.platform=="darwin","AppleScript syntax compilation is macOS-only")
    def test_dialog_apple_script_compiles_without_executing(self):
        _,script=self._invoke()
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            p=pathlib.Path(folder)/"owner-consent.scpt"
            result=subprocess.run(["/usr/bin/osacompile","-e",script,"-o",str(p)],
                                  capture_output=True,text=True,timeout=12)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertTrue(p.is_file())

if __name__ == "__main__":
    unittest.main()
