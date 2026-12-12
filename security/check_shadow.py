import json, pathlib, subprocess, sys
p = json.loads(pathlib.Path("security/governance-v2.json").read_text())
required = {"security_rules","login_rules","data_rules","threat_map","launch_checklist"}
if set(p.get("layers", {})) != required or p.get("version") != "2.0" or p.get("mode") != "shadow":
    sys.exit("FAIL: invalid governance policy")
if any(not isinstance(p["layers"][k], list) or not p["layers"][k] for k in required):
    sys.exit("FAIL: empty policy layer")
if p.get("release_authorized") is not False or p.get("evidence_status") != "unverified":
    sys.exit("FAIL: shadow policy cannot authorize release")
paths = subprocess.check_output(["git","ls-files","-z"]).decode("utf-8",errors="surrogateescape").split("\0")
bad=[]
for s in paths:
    f=pathlib.PurePosixPath(s).name.lower()
    if (f==".env" or (f.startswith(".env.") and f not in {".env.example",".env.sample",".env.template"}) or f in {"id_rsa","id_ed25519","id_ecdsa"} or f.endswith((".p12",".pfx",".key"))):
        bad.append(s)
if bad:
    sys.exit("FAIL: potential sensitive tracked filenames; review locally ("+str(len(bad))+")")
print("PASS: governance structure and tracked filename heuristic only; RELEASE NOT AUTHORIZED")
