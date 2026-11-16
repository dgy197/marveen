"""CURLRCDEFAULT1116 (card c1a86f44): curl's default rc file ($CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc, $HOME/.curlrc)
applies unless -q / --disable is the first option, so the main agent's approval gate classifies its options like
command-line options.

Reads scripts/hooks/curlrc-default-cases.json, the case list shared with the sub-agent gate's vitest twin
(src/__tests__/curlrc-default.test.ts). Each case writes its rc into a fresh temp dir, points the hook environment at
temp dirs only (HOME is an empty temp dir, never the real one), and asks is_send_invocation. Text only: nothing in a
case is executed, and every host is a placeholder of the reserved .invalid TLD.

Run: python3 <thisfile>   Exit 0 = all pass.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS = os.path.join(os.path.dirname(HERE), "hooks")

spec = importlib.util.spec_from_file_location("outgoing_copy_gate", os.path.join(HOOKS, "outgoing-copy-gate.py"))
ocg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ocg)

with open(os.path.join(HOOKS, "curlrc-default-cases.json"), encoding="utf-8") as fh:
    DATA = json.load(fh)

failed = []


def check(name, ok, detail=""):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if not ok and detail else ""))
    if not ok:
        failed.append(name)


root = tempfile.mkdtemp(prefix="curlrc-default-")
saved_env = dict(os.environ)
try:
    check("the shared list has send and no-send cases",
          any(c["expected"] for c in DATA["cases"]) and any(not c["expected"] for c in DATA["cases"]))
    for i, c in enumerate(DATA["cases"]):
        d = os.path.join(root, f"d{i}")
        e = os.path.join(root, f"e{i}")
        os.makedirs(d)
        os.makedirs(e)
        if c.get("rc"):
            with open(os.path.join(d, c.get("rc_name", ".curlrc")), "w", encoding="utf-8") as fh:
                fh.write(DATA["rcs"][c["rc"]])
        # BE-B1 (r2): a non-regular rc path must not hang the hook and counts as a send.
        kind, rcp = c.get("rc_kind"), os.path.join(d, c.get("rc_name", ".curlrc"))
        if kind == "fifo":
            os.mkfifo(rcp)
        elif kind == "symlink_fifo":
            os.mkfifo(os.path.join(d, "rc.pipe"))
            os.symlink(os.path.join(d, "rc.pipe"), rcp)
        elif kind == "symlink_devzero":
            os.symlink("/dev/zero", rcp)
        elif kind == "big":   # CURLRCEXPLICIT1116: over the 64 KiB read limit
            with open(rcp, "w", encoding="utf-8") as fh:
                fh.write("# pad\n" * (72 * 1024 // 6))
        elif kind == "directory":
            os.mkdir(rcp)
        for extra in c.get("extra_rcs", []):
            with open(os.path.join(d, extra["rc_name"]), "w", encoding="utf-8") as fh:
                fh.write(DATA["rcs"][extra["rc"]])

        def sub(s):
            return s.replace("{D}", d).replace("{E}", e)

        os.environ.clear()
        os.environ.update({k: v for k, v in saved_env.items() if k not in ("HOME", "CURL_HOME", "XDG_CONFIG_HOME")})
        os.environ["HOME"] = e
        for k, v in c.get("env", {}).items():
            os.environ[k] = sub(v)
        got = ocg.is_send_invocation(sub(c["command"]))
        check(c["name"], got == c["expected"], f"got {got}")
finally:
    os.environ.clear()
    os.environ.update(saved_env)
    shutil.rmtree(root, ignore_errors=True)

print(f"\n{len(failed)} failed" if failed else "\nall pass")
sys.exit(1 if failed else 0)
