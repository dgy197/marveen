"""CURLRCDEFAULT1116 (card c1a86f44): curl's default rc file ($CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc, $HOME/.curlrc)
applies unless -q / --disable is the first option, so the main agent's approval gate classifies its options like
command-line options.

Reads scripts/hooks/curlrc-default-cases.json, the case list shared with the sub-agent gate's vitest twin
(src/__tests__/curlrc-default.test.ts). Each case writes its rc into a fresh temp dir, points the hook environment at
temp dirs only (HOME is an empty temp dir, never the real one), and asks is_send_invocation. Text only: nothing in a
case is executed or called, and every host is a placeholder of the reserved .invalid TLD, except the MAILAPICURL1116
cases (card 6618665d), which carry real mail-API host names as classifier text only.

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

# A pinned twin difference (card 31fbe508, Brainy 15965): the python gate's brace reading has no quote model, so a quoted
# URL glob after curl -g is still expanded and read as the mail host. The JS twin keeps false for these rows.
PY_STRICTER = {
    "MAILAPICURL-EV B1g: -g after the no-value flag -s is a globoff switch",
    "MAILAPICURL-EV B1g: -g after the no-value cluster -sS is a globoff switch",
    "MAILAPICURL-EV B1g: -g after a non-option file argument is a globoff switch",
    "MAILAPICURL-EV B1g: -g first in the command is a globoff switch (authority glob, f51604b4 F2)",
}
for _c in DATA["cases"]:
    if _c["name"] in PY_STRICTER:
        _c["expected"] = True  # PY stricter: no quote model in the brace reading, Brainy 15965
assert sum(1 for _c in DATA["cases"] if _c["name"] in PY_STRICTER) == len(PY_STRICTER), "PY_STRICTER names drifted"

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
        elif kind == "symlink_devfd0":   # r2 BE-B3: a symlink to one of the gate's own fds
            os.symlink("/dev/fd/0", rcp)
        for extra in c.get("extra_rcs", []):
            xp = os.path.join(d, extra["rc_name"])
            os.makedirs(os.path.dirname(xp), exist_ok=True)   # r2 BE-B1: names such as smtp:/mail.example.invalid
            with open(xp, "w", encoding="utf-8") as fh:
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
    # r2 BE-B3: with fd 3 an EMPTY regular file, `-K /dev/fd/3` would read the gate's own (empty) fd and pass; any
    # path under /dev/ or /proc/<n>/fd/ is a send instead. Python only: node cannot open a file at a chosen fd.
    os.environ.clear()
    os.environ.update({k: v for k, v in saved_env.items() if k not in ("HOME", "CURL_HOME", "XDG_CONFIG_HOME")})
    os.environ["HOME"] = root
    empty = os.path.join(root, "empty.rc")
    open(empty, "w").close()
    try:
        saved3 = os.dup(3)
    except OSError:
        saved3 = None
    efd = os.open(empty, os.O_RDONLY)
    os.dup2(efd, 3)
    try:
        got = ocg.is_send_invocation("curl -s -K /dev/fd/3 http://127.0.0.1:3420/api/health")
        got_upper = ocg.is_send_invocation("curl -s -K /DEV/fd/3 http://127.0.0.1:3420/api/health")   # r3
    finally:
        os.close(efd)
        if saved3 is None:
            os.close(3)
        else:
            os.dup2(saved3, 3)
            os.close(saved3)
    check("r2 BE-B3: -K /dev/fd/3 with fd 3 an empty regular file is a send", got is True, f"got {got}")
    check("r3 BE-B3: -K /DEV/fd/3 with fd 3 an empty regular file is a send", got_upper is True, f"got {got_upper}")
finally:
    os.environ.clear()
    os.environ.update(saved_env)
    shutil.rmtree(root, ignore_errors=True)

print(f"\n{len(failed)} failed" if failed else "\nall pass")
sys.exit(1 if failed else 0)
