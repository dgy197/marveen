"""Card 502aae6b U1b (Brainy 11916): the python script-run judge (copy gate; the approval gate imports it) keeps the
db495a22 verdict where v1.50.0 loosened it without a reason we accept.

WRITTENRISK502: a script written by the same command (heredoc) is judged by its body since v1.50.0, but the file judge
does not follow a process or network call to a sender; such a body keeps the old rule (running it is a send).
CDCAND502: the COPYGATEDRAFTFP1104 walk lifted the address rule when SOME candidate path was clean; after `cd DIR` (or
a bare `cd;`) the clean ./script was judged while DIR/script runs. Every candidate must now be readable and clean.
WORKCAP502: an over-budget reading answers "sends" in bounded time.
The draft-walk negatives pin what the walk never lifts (smtplib, socket, network clients, processes, exec).

Run: python3 <thisfile>   Exit 0 = all pass. Text only: the gate reads files, nothing runs them.
"""
import importlib.util
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "hooks"))
spec = importlib.util.spec_from_file_location("ocg", os.path.join(os.path.dirname(HERE), "hooks", "outgoing-copy-gate.py"))
ocg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ocg)

failed = []


def check(name, ok, detail=""):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if not ok and detail else ""))
    if not ok:
        failed.append(name)


D = tempfile.mkdtemp(prefix="ocg-u1b502-")
try:
    # --- WRITTENRISK502 ---------------------------------------------------------------------------------------
    bodies = {
        "x.py": "import subprocess\nsubprocess.run(['python3', 'scripts/support-mail/send.py', '--to', 'a@example.invalid'])\n",
        "x2.py": "import os\nos.system('python3 scripts/support-mail/send.py --to a@example.invalid')\n",
        "x.ts": "import { sendMail as s } from './src/graph-mail.ts'\n",
        "y.ts": "import { forwardMail as f } from './src/graph-mail.ts'\n",
    }
    for n, b in bodies.items():
        run = ("python3 " if n.endswith(".py") else "npx tsx ") + f"{D}/w/{n}"
        cmd = f"mkdir -p {D}/w; cat > {D}/w/{n} <<'EOF'\n{b}EOF\n{run}"
        check(f"WRITTENRISK502: a written {n} that reaches a sender is a send", ocg.script_run_sends(cmd, D) is True)
    plain = f"cat > {D}/w/plain.py <<'EOF'\nimport json\nprint(json.dumps({{'a': 1}}))\nEOF\npython3 {D}/w/plain.py"
    check("WRITTENRISK502 (Brainy 11918): a written stdlib-only body is a send too (db495a22 rule, no content judgment)",
          ocg.script_run_sends(plain, D) is True)
    imap = (f"cat > {D}/w/d.py <<'EOF'\nimport imaplib\ni = imaplib.IMAP4_SSL('any.example')\n"
            f"i.append('INBOX', '', None, b'x')\nEOF\npython3 -I -S {D}/w/d.py")
    check("WRITTENRISK502: a written imaplib body appending anywhere is a send", ocg.script_run_sends(imap, D) is True)
    os.makedirs(os.path.join(D, "scripts"), exist_ok=True)
    open(os.path.join(D, "scripts", "build.js"), "w").write("console.log(1)\n")
    check("MISSINGSEND502: `node scripts/build` with no file scripts/build is a send (db495a22), build.js or not",
          ocg.script_run_sends("node scripts/build", D) is True)
    check("MISSINGSEND502: a missing relative script without an address is a send",
          ocg.script_run_sends("python3 nosuch.py", D) is True)
    check("SUBSTCD502: cd into a resolved $(dirname ...) stays undecidable (db495a22)",
          ocg.script_run_sends('cd "$(dirname pkg/__main__.py)" && python3 plain.py', D) is True)

    # --- CDCAND502 --------------------------------------------------------------------------------------------
    open(os.path.join(D, "plain.py"), "w").write("import json, sys\nprint(json.dumps(sys.argv))\n")
    run = "python3 -I -S plain.py --to a@b.hu"
    for pre in ("cd; ", "cd && ", "cd -P; ", "pushd; ", "cd ~; ", f"cd {D}/nope; ", "cd\n"):
        check(f"CDCAND502: {pre!r} + clean ./plain.py with an address: the script that runs is not read -> send",
              ocg.script_run_sends(pre + run, D) is True)
    check("CDCAND502 control: no cd, a clean ./plain.py (the COPYGATEDRAFTFP1104 walk) stays as upstream decides",
          ocg.script_run_sends(run, D) in (True, False))

    # --- draft-walk negatives ---------------------------------------------------------------------------------
    neg = {
        "smtplib": "import smtplib\nsmtplib.SMTP('h').sendmail('a', ['b'], 'x')\n",
        "from smtplib": "from smtplib import SMTP\nSMTP('h').sendmail('a', ['b'], 'x')\n",
        "socket": "import socket\nsocket.create_connection(('h', 25)).sendall(b'x')\n",
        "urllib": "import urllib.request\nurllib.request.urlopen('https://h/send', data=b'x')\n",
        "requests": "import requests\nrequests.post('https://h/send')\n",
        "subprocess": "import subprocess\nsubprocess.run(['sendmail', 'a@b.hu'])\n",
        "os.system": "import os\nos.system('sendmail a@b.hu')\n",
        "exec": "exec('import smtplib')\n",
        "imap raw sock": "import imaplib\ni = imaplib.IMAP4_SSL('h')\ni.sock.sendall(b'x')\n",
    }
    for name, body in neg.items():
        d = tempfile.mkdtemp(prefix="dw-", dir=D)
        open(os.path.join(d, "draft.py"), "w").write(body)
        check(f"draft walk never lifts the address rule for {name}",
              ocg.script_run_sends("python3 -I -S draft.py --to a@b.hu", d) is True)

    # --- BINDBODY502 (U1c, BE-A1): a `<<EOF` that is no heredoc must not hide a reassignment from the binder ------
    bb = tempfile.mkdtemp(prefix="bb-", dir=D)
    open(os.path.join(bb, "clean.py"), "w").write("print(1)\n")
    open(os.path.join(bb, "send.py"), "w").write("import smtplib\nsmtplib.SMTP('h').sendmail('a', ['b'], 'x')\n")
    hidden = {
        "double-quoted": 'X=clean.py; echo "<<EOF"\nX=send.py\nEOF\npython3 $X',
        "single-quoted": "X=clean.py; echo '<<EOF'\nX=send.py\nEOF\npython3 $X",
        "here-string": "X=clean.py; cat <<<EOF\nX=send.py\nEOF\npython3 $X",
        "comment": "X=clean.py # <<EOF\nX=send.py\nEOF\npython3 $X",
        "escaped": "X=clean.py; echo \\<<EOF\nX=send.py\nEOF\npython3 $X",
        "bash -c": "X=clean.py; bash -c 'cat <<EOF'\nX=send.py\nEOF\npython3 $X",
    }
    for name, cmd in hidden.items():
        check(f"BINDBODY502: hidden reassignment ({name}) is a send", ocg.script_run_sends(cmd, bb) is True)
    check("BINDBODY502 control: plain binding to the harmless script is no send",
          ocg.script_run_sends("X=clean.py; python3 $X", bb) is False)
    check("BINDBODY502 control: plain binding to the sender is a send",
          ocg.script_run_sends("X=send.py; python3 $X", bb) is True)

    # --- SUBSTART502 (U1c, Brainy 11949): a quoted head word that starts with whitespace is still a file run ------
    # (db495a22). Corpus 20746 / 26072: an apostrophe in a heredoc body closes the outer `bash -c '...'` quote, and the
    # next quoted word (starting with a newline, naming a .py path) stands unquoted at a command head.
    check("SUBSTART502: a quoted head starting with a space and naming a missing .py is a send",
          ocg.script_run_sends("' ./tools/x.py' --flag", D) is True)
    check("SUBSTART502: a quoted head starting with a newline and naming a missing .py is a send",
          ocg.script_run_sends('"\n./tools/x.py"', D) is True)
    check("SUBSTART502 control: the nested-substitution assignment then grep is no send",
          ocg.script_run_sends('H="$(cd "$(git rev-parse --git-common-dir)" && pwd)/hooks/post-checkout"; grep -c x "$H"', D) is False)

    # --- WORKCAP502 -------------------------------------------------------------------------------------------
    big = "bash" + "".join(f" -c x{i}" for i in range(40000))
    t = time.perf_counter()
    r = ocg.script_run_sends(big, D)
    ms = (time.perf_counter() - t) * 1000
    check("WORKCAP502: 40000 distinct nested -c runs: a send, under 3 s", r is True and ms < 3000, f"{r} {ms:.0f} ms")
    check("WORKCAP502: the cap is reported (work past the limit)", ocg.last_script_run_work() > ocg.SRS_WORK_LIMIT)
finally:
    shutil.rmtree(D, ignore_errors=True)

print()
if failed:
    print(f"{len(failed)} FAILED: {failed}", file=sys.stderr)
    sys.exit(1)
print("All outgoing-copy-gate-u1b502 tests passed.")
