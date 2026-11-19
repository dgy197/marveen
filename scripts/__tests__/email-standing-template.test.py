#!/usr/bin/env python3
"""mail-gate standing templates (card 8e800916) N1: unit cases of the matching engine
scripts/hooks/standing_templates.py.

The engine decides whether an outgoing letter's text is a FIXED template plus bounded
slots (never a prefix match). Covered: byte-exact literals, the one-trailing-LF rule,
CR anywhere, every slot type at its min/max (+-1), forbidden characters inside a free
`sor` slot, opt / rep / alt, nested containers (depth 3, rep product, lead-literal
determinism, no free region; card 8e800916 N8), kind and HTML and attachment refusals, valid_until in
Europe/Budapest, the 8000 character ceiling, fail-closed loading (a missing file is
"no templates" without a note, a broken one is None plus a note), the digest, the
worst-case run time, and the (swappable) per-recipient binding.

Test isolation: pure functions on temp files only (no store/, no DB, no network, no
subprocess). Fixtures are NOT real Fireeng texts. Control and format characters are built
with chr() on purpose (a source file with the literal character is invisible in review).

Run: python3 <thisfile>   Exit 0 = all pass.
"""
import datetime
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE = os.path.join(os.path.dirname(HERE), "hooks", "standing_templates.py")

TD = tempfile.mkdtemp(prefix="standing-template-test.")

failed = []
passed = 0


def check(name, ok, detail=""):
    global passed
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if not ok and detail else ""))
    if ok:
        passed += 1
    else:
        failed.append(name)


def finish():
    print(f"\n{passed} passed, {len(failed)} failed")
    for n in failed:
        print(f"  FAILED: {n}")
    sys.exit(1 if failed else 0)


try:
    _spec = importlib.util.spec_from_file_location("standing_templates", MODULE)
    M = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(M)
except Exception as exc:  # noqa: BLE001 -- RED state: the module does not exist yet
    check("the standing_templates module imports", False, repr(exc))
    finish()

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 11, 2, 12, 0, tzinfo=UTC)
ADDR = "kollega@example.com"
ZWSP, RLO, BOM, SHY, WJ = chr(0x200B), chr(0x202E), chr(0xFEFF), chr(0x00AD), chr(0x2066)
ARABIC_THREE = chr(0x0663)
COMBINING_ACUTE = chr(0x0301)


def L(s):
    return {"lit": s}


def S(typ, **kw):
    d = {"slot": "s", "type": typ}
    d.update(kw)
    return d


def tpl(body, kind="send", subject=None, **kw):
    # Bound to ADDR inside the file (variant B, the only binding): run() matches for ADDR.
    t = {"kind": kind, "valid_until": None, "recipients": [ADDR], "attachments": {"max": 0}, "body": body}
    if kind == "send":
        t["subject"] = subject if subject is not None else [L("T")]
    t.update(kw)
    return t


_n = [0]


def write_json(data, raw=None):
    _n[0] += 1
    path = os.path.join(TD, f"t{_n[0]}.json")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(raw if raw is not None else json.dumps(data, ensure_ascii=False))
    return path


def mk(templates, version=1, **top):
    data = {"version": version, "templates": templates}
    data.update(top)
    return M.load(write_json(data))


def env(text, **extra):
    d = {"text": text}
    d.update(extra)
    return d


def envt(text, addr=ADDR, **extra):
    """An envelope the way every caller builds it: exactly one to-address, the standing one (R1 S3),
    and the declared attachment list ([] = none; R1 W1: an absent list is not "no attachments")."""
    extra.setdefault("to", [addr])
    extra.setdefault("attachments", [])
    return env(text, **extra)


def run(ts, text, kind="send", bound=("t",), addr=ADDR, now=NOW, **extra):
    return M.match(ts, envt(text, addr, **extra), addr, kind, list(bound), now)


def loaded(parts, **kw):
    ts, note = mk({"t": tpl(parts, **kw)})
    check("fixture loads: " + json.dumps(parts, ensure_ascii=False)[:60], ts is not None, note)
    return ts


def matches(ts, text, **kw):
    return ts is not None and run(ts, text, **kw)[0] == "t"


def bad_load(name, data=None, raw=None):
    path = write_json(data, raw=raw)
    ts, note = M.load(path)
    check("load refuses: " + name, ts is None and bool(note), f"ts={ts!r} note={note!r}")


def bad_tpl(name, body, **kw):
    bad_load(name, {"version": 1, "templates": {"t": tpl(body, **kw)}})


print("== literal bytes, trailing LF, CR ==")
ts = loaded([L("Üdvözlet,\nVége")])
check("exact text matches", matches(ts, "T\nÜdvözlet,\nVége"))
check("match returns the template id and a detail string", run(ts, "T\nÜdvözlet,\nVége")[0] == "t" and isinstance(run(ts, "T\nÜdvözlet,\nVége")[1], str))
check("one changed character: no match", not matches(ts, "T\nÜdvözlet,\nVége!"))
check("case change: no match", not matches(ts, "T\nüdvözlet,\nVége"))
check("subject differs: no match", not matches(ts, "X\nÜdvözlet,\nVége"))
check("extra leading space: no match", not matches(ts, "T\n Üdvözlet,\nVége"))
check("NFD accent instead of NFC: no match", not matches(ts, "T\nU" + chr(0x308) + "dvözlet,\nVége"))
check("prefix only (old subject-prefix style): no match", not matches(ts, "T\nÜdvözlet,"))
check("one trailing LF tolerated", matches(ts, "T\nÜdvözlet,\nVége\n"))
check("two trailing LF: no match", not matches(ts, "T\nÜdvözlet,\nVége\n\n"))
check("CR before LF: no match", not matches(ts, "T\r\nÜdvözlet,\nVége"))
check("CR in the middle: no match", not matches(ts, "T\nÜdvözlet,\r\nVége"))
check("trailing CR: no match", not matches(ts, "T\nÜdvözlet,\nVége\r"))
check("trailing CRLF: no match", not matches(ts, "T\nÜdvözlet,\nVége\r\n"))
check("empty text: no match", not matches(ts, ""))
check("a non-string text: no match", run(ts, None)[0] is None and run(ts, 12)[0] is None)
check("a missing text key: no match", M.match(ts, {}, ADDR, "send", ["t"], NOW)[0] is None)
ts_ctl = loaded([L("a\nb")])
check("a zero-width char inside a literal's place: no match", not matches(ts_ctl, "T\na" + ZWSP + "\nb"))
ts_re = loaded([L("(.*)+[x]\\d\n")])
check("regex metacharacters in a literal match only themselves", matches(ts_re, "T\n(.*)+[x]\\d\n") and not matches(ts_re, "T\nabc\n") and not matches(ts_re, "T\n(.*)+[x]5\n"))

print("== slot types: min / max (+-1) ==")


def slot_ts(slot):
    return loaded([L("v="), slot, L("\n")])


def v(value):
    return "T\nv=" + value + "\n"


t_nev = slot_ts(S("nev", min=2, max=5))
for val in ("Ab", "Abcde", "Árvíz", "Ab-Cd", "A.", "Ö'k", "Dr. K"):
    check(f"nev accepts {val!r}", matches(t_nev, v(val)))
for val, why in (("A", "min-1"), ("Abcdef", "max+1"), ("Ab1", "digit"), ("1bc", "leading digit"), ("  ab", "leading spaces"),
                 ("Ab_c", "underscore"), ("Ab,c", "comma"), ("A" + COMBINING_ACUTE + "bc", "combining mark"), ("", "empty"),
                 ("A.b", "a dot between two letters (R2 dot allow-list)")):
    check(f"nev refuses {why}", not matches(t_nev, v(val)))

t_id = slot_ts(S("azonosito", min=1, max=6))
for val in ("a", "abcdef", "M/2026", "a-_", "A1B2C3", "1.5", "a.pdf", "12."):
    check(f"azonosito accepts {val!r}", matches(t_id, v(val)))
for val, why in (("", "min-1"), ("abcdefg", "max+1"), ("a b", "space"), ("a,b", "comma"), ("á", "accent"), ("a:b", "colon"),
                 ("a._-", "a dot before an underscore (R2 dot allow-list)"), ("a.b", "a dot between two letters (R2 dot allow-list)")):
    check(f"azonosito refuses {why}", not matches(t_id, v(val)))

t_date = slot_ts(S("datum"))
for val in ("2026.11.02.", "2026.11.02. 14:30", "2026.11.02. 14:30:59", "2026-11-02", "2026.01.31. 00:00", "2026.12.01. 23:59:59"):
    check(f"datum accepts {val!r}", matches(t_date, v(val)))
for val, why in (("2026.13.02.", "month 13"), ("2026.11.32.", "day 32"), ("2026.11.02. 24:00", "hour 24"), ("2026.11.02. 14:60", "minute 60"),
                 ("2026.11.02 ", "no trailing dot"), ("26.11.02.", "short year"), ("2026-11-02 14:30", "ISO date with time"),
                 ("2026.11.02. 1:30", "one digit hour"), ("2026.11.00.", "day 0"), ("2026.00.10.", "month 0"), ("", "empty"),
                 ("2026.11.0" + ARABIC_THREE + ".", "non-ASCII digit")):
    check(f"datum refuses {why}", not matches(t_date, v(val)))
# C2: a real calendar date only (month lengths, the Gregorian leap rule, no year 0000)
for val in ("2024.02.29.", "2000.02.29.", "2400-02-29", "2026.04.30.", "2026.01.31. 08:00", "0001.01.01.", "9999.12.31."):
    check(f"datum accepts the real date {val!r}", matches(t_date, v(val)))
for val, why in (("2026.02.29.", "Feb 29 in a common year"), ("2100.02.29.", "Feb 29 in a century common year"),
                 ("2026.02.30.", "Feb 30"), ("2026.02.31. 10:00", "Feb 31 with a time"), ("2026.04.31.", "Apr 31"),
                 ("2026.06.31.", "Jun 31"), ("2026.09.31.", "Sep 31"), ("2026.11.31.", "Nov 31"),
                 ("2026-02-30", "ISO Feb 30"), ("2026-04-31", "ISO Apr 31"), ("0000.01.01.", "year 0000")):
    check(f"datum refuses the impossible date: {why}", not matches(t_date, v(val)))


def _real_date(y, m, d):
    try:
        datetime.date(y, m, d)
        return True
    except ValueError:
        return False


_cal_diff = []
for _y in (0, 1, 4, 100, 400, 1900, 1996, 2000, 2023, 2024, 2025, 2026, 2100, 2400, 9996, 9999):
    for _m in range(0, 14):
        for _d in range(0, 33):
            _want = _real_date(_y, _m, _d)
            for _val in ("%04d.%02d.%02d." % (_y, _m, _d), "%04d-%02d-%02d" % (_y, _m, _d)):
                if matches(t_date, v(_val)) != _want:
                    _cal_diff.append(_val)
check("datum agrees with datetime.date for every month 00-13 and day 00-32 of 16 sample years (both forms)",
      not _cal_diff, _cal_diff[:10])
t_date_rep = loaded([{"rep": [L("- "), S("datum"), L("\n")], "max": 5}])
check("datum inside a rep: real dates match", matches(t_date_rep, "T\n- 2024.02.29.\n- 2026-11-02\n"))
check("datum inside a rep: one impossible date among real ones refuses", not matches(t_date_rep, "T\n- 2026.11.02.\n- 2026.02.30.\n"))

t_num = slot_ts(S("szam", min=1, max=3))
for val in ("1", "999", "007"):
    check(f"szam accepts {val!r}", matches(t_num, v(val)))
for val, why in (("", "min-1"), ("1000", "max+1"), ("1a", "letter"), ("-1", "sign"), (ARABIC_THREE, "non-ASCII digit"), ("1 2", "space")):
    check(f"szam refuses {why}", not matches(t_num, v(val)))

t_mail = slot_ts(S("email", max=20))
tail = "@example.com"
check("email accepts exactly max", matches(t_mail, v("a" * (20 - len(tail)) + tail)))
check("email accepts a short address", matches(t_mail, v("a" + tail)))
check("email refuses max+1", not matches(t_mail, v("a" * (21 - len(tail)) + tail)))
for val, why in (("a@b", "no dot in the domain"), ("a@@example.com", "double at"), ("a@example.com b@example.com", "two, space"),
                 ("a@example.com,b@example.com", "two, comma"), ("a@example.com;b@example.com", "two, semicolon"),
                 ("not an address", "no at"), ("", "empty"), ("<a@example.com>", "angle brackets")):
    check(f"email refuses {why}", not matches(t_mail, v(val)))

t_sor = slot_ts(S("sor", max=10))
check("sor accepts exactly max", matches(t_sor, v("a b, c: d!")))
check("sor accepts one character", matches(t_sor, v("x")))
check("sor refuses max+1", not matches(t_sor, v("x" * 11)))
check("sor refuses empty by default (min 1)", not matches(t_sor, v("")))
check("sor with min 0 accepts empty", matches(slot_ts(S("sor", min=0, max=10)), v("")))
for val, why in (("a\nb", "LF"), ("a\rb", "CR"), ("a" + ZWSP + "b", "U+200B"), ("a" + RLO + "b", "U+202E"), ("a" + BOM + "b", "U+FEFF"),
                 ("a" + SHY + "b", "U+00AD"), ("a" + WJ + "b", "U+2066"), ("a://b", "://"), ("www.ab", "www."), ("WWW.ab", "WWW."),
                 ("see Www.x", "mixed case www."), ("a\tb", "tab")):
    check(f"sor refuses {why}", not matches(t_sor, v(val)))
check("sor allows ordinary punctuation and accents", matches(slot_ts(S("sor", max=60)), v("Határidő: 2026. nov. 15, 10:00 (kb. 3 nap)")))
check("a Cf char anywhere in the text is refused, not only in slots", not matches(ts, "T" + ZWSP + "\nÜdvözlet,\nVége"))

print("== opt / rep / alt ==")
t_opt = loaded([L("A\n"), {"opt": [L("B: "), S("sor", max=20), L("\n")]}, L("C")])
check("opt present", matches(t_opt, "T\nA\nB: foo\nC"))
check("opt absent", matches(t_opt, "T\nA\nC"))
check("opt twice: no match", not matches(t_opt, "T\nA\nB: foo\nB: bar\nC"))
check("opt with an empty slot: no match", not matches(t_opt, "T\nA\nB: \nC"))
check("opt broken literal: no match", not matches(t_opt, "T\nA\nb: foo\nC"))

t_rep = loaded([L("H\n"), {"rep": [L("- "), S("sor", max=20), L("\n")], "max": 3}])
line = "- x\n"
check("rep 0 times", matches(t_rep, "T\nH\n"))
check("rep once", matches(t_rep, "T\nH\n" + line))
check("rep max times", matches(t_rep, "T\nH\n" + line * 3))
check("rep max+1 times: no match", not matches(t_rep, "T\nH\n" + line * 4))
check("rep with a broken line: no match", not matches(t_rep, "T\nH\n- x\nx\n"))
check("rep with a CR line: no match", not matches(t_rep, "T\nH\n- x\r\n"))

t_alt = loaded([{"alt": [[L("Igen\n")], [L("Nem\n")]]}])
check("alt first branch", matches(t_alt, "T\nIgen\n"))
check("alt second branch", matches(t_alt, "T\nNem\n"))
check("alt neither branch: no match", not matches(t_alt, "T\nTalán\n"))
check("alt both branches glued: no match", not matches(t_alt, "T\nIgen\nNem\n"))

print("== kind, HTML, attachments ==")
t_fwd = mk({"t": tpl([L("Nézd meg: "), S("sor", max=50), L("\n")], kind="forward")})[0]
check("forward template matches a forward comment", t_fwd is not None and matches(t_fwd, "Nézd meg: valami\n", kind="forward"))
check("forward template does not match a send envelope", not matches(t_fwd, "Nézd meg: valami\n", kind="send"))
check("send template does not match a forward envelope", not matches(ts, "T\nÜdvözlet,\nVége", kind="forward"))
check("an unknown kind never matches", not matches(ts, "T\nÜdvözlet,\nVége", kind="draft"))
check("html_sha256 present: no match", not matches(ts, "T\nÜdvözlet,\nVége", html_sha256="ab" * 32))
check("render set: no match", not matches(ts, "T\nÜdvözlet,\nVége", render="html"))
# card ff0a0d2a: "lines-v1" is the one render mode a template may carry (G4); everything else refuses
TXT_R = "T\nÜdvözlet,\nVége"
check("render absent: still matches (plain letter unchanged)", matches(ts, TXT_R))
check('render "lines-v1": matches, on the RAW text', matches(ts, TXT_R, render="lines-v1"))
check('render "lines-v1" on a text that is no template: no match (E8)', not matches(ts, "T\nMás szöveg", render="lines-v1"))
check('render "lines-v1" + html_sha256: no match', not matches(ts, TXT_R, render="lines-v1", html_sha256="ab" * 32))
_odd = [("empty string", ""), ("None", None), ('"--html"', "--html"), ('"--html-wrap"', "--html-wrap"),
        ('"LINES-V1"', "LINES-V1"), ('"lines-v1 " (trailing blank)', "lines-v1 "), ('" lines-v1"', " lines-v1"),
        ('"lines-v1\\n"', "lines-v1\n"), ('"lines-v2"', "lines-v2"), ('"html"', "html"), ("True", True), ("1", 1),
        ("0", 0), ("False", False), ('["lines-v1"]', ["lines-v1"]), ('{"lines-v1": 1}', {"lines-v1": 1}),
        ("bytes", b"lines-v1")]
for _label, _val in _odd:
    check(f"render key present as {_label}: no match", not matches(ts, TXT_R, render=_val))
_r = run(ts, TXT_R, render="--html")
check("a refused render names the HTML reason", _r[0] is None and _r[1] == "HTML torzs nem illeszkedhet sablonra", _r)
_r = run(ts, TXT_R, render="lines-v1")
check('render "lines-v1": the detail is the plain "illeszkedik"', _r == ("t", "illeszkedik"), _r)
check('a str subclass of "lines-v1" is no match (exact type)', not matches(ts, TXT_R, render=type("S", (str,), {})("lines-v1")))
check('render "lines-v1" + attachments max 0 template + an attachment: no match',
      not matches(ts, TXT_R, render="lines-v1", attachments=[{"name": "a.pdf", "sha256": "a" * 64, "size": 1}]))
check('render "lines-v1" with the attachment list absent: no match (an absent list is no "none")',
      not matches(ts, TXT_R, render="lines-v1", attachments=None))
check('render "lines-v1" + a trailing LF still follows the one-LF rule', matches(ts, TXT_R + "\n", render="lines-v1"))
check('render "lines-v1" + CR in the text: still no match', not matches(ts, "T\r\nÜdvözlet,\r\nVége", render="lines-v1"))

body_att = [L("x")]
t_a0 = loaded(body_att)
pdf = {"name": "irat.pdf", "sha256": "a" * 64, "size": 1000}
check("attachment max 0 with no attachments", matches(t_a0, "T\nx", attachments=[]))
check("attachment max 0 with one attachment: no match", not matches(t_a0, "T\nx", attachments=[pdf]))
t_a1 = mk({"t": tpl(body_att, attachments={"max": 1, "ext": [".pdf"], "max_bytes": 2000})})[0]
check("attachment template loads", t_a1 is not None)
check("attachment max 1: one pdf", matches(t_a1, "T\nx", attachments=[pdf]))
check("attachment: upper-case extension", matches(t_a1, "T\nx", attachments=[dict(pdf, name="IRAT.PDF")]))
check("attachment: an empty declared list is fine", matches(t_a1, "T\nx"))
check("attachment (R1 W1): an absent attachment list is a mismatch, even for a template that allows attachments",
      M.match(t_a1, env("T\nx", to=[ADDR]), ADDR, "send", None, NOW)[0] is None)
check("attachment (R1 W1): an absent list is a mismatch for a max 0 template",
      M.match(t_a0, env("T\nx", to=[ADDR]), ADDR, "send", None, NOW)[0] is None)
check("attachment (R1 W1): attachments None is a mismatch", not matches(t_a0, "T\nx", attachments=None))
check("attachment: two attachments: no match", not matches(t_a1, "T\nx", attachments=[pdf, pdf]))
check("attachment: wrong extension: no match", not matches(t_a1, "T\nx", attachments=[dict(pdf, name="irat.exe")]))
check("attachment: double extension ending wrong: no match", not matches(t_a1, "T\nx", attachments=[dict(pdf, name="irat.pdf.exe")]))
check("attachment: size at the limit", matches(t_a1, "T\nx", attachments=[dict(pdf, size=2000)]))
check("attachment: size limit+1: no match", not matches(t_a1, "T\nx", attachments=[dict(pdf, size=2001)]))
check("attachment: size missing: no match", not matches(t_a1, "T\nx", attachments=[{"name": "irat.pdf", "sha256": "a" * 64}]))
check("attachment: size not an int: no match", not matches(t_a1, "T\nx", attachments=[dict(pdf, size="10")]))
check("attachments not a list: no match", not matches(t_a1, "T\nx", attachments="irat.pdf"))

print("== valid_until (Europe/Budapest, end of the day) ==")
body_v = [L("x")]


def until(day, now):
    t = mk({"t": tpl(body_v, valid_until=day)})[0]
    return t is not None and matches(t, "T\nx", now=now)


noon = datetime.datetime(2026, 11, 15, 12, 0, tzinfo=UTC)
check("valid_until yesterday: expired", not until("2026-11-14", noon))
check("valid_until today: still valid", until("2026-11-15", noon))
check("valid_until tomorrow: valid", until("2026-11-16", noon))
late = datetime.datetime(2026, 11, 15, 23, 30, tzinfo=UTC)
check("23:30 UTC is already the next day in Budapest (CET): expired", not until("2026-11-15", late))
check("... and valid for the next day", until("2026-11-16", late))
summer = datetime.datetime(2026, 7, 15, 22, 30, tzinfo=UTC)
check("22:30 UTC in summer is already the next day in Budapest (CEST): expired", not until("2026-07-15", summer))
check("naive now is read as Budapest local time", until("2026-11-15", datetime.datetime(2026, 11, 15, 23, 30)))
check("epoch seconds as now", until("2026-11-15", noon.timestamp()))
check("valid_until null never expires", matches(mk({"t": tpl(body_v)})[0], "T\nx", now=datetime.datetime(2099, 1, 1, tzinfo=UTC)))
check("an unusable now value refuses", not matches(mk({"t": tpl(body_v)})[0], "T\nx", now="yesterday"))

print("== blokk slot: forward-only, valid_until only, one per template, last element ==")
BLK = {"slot": "b", "type": "blokk", "max": 3000}
UNTIL = "2026-11-15"


def fwd_blk(**kw):
    return tpl([L("Komment\n"), BLK], kind="forward", valid_until=UNTIL, **kw)


t_blk = mk({"t": fwd_blk()})[0]
check("blokk template loads (forward + valid_until)", t_blk is not None)


def blk(value, **kw):
    return matches(t_blk, "Komment\n" + value, kind="forward", **kw)


check("blokk accepts 3000 characters", blk("x" * 3000))
check("blokk refuses 3001 characters", not blk("x" * 3001))
check("blokk accepts one character", blk("x"))
check("blokk refuses empty (min 1)", not blk(""))
check("blokk accepts LF line breaks", blk("elso sor\nmasodik sor\n\nharmadik"))
check("blokk accepts CRLF line breaks", blk("elso sor\r\nmasodik sor"))
check("blokk accepts a trailing LF", blk("sor\n"))
check("blokk accepts accents and punctuation", blk("Kedves Ügyfelünk! (2026. nov. 15) Köszönjük."))
for val, why in (("a" + RLO + "b", "U+202E"), ("a" + ZWSP + "b", "U+200B"), ("a" + BOM + "b", "U+FEFF"), ("a" + SHY + "b", "U+00AD"),
                 ("a" + chr(0x200E) + "b", "U+200E"), ("a" + chr(0x200F) + "b", "U+200F"), ("a" + chr(0x202A) + "b", "U+202A"),
                 ("a" + chr(0x2066) + "b", "U+2066"), ("a" + chr(0x2069) + "b", "U+2069"), ("a\tb", "tab"), ("a" + chr(0) + "b", "NUL"),
                 ("a" + chr(0x85) + "b", "U+0085 (NEL, Cc)"), ("a" + chr(0x2028) + "b", "U+2028"),
                 ("lásd http://x", "://"), ("lásd HTTPS://x", "upper-case ://"), ("lásd www.x", "www."), ("lásd WWW.x", "WWW.")):
    check(f"blokk refuses {why}", not blk(val))
check("blokk text before the block must still match its literal", not matches(t_blk, "Komment2\nx", kind="forward"))
check("blokk is ignored on a send envelope (kind mismatch)", not matches(t_blk, "Komment\nx", kind="send"))
check("blokk template expires with valid_until", not matches(t_blk, "Komment\nx", kind="forward", now=datetime.datetime(2026, 11, 16, 12, 0, tzinfo=UTC)))
bad_tpl("blokk in a send-kind template (body)", [L("a\n"), BLK], valid_until=UNTIL)
bad_tpl("blokk in a send-kind template (subject)", [L("x")], subject=[L("a"), BLK], valid_until=UNTIL)
bad_tpl("blokk without valid_until", [L("Komment\n"), BLK], kind="forward")
bad_tpl("two blokk slots", [L("a\n"), BLK, L("b\n"), BLK], kind="forward", valid_until=UNTIL)
bad_tpl("blokk max 3001", [L("a\n"), dict(BLK, max=3001)], kind="forward", valid_until=UNTIL)
bad_tpl("blokk without max", [L("a\n"), {"slot": "b", "type": "blokk"}], kind="forward", valid_until=UNTIL)
bad_tpl("(engine rule) blokk followed by a literal", [L("a\n"), BLK, L("\nvege")], kind="forward", valid_until=UNTIL)
bad_tpl("(engine rule) blokk inside an opt", [L("a\n"), {"opt": [L("b\n"), BLK, L("c")]}], kind="forward", valid_until=UNTIL)
bad_tpl("(engine rule) blokk inside a rep", [{"rep": [L("- "), BLK, L("\n")], "max": 2}], kind="forward", valid_until=UNTIL)
ts_cr = loaded([L("a\nb")])
check("CR stays refused in a template without blokk", not matches(ts_cr, "T\na\r\nb") and not matches(ts_cr, "T\na\nb\r"))
check("CR is refused outside the blokk of a blokk template", not matches(t_blk, "Komment\r\nx", kind="forward"))

print("== recipient_domain ==")
DOMA = "kolleganya@example.org"
t_dom = mk({"t": tpl([L("x")], recipients=[DOMA], recipient_domain="Example.ORG")})[0]
check("recipient_domain template loads", t_dom is not None)


def dom(to, **extra):
    return matches(t_dom, "T\nx", addr=DOMA, to=to, cc=extra.pop("cc", []), **extra)


check("recipient_domain: one matching recipient", dom([DOMA]))
check("recipient_domain: case-insensitive", dom(["KOLLEGANYA@EXAMPLE.ORG"]))
t_dom_x = mk({"t": tpl([L("x")], recipients=["kollega@example.com"], recipient_domain="example.org")})[0]
check("recipient_domain: the bound address is in another domain (the domain still binds)",
      t_dom_x is not None and not matches(t_dom_x, "T\nx", addr="kollega@example.com", to=["kollega@example.com"], cc=[]))
check("recipient_domain: a subdomain is another domain", not dom(["kolleganya@mail.example.org"]))
check("recipient_domain: a lookalike suffix", not dom(["kolleganya@notexample.org"]))
check("recipient_domain: two recipients", not dom([DOMA, "b@example.org"]))
check("recipient_domain: no recipient", not dom([]))
check("recipient_domain: cc present", not dom([DOMA], cc=["b@example.org"]))
check("recipient_domain: bcc present", not dom([DOMA], bcc=["b@example.org"]))
check("recipient_domain: to missing from the envelope", M.match(t_dom, env("T\nx"), DOMA, "send", None, NOW)[0] is None)
check("recipient_domain: to is a string, not a list", not matches(t_dom, "T\nx", addr=DOMA, to=DOMA, cc=[]))
check("recipient_domain: double at sign", not dom(["a@example.com@example.org"]))
check("recipient_domain: display-name form", not dom(["Név <" + DOMA + ">"]))
check("recipient_domain: comma-joined pair in one string", not dom([DOMA + ",b@example.org"]))
check("recipient_domain: empty local part", not dom(["@example.org"]))
bad_tpl("recipient_domain not a string", [L("x")], recipient_domain=5)
bad_tpl("recipient_domain with an at sign", [L("x")], recipient_domain="@example.org")
bad_tpl("recipient_domain without a dot", [L("x")], recipient_domain="example")
bad_tpl("recipient_domain with a space", [L("x")], recipient_domain="exa mple.org")

# The run-time fixtures below sit far over the free-capacity cap on purpose (they probe the worst case of the matcher).
M.MAX_FREE = 10 ** 9
print("== the 8000 character ceiling ==")
t_big = loaded([{"rep": [L(">"), S("sor", max=299), L("\n")], "max": 50}])
head = "T\n"


def big(total):
    lines = [">" + "x" * 299] * 26
    used = len(head) + sum(len(x) + 1 for x in lines)
    return head + "".join(x + "\n" for x in lines) + ">" + "y" * (total - used - 2) + "\n"


check("fixture text is exactly 8000 characters", len(big(8000)) == 8000)
check("8000 characters match", matches(t_big, big(8000)))
check("8001 characters: no match", not matches(t_big, big(8001)))

M.MAX_FREE = 2000
print("== loading is fail-closed ==")
missing = M.load(os.path.join(TD, "does-not-exist.json"))
check("missing file: None and no note", missing == (None, None), repr(missing))
bad_load("broken JSON", raw="{")
bad_load("empty file", raw="")
bad_load("not an object", raw="[1, 2]")
ts_empty, note_empty = mk({})
check("zero templates is valid and silent", ts_empty is not None and not note_empty, note_empty)
check("zero templates match nothing", ts_empty is not None and run(ts_empty, "T\nx")[0] is None)
bad_load("wrong version", {"version": 2, "templates": {}})
bad_load("unknown top-level key", {"version": 1, "templates": {}, "extra": 1})
bad_load("templates not an object", {"version": 1, "templates": []})
bad_tpl("unknown template key", [L("x")], bogus=1)
bad_tpl("unknown kind", [L("x")], kind="draft", subject=[L("T")])
bad_load("forward with a subject", {"version": 1, "templates": {"t": dict(tpl([L("x")], kind="forward"), subject=[L("T")])}})
bad_load("send without a subject", {"version": 1, "templates": {"t": {"kind": "send", "valid_until": None, "attachments": {"max": 0}, "body": [L("x")]}}})
bad_tpl("empty body", [])
bad_tpl("unknown slot type", [L("a"), S("regex"), L("\n")])
bad_tpl("unknown part key", [{"lit": "a", "x": 1}])
bad_tpl("a raw regex part", [{"re": ".*"}])
bad_tpl("a part with two kinds", [{"lit": "a", "slot": "s", "type": "sor", "max": 5}])
bad_tpl("slot with an unknown key", [L("a"), S("sor", max=5, pattern=".*"), L("\n")])
bad_tpl("empty literal", [L("")])
bad_tpl("literal with a CR", [L("a\rb")])
bad_tpl("literal with a zero-width char", [L("a" + ZWSP + "b")])
bad_tpl("literal that is not a string", [{"lit": 5}])
bad_tpl("subject with an LF", [L("x")], subject=[L("a\nb")])
bad_tpl("adjacent slots", [L("a"), S("nev"), S("szam"), L("\n")])
bad_tpl("adjacent slots across an opt", [L("a"), S("nev"), {"opt": [L("-"), S("szam"), L("\n")]}, S("szam")])
bad_tpl("rep not ending with an LF literal", [{"rep": [L("- "), S("sor", max=5), L(";")], "max": 3}])
bad_tpl("rep ending with a slot", [{"rep": [L("- "), S("sor", max=5)], "max": 3}])
bad_tpl("rep max 51", [{"rep": [L("- "), S("sor", max=5), L("\n")], "max": 51}])
bad_tpl("rep max 0", [{"rep": [L("- "), S("sor", max=5), L("\n")], "max": 0}])
bad_tpl("rep without max", [{"rep": [L("- "), S("sor", max=5), L("\n")]}])
bad_tpl("sor max 301", [L("a"), S("sor", max=301), L("\n")])
bad_tpl("sor without max", [L("a"), S("sor"), L("\n")])
bad_tpl("nev max 41", [L("a"), S("nev", max=41), L("\n")])
bad_tpl("azonosito max 61", [L("a"), S("azonosito", max=61), L("\n")])
bad_tpl("szam max 7", [L("a"), S("szam", max=7), L("\n")])
bad_tpl("email max 255", [L("a"), S("email", max=255), L("\n")])
bad_tpl("min above max", [L("a"), S("nev", min=5, max=3), L("\n")])
bad_tpl("max not an int", [L("a"), S("nev", max="5"), L("\n")])
bad_tpl("opt starting with a slot", [L("a\n"), {"opt": [S("sor", max=5), L("\n")]}])
bad_tpl("alt branch starting with a slot", [{"alt": [[S("sor", max=5), L("\n")], [L("N\n")]]}])
bad_tpl("alt with a single branch", [{"alt": [[L("I\n")]]}])
bad_tpl("valid_until in a bad format", [L("x")], valid_until="2026-13-40")
bad_tpl("valid_until not a string", [L("x")], valid_until=20261115)
bad_tpl("attachments max 1 without an extension list", [L("x")], attachments={"max": 1})
bad_tpl("attachments extension without a dot", [L("x")], attachments={"max": 1, "ext": ["pdf"], "max_bytes": 10})
bad_tpl("attachments unknown key", [L("x")], attachments={"max": 0, "any": True})
bad_tpl("attachments max negative", [L("x")], attachments={"max": -1})
bad_load("duplicate JSON key", raw='{"version": 1, "version": 1, "templates": {}}')
check("a load error never leaves a half-set: the note names a reason", isinstance(M.load(write_json(None, raw="{"))[1], str))
# Engine rules beyond the blueprint list (keep every match unambiguous, see the module docstring):
bad_tpl("(engine rule) a slot followed by a literal starting with a slot character", [L("a"), S("nev", max=5), L(" x\n")])
bad_tpl("(engine rule) a slot followed by a container", [L("a"), S("sor", max=5), {"opt": [L("\n")]}])
bad_tpl("(engine rule) alt branches where one lead literal is a prefix of the other", [{"alt": [[L("Igen\n")], [L("Igen\nx\n")]]}])
bad_tpl("(engine rule) too many containers", [{"opt": [L(f"{i:02d}\n")]} for i in range(41)])
too_big = write_json(None, raw=json.dumps({"version": 1, "templates": {"t": tpl([L("x" * 300000)])}}))
check("(engine rule) an oversized file is refused", M.load(too_big)[0] is None and bool(M.load(too_big)[1]))

print("== nested containers: bounded depth and product, deterministic lead literals (card 8e800916, N8) ==")


def O(*parts):
    return {"opt": list(parts)}


def R(mx, *parts):
    return {"rep": list(parts), "max": mx}


def A(*branches):
    return {"alt": [list(b) for b in branches]}


# opt inside a rep
t_or = loaded([L("H\n"), R(4, L("* "), S("szam", max=2), L(" "), O(L("kg ")), L("x\n"))])
check("opt in rep: both shapes in one text", matches(t_or, "T\nH\n* 3 kg x\n* 12 x\n"))
check("opt in rep: zero rows", matches(t_or, "T\nH\n"))
check("opt in rep: max rows", matches(t_or, "T\nH\n" + "* 3 x\n" * 4))
check("opt in rep: max+1 rows: no match", not matches(t_or, "T\nH\n" + "* 3 x\n" * 5))
check("opt in rep: the optional part twice: no match", not matches(t_or, "T\nH\n* 3 kg kg x\n"))
check("opt in rep: a changed literal in the optional part: no match", not matches(t_or, "T\nH\n* 3 KG x\n"))
check("opt in rep: a slot over its max: no match", not matches(t_or, "T\nH\n* 123 x\n"))
# rep inside an opt
t_ro = loaded([L("A\n"), O(L("Items:\n"), R(3, L("- "), S("sor", max=20), L("\n"))), L("Z")])
check("rep in opt: the whole opt absent", matches(t_ro, "T\nA\nZ"))
check("rep in opt: header only", matches(t_ro, "T\nA\nItems:\nZ"))
check("rep in opt: two rows", matches(t_ro, "T\nA\nItems:\n- a\n- b\nZ"))
check("rep in opt: max rows", matches(t_ro, "T\nA\nItems:\n- a\n- b\n- c\nZ"))
check("rep in opt: max+1 rows: no match", not matches(t_ro, "T\nA\nItems:\n- a\n- b\n- c\n- d\nZ"))
check("rep in opt: rows without the opt header: no match", not matches(t_ro, "T\nA\n- a\nZ"))
# alt inside a rep, alt inside that alt (depth 3), a slot right after a (non-nullable) alt
t_aa = loaded([R(5, L("- "), A([L("K"), A([L("on: ")], [L("iv: ")])], [L("E: ")], [L("T: ")]), S("sor", max=20), L("\n"))])
check("alt in alt in rep: every branch in one text", matches(t_aa, "T\n- Kon: 1 000 Ft\n- Kiv: 2\n- E: 3\n- T: 4\n"))
check("alt in alt in rep: the shared first letter then an unknown branch: no match", not matches(t_aa, "T\n- Kx: 1\n"))
check("alt in alt in rep: an empty slot: no match", not matches(t_aa, "T\n- Kon: \n"))
check("alt in alt in rep: max+1 rows: no match", not matches(t_aa, "T\n" + "- E: 1\n" * 6))
check("alt in alt in rep: max rows", matches(t_aa, "T\n" + "- E: 1\n" * 5))
# rep inside a rep (product 12)
t_rr = loaded([R(3, L("# "), S("nev", max=10), L("\n"), R(4, L("- "), S("sor", max=10), L("\n")), L("end\n"))])
check("rep in rep: two groups", matches(t_rr, "T\n# Ab\n- x\n- y\nend\n# Cd\nend\n"))
check("rep in rep: max by max", matches(t_rr, "T\n" + ("# Ab\n" + "- x\n" * 4 + "end\n") * 3))
check("rep in rep: inner max+1: no match", not matches(t_rr, "T\n# Ab\n" + "- x\n" * 5 + "end\n"))
check("rep in rep: outer max+1: no match", not matches(t_rr, "T\n" + "# Ab\nend\n" * 4))
check("rep in rep: inner rows after the group's end: no match", not matches(t_rr, "T\n# Ab\n- x\nend\n- y\n"))
# depth 3 loads, depth 4 does not
t_d3 = loaded([R(2, L("a\n"), O(L("b\n"), O(L("c\n"))), L("z\n"))])
check("depth 3: the innermost optional part", matches(t_d3, "T\na\nb\nc\nz\n"))
check("depth 3: the middle optional part only", matches(t_d3, "T\na\nb\nz\n"))
check("depth 3: neither", matches(t_d3, "T\na\nz\n"))
check("depth 3: the innermost without the middle one: no match", not matches(t_d3, "T\na\nc\nz\n"))
bad_tpl("(engine rule) containers nested 4 deep", [R(2, L("a\n"), O(L("b\n"), O(L("c\n"), O(L("d\n")))), L("z\n"))])
bad_tpl("(engine rule) containers nested 4 deep, alt in the middle", [O(L("a\n"), A([L("b\n"), O(L("c\n"), A([L("d\n")], [L("e\n")]))], [L("f\n")]))])
# the product of the rep maxima along a nesting chain is bounded (50)
check("rep product 10 x 5 = 50 loads", mk({"t": tpl([R(10, L("a\n"), R(5, L("b\n")), L("z\n"))])})[0] is not None)
bad_tpl("(engine rule) rep product 10 x 6 = 60", [R(10, L("a\n"), R(6, L("b\n")), L("z\n"))])
check("(engine rule) a rep in an opt in a rep multiplies too", mk({"t": tpl([R(10, L("a\n"), O(L("o\n"), R(6, L("b\n"))), L("z\n"))])})[0] is None)
# the container and rep caps
check("40 containers load", mk({"t": tpl([O(L(f"{i:02d}\n")) for i in range(40)])})[0] is not None)
check("8 reps load", mk({"t": tpl([R(2, L(f"r{i}\n")) for i in range(8)])})[0] is not None)
bad_tpl("(engine rule) 9 reps", [R(2, L(f"r{i}\n")) for i in range(9)])
# the old free region: a rep whose rows are a bare slot (any text, any row) is refused; a fixed prefix is required
bad_tpl("(engine rule) the old free region: a rep body starting with a slot", [L("a\n"), R(30, S("sor", min=0, max=300), L("\n")), L("end")])
bad_tpl("(engine rule) a rep body starting with a slot, short", [R(3, S("szam", max=3), L("\n"))])
# lead literals must tell the choices apart: no lead may be a prefix of what can follow
bad_tpl("(engine rule) an opt whose lead is a prefix of the next literal", [L("a\n"), O(L("ab")), L("abc\n")])
bad_tpl("(engine rule) an opt whose lead extends the next literal", [L("a\n"), O(L("abc\n")), L("ab")])
bad_tpl("(engine rule) an opt clashing with a literal behind a second opt", [O(L("a\n")), O(L("b\n")), L("a\nend")])
bad_tpl("(engine rule) a rep whose lead is a prefix of the next literal", [R(3, L("- "), S("sor", max=5), L("\n")), L("- end")])
bad_tpl("(engine rule) a nested opt clashing with what follows its parent", [O(L("a\n"), O(L("b\n"))), L("b\nZ")])
bad_tpl("(engine rule) alt branches where one lead is the whole other", [A([L("Ig\n")], [L("Ig\nx")])])
bad_tpl("(engine rule) a nullable container followed by a slot", [L("a"), O(L("b")), S("sor", max=5), L("\n")])
bad_tpl("(engine rule) an alt with a branch ending in an optional part, followed by a slot",
        [L("a\n"), A([L("x"), O(L("y"))], [L("z")]), S("sor", max=5), L("\n")])
bad_tpl("(engine rule) an alt whose nested alt ends in an optional part, followed by a slot",
        [L("a\n"), A([L("x"), A([L("p"), O(L("q"))], [L("r")])], [L("z")]), S("sor", max=5), L("\n")])
check("an alt whose every branch ends with a literal may be followed by a slot",
      mk({"t": tpl([L("a\n"), A([L("x"), A([L("p")], [L("r")])], [L("z")]), S("sor", max=5), L("\n")])})[0] is not None)
bad_tpl("(engine rule) a rep followed by a slot",[R(2, L("- "), S("sor", max=5), L("\n")), S("sor", max=5), L("\n")])
# leads that share a first character but differ later are fine (the real notifier needs it)
t_sh = loaded([L("A\n"), O(L("Forrás: "), S("sor", max=10), L("\n")), O(L("Fx"), S("szam", max=2), L("\n")), L("Feltétel\n")])
check("shared first letter: opt, opt, literal all present", matches(t_sh, "T\nA\nForrás: x\nFx12\nFeltétel\n"))
check("shared first letter: only the literal", matches(t_sh, "T\nA\nFeltétel\n"))
check("shared first letter: first opt only", matches(t_sh, "T\nA\nForrás: x\nFeltétel\n"))
check("shared first letter: second opt only", matches(t_sh, "T\nA\nFx7\nFeltétel\n"))
check("shared first letter: the opts in the wrong order: no match", not matches(t_sh, "T\nA\nFx12\nForrás: x\nFeltétel\n"))
check("shared first letter: the literal missing: no match", not matches(t_sh, "T\nA\nForrás: x\nFx12\n"))
t_alt2 = loaded([A([L("Igen\n")], [L("Is\n")])])
check("alt branches sharing a first letter: both match", matches(t_alt2, "T\nIgen\n") and matches(t_alt2, "T\nIs\n"))
check("alt branches sharing a first letter: a mix: no match", not matches(t_alt2, "T\nIgs\n") and not matches(t_alt2, "T\nIen\n"))

print("== digest ==")
data_a ={"version": 1, "templates": {"t": tpl([L("x")]), "u": tpl([L("y")])}}
data_b = {"templates": {"u": tpl([L("y")]), "t": tpl([L("x")])}, "version": 1}
ts_a, _ = M.load(write_json(data_a))
ts_b, _ = M.load(write_json(data_b))
want = hashlib.sha256(json.dumps(data_a, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
check("digest follows the documented canonical form", ts_a is not None and ts_a.digest == want, getattr(ts_a, "digest", None))
check("digest is stable for the key order", ts_a is not None and ts_b is not None and ts_a.digest == ts_b.digest)
data_c = {"version": 1, "templates": {"t": tpl([L("x2")]), "u": tpl([L("y")])}}
ts_c, _ = M.load(write_json(data_c))
check("digest changes with one literal", ts_c is not None and ts_a is not None and ts_c.digest != ts_a.digest)
data_d = {"version": 1, "templates": {"t": tpl([L("x")], recipients=["a@example.com"]), "u": tpl([L("y")])}}
ts_d, _ = M.load(write_json(data_d))
check("digest changes with a binding change", ts_d is not None and ts_a is not None and ts_d.digest != ts_a.digest)

# The run-time fixtures below sit far over the free-capacity cap on purpose (they probe the worst case of the matcher).
M.MAX_FREE = 10 ** 9
print("== worst-case run time (< 200 ms each) ==")
t_w = mk({"t": tpl([{"rep": [L("* "), S("nev", max=40), L(", "), S("sor", max=300), L("\n")], "max": 50}])})[0]
check("worst-case template loads", t_w is not None)


def timed(name, text, want, tset=None, **kw):
    t0 = time.perf_counter()
    got = run(tset or t_w, text, **kw)[0]
    dt = (time.perf_counter() - t0) * 1000
    check(f"{name}: {dt:.0f} ms", got == want and dt < 200, f"got={got!r} want={want!r} dt={dt:.0f}ms")


if t_w is not None:
    row = "* Ab" + ", x" * 99 + "\n"
    good = "T\n" + row * 26
    timed("valid text near the ceiling", good, "t")
    timed("many separators, last row broken", good + "* 1bad\n", None)
    timed("8000 separators in one row (over the slot max)", "T\n* Ab" + ", " * 3990 + "\n", None)
    timed("8000 characters without any LF", "T\n* " + "A, " * 2660, None)
    timed("every row broken at the end", "T\n" + ("* Ab" + ", x" * 99 + "\n") * 25 + "* Ab, " + "x" * 400 + "\n", None)
    timed("a long URL-like candidate run ending in www.", "T\n* Ab, " + "www" * 90 + "www.x\n", None)

t_wb = mk({"t": tpl([{"rep": [L("* "), S("nev", max=40), L(", "), S("sor", max=300), L("\n")], "max": 50}, BLK],
                    kind="forward", valid_until=UNTIL)})[0]
check("worst-case blokk template loads", t_wb is not None)
if t_wb is not None:
    row = "* Ab" + ", x" * 99 + "\n"
    timed("blokk: rows plus a 3000 character block", row * 15 + "z" * 3000, "t", t_wb, kind="forward")
    timed("blokk: rows plus a 3001 character block", row * 15 + "z" * 3001, None, t_wb, kind="forward")
    timed("blokk: broken early row, the block would be 7000+", row + "* 1bad\n" + row * 22, None, t_wb, kind="forward")
    timed("blokk: 8000 characters of separators", "* Ab, " + ", " * 3500, None, t_wb, kind="forward")
    timed("blokk: 3000 characters ending in a banned www.", "* Ab, x\n" + "a" * 2990 + "www.", None, t_wb, kind="forward")

print("== worst-case run time with nested containers (< 200 ms each) ==")
t_nest = mk({"t": tpl([L("H\n"), R(10, L("# "), S("nev", max=40), L(", "), S("sor", max=300), L("\n"),
                                   R(5, L("- "), S("nev", max=40), L(": "), S("sor", max=300), L("\n")), L("e\n"))])})[0]
check("nested worst-case template loads", t_nest is not None)
if t_nest is not None:
    grp = "# Ab, x\n" + "- Cd: y\n" * 5 + "e\n"
    timed("nested: ten full groups", "T\nH\n" + grp * 10, "t", t_nest)
    long_row = "- Cd: " + "y" * 294 + "\n"
    big_grp = "# Ab, " + "x" * 294 + "\n" + long_row * 5 + "e\n"
    timed("nested: four groups of 300 character rows (about 7200 characters)", "T\nH\n" + big_grp * 4, "t", t_nest)
    bad_last_row = "# Ab, " + "x" * 294 + "\n" + long_row * 4 + "- 1b: " + "y" * 294 + "\ne\n"
    timed("nested: the same, the last inner row has a bad name", "T\nH\n" + big_grp * 3 + bad_last_row, None, t_nest)
    timed("nested: every group but the last is fine, the last lacks its end line", "T\nH\n" + big_grp * 3 + big_grp[:-2], None, t_nest)
    timed("nested: 1100 inner rows (inner max 5)", ("T\nH\n# Ab, x\n" + "- a: b\n" * 1100)[:7990], None, t_nest)
    sep_grp = "# Ab, " + ": " * 147 + "\n" + "- Cd: " + ": , " * 70 + "\n" + "e\n"
    timed("nested: rows full of separators (ten groups, about 5900 characters)", "T\nH\n" + sep_grp * 10, "t", t_nest)
    timed("nested: rows full of separators, the end line of the last group broken", "T\nH\n" + sep_grp * 9 + sep_grp[:-2] + "E\n", None, t_nest)
    timed("nested: a long url-like run ending in www.", "T\nH\n# Ab, x\n- Cd: " + "www" * 90 + "www.x\ne\n", None, t_nest)
t_nalt = mk({"t": tpl([L("H\n"), R(30, L("- "), A([L("K"), A([L("on: ")], [L("iv: ")])], [L("E: ")], [L("T: ")]), S("sor", max=60), L("\n")),
                       O(L("Forrás: "), S("sor", max=200), L("\n")), O(L("A mell: "), S("sor", max=200), L("\n")), L("Feltétel: "), S("sor", max=200), L("\n")])})[0]
check("alt-heavy worst-case template loads", t_nalt is not None)
if t_nalt is not None:
    rows = ("- Kon: " + "1 " * 29 + "\n" + "- Kiv: x\n" + "- E: x\n" + "- T: x\n") * 7
    timed("alt-heavy: 28 rows and the tail", "T\nH\n" + rows + "Forrás: x\nA mell: y\nFeltétel: z\n", "t", t_nalt)
    timed("alt-heavy: 28 rows, the tail broken at its end", "T\nH\n" + rows + "Forrás: x\nA mell: y\nFeltétel: " + "z" * 201 + "\n", None, t_nalt)
    timed("alt-heavy: 28 rows, a wrong row at the very end", "T\nH\n" + rows + "- Kxx: x\nForrás: x\nA mell: y\nFeltétel: z\n", None, t_nalt)
    timed("alt-heavy: 31 rows (rep max 30)", "T\nH\n" + "- E: x\n" * 31 + "Feltétel: z\n", None, t_nalt)
    timed("alt-heavy: 30 rows then a broken tail", "T\nH\n" + "- E: x\n" * 30 + "Forrás: x\nFeltétel: " + "z" * 201 + "\n", None, t_nalt)
    timed("alt-heavy: thousands of K rows (fails on the second letter)", ("T\nH\n" + "- Ki: x\n" * 1000)[:7990], None, t_nalt)

M.MAX_FREE = 2000
print("== per-recipient binding: variant B only, the templates file binds (Brainy D2, C1) ==")
ts_b1 = mk({"t": tpl([L("x")], recipients=[])})[0]
r = run(ts_b1, "T\nx", bound=())
check("no binding: no match", r[0] is None)
check("no binding: the detail says so", isinstance(r[1], str) and "nincs sablon kotve" in r[1], r[1])
check("binding to an unknown id: no match", run(ts_b1, "T\nx", bound=("nope",))[0] is None)
check("(C1) the caller's bound ids (variant A, recipients entry) bind nothing", run(ts_b1, "T\nx", bound=("t",))[0] is None)
check("binding with bound_ids None: no match", M.match(ts_b1, envt("T\nx"), ADDR, "send", None, NOW)[0] is None)
check("binding inside the file works with any bound_ids value (they are ignored)",
      all(M.match(mk({"t": tpl([L("x")])})[0], envt("T\nx"), ADDR, "send", b, NOW)[0] == "t" for b in (None, [], ["nope"], ("t",))))
ts_b2 = mk({"t": tpl([L("x")], recipients=["Kollega@Example.com"])})[0]
check("binding inside the file: matches the listed address (case-insensitive)", M.match(ts_b2, envt("T\nx"), ADDR, "send", None, NOW)[0] == "t")
check("binding inside the file: another address gets nothing", M.match(ts_b2, envt("T\nx", "masik@example.com"), "masik@example.com", "send", None, NOW)[0] is None)
check("binding is per template: a bound address still needs a matching text", M.match(ts_b2, envt("T\ny"), ADDR, "send", None, NOW)[0] is None)
check("a None template set never matches", M.match(None, envt("T\nx"), ADDR, "send", ["t"], NOW)[0] is None)
ts_two = mk({"a": tpl([L("x")]), "b": tpl([L("y")])})[0]
check("two templates: the text picks the right one", ts_two is not None and M.match(ts_two, envt("T\ny"), ADDR, "send", ["a", "b"], NOW)[0] == "b")
ts_two_b = mk({"a": tpl([L("x")]), "b": tpl([L("y")], recipients=["masik@example.com"])})[0]
check("two templates: only the one bound in the file counts", ts_two_b is not None
      and M.match(ts_two_b, envt("T\ny"), ADDR, "send", ["a", "b"], NOW)[0] is None
      and M.match(ts_two_b, envt("T\nx"), ADDR, "send", [], NOW)[0] == "a")

print("== R1 S1: free-text slots refuse disguised URLs, links and addresses; values must be NFKC-stable ==")
FW_W, FW_DOT, FW_COLON, DIV_SLASH, CYR_W = chr(0xFF57), chr(0xFF0E), chr(0xFF1A), chr(0x2215), chr(0x051D)
URL_BAD = (
    ("a bare domain with a path and a query", "evil.com/login?x=1"),
    ("a bare domain alone", "evil.com"),
    ("a bare domain inside a sentence", "see evil.com/x"),
    ("a bare domain at the end of a sentence", "visit evil.com now"),
    ("a bare domain with a query only", "evil.com?x"),
    ("a bare domain, upper case", "Evil.COM"),
    ("a bare domain with subdomain and country code", "sub.evil.co.uk"),
    ("a bare domain with a hyphen label", "my-evil.hu/"),
    ("mailto:", "mailto:x@evil.com"),
    ("MAILTO: upper case", "MAILTO:x"),
    ("an address in a sentence", "irj ide: x@evil.com"),
    ("a lone at sign", "x@y"),
    ("a fullwidth colon scheme", "https" + FW_COLON + "//evil.com"),
    ("a division-slash scheme", "https:" + DIV_SLASH * 2 + "evil.com"),
    ("a fullwidth www.", FW_W * 3 + FW_DOT + "evil" + FW_DOT + "com"),
    ("a Cyrillic www.", CYR_W * 3 + ".evil.com"),
    ("WWW. upper case", "WWW.evil.com"),
    ("://", "https://e"),
    ("a zip top-level domain", "evil.zip"),
    ("a host in front of an extension and a slash", "evil.com.pdf/x"),
    ("a domain with a trailing dot and a path", "a.evil.com./x"),
    # card 8e800916 R2-1: the dot allow-list (digits both sides, before a document extension, before a space or the slot end)
    ("a punycode top-level domain with a path", "evil.xn--p1ai/login"),
    ("a punycode top-level domain", "login.xn--90ais"),
    ("an IPv4 literal with a path", "192.0.2.1/login"),
    ("an IPv4 literal alone", "192.0.2.1"),
    ("an IPv4 literal inside a sentence", "szerver 10.0.0.1 felé"),
    ("an IPv6 literal in brackets", "[2001:db8::1]/x"),
    ("an IPv6 loopback in brackets", "[::1]"),
    ("an ideographic full stop (U+3002)", "evil" + chr(0x3002) + "com/login"),
    ("an ideographic full stop in www", "www" + chr(0x3002) + "evil" + chr(0x3002) + "com"),
    ("a Syriac full stop (U+0701)", "evil" + chr(0x0701) + "com"),
    ("an Armenian full stop (U+0589)", "evil" + chr(0x0589) + "com"),
    ("a fullwidth full stop (U+FF0E)", "evil" + chr(0xFF0E) + "com"),
    ("a small full stop (U+FE52)", "evil" + chr(0xFE52) + "com"),
    ("a one dot leader (U+2024)", "evil" + chr(0x2024) + "com"),
    ("a halfwidth ideographic full stop (U+FF61)", "evil" + chr(0xFF61) + "com"),
    ("a bracketed dot", "evil[.]com"),
    ("a bracketed scheme", "hxxps[:]//evil[.]com"),
    ("a dot followed by a letter after a digit", "1.evil"),
    ("an extension followed by a slash", "evil.pdf/login"),
    ("an extension followed by a query", "evil.pdf?x"),
    ("an extension followed by more letters", "evil.pdfx"),
    ("an extension followed by a TLD", "evil.pdf.com"),
    ("a mail-extension look-alike TLD", "evil.zip"),
    ("a four-number chain", "1.2.3.4"),
    ("two dots in a row", "evil..com"),
)
URL_OK = (
    "Határidő: 2026. nov. 15 10:00 (kb 3 nap)", "rajz.dwg", "brief.pdf, 2. oldal", "ajánlat v2.0 Kft.",
    "Kiss J. és Társa Kft.", "kb. 3.5 m2, 2026.11.02.", "Árvíztűrő tükörfúrógép", "T202600096", "1.5", "Dr. Nagy Béla",
    "irat.docx", "Összesen 12 db, M/2026", "terv.rar: nem olvastam", "(rajz.dwg: nem olvastam (.dwg fájl))",
    "Hatósági felszólítás, 8 napon belül kell válaszolni.", "stb.", "u. 7", "Teszt Kft.", "Példa Zrt. és Kft.", "RAJZ.PDF", "terv.PNG és a.jpeg",
)
# Values the retired link deny-list let through and the dot allow-list sends to the per-letter button route.
URL_NOW_BUTTON = (
    "terv.final.pdf", "a.b", "p.m.", "nov.15", "kb.3", "x.,y", "a.)b", "Kft.)x", "Kft.).x", "Kft.)-x", "Kft.):x", "várj...", "evil.)com",
    "Kft.,com", "Kft.;x", "Kft.!x", "Kft.?x", "Kft.'x", "Kft.\"x", "Kft.)%2e",
)
# ... and the ones the closing-mark rule 3b keeps on the standing route
URL_CLOSER_OK = ("Határidő: 2026. nov. 15., 10:00 (kb.)", "ajánlat v2.0 (Kft.)", "(kb.)", "Teszt Lovarda (Teszt Kft.)", "Kft., Zrt.; stb.! Mi?",
                 "idézet: \"Kft.\" és 'Zrt.'", "Kft.) és", "(Zrt.), (Kft.)")
t_s1_sor = slot_ts(S("sor", max=80))
t_s1_blk = mk({"t": fwd_blk()})[0]
for why, val in URL_BAD:
    check(f"sor refuses {why}", not matches(t_s1_sor, v(val)))
    check(f"blokk refuses {why}", not matches(t_s1_blk, "Komment\n" + val, kind="forward"))
    check(f"blokk refuses {why} on a later line", not matches(t_s1_blk, "Komment\nelso sor\n" + val + "\nutolso", kind="forward"))
for val in URL_OK:
    check(f"sor accepts {val!r}", matches(t_s1_sor, v(val)))
    check(f"blokk accepts {val!r}", matches(t_s1_blk, "Komment\n" + val, kind="forward"))
for val in URL_CLOSER_OK:
    check(f"sor accepts {val!r} (a dot before a closing mark)", matches(t_s1_sor, v(val)))
    check(f"blokk accepts {val!r} (a dot before a closing mark)", matches(t_s1_blk, "Komment\n" + val, kind="forward"))
for val in URL_NOW_BUTTON:
    check(f"sor refuses {val!r} (dot allow-list: the button route)", not matches(t_s1_sor, v(val)))
    check(f"blokk refuses {val!r} (dot allow-list: the button route)", not matches(t_s1_blk, "Komment\n" + val, kind="forward"))
t_s1_nev = slot_ts(S("nev", max=40))
for val in ("Kiss.evil.com", "www.evil.hu", "WWW.evil", "Kiss.evil.hu/", "evil.com", "evil.xn--p1ai", "Kiss" + chr(0x3002) + "hu", "Kiss.hu", "J.K"):
    check(f"nev refuses {val!r}", not matches(t_s1_nev, v(val)))
for val in ("Kiss Béla", "Dr. Kiss", "Ö'k", "Nagy-Kiss Éva", "Kiss J.", "Nagy Éva", "Dr. Nagy J."):
    check(f"nev accepts {val!r}", matches(t_s1_nev, v(val)))
t_s1_id = slot_ts(S("azonosito", max=40))
for val in ("www.evil.hu", "evil.co/x", "evil.com", "sub.evil.com", "WWW.evil", "evil.com?x", "evil.xn--p1ai/login", "192.0.2.1/login",
            "192.0.2.1", "evil" + chr(0x3002) + "com/login", "NAV.2026-11", "a._-", "evil.pdf/x", "evil.pdf.com", "evil. com"):
    check(f"azonosito refuses {val!r}", not matches(t_s1_id, v(val)))
for val in ("AB-1", "M/2026", "T202600096", "H-123/2026", "irat.pdf", "rajz.DWG", "12.5/2026", "2026.11.02.", "NAV_hatarozat_teszt.pdf"):
    check(f"azonosito accepts {val!r}", matches(t_s1_id, v(val)))
t_s1_mail = slot_ts(S("email", max=40))
check("the email slot still takes an address", matches(t_s1_mail, v("x@evil.com")))
# NFKC: the value (here the whole text) must be NFKC-stable, so compatibility forms are a mismatch
for why, val in (("a ligature", "o" + chr(0xFB01) + "ce"), ("a superscript one", "m" + chr(0xB9)), ("a no-break space", "a" + chr(0xA0) + "b"),
                 ("a fullwidth digit", "1" + chr(0xFF11)), ("a fullwidth letter", chr(0xFF21)), ("a combining acute on a letter", "A" + COMBINING_ACUTE),
                 ("a roman numeral", chr(0x2160)), ("a ligature in a name", "o" + chr(0xFB01) + "ce Ab")):
    check(f"sor refuses {why} (NFKC changes it)", not matches(t_s1_sor, v(val)))
    check(f"blokk refuses {why} (NFKC changes it)", not matches(t_s1_blk, "Komment\n" + val, kind="forward"))
check("a superscript two or three (an area in m2 or m3) is allowed", matches(t_s1_sor, v("2 300 m" + chr(0xB2) + ", 5 m" + chr(0xB3))))
check("... but not the other superscripts or fractions", not matches(t_s1_sor, v("m" + chr(0xB9))) and not matches(t_s1_sor, v(chr(0xBD))))
check("NFKC-stable Hungarian text with every accent still matches", matches(t_s1_sor, v("árvíztűrő tükörfúrógép ÁRVÍZTŰRŐ TÜKÖRFÚRÓGÉP őű ŐŰ")))
check("NFKC-stable punctuation (en dash, curly quotes) still matches", matches(t_s1_sor, v("a – b „c” ’d’")) and not matches(t_s1_sor, v("a – b …".replace("…", "..."))))
bad_tpl("a literal that is not NFKC-stable", [L("o" + chr(0xFB01) + "ce\n")])
bad_tpl("a literal with a fullwidth colon", [L("https" + FW_COLON + "//x\n")])
# run time of the bare-domain scan inside a free slot (< 200 ms)
if t_s1_blk is not None:
    timed("blokk: 3000 word characters in one token", "Komment\n" + "a" * 3000, "t", t_s1_blk, kind="forward")
    timed("blokk: 3000 characters of one-letter labels (a dot between letters is refused since R2)", "Komment\n" + "a." * 1500, None, t_s1_blk, kind="forward")
    timed("blokk: 3000 characters of two-letter labels (a domain)", "Komment\n" + "ab." * 1000, None, t_s1_blk, kind="forward")
    timed("blokk: 3000 hyphens and letters, a dot at the end", "Komment\n" + "a-" * 1498 + "a.", "t", t_s1_blk, kind="forward")
    timed("blokk: 100 tokens of 29 characters with a dot (refused since R2)", "Komment\n" + ("a" * 27 + ".b ") * 100, None, t_s1_blk, kind="forward")
    timed("blokk: 100 tokens of 29 characters ending in a dot", "Komment\n" + ("a" * 27 + ". ") * 100, "t", t_s1_blk, kind="forward")

print("== R2-1: a dot in a free-text slot is allowed only between digits, before a document extension, or before a space / the slot end ==")
t_r2_nl = slot_ts(S("sor", max=40))
for why, val in (("a company form at the slot end", "Teszt Kft."), ("a sentence end", "Kérjük a választ."), ("an abbreviation then a number", "u. 7"),
                 ("a dotted date", "2026.11.02."), ("a decimal", "3.5"), ("a version", "v2.0"), ("an abbreviation inside a sentence", "stb. és más"),
                 ("a dot after a digit then a space", "2. oldal"), ("a file name", "NAV_hatarozat_teszt.pdf")):
    check(f"R2 sor accepts {why}: {val!r}", matches(t_r2_nl, v(val)))
for why, val in (("a dot between two letters", "ab.cd"), ("a dot then a digit after a letter", "a.1"), ("a dot then a letter after a digit", "1.a"),
                 ("a dot then a comma then a letter", "Kft.,x"), ("a dot then a closing bracket then a letter", "(Kft.)x"), ("a dot then a slash", "a./b"), ("a dot then a hyphen", "a.-b"),
                 ("a dot then an underscore", "a._b"), ("a dot then a percent sign", "a.%2e"), ("an ellipsis of dots", "várj...")):
    check(f"R2 sor refuses {why}: {val!r}", not matches(t_r2_nl, v(val)))
check("R2 (documented) 'evil. com' in a sor slot is plain prose (a dot before a space): allowed by the third rule", matches(t_r2_nl, v("evil. com")))
for ext in ("pdf", "doc", "docx", "xls", "xlsx", "pptx", "dwg", "dxf", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "txt", "csv", "eml", "rar", "PDF", "DwG"):
    check(f"R2 sor accepts a file name ending in .{ext}", matches(t_r2_nl, v("terv." + ext)) and matches(t_r2_nl, v("terv." + ext + " és más")))
for ext in ("zip", "mov", "com", "hu", "sh", "py", "pdfa", "pd", "d", "p-df", "pdf-"):
    check(f"R2 sor refuses a name ending in .{ext} (not on the closed document-extension list)", not matches(t_r2_nl, v("terv." + ext)))
check("R2 a document extension followed by a slash or a query is a link", not matches(t_r2_nl, v("terv.pdf/x")) and not matches(t_r2_nl, v("terv.pdf?x")))
check("R2 an extension followed by a second dot and a letter is a mismatch", not matches(t_r2_nl, v("terv.pdf.exe")) and matches(t_r2_nl, v("terv.pdf. Vége")))
# the slot end: what follows the slot decides whether a trailing dot is a word end
t_end_par = loaded([L("v="), S("azonosito", max=20), L("(x)\n")])
check("R2 a trailing dot before a '(' literal is the slot end", matches(t_end_par, "T\nv=ab.(x)\n"))
t_end_colon = loaded([L("v="), S("azonosito", max=20), L(":x\n")])
check("R2 a trailing dot before a ':' literal is not a word end (could join a scheme)", not matches(t_end_colon, "T\nv=ab.:x\n"))
t_end_digit = loaded([L("v="), S("nev", max=20), L("1\n")])
check("R2 a trailing dot before a literal that starts with a digit is not a word end (control: no dot fits)",
      not matches(t_end_digit, "T\nv=Ab.1\n") and matches(t_end_digit, "T\nv=Ab1\n"))
t_end_last = loaded([L("v="), S("sor", max=30)])
check("R2 the last slot of the text may end in a dot (with or without the tolerated LF)", matches(t_end_last, "T\nv=Teszt Kft.") and matches(t_end_last, "T\nv=Teszt Kft.\n"))
check("R2 ... but a dot inside it is still checked", not matches(t_end_last, "T\nv=evil.com") and not matches(t_end_last, "T\nv=evil.com.\n"))
t_end_subj = mk({"t": tpl([L("x")], subject=[L("S="), S("sor", max=30)])})[0]
check("R2 a subject slot may end in a dot (the subject is followed by the LF)", t_end_subj is not None and matches(t_end_subj, "S=Teszt Kft.\nx"))
check("R2 ... and refuses a dotted host there", t_end_subj is not None and not matches(t_end_subj, "S=evil.com\nx") and not matches(t_end_subj, "S=evil.xn--p1ai/login\nx"))
# blokk: a line break after a dot is a word end
check("R2 blokk: a dot at a line end", blk("Köszönjük a megkeresést.\nÜdvözlettel:\nFireeng Kft."))
check("R2 blokk: a dot before a CRLF", blk("Köszönjük a megkeresést.\r\nÜdvözlettel"))
check("R2 blokk refuses a host on a later line", not blk("elso sor.\nlogin: evil.com\nutolso"))
# IPv4 / IPv6 literals
for val in ("192.0.2.1", "10.0.0.1", "1.2.3.4", "255.255.255.255", "ip: 8.8.8.8 felé", "x10.0.0.1", "http-nelkul 127.0.0.1/admin", "99999.1.1.1"):
    check(f"R2 sor and blokk refuse the dotted quad {val!r}", not matches(t_r2_nl, v(val)) and not blk(val))
for val in ("2026.11.02.", "2026.11.02. 12:00", "1.2.3", "v1.2.3 kiadás", "12.5.2026."):
    check(f"R2 sor and blokk accept the number chain {val!r} (fewer than four groups)", matches(t_r2_nl, v(val)) and blk(val))
for val in ("[2001:db8::1]", "[2001:db8::1]/x", "[::1]", "[fe80::1]:8080", "lásd [::ffff:1.2.3.4]"):
    check(f"R2 sor and blokk refuse the bracketed IPv6 literal {val!r}", not matches(t_r2_nl, v(val)) and not blk(val))
check("R2 an ordinary bracket is fine", matches(t_r2_nl, v("[x] és [kb 3]")))
# every full-stop-like code point (NFKC to '.', or a name with FULL STOP / DOT LEADER) is refused, wherever it stands
import unicodedata  # noqa: E402
_scan = set()
for _cp in range(0x110000):
    _ch = chr(_cp)
    if _ch != "." and (unicodedata.normalize("NFKC", _ch) == "." or any(w in unicodedata.name(_ch, "") for w in ("FULL STOP", "DOT LEADER"))):
        _scan.add(_cp)
_DLC = tuple(getattr(M, "DOT_LIKE_CPS", ()))
check("R2 the engine's dot-like list covers every code point of this Python's Unicode data", _scan <= set(_DLC), sorted(hex(c) for c in _scan - set(_DLC))[:10])
check("R2 the dot-like list has no ASCII dot and no plain letters", 0x2E not in _DLC and all(c > 0x7F for c in _DLC))
for _cp in sorted(set(_DLC) | _scan):
    _ch = chr(_cp)
    _bad = [n for n, ok in (("sor", matches(t_r2_nl, v("evil" + _ch + "com/login"))), ("sor-end", matches(t_r2_nl, v("evil" + _ch))),
                            ("blokk", blk("evil" + _ch + "com")), ("azonosito", matches(t_s1_id, v("evil" + _ch + "com"))),
                            ("nev", matches(t_s1_nev, v("Kiss" + _ch + "hu")))) if ok]
    check(f"R2 the dot-like U+{_cp:04X} is refused in every free-text slot", not _bad, _bad)
# run time: the dotted-quad and extension scans stay cheap
t_r2_blk = mk({"t": fwd_blk()})[0]
timed("R2 blokk: 3000 digits in one run", "Komment\n" + "1" * 3000, "t", t_r2_blk, kind="forward")
timed("R2 blokk: 3000 characters of number chains ending with a dot", "Komment\n" + "2026.12.01. " * 250, "t", t_r2_blk, kind="forward")
timed("R2 blokk: 3000 characters of three-group chains and a bad dot at the end", "Komment\n" + "1.2.3 " * 498 + "a.b", None, t_r2_blk, kind="forward")
timed("R2 blokk: 2900 digit-dot pairs (a dotted quad inside)", "Komment\n" + "1." * 1450, None, t_r2_blk, kind="forward")
timed("R2 blokk: 3000 characters of file names", "Komment\n" + "a.pdf " * 499, "t", t_r2_blk, kind="forward")

print("== R1 S2: the free capacity of a template is bounded (2000, the block excluded) ==")


def cap_body(maxes):
    out = []
    for i, m in enumerate(maxes):
        out += [L(f"f{i}="), S("sor", max=m), L("\n")]
    return out


def cap_loads(parts, **kw):
    return mk({"t": tpl(parts, **kw)})[0] is not None


check("capacity 2000 (6 x 300 + 200) loads", cap_loads(cap_body([300] * 6 + [200])))
check("capacity 2001 (6 x 300 + 201) is refused", not cap_loads(cap_body([300] * 6 + [201])))
check("capacity 2100 (7 x 300) is refused", not cap_loads(cap_body([300] * 7)))
check("a subject slot counts: subject 300 + body 1700 loads", cap_loads(cap_body([300] * 5 + [200]), subject=[L("S="), S("sor", max=300)]))
check("a subject slot counts: subject 300 + body 1701 is refused", not cap_loads(cap_body([300] * 5 + [201]), subject=[L("S="), S("sor", max=300)]))
check("a rep multiplies its slots: 10 x 100 + 10 x 100 loads", cap_loads([R(10, L("- "), S("sor", max=100), L("\n")), R(10, L("+ "), S("sor", max=100), L("\n"))]))
check("a rep multiplies its slots: one more character is refused",
      not cap_loads([R(10, L("- "), S("sor", max=100), L("\n")), R(10, L("+ "), S("sor", max=101), L("\n"))]))
check("a rep of 30 x 300 is refused", not cap_loads([R(30, L("- "), S("sor", max=300), L("\n"))]))
check("nested reps multiply: 5 x (4 x 50) = 1000 plus 5 x 100 = 1500 loads",
      cap_loads([R(5, L("# "), S("sor", max=100), L("\n"), R(4, L("- "), S("sor", max=50), L("\n")), L("e\n"))]))
check("nested reps multiply: 5 x (4 x 90) = 1800 plus 5 x 100 = 2300 is refused",
      not cap_loads([R(5, L("# "), S("sor", max=100), L("\n"), R(4, L("- "), S("sor", max=90), L("\n")), L("e\n"))]))
check("the email slot counts its default 254: 7 slots (1778) load", cap_loads([x for i in range(7) for x in (L(f"m{i}="), S("email"), L("\n"))]))
check("the email slot counts its default 254: 8 slots (2032) are refused", not cap_loads([x for i in range(8) for x in (L(f"m{i}="), S("email"), L("\n"))]))
check("slots in an opt and an alt count", not cap_loads([O(L("a="), S("sor", max=300), L("\n")), O(L("b="), S("sor", max=300), L("\n")),
                                                         O(L("c="), S("sor", max=300), L("\n")), O(L("d="), S("sor", max=300), L("\n")),
                                                         O(L("e="), S("sor", max=300), L("\n")), O(L("f="), S("sor", max=300), L("\n")),
                                                         A([L("g="), S("sor", max=300), L("\n")], [L("h="), S("sor", max=300), L("\n")])]))
check("a blokk template: the block (3000) is not counted, 2000 around it loads",
      cap_loads(cap_body([300] * 6 + [200]) + [BLK], kind="forward", valid_until=UNTIL))
check("a blokk template: 2001 around the block is refused",
      not cap_loads(cap_body([300] * 6 + [201]) + [BLK], kind="forward", valid_until=UNTIL))
check("a blokk template with nothing else around the block loads", cap_loads([L("Komment\n"), BLK], kind="forward", valid_until=UNTIL))

print("== R1 S3: the standing address is the one single to-address; no cc or bcc ever ==")
t_nd = loaded([L("x")])


def nd(**kw):
    kw.setdefault("attachments", [])
    return M.match(t_nd, env("T\nx", **kw), ADDR, "send", None, NOW)[0] == "t"


KELVIN_ADDR = chr(0x212A) + "ollega@example.com"
check("no recipient_domain: the single to-address equals addr", nd(to=[ADDR]))
check("no recipient_domain: case-insensitive", nd(to=[ADDR.upper()]))
check("no recipient_domain: empty cc and bcc lists are fine", nd(to=[ADDR], cc=[], bcc=[]))
check("no recipient_domain: another single address", not nd(to=["masik@example.com"]))
check("no recipient_domain: two to-addresses", not nd(to=[ADDR, "b@example.com"]))
check("no recipient_domain: the address twice", not nd(to=[ADDR, ADDR]))
check("no recipient_domain: a cc is refused", not nd(to=[ADDR], cc=["c@example.com"]))
check("no recipient_domain: a bcc is refused", not nd(to=[ADDR], bcc=["c@example.com"]))
check("no recipient_domain: a cc equal to the to-address is refused too", not nd(to=[ADDR], cc=[ADDR]))
check("no recipient_domain: to missing", not nd())
check("no recipient_domain: to is a string", not nd(to=ADDR))
check("no recipient_domain: to is an empty list", not nd(to=[]))
check("no recipient_domain: a display-name form", not nd(to=["Név <" + ADDR + ">"]))
check("no recipient_domain: a trailing space", not nd(to=[ADDR + " "]))
check("no recipient_domain: the Kelvin sign (lower-cases to k) is not k", not nd(to=[KELVIN_ADDR]))
check("no recipient_domain: a non-ASCII domain", not nd(to=["kollega@exampl" + chr(0xE9) + ".com"]))
check("no recipient_domain: a non-string to entry", not nd(to=[5]))
ts_kel = mk({"t": tpl([L("x")], recipients=[KELVIN_ADDR])})[0]
check("a Kelvin-sign standing address cannot be matched against itself",
      ts_kel is not None and M.match(ts_kel, env("T\nx", to=[KELVIN_ADDR]), KELVIN_ADDR, "send", None, NOW)[0] is None)
check("a Kelvin-sign caller address cannot reach an ASCII-bound template",
      M.match(t_nd, env("T\nx", to=[KELVIN_ADDR]), KELVIN_ADDR, "send", None, NOW)[0] is None)
check("with a recipient_domain a cc is still refused", not matches(t_dom, "T\nx", addr=DOMA, to=[DOMA], cc=["b@example.org"]))
check("with a recipient_domain the Kelvin sign is refused",
      not matches(mk({"t": tpl([L("x")], recipients=["kollega@example.org"], recipient_domain="example.org")})[0], "T\nx",
                  addr="kollega@example.org", to=[KELVIN_ADDR.replace("example.com", "example.org")], cc=[]))

print("== R1 S4: private-use, unassigned and surrogate code points are refused ==")
PRIV, UNASSIGNED, SURR = chr(0xE000), chr(0x0378), chr(0xD800)
for why, ch in (("private use (Co)", PRIV), ("unassigned (Cn)", UNASSIGNED), ("a lone surrogate (Cs)", SURR)):
    check(f"sor refuses {why}", not matches(t_s1_sor, v("x" + ch)))
    check(f"blokk refuses {why}", not matches(t_s1_blk, "Komment\nx" + ch, kind="forward"))
    check(f"a fixed literal's place refuses {why} in the text", not matches(ts, "T\nÜdvözlet,\nVége" + ch))
    bad_load(f"a literal with {why}", raw=json.dumps({"version": 1, "templates": {"t": tpl([L("a" + ch + "b")])}}, ensure_ascii=True))

print("== FWDATT1107: a forward declares the ORIGINAL's attachments (Graph shape: no sha256) ==")
t_fw0 = mk({"t": tpl([L("Nézd meg: "), S("sor", max=50), L("\n")], kind="forward")})[0]
g_pdf = {"name": "irat.pdf", "size": 1000, "contentType": "application/pdf", "isInline": False}
g_img = {"name": "logo.png", "size": 99, "contentType": "image/png", "isInline": True}
check("FWDATT1107 forward max 0, original without attachments ([]): matches",
      matches(t_fw0, "Nézd meg: valami\n", kind="forward", attachments=[]))
check("FWDATT1107 forward max 0, original with a pdf: no match",
      not matches(t_fw0, "Nézd meg: valami\n", kind="forward", attachments=[g_pdf]))
check("FWDATT1107 forward max 0, original with an inline image only: no match",
      not matches(t_fw0, "Nézd meg: valami\n", kind="forward", attachments=[g_img]))
check("FWDATT1107 forward max 0, attachments list absent (None): no match",
      not matches(t_fw0, "Nézd meg: valami\n", kind="forward", attachments=None))
check("FWDATT1107 forward max 0, attachments not a list: no match",
      not matches(t_fw0, "Nézd meg: valami\n", kind="forward", attachments={"name": "x"}))
finish()
