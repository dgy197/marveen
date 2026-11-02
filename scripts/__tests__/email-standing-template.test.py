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
ADDR = "kolléga@example.com"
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


def run(ts, text, kind="send", bound=("t",), addr=ADDR, now=NOW, **extra):
    return M.match(ts, env(text, **extra), addr, kind, list(bound), now)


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
for val in ("Ab", "Abcde", "Árvíz", "Ab-Cd", "A.b", "Ö'k"):
    check(f"nev accepts {val!r}", matches(t_nev, v(val)))
for val, why in (("A", "min-1"), ("Abcdef", "max+1"), ("Ab1", "digit"), ("1bc", "leading digit"), ("  ab", "leading spaces"),
                 ("Ab_c", "underscore"), ("Ab,c", "comma"), ("A" + COMBINING_ACUTE + "bc", "combining mark"), ("", "empty")):
    check(f"nev refuses {why}", not matches(t_nev, v(val)))

t_id = slot_ts(S("azonosito", min=1, max=6))
for val in ("a", "abcdef", "M/2026", "a._-", "A1B2C3"):
    check(f"azonosito accepts {val!r}", matches(t_id, v(val)))
for val, why in (("", "min-1"), ("abcdefg", "max+1"), ("a b", "space"), ("a,b", "comma"), ("á", "accent"), ("a:b", "colon")):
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
check("sor allows ordinary punctuation and accents", matches(slot_ts(S("sor", max=40)), v("Határidő: 2026. nov. 15., 10:00 (kb.)")))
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

body_att = [L("x")]
t_a0 = loaded(body_att)
pdf = {"name": "irat.pdf", "sha256": "a" * 64, "size": 1000}
check("attachment max 0 with no attachments", matches(t_a0, "T\nx", attachments=[]))
check("attachment max 0 with one attachment: no match", not matches(t_a0, "T\nx", attachments=[pdf]))
t_a1 = mk({"t": tpl(body_att, attachments={"max": 1, "ext": [".pdf"], "max_bytes": 2000})})[0]
check("attachment template loads", t_a1 is not None)
check("attachment max 1: one pdf", matches(t_a1, "T\nx", attachments=[pdf]))
check("attachment: upper-case extension", matches(t_a1, "T\nx", attachments=[dict(pdf, name="IRAT.PDF")]))
check("attachment: no attachment is fine", matches(t_a1, "T\nx"))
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
check("blokk accepts accents and punctuation", blk("Kedves Ügyfelünk! (2026. nov. 15.) Köszönjük."))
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
t_dom = mk({"t": tpl([L("x")], recipient_domain="Example.ORG")})[0]
check("recipient_domain template loads", t_dom is not None)


def dom(to, **extra):
    return matches(t_dom, "T\nx", to=to, cc=extra.pop("cc", []), **extra)


check("recipient_domain: one matching recipient", dom(["Kolleganya@example.org"]))
check("recipient_domain: case-insensitive", dom(["KOLLEGA@EXAMPLE.ORG"]))
check("recipient_domain: other domain", not dom(["kollega@example.com"]))
check("recipient_domain: a subdomain is another domain", not dom(["kollega@mail.example.org"]))
check("recipient_domain: a lookalike suffix", not dom(["kollega@notexample.org"]))
check("recipient_domain: two recipients", not dom(["a@example.org", "b@example.org"]))
check("recipient_domain: no recipient", not dom([]))
check("recipient_domain: cc present", not dom(["a@example.org"], cc=["b@example.org"]))
check("recipient_domain: bcc present", not dom(["a@example.org"], bcc=["b@example.org"]))
check("recipient_domain: to missing from the envelope", not matches(t_dom, "T\nx"))
check("recipient_domain: to is a string, not a list", not matches(t_dom, "T\nx", to="a@example.org", cc=[]))
check("recipient_domain: double at sign", not dom(["a@example.com@example.org"]))
check("recipient_domain: display-name form", not dom(["Név <a@example.org>"]))
check("recipient_domain: comma-joined pair in one string", not dom(["a@example.org,b@example.org"]))
check("recipient_domain: empty local part", not dom(["@example.org"]))
check("a template without recipient_domain ignores to/cc", matches(ts, "T\nÜdvözlet,\nVége", to=["a@example.com", "b@example.com"], cc=["c@example.com"]))
bad_tpl("recipient_domain not a string", [L("x")], recipient_domain=5)
bad_tpl("recipient_domain with an at sign", [L("x")], recipient_domain="@example.org")
bad_tpl("recipient_domain without a dot", [L("x")], recipient_domain="example")
bad_tpl("recipient_domain with a space", [L("x")], recipient_domain="exa mple.org")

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

print("== per-recipient binding: variant B only, the templates file binds (Brainy D2, C1) ==")
ts_b1 = mk({"t": tpl([L("x")], recipients=[])})[0]
r = run(ts_b1, "T\nx", bound=())
check("no binding: no match", r[0] is None)
check("no binding: the detail says so", isinstance(r[1], str) and "nincs sablon kotve" in r[1], r[1])
check("binding to an unknown id: no match", run(ts_b1, "T\nx", bound=("nope",))[0] is None)
check("(C1) the caller's bound ids (variant A, recipients entry) bind nothing", run(ts_b1, "T\nx", bound=("t",))[0] is None)
check("binding with bound_ids None: no match", M.match(ts_b1, env("T\nx"), ADDR, "send", None, NOW)[0] is None)
check("binding inside the file works with any bound_ids value (they are ignored)",
      all(M.match(mk({"t": tpl([L("x")])})[0], env("T\nx"), ADDR, "send", b, NOW)[0] == "t" for b in (None, [], ["nope"], ("t",))))
ts_b2 = mk({"t": tpl([L("x")], recipients=["Kolléga@Example.com"])})[0]
check("binding inside the file: matches the listed address (case-insensitive)", M.match(ts_b2, env("T\nx"), ADDR, "send", None, NOW)[0] == "t")
check("binding inside the file: another address gets nothing", M.match(ts_b2, env("T\nx"), "masik@example.com", "send", None, NOW)[0] is None)
check("binding is per template: a bound address still needs a matching text", M.match(ts_b2, env("T\ny"), ADDR, "send", None, NOW)[0] is None)
check("a None template set never matches", M.match(None, env("T\nx"), ADDR, "send", ["t"], NOW)[0] is None)
ts_two = mk({"a": tpl([L("x")]), "b": tpl([L("y")])})[0]
check("two templates: the text picks the right one", ts_two is not None and M.match(ts_two, env("T\ny"), ADDR, "send", ["a", "b"], NOW)[0] == "b")
ts_two_b = mk({"a": tpl([L("x")]), "b": tpl([L("y")], recipients=["masik@example.com"])})[0]
check("two templates: only the one bound in the file counts", ts_two_b is not None
      and M.match(ts_two_b, env("T\ny"), ADDR, "send", ["a", "b"], NOW)[0] is None
      and M.match(ts_two_b, env("T\nx"), ADDR, "send", [], NOW)[0] == "a")

finish()
