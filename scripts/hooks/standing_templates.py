#!/usr/bin/env python3
"""Standing templates for the mail approval gate (card 8e800916).

A standing recipient may receive a letter without a per-letter approval ONLY if the
whole text is a FIXED template plus bounded slots -- never a prefix or a keyword match.
Stdlib only, Python 3.9 (no `X | None`, no match statement).

Template file (store/email-standing-templates.json), checked in full on load; ANY fault
makes the whole file invalid (fail-closed: load() -> (None, note)). A missing file is the
normal "no templates" state (None, None).
  {"version": 1, "templates": {"<id>": {"kind": "send"|"forward", "valid_until": "YYYY-MM-DD"|null,
     "recipients": [...], "recipient_domain": "example.org", "subject": [<part>], "body": [<part>],
     "attachments": {"max": 0}}}}
  <part> = {"lit": s} | {"slot": name, "type": T, "min": n, "max": n} | {"opt": [<part>]}
         | {"rep": [<part>], "max": n} | {"alt": [[<part>], ...]}
Slot types (fixed in code): nev, azonosito, datum, szam, email, sor, blokk.

No raw regex ever comes from the file: the pattern is built here (re.escape for literals).
Run time is kept linear by structure rules enforced on load (card 8e800916, N8: containers nest):
- a slot is followed by a literal whose first character the slot cannot take (so its end is forced);
- opt/alt/rep may nest up to MAX_DEPTH levels; at most MAX_CONTAINERS containers and MAX_REPS reps
  per template, and the product of the rep maxima along any nesting chain is at most MAX_REP;
- every opt body, alt branch and rep body STARTS with a literal (its lead literal), so no container
  can be a free region; a rep body also ends with an LF literal;
- determinism: at every choice (opt in or out, rep again or out, alt branch) the lead literals of
  the alternatives are pairwise not prefixes of one another (a shared first letter is fine, a
  literal that is a prefix of another is not), counting what can follow a nullable container up
  to the end of the enclosing container. At any text position at most one alternative can then
  match, so the backtracking never explores two successful paths and the cost stays linear in the
  text (plus the bounded slot lengths);
- a slot is not directly preceded by a nullable container (opt, rep), nor by an alt with a branch
  that ends in one (only a literal, or an alt whose every branch ends with a literal), except the
  block slot below, which is last;
- `blokk` (free multi-line text) is allowed once, last in the body, forward + valid_until only;
- the free capacity of a template (the sum over its slots of max times the product of the enclosing rep
  maxima, a date counting 20, the `blokk` not counted) is at most MAX_FREE: a template cannot carry a
  long free text through many slots (card 8e800916, R1 S2).

Free-text slots (sor, blokk, nev, azonosito) refuse a link in any spelling (R1 S1, R2-1): `://`, `www.`,
`mailto:`, an at sign (an address goes only through the `email` slot), a dotted quad (`1.2.3.4`), a
bracketed IPv6 literal, and every full-stop-like code point that is not the ASCII dot (U+3002, U+0701,
...: DOT_LIKE_CPS). A list of link shapes never converged (a bare domain, a punycode top-level domain,
an address in digits), so since R2 the ASCII dot itself is allow-listed: a `.` is allowed only
 (1) between two digits (`3.5`, `2026.11.02.`),
 (2) directly before a closed document extension (_EXT) that is not followed by a word character, `-`, `/`
     or `?` (`rajz.dwg`, `(.dwg fajl)`, `irat.PDF`),
 (3) before a space or a line break, or at the end of the slot value: the next literal of the template
     decides (_END_OK: a space, a line break or a closing mark; a letter, a digit, `:` or `/` is no word end);
 (3b) before a closing mark `) , ; ! ? " ' ’ ”` that is not followed by a word character, a dot or one of
     `@ / : % -` (_DOT_CLOSERS: `(Teszt Kft.)`, `Kft., `; a closing mark ends any host name).
Anything else (`a.b`, `evil.com`, `nov.15`, `evil[.]com`, `x.,y`, `...`) is a mismatch: the letter goes the
per-letter button route. The letter text must be NFKC-stable (fullwidth, ligature, no-break forms are
refused), so the checks above see the characters they name; literals must be NFKC-stable too. The one
exception is the superscript two and three (m2, m3 in an area): NFKC turns them into the plain digits.

The letter text is subject + LF + body (send) or the comment (forward). One trailing LF is
tolerated. Control (Cc), format (Cf), private-use (Co), unassigned (Cn), surrogate (Cs) and
line/paragraph separator characters anywhere in the text refuse the match; CR is allowed only
inside a `blokk`.

The envelope must declare its recipients and attachments (R1 S3, W1): exactly one to-address, equal
to the standing address (ASCII only), no cc or bcc ever; `attachments` is a list ([] = none), and an
absent list is a mismatch, never "no attachments".
"""
import datetime
import hashlib
import json
import os
import re
import unicodedata

MAX_TEXT = 8000
MAX_FILE = 200000
MAX_REP = 50
MAX_REPS = 8
MAX_CONTAINERS = 40
MAX_DEPTH = 3
MAX_ATT = 3
TZ_NAME = "Europe/Budapest"
BLOKK_CAP = 3000
MAX_FREE = 2000
DATE_LEN = 20

# The closed list of document extensions a dot may stand before (rule 2 of the dot allow-list). It comes from
# the real samples of the generating code: pdf and txt (the readable attachments, ajanlat_kor.ATT_EXT), dwg,
# docx, xlsx, rar (the "nem olvastam" lines of the offer notifier), png/jpg/jpeg/gif/bmp (the inline images
# melleklet_mentes keeps), eml (item attachments), tif/tiff, dxf, doc/xls/pptx, csv (office and plotter files
# a customer sends). None of them is a delegated top-level domain. `zip` is NOT on it (a real TLD: `evil.zip`
# is a link), nor is `mov`, `sh` or any other extension that is also a TLD.
_EXT = "pdf|docx?|xlsx?|pptx?|dwg|dxf|jpe?g|png|gif|bmp|tiff?|txt|csv|eml|rar"
# Code points that are not the ASCII dot but read as a full stop: every character whose NFKC is "." and every
# name with FULL STOP or DOT LEADER (Unicode 13.0 scan; the engine test re-scans the running Python's data and
# fails when a code point is missing here). The NFKC-stability check refuses most of them anyway.
DOT_LIKE_CPS = (0x589, 0x6D4, 0x701, 0x702, 0x1362, 0x166E, 0x1803, 0x1809, 0x2024, 0x2025, 0x2488, 0x2489, 0x248A,
                0x248B, 0x248C, 0x248D, 0x248E, 0x248F, 0x2490, 0x2491, 0x2492, 0x2493, 0x2494, 0x2495, 0x2496,
                0x2497, 0x2498, 0x2499, 0x249A, 0x249B, 0x2CF9, 0x2CFE, 0x2E3C, 0x3002, 0xA4FF, 0xA60E, 0xA6F3,
                0xFE12, 0xFE30, 0xFE52, 0xFF0E, 0xFF61, 0x16AF5, 0x16E98, 0x1BC9F, 0x1DA88, 0x1F100, 0xE002E)
_DOT_LIKE = "[" + "".join("\\U%08x" % cp for cp in DOT_LIKE_CPS) + "]"
# A dotted quad (an IPv4 literal; groups bounded so the scan at every position stays cheap) and a bracketed IPv6 literal.
_QUAD = r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}"
_V6 = r"\[[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\]"
# What the first character of the literal after a slot may be for a trailing dot to count as the end of a word:
# a white space or a closing mark. A letter, a digit, a colon or a slash there would join the dot to the literal.
_END_OK = ",;!?()\"'’”“„»«–—"
# Rule 3b: a dot directly before a closing mark is a word end as well, when the mark itself is not followed by a
# word character, a dot or one of @ / : % - (so "Teszt Kft.)" and "Kft., " pass, "a.)b" and "x.,y" do not). A
# closing mark ends any host name; without this every company name in brackets ("(Teszt Kft.)", the form the
# offer notifier prints) would go the button route. An empty string here gives the strict three-rule form.
# Measured on 139 letters built by the generating code (card 8e800916, R2): strict form 41.7% to the button,
# with 3b 8.6% (owner decision, Brainy 7203). Known accepted limit: a dot followed by a space ("evil. com")
# is a word end in free-text slots, like "Kft. Zrt." or "u. 7"; mail clients do not link the spaced form.
_DOT_CLOSERS = ")" + ",;!?\"'’”"


def _end_alt(nxt):
    """Regex alternative for "the slot value ends here" when a dot stands at the end of the slot (rule 3): the
    next literal's first character, if that is a word end; at the end of the subject or of the text, a line
    break or the end. Empty (no such alternative) when the next literal would continue a word."""
    if nxt is None:
        return r"\n|\Z"
    c = nxt["lit"][0]
    return re.escape(c) if c.isspace() or c in _END_OK else ""


def _ban(end):
    """The pattern a free-text slot refuses at any position (it sits in a negative lookahead in front of each
    character): link markers, an address, IP literals, full-stop look-alikes and every ASCII dot that is not
    (1) between two digits, (2) before a closed document extension, or (3) before a space, a line break or the slot end."""
    stop = r"[ \n\r]" + (("|" + end) if end else "")
    if _DOT_CLOSERS:
        stop += "|[" + re.escape(_DOT_CLOSERS) + r"](?![\w.@/:%-])"
    return (r"(?:://|(?i:www\.|mailto:)|@|" + _QUAD + "|" + _V6 + "|" + _DOT_LIKE
            + r"|\.(?!(?<=[0-9]\.)[0-9]|(?ai:" + _EXT + r")(?![\w/?-])|" + stop + r"))")


def _one(end):
    return r"(?:(?!" + _ban(end) + r")[^\n\r])"


def _multi(end):
    return r"(?:(?!" + _ban(end) + r")[\s\S])"


_WORD = r"[^\W\d_]"
_NAME_CH = r"(?:" + _WORD + r"|[ .'’-])"
_ID_CH = r"[A-Za-z0-9/._-]"
_EMAIL_CH = r"[A-Za-z0-9._%+@-]"
# A real calendar date only (card 8e800916 C2): month lengths and the Gregorian leap rule are
# part of the pattern, so a slot inside a `rep` is checked too (stdlib re keeps no per-repetition
# captures to post-validate). Year 0000 is refused like datetime.date refuses it; the engine test
# compares this pattern with datetime.date over whole years.
_LEAP = r"(?:[0-9]{2}(?:0[48]|[2468][048]|[13579][26])|(?:0[48]|[2468][048]|[13579][26])00)"


def _cal(sep):
    s = re.escape(sep)
    return (r"(?:(?!0000)[0-9]{4}" + s + r"(?:(?:0[1-9]|1[0-2])" + s + r"(?:0[1-9]|1[0-9]|2[0-8])"
            r"|(?:0[13-9]|1[0-2])" + s + r"(?:29|30)|(?:0[13578]|1[02])" + s + r"31)"
            r"|" + _LEAP + s + r"02" + s + r"29)")


_DATE = (r"(?:" + _cal(".") + r"\.(?: (?:[01][0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9])?)?"
         r"|" + _cal("-") + ")")


# type -> (keys allowed besides slot/type, cap, max required, one-character class, builder(lo, hi, end));
# end = the regex alternative _end_alt() gives for a dot at the end of the slot value (free-text slots only)
SLOTS = {
    "nev": (("min", "max"), 40, False, _NAME_CH,
            lambda lo, hi, end: "(?=" + _WORD + ")(?:(?!" + _ban(end) + ")" + _NAME_CH + "){%d,%d}" % (lo, hi)),
    "azonosito": (("min", "max"), 60, False, _ID_CH,
                  lambda lo, hi, end: "(?:(?!" + _ban(end) + ")" + _ID_CH + "){%d,%d}" % (lo, hi)),
    "datum": ((), 0, False, r"[0-9.: -]", lambda lo, hi, end: _DATE),
    "szam": (("min", "max"), 6, False, r"[0-9]", lambda lo, hi, end: "[0-9]{%d,%d}" % (lo, hi)),
    "email": (("max",), 254, False, _EMAIL_CH,
              lambda lo, hi, end: "(?=" + _EMAIL_CH + "{1,%d}(?!" % hi + _EMAIL_CH + r"))[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"),
    "sor": (("min", "max"), 300, True, r"[^\n\r]", lambda lo, hi, end: _one(end) + "{%d,%d}" % (lo, hi)),
    "blokk": (("min", "max"), BLOKK_CAP, True, r"[\s\S]", lambda lo, hi, end: _multi(end) + "{%d,%d}" % (lo, hi)),
}


class _Err(Exception):
    pass


def _fail(msg):
    raise _Err(msg)


def _nfkc_stable(text):
    """NFKC changes nothing in the text, except that a superscript two or three (an area, m2) may stand for its digit."""
    return unicodedata.normalize("NFKC", text) == text.replace("\u00b2", "2").replace("\u00b3", "3")


def _bad(ch):
    """Characters never allowed in a literal or in the letter text (LF is the line break)."""
    return ch != "\n" and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")


class _State(object):
    def __init__(self, kind, has_until):
        self.kind, self.has_until = kind, has_until
        self.containers = self.reps = self.blokk = self.cap = 0


def _lit(p, nolf):
    s = p["lit"] if set(p) == {"lit"} else _fail("literal with extra keys")
    if not isinstance(s, str) or not s or any(_bad(c) for c in s) or (nolf and "\n" in s) or unicodedata.normalize("NFKC", s) != s:
        _fail("bad literal")
    return re.escape(s)


def _int(v, lo, hi):
    if type(v) is not int or not lo <= v <= hi:
        _fail("bad number")
    return v


def _slot(p, nxt, st, top, last, prod):
    typ = p.get("type")
    if not isinstance(typ, str) or typ not in SLOTS:
        _fail("unknown slot type")
    keys, cap, need_max, chars, build = SLOTS[typ]
    if not isinstance(p.get("slot"), str) or not p["slot"] or set(p) - set(("slot", "type") + keys):
        _fail("bad slot")
    if need_max and "max" not in p:
        _fail("slot needs max")
    hi = _int(p.get("max", cap), 1, cap) if cap else 0
    lo = _int(p.get("min", 1), 1 if typ == "nev" else 0, hi) if "min" in keys else 1
    if typ != "blokk":
        st.cap += (hi or DATE_LEN) * prod
    end = ""
    if typ == "blokk":
        if st.kind != "forward" or not st.has_until:
            _fail("blokk needs a forward template with valid_until")
        st.blokk += 1
        if st.blokk > 1 or not (top and last):
            _fail("one blokk, last in the body")
        end = _end_alt(None)
    elif nxt is None:
        if not top:
            _fail("a slot cannot end a container")
        end = _end_alt(None)
    else:
        lit = nxt.get("lit") if isinstance(nxt, dict) else None
        if not isinstance(lit, str) or not lit or re.fullmatch(chars, lit[0]):
            _fail("a slot must be followed by a literal it cannot take")
        end = _end_alt(nxt)
    return "(?:%s)" % build(lo, hi, end)


def _container(k, p, st, nolf, depth, prod):
    """depth = nesting level of this container (1 = top level); prod = product of the enclosing rep maxima."""
    if depth > MAX_DEPTH:
        _fail("containers nested too deep")
    st.containers += 1
    if st.containers > MAX_CONTAINERS:
        _fail("too many containers")
    if k == "opt" and set(p) == {"opt"}:
        return "(?:%s)?" % _seq(p["opt"], st, False, nolf, True, depth, prod)
    if k == "alt" and set(p) == {"alt"}:
        br = p["alt"]
        if not isinstance(br, list) or len(br) < 2:
            _fail("alt needs 2+ branches")
        return "(?:%s)" % "|".join(_seq(b, st, False, nolf, True, depth, prod) for b in br)
    if k == "rep" and set(p) == {"rep", "max"}:
        st.reps += 1
        if st.reps > MAX_REPS:
            _fail("too many reps")
        mx = _int(p["max"], 1, MAX_REP)
        if prod * mx > MAX_REP:
            _fail("nested rep maxima multiply past the cap")
        pat = _seq(p["rep"], st, False, nolf, True, depth, prod * mx)
        last = p["rep"][-1]
        if "lit" not in last or not last["lit"].endswith("\n"):
            _fail("rep must end with an LF literal")
        return "(?:%s){0,%d}" % (pat, mx)
    return _fail("bad container")


def _seq(parts, st, top, nolf, start_lit=False, depth=0, prod=1):
    """Build the pattern of a part list. A container's own sequences (depth + 1) must start with a literal."""
    if not isinstance(parts, list) or not parts:
        _fail("part list is empty or not a list")
    out = []
    for i, p in enumerate(parts):
        kinds = [k for k in ("lit", "slot", "opt", "rep", "alt") if isinstance(p, dict) and k in p]
        if len(kinds) != 1:
            _fail("a part has exactly one kind")
        k, nxt = kinds[0], (parts[i + 1] if i + 1 < len(parts) else None)
        if start_lit and i == 0 and k != "lit":
            _fail("container must start with a literal")
        if k == "lit":
            out.append(_lit(p, nolf))
        elif k == "slot":
            out.append(_slot(p, nxt, st, top, nxt is None, prod))
        else:
            if isinstance(nxt, dict) and "slot" in nxt and nxt.get("type") != "blokk" and not (k == "alt" and _ends_lit(p)):
                _fail("a slot may follow only a literal or an alt whose every branch ends with a literal")
            out.append(_container(k, p, st, nolf, depth + 1, prod))
    return "".join(out)


def _ends_lit(p):
    """True when the part always ends with a literal (a literal, or an alt whose every branch does):
    only then a slot right after it has no optional part in front of it that could swallow its first text."""
    if not isinstance(p, dict):
        return False
    if "lit" in p:
        return True
    return isinstance(p.get("alt"), list) and all(isinstance(b, list) and b and _ends_lit(b[-1]) for b in p["alt"])


def _clash(a, b):
    """Two lead literals cannot tell the choices apart when one is a prefix of the other."""
    return a.startswith(b) or b.startswith(a)


def _firsts(parts, i, follow):
    """Lead literals of what can come at parts[i:]: skip nullable containers, stop at a literal or an alt,
    fall through to `follow` (what comes after the enclosing container) when everything is nullable.
    A slot (only the last block slot can follow a container, see _seq) ends the list."""
    out = []
    for p in parts[i:]:
        if "lit" in p:
            out.append(p["lit"])
            return out
        if "alt" in p:
            out.extend(b[0]["lit"] for b in p["alt"])
            return out
        if "slot" in p:
            return out
        out.append((p["opt"] if "opt" in p else p["rep"])[0]["lit"])
    out.extend(follow)
    return out


def _det(parts, follow):
    """Determinism check on a part list already accepted by _seq: no choice has two alternatives that
    can both match at one text position (see the module docstring)."""
    for i, p in enumerate(parts):
        if "slot" in p or "lit" in p:
            continue
        after = _firsts(parts, i + 1, follow)
        if "alt" in p:
            leads = [b[0]["lit"] for b in p["alt"]]
            if any(_clash(leads[a], leads[b]) for a in range(len(leads)) for b in range(a)):
                _fail("alt branch lead literals must not be prefixes of each other")
            for b in p["alt"]:
                _det(b, after)
            continue
        body = p["opt"] if "opt" in p else p["rep"]
        if any(_clash(body[0]["lit"], f) for f in after):
            _fail("a container's lead literal must not be a prefix of (or have as prefix) what can follow it")
        _det(body, after + ([body[0]["lit"]] if "rep" in p else []))


def _att(a):
    if not isinstance(a, dict) or set(a) - {"max", "ext", "max_bytes"}:
        _fail("bad attachments")
    mx, ext, mb = _int(a.get("max"), 0, MAX_ATT), a.get("ext", []), a.get("max_bytes")
    if mx and (not isinstance(ext, list) or not ext or not all(isinstance(e, str) and e.startswith(".") for e in ext)
               or type(mb) is not int or mb < 1):
        _fail("attachments need ext and max_bytes")
    return {"max": mx, "ext": [e.lower() for e in ext] if isinstance(ext, list) else [], "mb": mb}


_KEYS = {"kind", "valid_until", "recipients", "recipient_domain", "subject", "body", "attachments"}


def _template(t):
    if not isinstance(t, dict) or set(t) - _KEYS or t.get("kind") not in ("send", "forward"):
        _fail("bad template")
    until, dom, rec = t.get("valid_until"), t.get("recipient_domain"), t.get("recipients", [])
    if until is not None:
        if not isinstance(until, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", until):
            _fail("bad valid_until")
        until = datetime.date.fromisoformat(until)
    if dom is not None and (not isinstance(dom, str) or not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", dom)):
        _fail("bad recipient_domain")
    if not isinstance(rec, list) or not all(isinstance(r, str) for r in rec):
        _fail("bad recipients")
    st = _State(t["kind"], until is not None)
    if (t["kind"] == "send") != ("subject" in t):
        _fail("subject belongs to send templates only")
    subj = _seq(t["subject"], st, True, True) + re.escape("\n") if t["kind"] == "send" else ""
    pattern = subj + _seq(t.get("body"), st, True, False)
    if t["kind"] == "send":
        _det(t["subject"], ["\n"])
    _det(t["body"], [])
    if st.cap > MAX_FREE:
        _fail("free capacity %d over the cap %d" % (st.cap, MAX_FREE))
    return {"kind": t["kind"], "until": until, "domain": dom.lower() if dom else None, "att": _att(t.get("attachments", {"max": 0})),
            "recipients": set(r.strip().lower() for r in rec), "blokk": st.blokk > 0, "rx": re.compile(pattern)}


class TemplateSet(object):
    def __init__(self, data):
        if not isinstance(data, dict) or set(data) - {"version", "templates"} or type(data.get("version")) is not int \
                or data["version"] != 1 or not isinstance(data.get("templates"), dict):
            _fail("bad file shape")
        self.templates = {}
        for tid, t in data["templates"].items():
            if not isinstance(tid, str) or not tid:
                _fail("bad template id")
            self.templates[tid] = _template(t)
        self.digest = hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def _no_dupes(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        _fail("duplicate key")
    return d


def load(path):
    """Return (TemplateSet or None, note). Missing file: (None, None). Any fault: (None, note)."""
    if not os.path.exists(path):
        return None, None
    try:
        if os.path.getsize(path) > MAX_FILE:
            _fail("file too large")
        with open(path, encoding="utf-8") as fh:
            return TemplateSet(json.load(fh, object_pairs_hook=_no_dupes)), None
    except Exception as exc:  # noqa: BLE001 -- a broken file grants nothing
        return None, "a sablon-fajl ervenytelen (%s) -> nincs allando sablon (fail-closed)" % (exc,)


def _today(now):
    from zoneinfo import ZoneInfo
    tz = ZoneInfo(TZ_NAME)
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    elif isinstance(now, (int, float)) and not isinstance(now, bool):
        now = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=tz)
    return now.astimezone(tz).date()


def _is_bound(t, tid, addr, bound_ids):
    """Per-recipient binding, variant B only (Brainy D2, card 8e800916 C1): the address must be in
    the template's own `recipients`, because the owner approves the digest of THIS file. The
    caller's bound_ids (variant A, a "templates" field in the recipients file) bind nothing: that
    file is outside the approved digest. The parameters stay for the match() interface."""
    return bool(addr) and addr in t["recipients"]


def _recipient_ok(t, addr, env):
    """R1 S3: exactly one to-address, equal to the standing address (both ASCII), no cc or bcc ever;
    the template's recipient_domain, when set, binds the host as well."""
    to = env.get("to")
    if env.get("cc") or env.get("bcc") or not isinstance(to, list) or len(to) != 1 or not isinstance(to[0], str):
        return False
    raw = to[0]
    if not addr or not raw.isascii() or raw.lower() != addr:
        return False
    local, sep, host = addr.rpartition("@")
    if sep != "@" or not re.fullmatch(r"[^\s<>,;\"()\[\]\\@]+", local) or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host):
        return False
    return not t["domain"] or host == t["domain"]


def _att_ok(att, items, deferred=False):
    """items = the attachment list the caller declares ([] = none). An absent list (None) is a mismatch:
    a caller that cannot see the attachments must not be read as "there are none" (R1 W1).
    FWDATT1107: this includes a forward, whose attachments are the original letter's (Graph /forward
    sends them): the CLI declares the list it read, and a missing or non-empty list never fits max 0.
    deferred (card eab94ec4): a peek that cannot measure the files (the graph-mail hook; the CLI
    measures them in its own consume call) asks only whether the template admits attachments at all
    (max >= 1); extension, size and count are then decided on the real list."""
    if deferred is True:
        return att["max"] >= 1
    if not isinstance(items, list) or len(items) > att["max"]:
        return False
    for a in items:
        if not isinstance(a, dict) or not isinstance(a.get("name"), str) or os.path.splitext(a["name"].lower())[1] not in att["ext"]:
            return False
        size = a.get("size")
        if att["mb"] is not None and (type(size) is not int or not 0 <= size <= att["mb"]):
            return False
    return True


def _match(tset, env, addr, kind, bound_ids, now):
    text = env.get("text") if isinstance(env, dict) else None
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        return None, "a szoveg hianyzik vagy a plafonnal hosszabb"
    # Card ff0a0d2a: "lines-v1" (graph-mail.ts --render lines-v1) is the ONE render mode a template may
    # carry: the CLI derives the HTML from the very text matched here, so the template still binds the
    # words. Any other render value ("--html" included: its HTML is outside the matched text), a present
    # but empty/non-str/odd key, or a html_sha256 refuses.
    if env.get("html_sha256") or ("render" in env and not (type(env["render"]) is str and env["render"] == "lines-v1")):
        return None, "HTML torzs nem illeszkedhet sablonra"
    if any(_bad(c) and c != "\r" for c in text):
        return None, "tiltott vezerlo- vagy formatumkarakter a szovegben"
    if not _nfkc_stable(text):
        return None, "a szoveg nem NFKC-stabil (kompatibilitasi alak)"
    addr = addr.strip() if isinstance(addr, str) else ""
    today, addr = _today(now), (addr.lower() if addr.isascii() else "")
    reason = "nincs sablon kotve"
    for tid in sorted(tset.templates):
        t = tset.templates[tid]
        if not _is_bound(t, tid, addr, bound_ids):
            continue
        reason = "nincs ervenyes kotott sablon (fajta, lejarat, cimzett vagy csatolmany nem egyezik)"
        if t["kind"] != kind or (t["until"] and today > t["until"]) or not _recipient_ok(t, addr, env) or not _att_ok(t["att"], env.get("attachments"), env.get("attachments_deferred")):
            continue
        reason = "a szoveg nem illeszkedik a kotott sablonra"
        if "\r" in text and not t["blokk"]:
            continue
        if t["rx"].fullmatch(text) or (text.endswith("\n") and t["rx"].fullmatch(text[:-1])):
            return tid, "illeszkedik"
    return None, reason


def match(tset, env, addr, kind, bound_ids, now):
    """Return (template_id or None, detail). Only an exact template match returns an id."""
    if tset is None:
        return None, "nincs allando sablon betoltve"
    try:
        return _match(tset, env, addr, kind, bound_ids, now)
    except Exception as exc:  # noqa: BLE001 -- anything unexpected refuses
        return None, "sablon-illesztesi hiba (%s) -> fail-closed" % type(exc).__name__
