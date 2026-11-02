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

Free-text slots (sor, blokk, nev, azonosito) refuse a link in any spelling (R1 S1): `://`, `www.`,
`mailto:`, an at sign (an address goes only through the `email` slot), and a bare domain, that is a
`label.tld` (two or more letters) followed by `/`, `?` or the end of the token. A token that ends in a
common document extension (`rajz.dwg`, `irat.pdf`) is a file name, not a domain, unless a `/` or `?`
follows. The letter text must be NFKC-stable (fullwidth, ligature, no-break forms are refused), so the
checks above see the characters they name; literals must be NFKC-stable too. The one exception is the
superscript two and three (m2, m3 in an area): NFKC turns them into the plain digits, nothing else.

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

# A file name at the end of a token is not a domain (the notifiers print attachment names). The list is
# fixed here; a `/` or `?` after the extension still makes it a link. `zip` is NOT on it: it is a real
# top-level domain (`evil.zip` is a link). Labels are bounded (63 characters, 8 labels) so the scan at
# every position of a long token stays cheap.
_EXT = "pdf|docx?|xlsx?|xlsm|pptx?|odt|ods|odp|rtf|txt|csv|dwg|dxf|ifc|rvt|skp|rar|jpe?g|png|gif|tiff?|bmp|heic|msg|eml|xml|json|html?"
_BARE = (r"(?:[\w-]{1,63}\.){1,8}(?:[^\W\d_]{2,}(?=[/?])"
         r"|(?!(?i:(?:" + _EXT + r")(?![\w-]|\.\w)))[^\W\d_]{2,}(?![\w-]|\.\w))")
_BAN = r"(?:://|(?i:www\.|mailto:)|@|" + _BARE + ")"
_ONE = r"(?:(?!" + _BAN + r")[^\n\r])"
_MULTI = r"(?:(?!" + _BAN + r")[\s\S])"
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


def _rng(cls):
    return lambda lo, hi: "%s{%d,%d}" % (cls, lo, hi)


# type -> (keys allowed besides slot/type, cap, max required, one-character class, builder)
SLOTS = {
    "nev": (("min", "max"), 40, False, _NAME_CH,
            lambda lo, hi: "(?=%s)(?:(?!%s)%s){%d,%d}" % (_WORD, _BAN, _NAME_CH, lo, hi)),
    "azonosito": (("min", "max"), 60, False, _ID_CH, lambda lo, hi: "(?:(?!%s)%s){%d,%d}" % (_BAN, _ID_CH, lo, hi)),
    "datum": ((), 0, False, r"[0-9.: -]", lambda lo, hi: _DATE),
    "szam": (("min", "max"), 6, False, r"[0-9]", _rng(r"[0-9]")),
    "email": (("max",), 254, False, _EMAIL_CH,
              lambda lo, hi: "(?=" + _EMAIL_CH + "{1,%d}(?!" % hi + _EMAIL_CH + r"))[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"),
    "sor": (("min", "max"), 300, True, r"[^\n\r]", _rng(_ONE)),
    "blokk": (("min", "max"), BLOKK_CAP, True, r"[\s\S]", _rng(_MULTI)),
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
    if typ == "blokk":
        if st.kind != "forward" or not st.has_until:
            _fail("blokk needs a forward template with valid_until")
        st.blokk += 1
        if st.blokk > 1 or not (top and last):
            _fail("one blokk, last in the body")
    elif nxt is None:
        if not top:
            _fail("a slot cannot end a container")
    else:
        lit = nxt.get("lit") if isinstance(nxt, dict) else None
        if not isinstance(lit, str) or not lit or re.fullmatch(chars, lit[0]):
            _fail("a slot must be followed by a literal it cannot take")
    return "(?:%s)" % build(lo, hi)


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


def _att_ok(att, items):
    """items = the attachment list the caller declares ([] = none). An absent list (None) is a mismatch:
    a caller that cannot see the attachments must not be read as "there are none" (R1 W1)."""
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
    if env.get("html_sha256") or env.get("render"):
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
        if t["kind"] != kind or (t["until"] and today > t["until"]) or not _recipient_ok(t, addr, env) or not _att_ok(t["att"], env.get("attachments")):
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
