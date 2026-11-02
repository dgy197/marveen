#!/usr/bin/env python3
"""SMS kuldes a SeeMe (LINK Mobility) atjaron, BEEPITETT jovahagyas-kapuval.

>>> EZ SZANKCIONALT UT, NEM KIKENYSZERITETT KAPU. OLVASD EL, MIELOTT AZT HISZED,
    HOGY EZ A SZKRIPT MAGA A VEDELEM. <<<
Ez a fajl EGY HELYES modja annak, hogy egy fleet-agens SeeMe-n keresztul SMS-t
kuldjon -- NEM az EGYETLEN technikai ut. Egy agens ezutan is irhat nyers HTTP GET-et
a `https://seeme.hu/gateway`-re, es SEMMI nem allitja meg gepileg: a kredencialis
(store/seeme-gateway.env) olvashato annak, aki idaig eljut, es a SeeMe API maga nem
ismeri az `external_message` fogalmat. UGYANEZ A HIANY ALL FENN AZ `sms-send.py`
TESTVERENEL IS (sms-gate.app), es ott korabban nem lett kimondva -- itt potoljuk.
A kapu erteke tehat NEM az, hogy a rossz ut lehetetlen, hanem hogy VAN helyes ut, es
ha valaki azt hasznalja, a jovahagyas es a naplo garantalt. (marveen am#19092, kartya
`adbabf7f`, 1. kikotes.)

MIERT KuLoN FAJL, ES NEM AZ `sms-send.py` BoVITESE: az `sms-send.py` az sms-gate.app
(sajat, fizikai Android-telefon atjaro) API-jat beszeli (Basic auth, POST, JSON body,
opcionalis vegpontok-kozotti AES-titkositas). A SeeMe egy MASIK, felhos szolgaltato,
MAS API-alakkal (GET, kulcs a query-stringben, nincs kliens-oldali titkositasi
lehetoseg) -- ket kulonbozo protokoll egy fajlba eroltetese tobb elagazast adna, mint
ket olvashato fajl. A KoVETKEZo negy bekezdes minden atvett vedelmi elemet EGYENKENT
indokol -- ez a masodik kikotes (ne masold vakon).

ATVETT ELEMEK, ES MIERT (ellenorizve a sajat testverenel, nem feltetelezve):
  1. STDIN-rol jovo szoveg, nem argumentumkent. UGYANAZ A KOCKAZAT: a magyar szoveg
     idezojelet tartalmaz, arg-modban a shell szettori.
  2. Belso/kulso osztalyozas + default-deny lista. UGYANAZ AZ ELV (a `external_message`
     kategoria level=1 ES maxLevel=1, locked -- SOHA nem autonom), DE A LISTA MAGA
     KuLoN FAJL, MERT NEM oRoKoLHETo VALTOZATLANUL -- lasd store/seeme-internal-numbers.json
     sajat fejleceben, miert (a ket sms-gate.app-os bejegyzesbol csak EGY vonatkozik ide).
  3. `external_message` approval lekerdezese a `/api/approvals/<id>`-n, es hogy a
     cimzett szama SZEREPELJEN a jovahagyas leirasaban. VALTOZATLANUL atvett: ugyanaz
     a kormanyzasi API, ugyanaz a kategoria, a governance-nak nincs koze ahhoz, MELYIK
     gateway viszi tovabb az uzenetet.
  4. NINCS UJRAKuLDES (retry). VALTOZATLANUL atvett: egy kimeno SMS nem idempotens
     FUGGETLENuL attol, melyik gateway kuldi -- egy nema halozati hiba utani "biztos
     ami biztos" ujraprobalkozas itt is ket SMS-t jelenthet.
  5. Naplo egy sima fajlba (store/seeme-send.log). VALTOZATLANUL atvett: retry nelkul
     a nyom az EGYETLEN mod annak eldontesere utolag, mi tortent.
  6. Hosszkorlat (1600 karakter) vak kuldes ellen. VALTOZATLANUL atvett: ugyanaz a
     sanity-check, ha valaki veletlenul egy tobbezer karakteres szoveget csovezetne be.

TUDATOSAN NEM ATVETT ELEMEK, ES MIERT:
  - KLIENS-OLDALI TITKOSITAS (sms_crypto.py): az sms-gate.app tamogatja, mert egy
    HARMADIK FEL FELHOJEN at egy FIZIKAI telefonra jut el az uzenet, es a szolgaltato
    sajat specifikacioja szerint be lehet kotni vegpontok kozotti titkositast. A SeeMe
    API-nak NINCS ilyen funkcioja -- egy sima GET query-stringben viszi a szoveget,
    ES a Cirmi CRM SAJAT, MAR ELESBEN FUTo kodja (`src/lib/sms.ts`) IS igy kuld, ma is,
    minden ugyfelnek meno automatikus SMS-nel. Ha itt titkositast probalnank epiteni, a
    SeeMe oldal nem tudna dekodolni -- ez nem hianyossag, hanem MAS PROTOKOLL.
  - EGYEDI USER-AGENT Cloudflare-blokk ellen: az sms-gate.app-nal EZT MERVE talaltak meg
    (403 "error code: 1010" alapertelmezett urllib UA-val). A `seeme.hu/gateway`-re ez
    NINCS MERVE -- sem megerositve, sem cafolva. Ala teszek egy sajat, azonosithato
    User-Agentet ELoVIGYAZATOSSAGBOL (olcso, artalmatlan), DE HA EZ MEGIS ELoALL, NE
    ISMETELD A SMS-GATE.APP DIAGNoZISAT VAKON -- merd le UJRA erre a hostra.

HASZNALAT:
  printf '%s' "A szoveg" | python3 scripts/sms/seeme-send.py --to 36301234567 [--approval <uuid>]
  printf '%s' "A szoveg" | python3 scripts/sms/seeme-send.py --to 36305552860 --dry-run

  --dry-run    : a cimzett-alakot, az osztalyozast es a KAPUT ellenorzi, kiirja, van-e
                 credentials -- de NEM kuld, credentials nelkul is lefut.
  --approval   : kulso cimzettnel KOTELEZO. A szkript lekerdezi, es CSAK akkor kuld, ha
                 (1) `approved` az allapot, (2) a content_hash EGYEZIK a kuldendo
                 {szam, szoveg} boritek hash-evel (lasd content_anchor), (2) az
                 action_payload BAJTRA EGYEZIK a kanonikus boritek JSON-javal (a
                 jovahagyo ezt latja), (3) a jovahagyas az idoablakon belul van (fix
                 1800 s, az env csak szukitheti), (4) a leiras PONTOSAN EGY telefonszamot
                 nevez, a cimzettet (normalizalva, nem elo-/utotag). Kuldes elott
                 FELHASZNALJA (POST .../consume, a sajat hash-sel es max_age_seconds-szal):
                 egy jovahagyas EGY kuldesre szol, a masodik kiserlet 409-et kap, es
                 nem kuld (APPROVALCONSUME1022). A dry-run nem fogyaszt.
  --print-anchor: kiirja a content_hash-t, amivel a jovahagyast KERNI kell (a STDIN-szoveg
                 es a --to szam alapjan); nem hiv halozatot, nem kell credentials.
  --print-request AGENT: kiirja a jovahagyas-keres teljes JSON torzset (action_payload =
                 kanonikus boritek, content_hash = annak sha256-ja); pipe-olhato a
                 curl --data-binary @- -be. Nem hiv halozatot.
  --reference  : sajat azonosito a SeeMe fele (opcionalis, alapertelmezetten
                 `fleet-adhoc-<unix-ido>`).

CREDENTIALS: store/seeme-gateway.env (0600), sorai:
  SEEME_API_KEY=...
  SEEME_SENDER=...              # a felado-azonosito, pl. 36305555091
  SEEME_BASE=https://seeme.hu/gateway   # opcionalis, alapertelmezett ugyanez
BELSO SZAMOK: store/seeme-internal-numbers.json -> {"internal": ["36305552860", ...]}
  Ami ITT nincs benne, az KULSO, es approval-kotelesse valik. Default-deny.
  A SZAMFORMATUM ITT ES A KULDESNEL IS: '+' NELKuLI nemzetkozi alak (36...), ahogy a
  SeeMe API varja -- lasd kaszap-crm/src/lib/sms.ts normalizeHungarianMobile().
"""
import argparse, hashlib, json, os, re, sys, time, unicodedata, urllib.error, urllib.parse, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
# PATHS. The internal number list, the dashboard token, the credentials file, the log and
# the dashboard address come from THIS file's real location (realpath -> repo root ->
# store/). No environment variable can redirect them (card bba8ca34): an agent that could
# point SEEME_INTERNAL_FILE at its own list would make any external number "internal" and
# send without an approval; a redirected dashboard address or token file would let it
# fake the approval itself; a redirected log would hide the trail. Tests reach other
# paths ONLY by importing this module and calling main(paths=...) in-process (see
# scripts/__tests__/seeme-send-driver.py): the command-line entry point has no argument
# and no variable for it, so production cannot reach that parameter.
# The one remaining variable, SEEME_APPROVAL_WINDOW_S, can only NARROW the 1800 s window.
INTERNAL_FILE = os.path.join(ROOT, "store", "seeme-internal-numbers.json")
DASH_TOKEN_FILE = os.path.join(ROOT, "store", ".dashboard-token")
ENV_FILE = os.path.join(ROOT, "store", "seeme-gateway.env")
LOG_FILE = os.path.join(ROOT, "store", "seeme-send.log")
DASH_BASE = "http://localhost:3420"
_PATH_KEYS = {"internal_file": "INTERNAL_FILE", "dash_token_file": "DASH_TOKEN_FILE",
              "env_file": "ENV_FILE", "log_file": "LOG_FILE", "dash_base": "DASH_BASE"}
CONSUMER = "seeme-send.py"
DEFAULT_BASE = "https://seeme.hu/gateway"
# Elovigyazatossagbol, NEM mert protekcio -- lasd a fejlecet.
USER_AGENT = "kaszap-jobs-seeme-gateway/1.0 (+marveen)"

# A SeeMe a magyar mobilszamot NEMZETKoZI ALAKBAN, '+' NELKuL varja: 36301234567.
# Ez SZANDEKOSAN MAS mintat hasznal, mint az sms-send.py E.164 (+...) ellenorzese --
# a ket gateway MAS vezetekes formatumot var, es ezt NEM eltus rossz iranyba tenne.
HU_MOBILE = re.compile(r"^36(20|30|31|50|70)\d{7}$")

# Card e487f46c: the approval binds the exact message. The anchor is the sha256 of the
# canonical JSON of the {kind, number, text} envelope, built the same way as the e-mail
# gate's content_anchor (scripts/hooks/email-approval-gate.py; src/approval-envelope.ts):
# json.dumps(ensure_ascii=False, sort_keys=True, separators=(",", ":")) hashed as UTF-8.
# `number` is the normalised 36XXXXXXXXX form, `text` is the raw STDIN text byte for byte.
ENVELOPE_KIND = "sms"
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
# Phone-looking runs inside a free-text description (for the exact-number check).
PHONE_RUN = re.compile(r"(?<![\d+])\+?\d[\d \-]{6,}\d(?!\d)")
# How long after the owner's decision (resolved_at) the approval may still be consumed.
# Same value as the e-mail path (EMAIL_APPROVAL_WINDOW_S, 1800 s). Card e487f46c B5: the
# window is FIXED; the env variable (used by the hermetic tests) may only NARROW it, so a
# caller can never widen the owner's approval to hours.
APPROVAL_WINDOW_S = 1800
# Card e487f46c B4: the approval id goes into a URL path, so it must be a UUID (the server
# makes them with randomUUID(): lower-case hex 8-4-4-4-12) before it is used anywhere.
APPROVAL_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def approval_window_s():
    try:
        v = int(os.environ.get("SEEME_APPROVAL_WINDOW_S", ""))
    except ValueError:
        return APPROVAL_WINDOW_S
    return min(v, APPROVAL_WINDOW_S) if v > 0 else APPROVAL_WINDOW_S


def die(msg, code=1):
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(code)


def mask_number(raw):
    """All but the last two digits hidden; failure reasons never carry a full number."""
    d = re.sub(r"\D", "", str(raw))
    return "*" * (len(d) - 2) + d[-2:] if len(d) > 2 else "**"


def canonical_envelope(number, text):
    """The exact canonical JSON text of the {kind, number, text} envelope: it is what the
    approval request carries as action_payload AND what content_hash is the sha256 of."""
    return json.dumps({"kind": ENVELOPE_KIND, "number": number, "text": text},
                      ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def content_anchor(number, text):
    """sha256 hex of the canonical {kind, number, text} envelope, or None if unhashable."""
    try:
        raw = canonical_envelope(number, text).encode("utf-8")
    except UnicodeEncodeError:
        return None
    return hashlib.sha256(raw).hexdigest()


_CF_NEWER_THAN_OLD_PYTHON = frozenset([0x0890, 0x0891] + list(range(0x13439, 0x13440)))


def forbidden_text_char(text):
    """B6: the first character an SMS text may not carry, as a 'U+XXXX' label, or None. Same
    rule as parseSmsPayload (src/web/external-message-payload.ts), so the server and this
    consumer refuse the same texts: any format character (category Cf: bidi controls,
    zero-width, BOM, soft hyphen), any C0 control except \\n (\\r and \\t too), DEL, C1, and the
    U+2028/U+2029 line and paragraph separators (a client may render them as a line break
    that the per-line prefix never sees).
    The system python3 may carry an older Unicode table than Node's ICU (measured: 3.9.6 lacks
    the Cf of U+0890-0891 and U+13439-1343F), so those are listed by hand; the parity test
    in src/__tests__/external-message-payload.test.ts fails if the two tables drift again."""
    for ch in text:
        cp = ord(ch)
        if (unicodedata.category(ch) == "Cf" or cp in _CF_NEWER_THAN_OLD_PYTHON
                or (cp < 0x20 and ch != "\n") or 0x7F <= cp <= 0x9F
                or cp in (0x2028, 0x2029)):
            return "U+%04X" % cp
    return None


def numbers_in(description):
    """The normalised Hungarian mobile numbers named in a free-text description."""
    found = set()
    for m in PHONE_RUN.finditer(description):
        n = normalize_number(m.group(0))
        if n:
            found.add(n)
    return found


def normalize_number(raw):
    """+36/06/36 barmely alakot 36XXXXXXXXX-re hoz, vagy None, ha nem magyar mobil."""
    digits = re.sub(r"[^\d]", "", raw)
    if raw.strip().startswith("+"):
        pass  # a '+' mar a digits-bol kiesett, digits maga a szam orszaghivoval
    if digits.startswith("00"):
        digits = digits[2:]
    elif digits.startswith("06"):
        digits = "36" + digits[2:]
    if not digits.startswith("36"):
        return None
    return digits if HU_MOBILE.match(digits) else None


def read_env():
    if not os.path.exists(ENV_FILE):
        die(f"nincs credentials-fajl: {ENV_FILE}\n"
            f"      A vaultban 'seeme SMS Gateway API kulcs' neven all a kulcs -- oda kell.")
    env = {}
    with open(ENV_FILE, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    for k in ("SEEME_API_KEY", "SEEME_SENDER"):
        if not env.get(k):
            die(f"a {k} hianyzik vagy ures a {ENV_FILE}-ben")
    return env


def load_internal():
    """A belso szamok listaja EBBEN a normalizalt (36...) alakban.
    HIANYZO FAJL = NINCS belso szam, tehat MINDEN cimzett kulsonek szamit -- szandekos,
    ugyanaz az indok, mint az sms-send.py-nal: a hianyzo allowlist ne nyisson kaput."""
    if not os.path.exists(INTERNAL_FILE):
        return set(), "a fajl NEM LETEZIK -> minden cimzett kulsonek szamit"
    try:
        d = json.load(open(INTERNAL_FILE, encoding="utf-8"))
    except Exception as exc:
        die(f"a {INTERNAL_FILE} nem olvashato ({exc}) -- ilyenkor NEM tippelek, megallok")
    nums = {str(x).strip() for x in d.get("internal", [])}
    return nums, f"{len(nums)} belso szam betoltve"


def check_approval(approval_id, to_number, anchor, payload):
    """Fail-closed: every refusal is ONE line with neither the text nor the full number."""
    if not os.path.exists(DASH_TOKEN_FILE):
        die("nincs dashboard-token, az approval nem ellenorizheto -- NEM kuldok")
    tok = open(DASH_TOKEN_FILE, encoding="utf-8").read().strip()
    req = urllib.request.Request(
        f"{DASH_BASE}/api/approvals/{approval_id}",
        headers={"Authorization": f"Bearer {tok}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = resp.read().decode("utf-8")
            code = resp.status
    except urllib.error.HTTPError as exc:
        die(f"az approval lekerdezese HTTP {exc.code} -- a kapu ZARVA marad")
    except Exception:
        die("az approval lekerdezese nem sikerult -- a kapu ZARVA marad")
    if code != 200:
        die(f"az approval lekerdezese HTTP {code}")
    try:
        rec = json.loads(body)
    except Exception:
        die("az approval valasza nem JSON")
    if isinstance(rec, list):
        rec = rec[0] if rec else {}
    if not isinstance(rec, dict):
        die("az approval valasza nem objektum")
    status = str(rec.get("status", "")).lower()
    if status != "approved":
        die(f"az approval statusza '{status or 'ISMERETLEN'}', nem 'approved' -- NEM kuldok (pending: VARJ)")
    if str(rec.get("category")) != "external_message":
        die(f"az approval kategoriaja '{rec.get('category')}', nem 'external_message' -- NEM kuldok")
    # (1) the approval must be bound to exactly this {number, text}
    ch = rec.get("content_hash")
    if not isinstance(ch, str) or not SHA256_HEX.match(ch):
        die("az approval nem kotott tartalomhoz (nincs content_hash) -- NEM kuldok; kerj ujat a --print-anchor hash-sel")
    if ch != anchor:
        die("az approval content_hash-e nem egyezik a kuldendo szoveg+szam boritekkel -- NEM kuldok")
    # (2) the owner must have SEEN this message: the request carries the canonical envelope as
    # action_payload (the dashboard and the Telegram text show its number and text), and it
    # must be byte-identical to the one this script would send. Otherwise the hash could be
    # of a text the owner never saw (card e487f46c B1).
    if rec.get("action_payload") != payload:
        die("az approval action_payload-ja nem a kuldendo szam+szoveg kanonikus boritekja -- NEM kuldok; "
            "kerj ujat a --print-request kimenetevel")
    # (3) time window: the owner's decision must be recent, and the approval's own timeout must not have passed
    now = int(time.time())
    window = approval_window_s()
    resolved = rec.get("resolved_at")
    if isinstance(resolved, bool) or not isinstance(resolved, (int, float)) or resolved <= 0:
        die("az approval-nak nincs dontesi ideje (resolved_at) -- NEM kuldok")
    if now - resolved > window:
        die(f"az approval dontese {window} masodpercnel regebbi (expired) -- NEM kuldok; kerj ujat")
    timeout_at = rec.get("timeout_at")
    if isinstance(timeout_at, (int, float)) and not isinstance(timeout_at, bool) and timeout_at > 0:
        if resolved > timeout_at or now > timeout_at:
            die("az approval sajat idokorlatja lejart (timeout_at) -- NEM kuldok; kerj ujat")
    # (4) the description names EXACTLY ONE phone number and it is the recipient (card
    # e487f46c B2): zero or two or more distinct numbers -> fail-closed.
    named = numbers_in(str(rec.get("action_description") or ""))
    if named != {to_number}:
        die(f"az approval leirasaban pontosan egy telefonszam kell legyen, a cimzette ({mask_number(to_number)}); "
            f"talalt szamok: {len(named)} -- NEM kuldok")
    return rec


def consume_approval(approval_id, anchor, reference):
    """A jovahagyas EGYSZERI felhasznalasa, KozVETLENuL a kuldes elott (APPROVALCONSUME1022).
    A check_approval csak azt nezi, hogy a sor `approved`; egymagaban ugyanazzal az
    id-vel akarhany SMS kimehetett. A dashboard egyetlen feltetelES irassal allitja a
    consumed_at-ot, tehat ket kiseRletbol pontosan egy kap igent. CSAK 200 utan kuldunk:
    minden mas (409 elhasznalt/lejart, 404, halozati hiba) azt jelenti, hogy NEM.
    A hash a SAJAT, a kuldendo szovegbol szamolt anchor (nem a rekordbol atvett ertek):
    a szerver `content_hash IS ?`-vel veti ossze a jovahagyott horgonnyal."""
    tok = open(DASH_TOKEN_FILE, encoding="utf-8").read().strip()
    body = json.dumps({
        "category": "external_message",
        "content_hash": anchor,
        "consumer": CONSUMER,
        "ref": reference,
        "max_age_seconds": approval_window_s(),
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{DASH_BASE}/api/approvals/{approval_id}/consume", data=body, method="POST",
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            code = resp.status
            answer = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        reason = ""
        try:
            reason = str(json.loads(exc.read().decode("utf-8", "replace")).get("reason") or "")
        except Exception:
            pass
        die(f"az approval felhasznalasa HTTP {exc.code}{f' ({reason})' if reason else ''} -- NEM kuldok "
            f"(already_consumed: mar ment SMS; expired/hash_mismatch: kerj ujat)")
    except Exception:
        die("az approval felhasznalasa nem sikerult -- NEM kuldok")
    if code != 200:
        die(f"az approval felhasznalasa HTTP {code} -- NEM kuldok")
    try:
        ok = json.loads(answer).get("ok") is True
    except Exception:
        ok = False
    if not ok:
        die("az approval felhasznalasanak valasza nem ok:true -- NEM kuldok")


def build_request_body(agent_id, to, text, anchor, extra):
    """The JSON body of the external_message approval request for this exact SMS."""
    description = f"SMS-t kuldenek a {to} szamra (SeeMe)."
    if extra:
        description += f" {extra}"
    if numbers_in(description) != {to}:
        die("a --description nem emlithet mas telefonszamot (pontosan egy szam lehet: a cimzette)")
    return json.dumps({
        "agent_id": agent_id,
        "category": "external_message",
        "action_description": description,
        "action_payload": canonical_envelope(to, text),
        "content_hash": anchor,
        "timeout_seconds": 3600,
    }, ensure_ascii=False)


def log(line):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line.rstrip() + "\n")
    except Exception as exc:
        print(f"FIGYELEM: a naplo-iras nem sikerult ({exc})", file=sys.stderr)


def main(paths=None):
    """Entry point. `paths` (in-process tests only) overrides the keys of _PATH_KEYS."""
    if paths:
        unknown = set(paths) - set(_PATH_KEYS)
        if unknown:
            raise ValueError("unknown path keys: %s" % sorted(unknown))
        globals().update({_PATH_KEYS[k]: v for k, v in paths.items()})
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--to", required=True, help="cimzett, magyar mobil, barmilyen szokasos alakban")
    ap.add_argument("--approval", default=None, help="approval UUID (kulso cimzettnel KOTELEZO)")
    ap.add_argument("--reference", default=None, help="sajat azonosito a SeeMe fele")
    ap.add_argument("--dry-run", action="store_true", help="mindent ellenoriz, de nem kuld")
    ap.add_argument("--print-anchor", action="store_true",
                    help="kiirja az approval-keres content_hash-et (STDIN-szoveg + --to), nem kuld")
    ap.add_argument("--print-request", metavar="AGENT_ID", default=None,
                    help="kiirja a jovahagyas-keres teljes JSON torzset (action_payload = a kanonikus "
                         "{kind,number,text} boritek, content_hash = annak sha256-ja), nem kuld")
    ap.add_argument("--description", default=None,
                    help="--print-request: a leiras kiegeszitese (indok); nem emlithet telefonszamot")
    args = ap.parse_args()

    # B4: before anything else, an --approval that is not a UUID is refused (it is only ever
    # a URL path segment and a log field; nothing else may reach either).
    if args.approval is not None and not APPROVAL_ID_RE.match(args.approval):
        die("az --approval nem UUID (csak a dashboard altal adott azonosito fogadhato el) -- NEM kuldok")

    to = normalize_number(args.to)
    if not to:
        die(f"a cimzett nem magyar mobilszam ertelmezheto ({mask_number(args.to)}) -- "
            f"vart alak: 36301234567 (barmilyen bemeneti formabol normalizalva)")

    if sys.stdin.isatty():
        die("a szoveg STDIN-rol jon, nem argumentumkent.\n"
            "      pl.: printf '%s' \"A szoveg\" | python3 scripts/sms/seeme-send.py --to 3630...")
    # B6: the raw bytes, not sys.stdin.read(): text mode would turn a \r (or \r\n) into \n
    # before the control-character check could see it.
    try:
        text = sys.stdin.buffer.read().decode("utf-8")
    except UnicodeDecodeError:
        die("a szoveg nem ervenyes UTF-8 (STDIN) -- NEM kuldok")
    if not text.strip():
        die("ures a szoveg (STDIN)")
    if len(text) > 1600:
        die(f"a szoveg {len(text)} karakter -- 1600 folott nem kuldok el vakon, ossze kell vonni")
    bad = forbidden_text_char(text)
    if bad:
        die(f"a szoveg tiltott karaktert tartalmaz ({bad}) -- NEM kuldok")

    anchor = content_anchor(to, text)
    if anchor is None:
        die("a szoveg nem kodolhato UTF-8-ra (ervenytelen karakter) -- NEM kuldok")
    if args.print_anchor:
        print(anchor)
        return
    if args.print_request is not None:
        print(build_request_body(args.print_request, to, text, anchor, args.description))
        return

    # A KAPU ELoBB FUT, MINT A TITOK BETOLTESE -- ugyanaz a ket ok, mint az sms-send.py-ban:
    # (1) default-deny: egy tiltott kuldes ne is erjen hozza a credentialshoz;
    # (2) a kapu igy TESZTELHETo credentials nelkul is.
    internal, internal_note = load_internal()
    is_internal = to in internal

    print(f"cimzett     : {to if is_internal else mask_number(to)}")
    print(f"osztalyozas : {'BELSO' if is_internal else 'KULSO'}  ({internal_note})")
    print(f"hossz       : {len(text)} karakter")

    if not is_internal:
        if not args.approval:
            die("KULSO cimzett, es nincs --approval.\n"
                "      Az `external_message` level=1 ES maxLevel=1 (locked), tehat ez SOHA nem\n"
                "      autonom. Elobb kerj jovahagyast, a cimzett szamaval a leirasban, es a\n"
                "      a kanonikus boritekkal (action_payload: a jovahagyo EZT a szamot es szoveget latja,\n"
                "      a szerver ellenorzi, hogy a content_hash az action_payload sha256-ja). A teljes\n"
                "      kerest a szkript maga allitja ossze, ugyanabbol a szovegbol (a szoveg STDIN-rol jon,\n"
                "      igy a backtick vagy $(...) nem fut le):\n"
                "        ... | python3 scripts/sms/seeme-send.py --to <szam> --print-request <a neved> \\\n"
                f"          | curl -s -X POST {DASH_BASE}/api/approvals -H \"Content-Type: application/json\" \\\n"
                "          -H \"Authorization: Bearer $(cat store/.dashboard-token)\" --data-binary @-\n"
                "      A leiras csak a cimzett szamat emlitheti (pontosan egy telefonszam).\n"
                "      A valaszban kapott id-vel futtasd ujra: --approval <id>.")
        rec = check_approval(args.approval, to, anchor, canonical_envelope(to, text))
        print(f"approval    : {args.approval} -> approved, hash egyezik "
              f"(kert: {rec.get('requested_at')}, dontott: {rec.get('resolved_at')})")
    elif args.approval:
        print("approval    : megadva, de a cimzett BELSO -- nem kotelezo, nem is hasznalom kapunak")

    if args.dry_run:
        creds = "megvan" if os.path.exists(ENV_FILE) else f"NINCS ({ENV_FILE})"
        print(f"credentials : {creds}")
        print("DRY-RUN: a kapu-ellenorzesek lefutottak, NEM kuldtem el.")
        return

    env = read_env()
    base = env.get("SEEME_BASE") or DEFAULT_BASE
    reference = args.reference or f"fleet-adhoc-{int(time.time())}"

    # A fogyasztas az UTOLSO lepes a kuldes elott: a dry-run, a hianyzo credentials es
    # minden korabbi elutasitas NEM eget el jovahagyast. Belso cimzettnel nincs mit fogyasztani.
    if not is_internal:
        consume_approval(args.approval, anchor, reference)

    params = {
        "key": env["SEEME_API_KEY"],
        "sender": env["SEEME_SENDER"],
        "number": to,
        "message": text,
        "reference": reference,
        "format": "json",
    }
    url = f"{base}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})

    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    try:
        # IDoKORLAT KOTELEZo, ugyanaz az indok, mint az sms-send.py-ban: egy
        # valaszolatlan atjaro ne fagyassza be a hivo folyamatot vegtelenul.
        with urllib.request.urlopen(req, timeout=20) as resp:
            code_http, body = resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:400]
        log(f"{stamp}\tFAIL\tHTTP {exc.code}\t{to}\treference={reference}\t{body}")
        die(f"HTTP {exc.code} -- NEM kuldtem el, es NEM probalom ujra.\n      valasz: {body}")
    except Exception as exc:
        # KETERTELMU AG: a kimeno kereslet UTAZOTT, de a valasz nem erkezett vissza
        # ertelmezhetoen. Ugyanaz a dontes, mint az sms-send.py-ban: NEM retry, ember dont.
        log(f"{stamp}\tKETERTELMU\t{exc}\t{to}\treference={reference}\t-")
        die(f"halozati hiba a kuldes kozben: {exc}\n"
            f"      KETERTELMU: nem tudom, kimen-e. NEM kuldok ujra (duplikatum-veszely).\n"
            f"      Ellenorizd a SeeMe portalon a `reference={reference}` alapjan, mielott "
            f"ujraprobalod.")

    try:
        payload = json.loads(body)
    except Exception:
        log(f"{stamp}\tFAIL\tnem-JSON\t{to}\treference={reference}\t{body[:400]}")
        die(f"a valasz nem JSON (HTTP {code_http}): {body[:400]}")

    # A SZOLGALTATO HIBAT IS HTTP 200-ZAL AD (a `code` mezoben) -- ugyanaz a szerzodes,
    # amit a Cirmi CRM sajat, elesben mukodo kliense (src/lib/sms.ts) mar hasznal es
    # MERT: code "0" vagy ures, VAGY result=="OK" jelenti a sikert.
    code = str(payload.get("code", ""))
    ok = code == "0" or code == "" or payload.get("result") == "OK"
    if not ok:
        message = str(payload.get("message") or payload.get("error") or json.dumps(payload)[:200])
        log(f"{stamp}\tFAIL\tcode={code}\t{to}\treference={reference}\t{message}")
        die(f"a SeeMe elutasitotta (code={code}): {message}")

    segments = payload.get("split")
    price = payload.get("price")
    log(f"{stamp}\tOK\t{to}\treference={reference}\trészek={segments}\tár={price}\tapproval={args.approval or '-'}\tlen={len(text)}")
    print(f"OK reference={reference} részek={segments} ár={price}")


if __name__ == "__main__":
    main()
