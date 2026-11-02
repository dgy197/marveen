#!/bin/bash
# scripts/sms/seeme-send.py teszt -- kartya `adbabf7f`, marveen 4. kikötese: a
# negativ kontroll TUDJON MEGBUKNI (szerkezetileg kepes "nem"-et adni), ne csak
# egyszer atmenjen. Az utolso szakasz ezt EGY MUTACIOVAL igazolja: a kapu-agat
# kiveszi egy IDEIGLENES masolatbol, es ELVARJA, hogy AKKOR a teszt buktassa el
# azt, ami az eredetin PASS volt.
set -u
INSTALL_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$INSTALL_DIR/scripts/sms/seeme-send.py"

FAILED=0
pass(){ echo "  PASS  $*"; }
fail(){ echo "  FAIL  $*"; FAILED=1; }

# HERMETIKUS FIXTURE-OK -- kartya `fda30df6`-hoz hasonlo osztaly, itt meg
# eles kiadas elott elkapva: a `store/` gitignore-olt, tehat egy FRIS
# checkout (CI, uj worktree) SOSEM latja az EN sajat, nem-committolt
# store/seeme-internal-numbers.json-omat vagy a store/.dashboard-token-emet.
# A +36305552860 teszt-szam ezert csak NALAM klasszifikalodott BELSo-kent --
# CI-n a szkript minden cimzettet KULSonek latott ("a fajl NEM LETEZIK"),
# es a script-tests-runner.test.ts PIROSAT adott. A ket fixture SAJAT,
# eldobhato temp konyvtarban el, es a szkript a driveren at (in-process, main(paths=...)) latja oket -- a valodi
# store/ tartalmat egyaltalan nem erinti a teszt.
FIXTURE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/seeme-send-fixtures-XXXX")"
export SEEME_INTERNAL_FILE="$FIXTURE_DIR/seeme-internal-numbers.json"
export SEEME_DASH_TOKEN_FILE="$FIXTURE_DIR/.dashboard-token"
# never the live dashboard: a dead loopback port (card e487f46c)
# Card bba8ca34: the production script reads NO environment variable for these; the
# fixtures reach it in-process through the driver (paths.json -> main(paths=...)).
DRIVER="$INSTALL_DIR/scripts/__tests__/seeme-send-driver.py"
INTERNAL_FIX="$FIXTURE_DIR/seeme-internal-numbers.json"
TOKEN_FIX="$FIXTURE_DIR/.dashboard-token"
PATHS_FIX="$FIXTURE_DIR/paths.json"
printf '{"internal": ["36305552860"]}' > "$INTERNAL_FIX"
printf 'teszt-fixture-token-nem-valodi' > "$TOKEN_FIX"
printf '{"internal_file": "%s", "dash_token_file": "%s", "dash_base": "http://127.0.0.1:9", "log_file": "%s", "env_file": "%s"}' \
  "$INTERNAL_FIX" "$TOKEN_FIX" "$FIXTURE_DIR/seeme-send.log" "$FIXTURE_DIR/seeme-gateway.env" > "$PATHS_FIX"
sm(){ python3 "$DRIVER" "$1" "$PATHS_FIX" "${@:2}"; }
trap 'rm -rf "$FIXTURE_DIR"' EXIT

run() {
  # run <to> <approval-or-empty> <stdin-text>
  local to="$1" approval="$2" text="$3"
  local args=(--to "$to" --dry-run)
  [ -n "$approval" ] && args=(--to "$to" --approval "$approval" --dry-run)
  printf '%s' "$text" | sm "$SCRIPT" "${args[@]}" 2>&1
}

echo "--- alapveto osztalyozas es normalizalas ---"

out="$(printf '%s' "teszt" | sm "$SCRIPT" --to +36305552860 --dry-run 2>&1)"; rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q "osztalyozas : BELSO" \
  && pass "sajat szam (+36305552860) BELSo, exit 0" \
  || fail "sajat szam BELSo varva, kaptam (rc=$rc): $out"

out="$(printf '%s' "teszt" | sm "$SCRIPT" --to 06305552860 --dry-run 2>&1)"; rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q "cimzett     : 36305552860" \
  && pass "06-os alak ugyanarra a kanonikus szamra normalizal, mint a +36-os" \
  || fail "06-os normalizalas varva, kaptam (rc=$rc): $out"

out="$(printf '%s' "teszt" | sm "$SCRIPT" --to 36305552860 --dry-run 2>&1)"; rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q "osztalyozas : BELSO" \
  && pass "csupasz 36-os alak is BELSo" \
  || fail "csupasz 36-os alak varva BELSo, kaptam (rc=$rc): $out"

out="$(printf '%s' "teszt" | sm "$SCRIPT" --to +36301234567 --dry-run 2>&1)"; rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q "KULSO cimzett, es nincs --approval" \
  && pass "ismeretlen szam KULSo, approval nelkul elutasitva (rc=1)" \
  || fail "KULSo elutasitas varva, kaptam (rc=$rc): $out"

echo "--- hibas bemenet ---"

out="$(printf '%s' "teszt" | sm "$SCRIPT" --to "nem-egy-telefonszam" --dry-run 2>&1)"; rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q "nem magyar mobilszam" \
  && pass "ertelmezhetetlen szam elutasitva" \
  || fail "ertelmezhetetlen szam elutasitasat vartam, kaptam (rc=$rc): $out"

out="$(printf '%s' "" | sm "$SCRIPT" --to +36305552860 --dry-run 2>&1)"; rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q "ures a szoveg" \
  && pass "ures STDIN elutasitva" \
  || fail "ures STDIN elutasitasat vartam, kaptam (rc=$rc): $out"

long_text="$(python3 -c "print('a'*1601)")"
out="$(printf '%s' "$long_text" | sm "$SCRIPT" --to +36305552860 --dry-run 2>&1)"; rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q "1601 karakter" \
  && pass "1600 karakter feletti szoveg elutasitva" \
  || fail "hossz-limit elutasitasat vartam, kaptam (rc=$rc): $out"

out="$(printf '%s' "teszt" | sm "$SCRIPT" --to +36301234567 --approval "44444444-4444-4444-8444-444444444444" --dry-run 2>&1)"; rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -qi "az approval lekerdezese" \
  && pass "nem letezo approval-id -> lekerdezesi hiba, elutasitva" \
  || fail "nem letezo approval-id elutasitasat vartam, kaptam (rc=$rc): $out"

out="$(printf '%s' "teszt" | sm "$SCRIPT" --to +36301234567 --approval "nem-letezo-approval-id-xyz" --dry-run 2>&1)"; rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q "nem UUID" \
  && pass "nem UUID approval-id -> elutasitva, kerelem nelkul" \
  || fail "nem UUID approval-id elutasitasat vartam, kaptam (rc=$rc): $out"

echo "--- kartya bba8ca34: a termelesi belepesi pontot KORNYEZETI VALTOZO nem terelheti at ---"
# Az agens a sajat kornyezeteben futtatja a szkriptet: ha az env atiranyithatja a belso
# szamok listajat, a sajat listaja szerint barmelyik KULSO szam BELSO lesz, es approval
# nelkul megy ki az SMS. A listaban hamis (nem valodi) szam van.
OWN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/seeme-send-own-XXXX")"
trap 'rm -f "$MUT"; rm -rf "$FIXTURE_DIR" "$OWN_DIR"' EXIT
FAKE_EXT="36701230000"
printf '{"internal": ["%s"]}' "$FAKE_EXT" > "$OWN_DIR/own-internal.json"
printf 'SEEME_API_KEY=fake\nSEEME_SENDER=36700000000\n' > "$OWN_DIR/own.env"

out="$(printf '%s' "teszt" | SEEME_INTERNAL_FILE="$OWN_DIR/own-internal.json" python3 "$SCRIPT" --to "$FAKE_EXT" --dry-run 2>&1)"; rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q "KULSO cimzett, es nincs --approval" && ! echo "$out" | grep -q "osztalyozas : BELSO" \
  && pass "SEEME_INTERNAL_FILE a sajat listara: a szam NEM lesz BELSO (rc=1, KULSO elutasitas)" \
  || fail "az env atiranyitotta a belso listat (rc=$rc): $out"

out="$(printf '%s' "teszt" | SEEME_DASH_BASE="http://127.0.0.1:9" python3 "$SCRIPT" --to "$FAKE_EXT" --dry-run 2>&1)"
echo "$out" | grep -q "http://localhost:3420/api/approvals" && ! echo "$out" | grep -q "127.0.0.1:9" \
  && pass "SEEME_DASH_BASE nem terit at: a dashboard cime fix (localhost:3420)" \
  || fail "az env atiranyitotta a dashboard cimet: $out"

REAL_ENV_EXPECT="NINCS"; [ -e "$INSTALL_DIR/store/seeme-gateway.env" ] && REAL_ENV_EXPECT="megvan"
out="$(printf '%s' "teszt" | SEEME_ENV_FILE="$OWN_DIR/own.env" python3 "$SCRIPT" --to +36305552860 --dry-run 2>&1)"
creds="$(echo "$out" | sed -n 's/^credentials : \([A-Za-z]*\).*/\1/p')"
if echo "$out" | grep -q "osztalyozas : BELSO"; then
  [ "$creds" = "$REAL_ENV_EXPECT" ] \
    && pass "SEEME_ENV_FILE nem terit at: a credentials-fajl a sajat store/-bol jon ($creds)" \
    || fail "az env atiranyitotta a credentials-fajlt (varva $REAL_ENV_EXPECT, kaptam '$creds'): $out"
else
  echo "  INFO  (a +36305552860 ezen a gepen nem BELSO, a credentials-sor nem meghatarozo)"
fi

# A DASH_TOKEN_FILE es a LOG_FILE nem figyelheto meg dry-run-nal halozat nelkul: forras-ellenorzes.
leaks="$(grep -nE 'environ(\.get)?\(?\[?[^)]*SEEME_(INTERNAL_FILE|DASH_TOKEN_FILE|ENV_FILE|LOG_FILE|DASH_BASE)' "$SCRIPT" || true)"
[ -z "$leaks" ] \
  && pass "a termelesi szkript egyetlen biztonsagi utvonalat/cimet sem olvas kornyezeti valtozobol" \
  || fail "a szkript meg olvas biztonsagi env-valtozot: $leaks"

echo "--- mutacios kontroll (4. kikotes: a kontroll TUDJON bukni) ---"
MUT="$(mktemp "${TMPDIR:-/tmp}/seeme-send-mutated-XXXX.py")"
trap 'rm -f "$MUT"; rm -rf "$FIXTURE_DIR"' EXIT
# A TELJES kulso-agat kivesszuk: az `if not is_internal:` felteteltdet mindig-
# hamisra cachereljuk, tehat egy KULSO szam is BELSOKENT viselkedik -- approval
# nelkul is atmegy.
sed 's/if not is_internal:/if False:/' "$SCRIPT" > "$MUT"
if ! diff -q "$SCRIPT" "$MUT" >/dev/null 2>&1; then
  pass "a mutacio ténylegesen mas szoveget hozott letre (nem no-op sed)"
else
  fail "a sed minta NEM talalt semmit -- a mutacio nem valtoztatott a fajlon"
fi

out="$(printf '%s' "teszt" | sm "$MUT" --to +36301234567 --dry-run 2>&1)"; rc=$?
if [ $rc -eq 0 ]; then
  pass "MUTALT valtozat: a kapu-ag kivetelevel a KULSo szam approval NELKuL is atmegy -- a kontroll TUD bukni"
else
  fail "a mutacio nem valtoztatta meg a viselkedest (rc=$rc) -- a fenti teszt NEM ezt a kaput meri"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "OSSZES PASS"
  exit 0
else
  echo "VAN BUKOTT TESZT"
  exit 1
fi
