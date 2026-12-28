#!/usr/bin/env python3
"""destructive-gate.py -- PreToolUse kapu a valoban visszafordithatatlan muveletekre.

MIERT LETEZIK (2026-09-08): az agensek atalltak engedelylistas (strict) modrol
permissive modra, mert az engedelylista sosem lehet teljes -- egy nap alatt haromszor
NEM a jogosultsag bukott el, hanem a HIVAS ALAKJA (relativ ut, cd-prefix, heredoc), es
hetbol negy agens allt egyszerre jovahagyasi kepernyon trivialis dolgokon (python3, cd,
tmux list-sessions, a sajat konyvtara olvasasa).

DE: a permissive mod a `--dangerously-skip-permissions` kapcsoloval indul, ami a
settings.json DENY listajat is hatalytalanitja. Ott pedig olyan tiltasok alltak, amelyek
TUDATOS dontesek voltak, nem veletlenek:
  - Istvan dontese 2026-09-07: a sub-agensek NEM kapnak mv/rm jogot. Indok: aznap a
    duplikacio MENTETTE MEG az adatot, tehat a torles ara bizonyitottan magas.
  - Hitelesito adatok olvasasanak tiltasa.
  - A kozos repoba valo push: kifele mutato, visszafordithatatlan.

KET SZABALY AZOTA SZUKULT (PR #1357 review, Szabolcs; Istvan mind az ot pontot
jovahagyta). Nem enyhites, hanem a hatar athelyezese oda, ahol a kockazat tenylegesen
van -- ugyanaz az indok, ami 2026-09-14-en a szovegkornyezet-erzekenyseget kikenyszeritette:

  - TORLES: a munkakonyvtar (PROJECT_ROOT) ALATT engedett. Kivul, valamint a vedett
    utvonalakon (.git, store/, scripts/hooks/, backups/) tovabbra sem. Az agens a sajat
    munkaterulete szemetet takaritja; a verziotortenetet es az eles allapotot nem. Ami
    nem eldontheto (behelyettesites, csovezetekbol jovo lista, cwd nelkuli relativ ut),
    az tovabbra is BLOKK. ES: ez az egesz engedely csak ELDOBHATO masolatban (worktree,
    CI-klon) all -- ELES telepites gyokeren nem, lasd _live_install() (be8ef9f1).
  - PUSH: a sajat munkaagra valo push engedett. Tiltott marad az eroltetett push
    (--force es tarsai, '+' refspec), a tavoli ag torlese, a --all, es a vedett agakra
    (main/master) iranyulo push. Cel-ag nelkuli `git push` szinten blokk: az upstream
    nem latszik a parancsbol, tehat nem eldontheto, hova menne.

  Miert nem maradt a szigorubb alak: egy tiltas, amit a mindennapi munka naponta
  beleutkozik, nem kockazatot csokkent, hanem megkerulest tanit -- ezt a kapu sajat
  merese mar egyszer kimutatta (lasd lentebb). A dontes az operatore: a kapu egeszet
  a biztonsagi profil kapcsolja be (`destructiveGate`), es alapbol KI van kapcsolva.

A HOOK a permission-modtol FUGGETLENUL fut. Ezert ami tenyleg tilos, az ide kerul, nem a
deny listara. A deny lista permissive modban disz; a hook nem az.

Ez a kapu SZANDEKOSAN SZUK. Nem azt sorolja fel, mi szabad (az volt a regi, elbukott
modell), hanem azt a nehany dolgot, amit nem szabad.

MIERT LETT SZOVEGKORNYEZET-ERZEKENY (2026-09-14, kartya ba856d56, lean-chief dontese):
A kapu eredetileg a parancs TELJES SZOVEGEBEN keresett mintat. Meres 3365 egyedi, valos
parancson: 109 blokk, ebbol 31 HAMIS POZITIV (28,4%) -- a minta heredoc-torzsben,
karakterlanc-literalban vagy kommentben allt, a muvelet SOHA nem hajtodott vegre. A
merest vegzo agens maga hatszor akadt el rajta egyetlen feladat kozben, es harom esetben
epp a hamis pozitivok DOKUMENTALASA, JELENTESE, illetve MAGA EZ A JAVITAS volt a
blokkolt muvelet. Ez nem kenyelmi kerdes: amig az atfogalmazas olcsobb, mint a jelentes,
a kapu nem kockazatot csokkent, hanem egyre ugyesebb megkeruleseket tanit.

A javitas NEM lazitja a szabalyokat (a lean-chief kifejezetten elvetette a "jelzes
blokkolas helyett" iranyt). Csak azt valtoztatja meg, HOL keres:
  1. a shell- es kod-KOMMENTSOROK nem futnak le -> kimaradnak;
  2. az ADAT-heredoc torzse ("cat > fajl <<EOF") fajlba megy -> kimarad;
  3. az ERTELMEZONEK adott heredoc torzse ("python3 - <<PY") FUT -> BENNE MARAD.
     Ez a kulonbsegtetel kotelezo elem volt: a mereskor ket VALODI hitelesito-fajl-
     olvasas allt ilyen torzsben, es egy naiv "heredoc kihagyasa" elengedte volna oket;
  4. a szokozt tartalmazo idezojeles szoveg proza vagy adat (uzenet-torzs, JSON-payload,
     regex-minta, teszt-eset), nem utvonal -> kimarad. A szokoz NELKULI idezojeles
     szoveg lehet utvonal, ezert az BENNE MARAD. Ugyanez all a beagyazott kodra: egy
     utvonal-literal szokoz nelkuli, egy magyarazo mondat nem az;
  5. a szegmensekre bontas es a parancsnev-felismeres IDEZOJEL-TUDATOS lett: egy '|'
     vagy ';' egy idezett grep-mintan belul nem vag uj szegmenst, es egy szokozt
     tartalmazo idezett szoveg (peldaul egy teszteset leirasa) nem parancsnev.

ISMERT, TUDATOSAN VALLALT KORLAT: ha egy utvonal SZOKOZT tartalmaz es idezojelben all,
a Bash-ag nem veszi eszre. A fajl-eszkoz ag (Read/Edit/Write) viszont igen, es azon a
meres 0 hamis pozitivot mutatott, ezert ott nem valtozott semmi.

Meres es reprodukcio: docs/destruktiv-kapu-hamis-pozitiv-meres.md
Regresszios teszt: scripts/__tests__/destructive-gate.test.py

Blokkolas: exit 2 + indoklas a stderr-re (a Claude Code ezt visszaadja az agensnek).
"""
import bisect
import fnmatch, functools, json, os, re, sys, unicodedata

# Parancsok, amelyeket nem az agens dont el. Nem stilus-kerdes: mindegyik adatot vagy
# allapotot semmisit meg visszafordithatatlanul.
BANNED_CMDS = {'rm', 'mv', 'shred', 'sudo', 'mkfs', 'dd'}
# 'rm' a listan marad, de NEM feltetel nelkul: sajat, szukebb szabalya van lentebb
# (_rm_allowed). A halmazban azert all, hogy egy jovobeli szerkesztes ne felejtse el:
# ez tovabbra is destruktiv parancs, csak nem mindig tiltott.
# DESTRUNLINK1130: ugyanazt a torlest mas nev is elvegzi. Ezek az rm SZABALYA ala esnek
# (_rm_allowed: a munkakonyvtar alatt szabad, kivul es a vedett utakon nem), nem uj tiltas.
# Az rmdir szandekosan NINCS itt: csak ures konyvtarat torol, adat nem vesz el (a teszt
# artalmatlan parancskent pin-eli).
RM_LIKE_CMDS = {'rm', 'unlink'}
# Tobbfunkcios binarisok: az elso argumentum a valodi parancsnev (busybox rm x).
MULTICALL_CMDS = {'busybox', 'toybox'}

# A telepites gyokere. A sajat helyzetebol szarmazik -- <ROOT>/scripts/hooks/ezafajl --,
# nem konfigbol: egy kapunak nem lehet olyan bemenete, amit a vizsgalt fel is at tud irni.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# A munkakonyvtar alatt is vedett alkonyvtarak. A 'rm' engedelye a MUNKARA szol, nem a
# verziotortenetre es nem a futo allapotra: a .git ujrairhatatlan, a store/ pedig az
# eles adatbazist, a tokent es a vault-ot tartalmazza -- pont az, aminek az elvesztese
# 2026-09-07-en a tiltast egyaltalan indokolta.
# Utvonal-ELOTAGOK, komponensekre bontva. Az illeszkedes MINDKET iranyban szamit:
# a 'scripts' torlese ugyanugy megoli a kaput, mint a 'scripts/hooks'-e, ezert ha a
# torlendo ut egy vedett elotag OSE, az is blokk. (Merve 2026-09-25, be8ef9f1: elotte
# az `rm -rf <root>/scripts/hooks` -- maga a kapu -- ATMENT.)
RM_PROTECTED = (
    ('.git',),                # ujrairhatatlan verziotortenet
    ('store',),               # eles DB, token, vault
    ('scripts', 'hooks'),     # MAGA EZ A KAPU. Enelkul a kapu megkerulese egy rm.
    ('backups',),             # a mentesek; a torlesuk pont akkor derul ki, amikor mar kellenenek
)


def _live_install(root):
    """Eles telepites-e ez a gyoker, vagy eldobhato masolat (worktree, CI-klon)?

    Miert kell (be8ef9f1): a PROJECT_ROOT a FAJL helyebol szarmazik, tehat ugyanez a
    szabaly mast jelent minden peldanyban. Amig a fajl egy worktree-ben ul, a
    munkakonyvtar alatti torles egy eldobhato masolatot erint. Amint a PR beolvad es a
    fajl az ELES gyokerbe kerul, PONTOSAN UGYANAZ a szabaly az eles telepitesre
    vonatkozik -- ez nem uj kockazat bevezetese, hanem egy meglevo szabaly athelyezese
    oda, ahova nem szantak.

    A jelolo a store/ ket, TELEPITESKOR keletkezo allomanya. A store/ gitignore-olt
    (.gitignore:17), tehat sem CI-klonban, sem worktree-ben nincs meg -- merve
    2026-09-25-en mindharom helyen. Ezert a PR sajat tesztjei (amelyek a munkakonyvtar
    alatti torlest ENGEDETTNEK varjak) valtozatlanul zoldek maradnak, mikozben az eles
    gyokeren a szabaly nem alkalmazhato.

    A nem-eldontheto eset itt a SZIGORU fele esik: ha a jelolot nem tudjuk megnezni
    (jogosultsag, I/O), eles telepitesnek vesszuk.
    """
    for marker in ('claudeclaw.db', '.dashboard-token'):
        try:
            if os.path.exists(os.path.join(root, 'store', marker)):
                return True
        except OSError:
            return True
    return False
# Feloldhatatlan alakok egy torlendo utvonalban. A '*' es a '?' NEM szerepel: a shell
# glob nem lep at '/'-en, tehat egy munkakonyvtar alatti minta a munkakonyvtar alatt
# marad. A behelyettesites viszont barmive kiertekelodhet, azt nem latjuk elore.
#
# FIGYELEM, es ezt 2026-09-25-ig rosszul olvastuk (9e34a3b7): a fenti mondat a
# GYOKERBOL VALO KILEPESRE igaz, es CSAK arra. A vedett lista (RM_PROTECTED)
# viszont nem a gyokerbol kilepest tiltja, hanem a gyokeron BELULI neveket vedi --
# es oda a '*' nagyon is elerhet, mert a shell a kapu verdiktje UTAN terjeszti ki.
# Ezert a vedett-lista illesztese fnmatch-csel megy (_rm_allowed), nem '=='-vel.
# Ha valaki ujra azt merlegeli, hogy a '*' bekeruljon-e ebbe a listaba: az ITT
# helyes indoklas a kilepes, a vedett nevekre mar van valasz.
RM_UNRESOLVABLE = ('$', '`', '{', '}')
# Push-kapcsolok, amelyek a tavoli tortenetet irjak ujra vagy toroltetnek refet.
PUSH_FORCE_FLAGS = {'-f', '--force', '--force-with-lease', '--force-if-includes', '--mirror'}
PUSH_DELETE_FLAGS = {'-d', '--delete'}
# Ertekuket KULON szoban hozo push-kapcsolok (kulonben a szomszedjuk refspecnek latszik).
PUSH_VALUE_FLAGS = {'-o', '--push-option', '--receive-pack', '--exec', '--repo'}
# A vedett agak: ide kezzel, review-val megy valami, nem egy agens push-abol.
PROTECTED_BRANCHES = {'main', 'master'}
# Ut-elotagok, amelyek hitelesito adatot tartalmaznak.
PROTECTED_READ = ('.ssh', '.aws', '.gnupg', '.gmail-mcp')
# A hataroloval egyutt illesztunk: a puszta minta ELENGEDTE a zaro perjel nelkuli alakot,
# pedig pont az volt az eles eset 2026-09-08-an. A hatarolo azert kell, hogy a
# hasonlo kezdetu, de mas nevu konyvtar NE illeszkedjen.
PROTECTED_RE = re.compile(r'/\.(ssh|aws|gnupg|gmail-mcp)(?=/|\s|$|["\'])', re.I)      # ~/.SSH is the same folder on macOS
ENV_RE = re.compile(r'(?:^|[\s=:])(?:[^\s"\']*/)?\.env(?=$|[\s"\'`,;)\]}])', re.I)

# Amelyik parancs a heredoc-torzset VEGREHAJTJA, nem fajlba irja. Csak ezeknel marad
# bent a torzs a vizsgalt szovegben.
INTERPRETERS = {'python', 'python3', 'bash', 'sh', 'zsh', 'node', 'perl', 'ruby', 'php'}
SCRIPT_FLAGS = {'-c', '-e', '-E', '-p', '--command', '--eval'}
# -p is node's print-eval and -E is perl's feature-enabled -e. They are in the
# set only so the argument after them counts as CODE rather than prose. A flag
# that does not actually take a script (perl -pe, bash -p) is harmless here:
# _script_arg_ranges only records a range when a QUOTE follows the flag.

HOME = os.path.expanduser('~')
# The agent a denied caller is sent to (the leader of this install).
MAIN_AGENT = os.environ.get('MAIN_AGENT_ID') or 'brainy'

DELIMS = ('&&', '||', '$(', ';', '|', '\n', '`')


_hints = []                                 # what to add to a refusal, the innermost last
HEREDOC_HINT = ('\nEz egy heredoc torzseben all, es a hatarjel idezetlen (<<EOF): ott a $(...) es a backtick LEFUT. Ha csak szoveg, '
                "ird idezett hatarjellel: <<'EOF'.")


def block(msg):
    sys.stderr.write(
        'DESTRUKTIV-KAPU: BLOKKOLVA.\n' + msg + (_hints[-1] if _hints else '') +
        '\n\nEz nem jogosultsagi hiba, es ne keress mas alakot ugyanarra: ez a muvelet a '
        'fo agens (%s) dontese. Ha tenyleg szukseges, ird meg neki, MIT es MIERT akarsz: '
        'bash %s <a-te-neved> %s "..."\n'
        % (MAIN_AGENT, os.path.join(PROJECT_ROOT, 'scripts', 'agent-msg.sh'), MAIN_AGENT))
    sys.exit(2)


def _quote_map(text):
    """Minden karakterhez: idezojelen belul van-e (0=nem, 1=aposztrof, 2=idezojel).

    Toleransan kezeli a parositatlan idezojelet is: nem dob hibat, csak allapotot valt.
    """
    state = [0] * len(text)
    q = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == '\\' and q != 1 and i + 1 < len(text):
            state[i] = q
            state[i + 1] = q
            i += 2
            continue
        if q == 0 and ch in ("'", '"'):
            q = 1 if ch == "'" else 2
            state[i] = 0            # maga a nyito jel nincs "belul"
            i += 1
            continue
        if (q == 1 and ch == "'") or (q == 2 and ch == '"'):
            state[i] = 0            # a zaro jel sincs
            q = 0
            i += 1
            continue
        state[i] = q
        i += 1
    return state


def _blank_ranges(text, ranges):
    """A megadott tartomanyokat szokozre cvereli, a sortoreseket megtartva.
    Az offsetek igy valtozatlanok maradnak, ami a hibakeresest is olvashatova teszi."""
    if not ranges:
        return text
    out = list(text)
    for a, b in ranges:
        for i in range(max(0, a), min(len(out), b)):
            if out[i] != '\n':
                out[i] = ' '
    return ''.join(out)


def _heredoc_opener_runs_body(head):
    """A `<<` ELOTTI resz alapjan: a torzs PROGRAM lesz, vagy egy program BEMENETE?

    A kulonbseg nem az, hogy szerepel-e ertelmezo-nev a soron, hanem az, hogy az
    ertelmezo HONNAN veszi a programjat (79d8b59c):
      bash <<SH            -> nincs megnevezve program, marad a stdin  -> PROGRAM
      bash -s <<SH         -> a -s kifejezetten stdin                  -> PROGRAM
      python3 - <<PY       -> a '-' kifejezetten stdin                 -> PROGRAM
      bash szkript.sh <<EOF-> a program a FAJL, a torzs annak bemenete -> ADAT
      python3 -c "..." <<PY-> a program a -c utani szoveg              -> ADAT
      cat > fajl <<EOF     -> nem is ertelmezo                         -> ADAT

    A regi valtozat azt kerdezte, hogy a soron BARHOL all-e ertelmezo-nev. Ez minden
    `bash <valami>.sh <<EOF` alakra igaz, ezert egy tiltott parancs MEGEMLITESE egy
    uzenet-torzsben ugyanugy blokkolodott, mint a vegrehajtasa. 2026-09-24-en harom
    eles esetben akasztotta meg a csapat sajat dokumentaciojat, egyszer epp ennek a
    hibanak a jelenteset.
    """
    seg = re.split(r'\|\||&&|[;|&]', head)[-1]
    toks = [t for t in re.split(r'\s+', seg.strip()) if t]
    k = 0
    while k < len(toks) and (re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', toks[k])
                             or os.path.basename(toks[k].strip('"\'')) in _TRANSPARENT):
        k += 1
    if k >= len(toks):
        return False
    base = os.path.basename(toks[k].strip('"\''))
    if base not in INTERPRETERS:
        # Ismeretlen burkolo mogott allo ertelmezo (timeout, strace, ...) ugyanugy
        # lefuttatja a torzset. A burkolo argumentum-alakjat nem talalgatjuk: marad
        # a regi, szelesebb olvasat. Igy ez a javitas SZIGORUAN szukebb valtozas --
        # csak a fenti, egyertelmu eset fordul at.
        return any(os.path.basename(t.strip('"\'')) in INTERPRETERS for t in toks[k:])
    for t in toks[k + 1:]:
        if t in ('-', '-s'):
            return True
        if t in SCRIPT_FLAGS:
            return False
        if t.startswith('-'):
            continue
        return False               # egy program-FAJL: a torzs annak a bemenete
    return True


def _arith_ends(cmd):
    """{start: end} of what closes as arithmetic: `((...))` by its first parenthesis, `[...]` by its bracket."""
    ends, opened = {}, {')': [], ']': []}
    for k, c in enumerate(cmd):
        if c in '([':
            opened[')' if c == '(' else ']'].append(k)
        elif c in ')]' and opened[c]:
            i = opened[c].pop()
            ends[i] = k + 1
    return {i: e for i, e in ends.items() if cmd[i] == '[' or ends.get(i + 1) == e - 1}


def _heredoc_word(cmd, i):
    """The delimiter after `<<`, without its quotes: (word, end)."""
    out, n = [], len(cmd)
    while i < n and cmd[i] not in ' \t\n;|&<>()':
        if cmd[i] == '\\':
            out.append(cmd[i + 1:i + 2].replace('\n', ''))
            i += 2
        elif cmd[i] in '\'"':
            e = cmd.find(cmd[i], i + 1)
            e = n if e < 0 else e
            out.append(cmd[i + 1:e])
            i = e + 1
        else:
            out.append(cmd[i])
            i += 1
    return ''.join(out), min(i, n)


_FOREIGN_RE = re.compile(r'(?:python[\d.]*|node|perl|ruby|php)')
_HASH_IN_BRACE_RE = re.compile(r'(?:[^\n"\'`$\\}]|\$(?!\()|\\[^\n])*')     # the same in `${x:-...}` outside a quote, up to its `}`
_HASH_IN_TICKS_RE = re.compile(r'(?:[^\\`\n]|\\[^`\n])*(?=\\?`)')     # a comment in backticks, up to the backtick that closes them
_HASH_LINE_RE = re.compile(r'(?:\A|(?<=\n))[^\S\n]*(#)')
_HASH_TEXT_RE = re.compile(r'(?:[^\n"`$\\]|\$(?!\()|\\[^\n])*')      # up to the end of the quote, of the line, or a substitution


@functools.lru_cache(maxsize=64)
def _shell_lex(cmd, in_ticks=False):
    """HEREDOCLEX1226: ([(body start, body end, is it a program)], plain, opens, hashes), read the way the shell reads it. In the ranges
    of `plain` (a comment, an escape in $'...') a quote character opens and closes nothing. `opens` has, for every body, where
    its line starts, where its `<<` starts and its delimiter ends, where the line ends, and whether it stands in backticks.
    `hashes` has the text from a `#` that starts a line and no comment (QUOTEDHASH1226): in a quote, or in a word joined over the line.
    `shorter` has the nearer end of those in an unquoted `${...}`, by their start.
    With `in_ticks` a comment in backticks ends where they do, `hashes` has it too, and what follows is read on from there.

    `echo '<<X'`, `ls # <<X`, `echo $((1<<X))` and `cat <<<X` open no heredoc: the lines after them RUN. A body ends at the
    exact delimiter line, and one line can open several.
    """
    bodies, plain, opens, pending, stack = [], [], [], [], ['']
    hashes, shorter, starts = [], {}, [m.start(1) for m in _HASH_LINE_RE.finditer(cmd)]

    def in_quote(a, b):
        for at in starts[bisect.bisect(starts, a):bisect.bisect(starts, b - 1)]:
            e = cmd.find('\n', at, b)
            hashes.append((at, b if e < 0 else e))

    i, n, line, arith = 0, len(cmd), 0, _arith_ends(cmd)
    while i < n:
        c, ctx = cmd[i], stack[-1]
        quoted = ctx == '"' or ctx == '"{'
        if c == '\\':
            if cmd.startswith('\n#', i + 1) and not quoted:
                k = i
                while cmd[max(0, k - 2):k] == '\\\n':
                    k -= 2
                if k and cmd[k - 1] not in ' \t\n;|&()`<>':
                    hashes.append((i + 2, i + 2 + len(re.match('#*', cmd[i + 2:]).group())))
            i += 2
        elif c == '"':
            stack.pop() if ctx == '"' else stack.append('"')
            i += 1
        elif c == "'" and not quoted:
            e = cmd.find("'", i + 1)
            in_quote(i, n if e < 0 else e)
            i = n if e < 0 else e + 1
        elif cmd.startswith('$$', i):
            i += 2
        elif cmd.startswith("$'", i) and not quoted:
            i += 2
            opened = i
            while i < n and cmd[i] != "'":
                if cmd[i] == '\\':
                    plain.append((i, i + 2))
                    i += 1
                i += 1
            in_quote(opened, min(i, n))
            i += 1
        elif cmd.startswith(('$((', '$['), i) and i + 1 in arith:
            i = arith[i + 1]
        elif cmd.startswith('$(', i):
            stack.append('(')
            i += 2
        elif cmd.startswith('${', i):
            stack.append('"{' if quoted else '{')
            i += 2
        elif c == '`':
            stack.pop() if ctx == '`' else stack.append('`')
            i += 1
        elif c == '}' and ctx in ('{', '"{'):
            stack.pop()
            i += 1
        elif quoted or ctx == '{':
            if c == '#' and bisect.bisect(starts, i) > bisect.bisect_left(starts, i):
                hashes.append((i, _HASH_TEXT_RE.match(cmd, i).end()))
                if not quoted:
                    shorter[i] = _HASH_IN_BRACE_RE.match(cmd, i).end()
            i += 1
        elif cmd.startswith('((', i) and i in arith:
            i = arith[i]
        elif c == '(':
            stack.append('(')
            i += 1
        elif c == ')':
            if ctx == '(':
                stack.pop()
            i += 1
        elif c == '#' and (i == 0 or cmd[i - 1] in ' \t\n;|&()`'):
            ticks = _HASH_IN_TICKS_RE.match(cmd, i) if in_ticks and '`' in stack else None
            if ticks:
                hashes.append((i, ticks.end()))
                i = ticks.end()
                continue
            e = cmd.find('\n', i)
            plain.append((i, n if e < 0 else e))
            i = plain[-1][1]
        elif cmd.startswith('<<<', i):
            i += 3
        elif cmd.startswith('<<', i):
            dash = cmd.startswith('<<-', i)
            k = i + 2 + dash
            while k < n and cmd[k] in ' \t':
                k += 1
            word, end = _heredoc_word(cmd, k)
            if end > k:
                pending.append((word, dash, i, end, '`' in stack))
            if len(pending) > 20:
                block('Tobb mint 20 heredoc nyilik egy sorban: a kapu nem olvassa vegig, ezert nem engedi at.')
            i = max(end, i + 2)
        elif c == '\n':
            eol = i
            i += 1
            for word, dash, at, end, ticks in pending:
                start = i
                opens.append((line, at, end, eol, ticks))
                while i < n:
                    e = cmd.find('\n', i)
                    e = n if e < 0 else e
                    here = cmd[i:e]
                    if (here.lstrip('\t') if dash else here) == word:
                        break
                    i = min(e + 1, n)
                bodies.append((start, i, _heredoc_opener_runs_body(cmd[line:at].replace('\\\n', ' '))))
                opener = cmd[line:at]
                names = [w for w in re.split(r'[;|&(`]', opener)[-1].split() if '=' not in w][:1]
                foreign = names and _FOREIGN_RE.fullmatch(os.path.basename(names[0])) and not re.search(r'[\'"\\]', opener)
                if bodies[-1][2] and not foreign:            # a script of its own, with its own quotes; not the program of a python
                    inner = _shell_lex(cmd[start:i], in_ticks)
                    hashes += [(start + a, start + b) for a, b in inner[3]]
                    shorter.update((start + a, start + b) for a, b in inner[4].items())
                e = cmd.find('\n', i)
                i = n if e < 0 else e + (at != pending[-1][2])
            line = i + 1 if pending else i
            del pending[:]
        else:
            i += 1
    return bodies, plain, opens, hashes, shorter


_REDIR_RE = re.compile(r'&>>?\s*[^\s;|&]+|\d*<<-?\s*[^\s;|&<]+|\d*[<>]&[\d-]+|\d*>[>|]?\s*[^\s;|&<>()]+')
# Commands that take a shell's name as text (`grep bash`), and never start it.
_NAME_ONLY = {'cat', 'tee', 'grep', 'egrep', 'fgrep', 'rg', 'sed', 'awk', 'head', 'tail', 'sort', 'uniq', 'wc', 'tr', 'cut', 'jq', 'echo', 'printf',
              'less', 'git', 'gh', 'curl', 'mail', 'python', 'python3', 'node', 'perl', 'ruby', 'php'}


def _shell_on_stdin(stage):
    """Does this member of a pipeline start a shell that reads its script from stdin (`bash`, `sudo sh -x`, `ssh h 'bash -s'`)?"""
    stage = re.sub(r'\$(?:(?:BA)?SH(?:ELL)?\b|\{(?:BASH|SHELL)\})', 'bash', _REDIR_RE.sub(' ', stage))
    words = [w.strip('(){}\\') for t, _sp in _tokens(stage) for w in t.split()]
    words = [w for w in words if w and not re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', w)]
    while words and os.path.basename(words[0]) in _TRANSPARENT:
        words.pop(0)
    at = next((k for k, w in enumerate(words) if os.path.basename(w) in _SHELLS), None)
    if at is None or os.path.basename(words[0]) in _NAME_ONLY:
        return False
    rest = iter(words[at + 1:])
    for w in rest:
        if re.match(r'^(-\w*c|--command$)', w):
            return False                     # its script is an argument: the body is only the input of that
        if re.match(r'^-\w*s\w*$|^-$', w):
            return True
        if re.match(r'^([-+]\w*[oO]|--rcfile|--init-file)$', w):
            next(rest, None)                 # -o pipefail
        elif w[0] not in '-+':
            return False                     # or a file
    return True


def _shell_script(cmd, _inner=False):
    """SHELLBODY1226: the command with each heredoc body that a shell runs in place, as a script, or None if there is no such body.

    `bash <<EOF`, and `cat <<EOF | bash` as well. In that script a quote in a comment is no quote, and what is in the heredocs of
    the script is data again, unless a shell runs that too. Every other body is blank here: the other checks read those.
    """
    bodies, plain, opens = _shell_lex(cmd)[:3]
    text = _blank_ranges(cmd, [r for r in plain if cmd[r[0]] == '#']).replace('\\\n', '  ')
    edits, found = [(a, b, ''.join(' ' if c in '\'"`\\' else c for c in cmd[a:b])) for a, b in plain], _inner
    for k, ((a, b, runs), (line, at, end, eol, _ticks)) in enumerate(zip(bodies, opens)):
        last = max(j for j in range(k, min(k + 21, len(opens))) if opens[j][3] == eol)
        rest, nxt = text[end:eol], text.find('\n', bodies[last][1])
        while rest.rstrip().endswith('|') and nxt >= 0:      # `cat <<EOF |`: the pipeline goes on after the body
            e = text.find('\n', nxt + 1)
            rest, nxt = rest + ' ' + text[nxt + 1:len(text) if e < 0 else e], e
        state, stages, i = _quote_map(rest), [re.split(r'[;|(`]|&(?![\d>-])', text[line:at])[-1] + ' '], 0
        while i < len(rest):
            c = rest[i]
            if not state[i] and (c == ';' or rest.startswith('||', i) or (c == '&' and rest[i - 1:i] not in ('<', '>', '|') and rest[i + 1:i + 2] != '>')):
                break
            if not state[i] and c == '|':
                stages.append('')
            elif not (c == '&' and rest[i - 1:i] == '|'):
                stages[-1] += c
            i += 1
        reader = next((j for j, s in enumerate(stages) if _shell_on_stdin(s)), None)
        body, close = cmd[a:b], cmd.find('\n', b)
        if reader is None:
            edits.append((a, b, _blank_ranges(body, [(0, len(body))])))
        else:
            found = True
            if not re.search(r'[\'"\\]', cmd[at:end]):
                body = re.sub(r'\\([\\$`\n])', lambda m: m.group(1).strip('\n'), body)      # the outer shell takes these first
            edits.append((a, b, _shell_script(body, True)))
        if _inner or reader or (reader == 0 and not runs):    # no heredoc to the checks: its lines are plain commands
            edits += [(at, end, ' ' * (end - at)), (b, len(cmd) if close < 0 else close, '')]
    if not found:
        return None
    out, pos = [], 0
    for a, b, new in sorted(edits):
        out += [cmd[pos:a], new]
        pos = b
    return ''.join(out) + cmd[pos:]


def _heredoc_body_ranges(cmd, shell=False):
    """(data bodies, interpreter bodies): text that both readings below take for a heredoc body.

    What only one of them hides stays in the checked text, so neither can hide a line that runs on its own.
    With `shell` the bodies are those of _shell_lex alone: the second check of HEREDOCQUOTE1226.
    """
    if shell:
        found = _shell_lex(cmd)[0]
        return [(a, b) for a, b, runs in found if not runs], [(a, b) for a, b, runs in found if runs]
    old_data, old_code = _line_heredocs(cmd)
    old = sorted([(a, b, False) for a, b in old_data] + [(a, b, True) for a, b in old_code])
    data, code, k = [], [], 0
    for a, b, runs in _shell_lex(cmd)[0]:
        while k < len(old) and old[k][1] < a:
            k += 1
        j = k
        while j < len(old) and old[j][0] <= b:
            (code if runs or old[j][2] else data).append((max(a, old[j][0]), min(b, old[j][1])))
            j += 1
    return data, code


def _line_heredocs(cmd):
    """(adat-torzsek, ertelmezo-torzsek) karaktertartomanyai, soronkenti regexszel (idezojel-tudat nelkul).

    A kulonbseg az, hogy a nyito sor parancsa VEGREHAJTJA-e a torzset:
      cat > fajl <<EOF   -> adat      (fajlba megy, semmi nem futtatja)
      python3 - <<PY     -> ertelmezo (a python lefuttatja)
    """
    lines = cmd.split('\n')
    offs, pos = [], 0
    for ln in lines:
        offs.append(pos)
        pos += len(ln) + 1
    data, code = [], []
    i = 0
    while i < len(lines):
        m = re.search(r'<<-?\s*([\'"]?)([A-Za-z_][A-Za-z0-9_]*)\1', lines[i])
        if m:
            delim = m.group(2)
            is_code = _heredoc_opener_runs_body(lines[i][:m.start()])
            j = i + 1
            while j < len(lines) and lines[j].strip() != delim:
                j += 1
            if j > i:
                a = offs[i] + len(lines[i]) + 1
                b = offs[j] if j < len(lines) else len(cmd)
                (code if is_code else data).append((a, b))
            i = j
        i += 1
    return data, code


def _comment_ranges(text):
    """Sorok, amelyek elso nem-szokoz karaktere kettoskereszt. Shellben es beagyazott
    Python/Ruby kodban egyarant komment, tehat sosem hajtodik vegre.
    Sor vegi kommentet SZANDEKOSAN nem vagunk le: ott a jel lehet idezojelben."""
    out, pos = [], 0
    for ln in text.split('\n'):
        if ln.lstrip().startswith('#'):
            out.append((pos, pos + len(ln)))
        pos += len(ln) + 1
    return out


def _prose_quote_ranges(text, keep_ranges, code_ranges=()):
    """Szokozt tartalmazo idezojeles szovegek tartomanyai -- ezek proza vagy adat
    (uzenet-torzs, JSON-payload, regex-minta, teszt-eset), nem utvonal.

    A szokoz NELKULI idezett szoveg utvonal lehet, ezert marad. A `keep_ranges` az
    ertelmezonek atadott szkript-argumentum: annak a tartalma FUT, nem proza.
    """
    state = _quote_map(text)
    out = []
    i = 0
    while i < len(text):
        if state[i]:
            j = i
            while j < len(text) and state[j] == state[i]:
                j += 1
            span = text[i:j]
            inside_keep = any(a <= i < b for a, b in keep_ranges)
            # Parancs-behelyettesites idezojelen belul VEGREHAJTODIK -- a shell ott
            # visszalep parancs-kontextusba. Ezt sosem tekintjuk prozanak, kulonben
            # a mereskor 6 VALODI blokk veszett volna el (PORT="$(sed ... )" alak).
            # Az ertelmezo-heredoc TORZSEBEN a backtick es a $( nem parancs-
            # behelyettesites, hanem sima karakter egy Python/Node szovegben. A
            # kivetel ezert csak shell-kontextusban ervenyes.
            in_code_body = any(a <= i < b for a, b in code_ranges)
            runs_code = (not in_code_body) and ('$(' in span or chr(96) in span)
            if not inside_keep and not runs_code and re.search(r'\s', span):
                out.append((i, j))
            i = j
        else:
            i += 1
    return out


def _script_arg_ranges(text):
    """Az ertelmezonek -c/-e utan atadott idezett szkript tartomanyai: ez FUTO KOD.

    DESTRUNLINK1130 (Samu, #3259): a szkript-kapcsolo nem mindig az elso, es rovid kapcsolo-csoport vegen is allhat
    (`perl -ne '...'`, `perl -n -e '...'`, `bash -lc '...'`, `python3 -u -c '...'`). A kapcsolo-lanc vegigolvasva,
    az elso olyan kapcsolo utan, amely szkriptet var ES idezojel koveti, a szoveg kod.
    """
    out = []
    state = _quote_map(text)
    for m in re.finditer(r'(?<![\w-])(python3?|bash|sh|zsh|node|perl|ruby|php)(?=[ \t])', text):
        k = m.end()
        while True:
            while k < len(text) and text[k] in ' \t':
                k += 1
            f = re.match(r'--[A-Za-z][\w-]*|-[A-Za-z0-9]+', text[k:])
            if not f or state[k]:
                break
            flag = f.group(0)
            k += len(flag)
            takes_script = flag in SCRIPT_FLAGS or (not flag.startswith('--') and flag[-1] in 'ceEp')
            if not takes_script:
                continue
            j = k
            while j < len(text) and text[j] in ' \t':
                j += 1
            if j < len(text) and text[j] in ('"', "'"):
                j += 1
                e = j
                while e < len(text) and state[e]:
                    e += 1
                out.append((j, e))
            break
    # SHELLFLAGS1226: in a shell -e, -E and -p take no script, so `bash -e -c '...'` was left for prose above.
    return out + [(j, e) for j, e, _broken in _shell_c_ranges(text) if (j, e) not in out]


def _shell_c_ranges(text):
    """The quoted script of `bash -e -c '...'`: (start, end, does a line break stand in front of it)."""
    out, state = [], _quote_map(text)
    for m in _SHELL_C_RE.finditer(text):
        if not state[m.start()] and re.search(r'(?<!\S)(?:-\w*c|--command\b)', m.group(1)):
            j = e = m.end() + 1
            while e < len(text) and state[e]:
                e += 1
            out.append((j, e, '\\\n' in m.group(0)))
    return out


_SHELL_C_RE = re.compile(r"""(?<![\w-])(?:ba|z|da|k)?sh((?:(?:[ \t]|\\\n)+(?:[-+]\w*[oO](?:[ \t]|\\\n)+\w+|--(?:rcfile|init-file)[ \t]+[^\s-]\S*"""
                         r"""|--[a-z][\w-]*|--|[-+]\w+))+)(?:[ \t]|\\\n)+(?=['"])""")


# marveen #2482: a burkolok PARANCSSZTRINGJE is futo kod, nem proza. `flock FILE -c '...'`,
# `env -S '...'`, es a `watch` / `parallel` maradek szavai (shell-sztringkent futnak).
# A rovid alak OSSZEIRVA is (flock -c'...', env -S"...", egy rovid-kapcsolo-csoport vegen is),
# a hosszu alak = jellel vagy kulon szoban (Samu review, #2484).
_WRAP_CMDSTR_FLAG_RE = re.compile(
    r'(?<![\w-])(?:-[A-Za-z0-9]*[cS](?:[ \t]+)?|(?:--command|--split-string)(?:=|[ \t]+))(?=[\'"])')
_WRAP_CMDSTR_HEAD_RE = re.compile(r'(?<![\w-])(?:[^\s;|&]*/)?(?:flock|env)[ \t]')
_EVAL_RE = re.compile(r'(?<![\w./-])eval[ \t]+')
_WRAP_SHELL_RE = re.compile(r'(?<![\w-])(?:[^\s;|&]*/)?(?:watch|parallel)[ \t]')


def _wrapper_script_ranges(text):
    """A burkolok parancssztringjeinek tartomanyai (megtartando, nem proza)."""
    state = _quote_map(text)
    out = []

    def seg_start(pos):
        k = pos - 1
        while k >= 0:
            if not state[k] and text[k] in ';|&\n(`':
                return k + 1
            k -= 1
        return 0

    def quoted_from(k):            # k: a nyito idezojel indexe
        j = k + 1
        while j < len(text) and state[j]:
            j += 1
        return (k + 1, j)

    for m in _WRAP_CMDSTR_FLAG_RE.finditer(text):
        if state[m.start()]:
            continue
        head = text[seg_start(m.start()):m.start()]
        heads = list(_WRAP_CMDSTR_HEAD_RE.finditer(head))
        if not heads:
            continue
        # A kapcsolo a burkoloe, ne egy kesobbi parancse (`env X=1 grep -c '...'`): a burkolo
        # es a kapcsolo kozott csak kapcsolo, NAME=ertek, flocknal a lock-fajl (es egy
        # kapcsolo-ertek) allhat.
        last = heads[-1]
        wrapper = os.path.basename(last.group(0).strip())
        between = head[last.end():].split()
        loose = [w for w in between if not w.startswith('-')
                 and not re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', w)]
        if (wrapper == 'env' and loose) or (wrapper == 'flock' and len(loose) > 2):
            continue
        out.append(quoted_from(m.end()))
    for m in _EVAL_RE.finditer(text):
        if not state[m.start()] and text[m.end():m.end() + 1] in ('"', "'"):
            out.append(quoted_from(m.end()))
    for m in _WRAP_SHELL_RE.finditer(text):
        if state[m.start()]:
            continue
        k = m.end()
        while k < len(text) and (state[k] or text[k] not in ';|&\n'):
            if not state[k] and text[k] in ('"', "'") and k + 1 < len(text) and state[k + 1]:
                rng = quoted_from(k)
                out.append(rng)
                k = rng[1] + 1
                continue
            k += 1
    return out


def scannable(cmd, shell=False):
    """A parancs azon resze, amely TENYLEG lefut. Lasd a modul-fejlec 1-4. pontjat."""
    data, _code = _heredoc_body_ranges(cmd, shell)
    text = _blank_ranges(cmd, data)
    text = _blank_ranges(text, _comment_ranges(text))
    keep = _script_arg_ranges(text) + _wrapper_script_ranges(text)
    text = _blank_ranges(text, _prose_quote_ranges(text, keep, _foreign_ranges(cmd, shell)))   # in a shell body $(...) runs
    return text


def segments(text, foreign=()):
    """Logikai szegmensek (&&, ||, ;, |, ujsor, $(, backtick) -- IDEZOJEL-TUDATOSAN.

    A regi valtozat vakon vagott, ezert egy idezett grep-minta belsejeben levo '|'
    uj szegmenst nyitott, es a minta kovetkezo szava parancsnevnek latszott.
    """
    return [text[a:b] for _delims, a, b in _split_at(text, foreign)]


def _foreign_ranges(cmd, shell=False):
    """The heredoc bodies a NON-shell interpreter runs: `a&rm` is a set operation there, not a background job."""
    out = []
    for a, b in _heredoc_body_ranges(cmd, shell)[1]:
        opener = cmd[:max(0, a - 1)].rsplit('\n', 1)[-1]
        if re.search(r'\b(?:python[\d.]*|node|perl|ruby|php)\b', opener) and not re.search(r'\b(?:ba|z|da|k)?sh\b', opener):
            out.append((a, b))
    return out


def _command_marks(text, foreign=()):
    """COMMANDSTART1226: the same text, same length, with a ';' where a command starts that no DELIMS entry shows.

    Measured 2026-12-26 on the production gate: `rm -rf ~` passed after a background `&`, in `<(...)`, in a function
    body and in a case branch, because the word in front of it was read as the command. Marked are: a lone `&` (not `&&`,
    `>&`, `<&`, `&>`), `<(` and `>(`, the `()` of a function, and a `)` whose `(` is not in the same segment.
    """
    state = _quote_map(text)
    out, depth, i = list(text), 0, 0
    while i < len(text):
        two = text[i:i + 2]
        if state[i] or any(a <= i < b for a, b in foreign):
            i += 1
        elif two in ('&&', '||', '$('):
            depth, i = 0, i + 2
        elif two in ('<(', '>(', '()'):
            out[i:i + 2], depth, i = ';;', 0, i + 2
        elif text[i] in ';|\n`':
            depth, i = 0, i + 1
        elif text[i] == '&' and text[i - 1:i] not in ('>', '<') and two != '&>':
            out[i], depth, i = ';', 0, i + 1
        elif text[i] == '(':
            depth, i = depth + 1, i + 1
        elif text[i] == ')':
            if depth:
                depth -= 1
            else:
                out[i] = ';'
            i += 1
        else:
            i += 1
    return ''.join(out)


def _split_at(text, foreign=()):
    """The split of segments() with positions: [(delimiters before, start, end)], empty pieces dropped."""
    marked, state = _command_marks(text, foreign), _quote_map(text)
    out, start, i, delims = [], 0, 0, []

    def add(end):
        piece = text[start:end]
        if piece.strip():
            a = start + len(piece) - len(piece.lstrip())
            out.append((tuple(delims), a, a + len(piece.strip())))
            del delims[:]

    while i < len(text):
        hit = None if state[i] else next((d for d in DELIMS if marked.startswith(d, i)), None)
        if not hit:
            i += 1
            continue
        add(i)
        delims.append(hit)
        i += len(hit)
        start = i
    add(len(text))
    return out


def _quoted_substitutions(text, code_ranges=()):
    """The commands of the $(...) and `...` INSIDE double quotes: the shell runs them, the segment split skips quotes."""
    state, out, i = _quote_map(text), [], 0
    while i < len(text):
        if state[i] != 2 or any(a <= i < b for a, b in code_ranges) or text[i - 1:i] == '\\':
            i += 1
        elif text.startswith('$(', i) and not text.startswith('$((', i):
            out.append(_balanced_arg(text, i + 1))
            i += 2
        elif text[i] == '`':
            end = text.find('`', i + 1)
            out.append(text[i + 1:end if end > 0 else len(text)])
            i = end + 1 if end > 0 else len(text)
        else:
            i += 1
    return [c for c in out if c.strip()]


def _tokens(seg):
    """Idezojel-tudatos szavakra bontas. Elemek: (szoveg idezojel nelkul, volt-e benne
    idezojelen beluli szokoz)."""
    state = _quote_map(seg)
    toks, cur, had_space, i = [], [], False, 0
    while i < len(seg):
        ch = seg[i]
        if not state[i] and ch in ' \t':
            if cur:
                toks.append((''.join(cur), had_space))
                cur, had_space = [], False
            i += 1
            continue
        if not state[i] and ch in ('"', "'"):
            i += 1
            continue
        if state[i] and ch in ' \t':
            had_space = True
        cur.append(ch)
        i += 1
    if cur:
        toks.append((''.join(cur), had_space))
    return toks


# --- Burkolo-parancsok (dec196bb) --------------------------------------------
# A kapu a szegmens ELSO szavat nezi parancsnevnek. Enelkul minden burkolo, amely
# parancsot kap ARGUMENTUMKENT, atvinne mellette a tiltott parancsot:
#     ls /tmp | xargs <tiltott>          find . -exec <tiltott> {} ;
#     timeout 5 <tiltott> /tmp/x         bash -c "<tiltott> ..."
# Mind a tizenegy megmert alak a kapu KORABBI valtozatan is atment: ez nem regresszio
# volt, hanem kezdettol nyitva allo res. 3365 valos parancson megmerve a bovites 0 uj
# blokkot, 0 tort kontrollt es 0 elveszett blokkot hozott -- a koltseg MERT, nem becsult.
#
# A KORLAT, amit ki kell mondani: a beagyazott szkript vizsgalata CSAK EGY SZINTIG hat.
#     bash -c "<tiltott> -rf /tmp/x"              -> BLOKK
#     bash -c "bash -c \"<tiltott> -rf /tmp/x\""  -> ATENGED
# mert a token-kinyeres nem bontja vissza a visszaperjeles idezojel-vedest. Ez tehat a
# VELETLEN ellen ved, nem az elszant megkerules ellen -- ami illik a kapu jellegehez
# (egyuttmukodo agensek kormanyzasa), de ne higgye senki teljesnek.
# Tovabbra sem zarul: "ssh gep <tiltott>" -- az tavoli gepen fut, arra kulon szabaly
# kellene, nem burkolo-felismeres.
# SHELL-KULCSSZAVAK a parancsnev ELOTT. A `if rm -f /x; then ...` szegmens elso
# tokenje az `if`, ami nem tiltott parancsnev -- a kapu ezert a mogotte allo `rm`-et
# SOHA NEM NEZTE MEG. 2026-09-24-en merve az ELES kapun: `rm -f /tmp/x` -> exit 2,
# `if rm -f /tmp/x; then echo ok; fi` -> exit 0. A res azert sulyos, mert a hazi
# stilus (CLAUDE.md: "Minden ellenorzes if ... then ... else ... fi formaban") EPP
# ezt az alakot irja elo, tehat a leggyakoribb alak volt a vak folt.
# Az `if`/`while`/`!`/`{` elotag, a `fi`/`done`/`}` lezaro -- mindegyiket atlepjuk:
# a lezarok utan vagy nincs semmi, vagy a kovetkezo parancs all, es azt nezni kell.
_KEYWORDS = ('if', 'then', 'elif', 'else', 'fi', 'while', 'until', 'do', 'done',
             'case', 'esac', 'in', 'select', 'function', 'coproc',
             '!', '{', '}', '(', ')', '[[', ']]')
_FIND_EXEC = ('-exec', '-execdir', '-ok', '-okdir')
_SHELLS = ('sh', 'bash', 'zsh', 'dash', 'ksh')
# Explicit melysegkorlat a hurokvedelem (sub != cmd) MELLE. A mert maximalis melyseg 3;
# a korlat nem a mai viselkedes miatt kell, hanem hogy egy jovobeli valtoztatas se
# tudjon vegtelen rekurzioba futni. Tullepese BLOKK, nem atengedes: egy ennyire agyazott
# parancsot a kapu nem tud vegigkovetni, es amit nem lat at, azt nem engedi.
_MAX_NEST = 8

# ---- Burkolok: BURKOLONKENTI kapcsolo-ismeret (marveen #2482, ISSUE2482GATE1103) ----------
# A regi atlepes egyetlen lapos kapcsolo-tablaval (a xargs-ei) es egy szam-atlepessel dolgozott,
# a "lathatatlan" elotagok (env, time, command, exec) pedig EGYETLEN szot leptek at. Igy egy
# kapcsolo erteke (`ionice -c idle`, `stdbuf -o L`, `timeout --signal KILL`, `env -u FOO`),
# a flock lock-fajlja vagy a chroot gyokere lett "a parancs", es a mogotte allo torles rejtve
# maradt. Merve 2026-11-04-en a develop 0ae732db-n: 18 ilyen alak ment at.
#
# A szabaly most: minden burkolonak sajat leirasa van.
#   val   -- kapcsolok, amelyek ERTEKET kernek (rovidnel osszeirva is: -oL; hosszunal --x=v is)
#   flag  -- ertek nelkuli kapcsolok (es az OPCIONALIS erteku rovidek, amelyek csak osszeirva
#            visznek erteket: xargs -i[R], -e[EOF], -l[N])
#   ops   -- hany operandus all a parancs ELOTT (timeout: az idotartam, flock: a lock-fajl,
#            chroot: az uj gyoker)
#   cmd   -- kapcsolok, amelyek erteke egy PARANCSSZTRING (flock -c, env -S): ezt a kapu
#            ugyanugy vegignezi, mint egy `sh -c` szkriptet
#   nocmd -- kapcsolok, amelyek mellett nincs futtatott parancs (ionice -p PID, command -v)
#   shell -- a maradek szavak EGY shell-sztringkent futnak (watch -x nelkul, parallel)
# Ismeretlen kapcsolo: a kapu nem talalgat, BLOKKOL (fail-closed). Ugyanigy a vegtelen vagy
# tul hosszu burkolo-lanc.
_WRAPPERS = {
    'env': dict(val={'-u', '--unset', '-C', '--chdir', '-P'}, cmd={'-S', '--split-string'},
                flag={'-i', '--ignore-environment', '-0', '--null', '-v', '--debug',
                      '--block-signal', '--default-signal', '--ignore-signal',
                      '--list-signal-handling', '-'}),
    'time': dict(val={'-f', '--format', '-o', '--output'},
                 flag={'-p', '--portability', '-a', '--append', '-v', '--verbose', '-q', '--quiet'}),
    'command': dict(flag={'-p'}, nocmd={'-v', '-V'}),
    'exec': dict(val={'-a'}, flag={'-c', '-l'}),
    'nohup': dict(),
    'nice': dict(val={'-n', '--adjustment'}),
    'ionice': dict(val={'-c', '--class', '-n', '--classdata'}, flag={'-t', '--ignore'},
                   nocmd={'-p', '--pid', '-P', '--pgid', '-u', '--uid'}),
    'stdbuf': dict(val={'-i', '--input', '-o', '--output', '-e', '--error'}),
    'timeout': dict(val={'-s', '--signal', '-k', '--kill-after'},
                    flag={'--preserve-status', '--foreground', '-v', '--verbose'}, ops=1),
    'flock': dict(val={'-w', '--wait', '--timeout', '-E', '--conflict-exit-code'},
                  cmd={'-c', '--command'},
                  flag={'-s', '--shared', '-x', '-e', '--exclusive', '-u', '--unlock',
                        '-n', '--nb', '--nonblock', '-o', '--close', '-F', '--no-fork',
                        '--verbose'}, ops=1),
    'chroot': dict(val={'--userspec', '--groups'}, flag={'--skip-chdir'}, ops=1),
    'setsid': dict(flag={'-c', '--ctty', '-f', '--fork', '-w', '--wait'}),
    'unbuffer': dict(flag={'-p'}),
    'watch': dict(val={'-n', '--interval', '-q', '--equexit', '-s', '--shotsdir'},
                  flag={'-d', '--differences', '-g', '--chgexit', '-t', '--no-title', '-b',
                        '--beep', '-e', '--errexit', '-c', '--color', '-C', '--no-color',
                        '-p', '--precise', '-w', '--no-wrap', '-r', '--no-rerun', '-x', '--exec'},
                  shell=True),
    'xargs': dict(val={'-a', '--arg-file', '-d', '--delimiter', '-E', '-I', '-L', '-n',
                       '--max-args', '-P', '--max-procs', '-s', '--max-chars',
                       '--process-slot-var', '-J', '-R', '-S'},
                  flag={'-0', '--null', '-o', '--open-tty', '-p', '--interactive', '-r',
                        '--no-run-if-empty', '-t', '--verbose', '-x', '--exit', '--show-limits',
                        '-i', '--replace', '-e', '--eof', '-l', '--max-lines'}),
    'parallel': dict(val={'-j', '--jobs', '-n', '--max-args', '-N', '--max-replace-args',
                          '-I', '--halt', '--colsep', '-a', '--arg-file', '-d', '--delimiter',
                          '--delay', '--timeout', '-S', '--sshlogin', '--joblog', '--results',
                          '--tmpdir', '--retries', '-L', '--max-lines', '-E', '--memfree',
                          '--load', '--tagstring', '--workdir', '--wd'},
                     flag={'-k', '--keep-order', '-X', '-m', '-q', '--quote', '--tag', '--pipe',
                           '-0', '--null', '-v', '--dry-run', '--will-cite', '--bar',
                           '--progress', '--eta', '-u', '--ungroup', '--line-buffer', '-r',
                           '--no-run-if-empty', '--lb', '--group'},
                     shell=True),
}
# A regi nevek: a heredoc-ertelmezo-felismeres (fent) ezt a halmazt hasznalja.
_TRANSPARENT = ('exec', 'command', 'time', 'nohup', 'env')
_PREFIX_WRAPPERS = tuple(w for w in _WRAPPERS if w not in _TRANSPARENT)
# Ennel hosszabb burkolo-lancot a kapu nem kovet: blokk, nem "nincs parancs".
_MAX_WRAP_CHAIN = 16


def _bare_tokens(seg):
    return [(t, sp) for t, sp in _tokens(seg.replace('(', ' ')) if t]


def _wrap_unknown(base, opt):
    block('A burkolo (%s) kapcsolojat (%s) a kapu nem ismeri, ezert nem tudja eldonteni, '
          'melyik szo a futtatott parancs, es nem engedi at. Irjad a parancsot a burkolo '
          'nelkul, vagy ismert kapcsoloval.' % (base, opt[:40]))


def _parse_wrapper(toks, i, base, scripts):
    """A burkolo (toks[i]) utani parancs indexe, a burkolo SAJAT kapcsolo-leirasa szerint.

    None: nincs futtatott parancs (pl. `ionice -p PID`, `command -v x`, a parancs hianyzik).
    A parancssztringet hordozo kapcsolok erteket a `scripts` listaba gyujti. Ismeretlen
    kapcsolo eseten blokkol.
    """
    spec = _WRAPPERS[base]
    val, flag = spec.get('val', set()), spec.get('flag', set())
    cmd, nocmd = spec.get('cmd', set()), spec.get('nocmd', set())
    ops = spec.get('ops', 0)
    j = i + 1
    while j < len(toks):
        t = toks[j][0]
        if t == '--':
            j += 1
            break
        if not t.startswith('-') or t == '-' and t not in flag:
            break
        if t == '-':                      # env - (ures kornyezet)
            j += 1
            continue
        if base == 'nice' and re.match(r'^-[0-9]+$', t):    # regi alak: nice -10 CMD
            j += 1
            continue
        if t.startswith('--'):
            name, eq, value = t.partition('=')
            if name in nocmd:
                return None
            if name in cmd:
                if eq:
                    scripts.append(value)
                    j += 1
                elif j + 1 < len(toks):
                    scripts.append(toks[j + 1][0])
                    j += 2
                else:
                    return None
                continue
            if name in val:
                j += 1 if eq else 2
                continue
            if name in flag:
                j += 1
                continue
            _wrap_unknown(base, t)
            return None           # block() mar kilepett; ide csak egy hibas block() jut
        # rovid kapcsolo(k): egyenkent, osszeirva is (-0r, -oL, -n5)
        k = 1
        consumed_next = False
        while k < len(t):
            o = '-' + t[k]
            if o in nocmd:
                return None
            if o in cmd:
                rest = t[k + 1:]
                if rest:
                    scripts.append(rest)
                elif j + 1 < len(toks):
                    scripts.append(toks[j + 1][0])
                    consumed_next = True
                else:
                    return None
                break
            if o in val:
                if k + 1 == len(t):       # az ertek a kovetkezo szo
                    consumed_next = True
                break                     # kulonben a szo maradeka az ertek
            if o in flag:
                if base == 'xargs' and o in ('-i', '-e', '-l'):
                    break                 # opcionalis, csak osszeirva vitt ertek
                k += 1
                continue
            _wrap_unknown(base, t)
            return None           # ld. fent
        j += 2 if consumed_next else 1
    # a parancs elotti operandusok (timeout: idotartam, flock: lock-fajl, chroot: gyoker)
    for _ in range(ops):
        if j >= len(toks):
            return None
        j += 1
    if base == 'flock' and j < len(toks):
        t = toks[j][0]
        if t in ('-c', '--command'):
            if j + 1 < len(toks):
                scripts.append(toks[j + 1][0])
            return None
        if t.startswith('--command='):          # flock FILE --command='...'
            scripts.append(t[len('--command='):])
            return None
        if t.startswith('-c') and len(t) > 2:   # flock FILE -c'...' (osszeirva)
            scripts.append(t[2:])
            return None
    if j >= len(toks):
        return None
    if spec.get('shell') and not (base == 'watch' and any(
            toks[x][0] in ('-x', '--exec') for x in range(i + 1, j))):
        # A maradek szavak egy shell-sztringkent futnak (watch 'rm -rf x'): a kapu a
        # teljes sztringet is vegignezi, nem csak az elso szot.
        rest = [toks[x][0] for x in range(j, len(toks)) if toks[x][0] != ':::']
        if base == 'parallel' and ':::' in [toks[x][0] for x in range(j, len(toks))]:
            rest = [toks[x][0] for x in range(j, len(toks))]
            rest = rest[:rest.index(':::')]
        if rest:
            scripts.append(' '.join(rest))
    return j


def _wrapper_walk(toks):
    """(a szegmens tenyleges parancsnevenek indexe, a burkolok parancssztringjei).

    A kornyezeti hozzarendelesek (FOO=bar), a kulcsszavak es a burkolok (env, time, xargs,
    timeout, flock, ...) atlepesre kerulnek, a burkolo SAJAT kapcsolo-leirasa szerint.
    """
    scripts = []
    i = 0
    for _ in range(_MAX_WRAP_CHAIN):
        while i < len(toks) and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', toks[i][0]):
            i += 1
        if i >= len(toks):
            return None, scripts
        base = os.path.basename(toks[i][0])
        if toks[i][0] in _KEYWORDS and not toks[i][1]:
            i += 1
            continue
        # DESTRUNLINK1130 (Samu): a multicall binary runs its next word as the command, so `busybox sh -c`,
        # `busybox env rm` and `busybox xargs unlink` are walked like the bare forms.
        if base in MULTICALL_CMDS and not toks[i][1] and i + 1 < len(toks) and not toks[i + 1][0].startswith('-'):
            i += 1
            continue
        if base in _WRAPPERS and not toks[i][1]:
            nxt = _parse_wrapper(toks, i, base, scripts)
            if nxt is None:
                return None, scripts
            i = nxt
            continue
        return i, scripts
    block('Tul hosszu burkolo-lanc (legalabb %d elem): a kapu nem koveti vegig, ezert nem '
          'engedi at.' % _MAX_WRAP_CHAIN)
    return None, scripts


def command_index(toks):
    """A szegmens TENYLEGES parancsnevenek indexe, a burkolokon atlatva. None, ha nincs."""
    return _wrapper_walk(toks)[0]


def _sub_scripts(toks, idx):
    """A szegmens shell-parancsanak -c kapcsoloval atadott szkriptje(i); az `eval` osszes szava egy szkript."""
    if idx is not None and toks[idx][0] == 'eval':
        return [' '.join(t for t, _sp in toks[idx + 1:])]
    if idx is None or os.path.basename(toks[idx][0]) not in _SHELLS:
        return []
    out, takes, words = [], False, iter([t for t, _sp in toks[idx + 1:]])
    for k in range(idx + 1, len(toks)):
        if toks[k][0] in ('-c', '--command') and k + 1 < len(toks):
            out.append(toks[k + 1][0])
            break
    for w in words:                          # SHELLFLAGS1226: -ec, -c -e, -c --: the script is the first word that is no option
        takes = takes or bool(re.match(r'^(-\w*c\w*|--command)$', w))
        if re.match(r'^([-+]\w*[oO]|--rcfile|--init-file)$', w):
            next(words, None)
        elif w[:1] not in ('-', '+'):
            return out + ([w] if takes and w not in out else [])
    return out


_ANSI_RE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|(.))", re.S)
_REDIR_OP_RE = re.compile(r'<<<|<<-?|>>|<>|[<>][&|]?')


def _ansi(m):
    if m.group(5):
        return {'n': '\n', 't': '\t', 'r': '\r', 'a': '\a', 'b': '\b', 'f': '\f', 'v': '\v', 'e': '\x1b', 'E': '\x1b'}.get(m.group(5), m.group(5))
    code = int(m.group(1) or m.group(2) or m.group(3) or m.group(4), 8 if m.group(4) else 16)
    return chr(code) if code < 0x110000 else ''


def _subst_end(text, i):
    """The position after the `)` that closes the `(` at i; a parenthesis in quotes closes nothing."""
    depth, quoted, n = 0, [], len(text)
    while i < n:
        c = text[i]
        if c == '\\':
            i += 1
        elif c == '"':
            if quoted and quoted[-1] == depth:
                quoted.pop()
            else:
                quoted.append(depth)
        elif quoted and quoted[-1] == depth and not text.startswith('$(', i):
            pass
        elif c == "'":
            i = text.find("'", i + 1)
            if i < 0:
                return n
        elif c == '$' and text.startswith('$(', i):
            depth, i = depth + 1, i + 1
        elif c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    return n


def _heredoc_substs(cmd):
    """HEREDOCSUBST1226: the scripts that the shell runs while it writes the body of a heredoc with a bare delimiter (`<<EOF`).

    `$(...)` and a backtick run there, inside quotes too; `\\$(` does not, and nothing runs in the body of `<<'EOF'`. The shell joins
    the lines that end in a backslash before it looks for the delimiter: `x \\` + `EOF` ends no body, and in bash `EO\\` + `F` does.
    """
    bodies, _plain, opens = _shell_lex(cmd)[:3]
    out, line, after = [], None, 0
    for (a, b, _runs), (opener, at, end, _eol, ticks) in zip(bodies, opens):
        if opener == line:
            a = after                                       # the second body of one line starts where the first one ends
        elif at < after:
            continue                                        # inside a body that is longer than _shell_lex reads it
        line, after = opener, b
        dash = cmd.startswith('<<-', at)
        bare = not re.search(r'[\\\'"]', cmd[at:end].replace('\\\n', ''))       # a joined line quotes nothing
        word = _heredoc_word(cmd, at + 2 + dash + len(re.match(r'[ \t]*', cmd[at + 2 + dash:end]).group()))[0]
        i, stop = a, len(cmd)
        while i < len(cmd):
            e = _JOINED_LINE_RE.match(cmd, i).end() if bare else cmd.find('\n', i)
            e = len(cmd) if e < 0 else e
            here = cmd[i:e].replace('\\\n', '') if bare else cmd[i:e]
            i, was = e + 1, i
            if (here.lstrip('\t') if dash else here) == word:
                stop, after = was, i
                break
        else:
            after = len(cmd)
        if bare:
            body = cmd[a:max(stop, b)]
            out += _body_substs(body)
            # Backticks take one backslash from `\\$(` before the heredoc is read. Nested ones take more: read every level.
            for level in range((_MAX_TICKS if '\\`' in cmd[:at] else 1) if ticks else 0):
                was, body = body, _in_backticks(body)
                if body == was:
                    break
                if level == _MAX_TICKS - 1:
                    block('Heredoc tobb mint %d szintu backtickben: a kapu nem bontja tovabb, ezert nem engedi at.' % (_MAX_TICKS - 1))
                out += _body_substs(body)
            if after < b:
                out.append(cmd[after:b])
    return [s for s in out if s.strip()]


_MAX_TICKS = 7
_JOINED_LINE_RE = re.compile(r'(?:[^\\\n]+|\\.|\\\Z)*', re.S)


def _in_backticks(text):
    """`text` as the shell reads it when it stands between backticks."""
    return re.sub(r'\\([$`\\])', r'\1', text)


def _subst_close(text, i):
    """The position after the `)` that closes the `$(` before i. Unlike _subst_end it knows `$'\\')'`, `${X:-)}` and "`echo ")"`"."""
    stack, n = ['('], len(text)
    while i < n:
        c, ctx = text[i], stack[-1]
        quoted = ctx in ('"', '"{')
        if c == '\\':
            i += 1
        elif c == '"':
            stack.pop() if ctx == '"' else stack.append('"')
        elif c == "'" and not quoted:
            ansi = text[i - 1] == '$'
            i += 1
            while i < n and text[i] != "'":
                i += 2 if ansi and text[i] == '\\' else 1
        elif text.startswith('$(', i):
            stack.append('(')
            i += 1
        elif text.startswith('${', i):
            stack.append('"{' if quoted else '{')
            i += 1
        elif c == '`':
            stack.pop() if ctx == '`' else stack.append('`')
        elif c == '}' and ctx in ('{', '"{'):
            stack.pop()
        elif c == '(' and ctx == '(':
            stack.append('(')
        elif c == ')' and ctx == '(':
            stack.pop()
            if not stack:
                return i + 1
        i += 1
    return n


def _body_substs(body):
    """The scripts of the `$(...)` and backticks in a heredoc body."""
    body = re.sub(r'\\(.)', lambda m: '' if m.group(1) == '\n' else m.group(), body, flags=re.S)
    out, i, open_ended, extra, arith = [], 0, 0, 0, _arith_ends(body)
    while i < len(body):
        if body[i] == '\\':
            i += 2
        elif body.startswith('$(', i):
            e = _subst_end(body, i + 1)
            script = body[i + 2:e - 1] if body[e - 1] == ')' else body[i + 2:e]
            close = max(e, _subst_close(body, i + 2))
            wide = body[i + 2:close - 1]
            if e < len(body) and i + 1 not in arith and (close == len(body) or re.search(r'(?:^|[\s;|&()`])(?:#|case\s)|<<', wide)):
                # A `)` in a comment, a `case` or a heredoc may not be the end: read on to the end of the body.
                script, open_ended = body[i + 2:], open_ended + 1
                if open_ended > 5:
                    block('Tobb mint 5 olyan $(...) egy heredoc torzseben, amelynek a veget a kapu nem tudja eldonteni: nem engedi at.')
            elif close > e:
                extra += len(wide)
                if extra > 2 * len(body) + 2000:             # nested ones: every level reads the rest again
                    block('Tul sok egymasba agyazott, nehezen zarhato $(...) egy heredoc torzseben: a kapu nem olvassa vegig, nem engedi at.')
                out.append(wide)
            out.append(script)
            i = e
        elif body[i] == '`':
            e = i + 1
            while e < len(body) and body[e] != '`':
                e += 2 if body[e] == '\\' else 1
            out.append(_in_backticks(body[i + 1:e]))
            i = e + 1
        else:
            i += 1
    return out


def _shell_words(text):
    """SHELLWORDS1226: the simple commands of `text`, each as the list of words the shell makes of it.

    `b\\ash`, `'-c'`, `$'ls\\n...'` and `'ls'"; ..."` are one word each, without their quotes. A redirection is no word. An operator, a
    line end, a parenthesis or a backtick ends a command. A `$(...)` in double quotes stays in its word as it is.
    """
    cmds, words, cur, target, i, n = [], [], None, False, 0, len(text)

    def word():
        nonlocal cur, target
        if cur is not None and not target:
            words.append(''.join(cur))
        if cur is not None:
            cur, target = None, False

    def command():
        nonlocal words, target
        word()
        target = False
        if words:
            cmds.append(words)
            words = []

    while i < n:
        c = text[i]
        if c in ' \t':
            word()
            i += 1
        elif c in '\n;|()`' or (c == '&' and text[i + 1:i + 2] != '>'):
            command()
            i += 1
        elif c in '<>&':
            if cur is not None and ''.join(cur).isdigit():
                cur = None
            word()
            i, target = _REDIR_OP_RE.match(text, i + (c == '&')).end(), True
        elif c == '#' and cur is None:
            e = text.find('\n', i)
            i = n if e < 0 else e
        elif text.startswith('\\\n', i):
            i += 2
        elif c == '\\':
            cur = (cur or []) + [text[i + 1:i + 2]]
            i += 2
        elif text.startswith("$'", i):
            e = i + 2
            while e < n and text[e] != "'":
                e += 2 if text[e] == '\\' else 1
            cur = (cur or []) + [_ANSI_RE.sub(_ansi, text[i + 2:e])]
            i = e + 1
        elif c == "'":
            e = text.find("'", i + 1)
            e = n if e < 0 else e
            cur = (cur or []) + [text[i + 1:e]]
            i = e + 1
        elif c == '"' or text.startswith('$"', i):
            cur, i = cur or [], i + 1 + (c == '$')
            while i < n and text[i] != '"':
                step = 1
                if text[i] == '\\' and text[i + 1:i + 2] in ('$', '`', '"', '\\', '\n'):
                    cur.append(text[i + 1].strip('\n'))
                    i += 2
                    continue
                if text.startswith('$(', i):
                    step = _subst_end(text, i + 1) - i
                elif text[i] == '`':
                    e = text.find('`', i + 1)
                    step = (n if e < 0 else e + 1) - i
                cur.append(text[i:i + step])
                i += step
            i += 1
        else:
            cur = cur if cur is not None else []
            cur.append(c)
            i += 1
    command()
    return cmds


def _is_shell(word):
    return _program(word) in _SHELLS or bool(re.match(r'\$\{?(?:SHELL|BASH)\b', word))


def _command_scripts(words):
    """The scripts that a command, as a list of words, gives to a shell: `bash -oc pipefail '...'`, `find -exec sh -c '...'`, `su -c '...'`, `eval`."""
    k = 0
    while k < len(words) and (words[k] in _KEYWORDS or re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', words[k])):
        k += 2 if words[k] == 'function' else 1
    name, args = (_program(words[k]), words[k + 1:]) if k < len(words) else ('', [])
    if name == 'eval':
        return [' '.join(args)]
    if name == 'find':
        starts = [j + 1 for j, w in enumerate(args) if w in _FIND_EXEC]
        return [s for j in starts for s in _command_scripts(args[j:])]
    if name in _WRAPPERS or name == 'busybox':
        inner = next((j for j, w in enumerate(args) if _is_shell(w) or _program(w) in ('eval', 'find', 'su', 'runuser', 'fish')), None)
        return [] if inner is None else _command_scripts(args[inner:])
    if name in ('su', 'runuser', 'fish'):    # these take the word after -c, or what is glued to it
        out = []
        for j, w in enumerate(args):
            m = re.match(r'^(?:--(?:session-|init-)?command(?:=(.*))?|-[A-Za-bd-z]*[cC](.*))$', w, re.S)
            if m:
                out.append(m.group(1) or m.group(2) or ''.join(args[j + 1:j + 2]))
        return out
    if k >= len(words) or not _is_shell(words[k]):       # a bare `function` (`grep 'a|function (b)'`): k is past the end
        return []
    takes, rest = False, iter(args)
    for w in rest:
        if w[:1] not in ('-', '+'):
            return [w] if takes else []
        if w.startswith('--'):
            if w in ('--rcfile', '--init-file'):
                next(rest, None)
            continue
        takes = takes or 'c' in w
        for _o in re.findall('[oO]', w):
            next(rest, None)                 # -oc pipefail '...'
    return []


# TAILCHECK1226: the programs that the gate judges, and the commands whose arguments are data (text, names, patterns), not a command.
_JUDGED = BANNED_CMDS | RM_LIKE_CMDS | set(_SHELLS) | {'find', 'git', 'gh', 'rsync', 'eval', 'su', 'runuser', 'fish', 'xargs', 'parallel'}
_DATA_HEADS = _NAME_ONLY | BANNED_CMDS | RM_LIKE_CMDS | {
    'for', 'case', 'select', 'ls', 'man', 'which', 'type', 'whereis', 'whence', 'hash', 'test', '[', '[[', 'export', 'local', 'read', 'declare',
    'typeset', 'set', 'unset', 'return', ':', 'true', 'cd', 'pgrep', 'pkill', 'killall', 'brew', 'diff', 'cmp', 'cp', 'touch', 'mkdir', 'chmod', 'stat', 'file', 'ln', 'du',
    'md5', 'shasum', 'open', 'basename', 'dirname', 'rsync', 'say', 'security', 'claude'}
_PLAIN_WORD_RE = re.compile(r'[\w@%+=:,./~*?\[\]{}$^!-]+')
_BRACE_RE = re.compile(r'([^{}]*)\{([^{}]*,[^{}]*)\}(.*)', re.S)
_MAX_TAILS = 64                              # judged programs in one command; past that it is refused, not walked for minutes
_tails_seen = set()                          # the tails of this command that passed: nested wrappers have the same ones


def _command_line(words):
    """The words as a command line that reads back as the same words. In a word without white space a `~`, a `$X` or a wildcard is left to
    expand, quoted or not: that is the stricter reading. Single quotes, so a script with a heredoc in it stays as it was."""
    out = []
    for w in words:
        if not _PLAIN_WORD_RE.fullmatch(w):
            home = re.match(r'(?:~[\w.-]*/)?', w).group()
            parts = [w[len(home):]] if re.search(r'\s', w) else re.split(r'(\$(?:\w+|\{\w+\}))', w[len(home):])
            w = home + ''.join(p if i % 2 else "'" + p.replace("'", "'\\''") + "'" for i, p in enumerate(parts))
        out.append(w)
    return ' '.join(out)


def _dollar_names(text):
    """The program names of `text` that are written with a `$'...'` or `$"..."`: `$'rm'`, which the walk takes for a variable."""
    if "$'" not in text and '$"' not in text:
        return set()
    words = [_shell_words(t) for t in re.split(r'[\s;|&()`<>]+', text) if "$'" in t or '$"' in t]
    return {_program(w[0][0]) for w in words if w} & _JUDGED


def _data_word(args, j, name):
    """Is args[j] the text of a data command behind the wrapper: `env X=1 grep -c 'a b'`, `wrap node -e '...'` (that code is judged as code)?

    Not when a flag stands before that command: it may be the value of the flag (`tmux new -s git 'rm -rf x'`). Never for ssh: the far shell reads the words again.
    """
    i = j - 1
    while i >= 0 and args[i][:1] == '-':
        i -= 1
    return i >= 0 and _program(name) != 'ssh' and os.path.basename(args[i]) in _NAME_ONLY and (i == 0 or args[i - 1][:1] != '-')


def _tail_scripts(words, dollar_names):
    """TAILCHECK1226: what an unknown command may run: `caffeinate -i rm -rf x`, `tmux new -d 'rm -rf x'`, `ssh h rm -rf x`.

    There is no list of wrappers. Behind every command that is not known to take data, the line from a judged program on is a command, and
    a word with white space in it is a script. The shortest tail comes first, so a chain of wrappers is not walked twice.
    """
    k = 0
    while k < len(words) and (words[k] in _KEYWORDS or re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', words[k])):
        k += 1
    if k == len(words):
        return []
    name, args = os.path.basename(words[k]), words[k + 1:]
    m = _BRACE_RE.fullmatch(words[k])
    if m:                                    # {rm,-rf,x}
        return [_command_line([m.group(1) + part + m.group(3) for part in m.group(2).split(',')] + args)]
    out = [_command_line(words[k:])] if _program(name) in dollar_names else []
    if _program(name) == 'find':
        return out + [s for j, w in enumerate(args) if w in _FIND_EXEC for s in _tail_scripts(args[j + 1:], dollar_names)]
    if name in _DATA_HEADS or _is_shell(words[k]) or (name == 'command' and re.match(r'-\w*[vV]', ' '.join(args))):     # command -v rm mv: only asks
        return out
    if name == 'command':                    # what follows stands where a command stands: command {rm,-rf,x}
        return out + _tail_scripts(args[next((j for j, w in enumerate(args) if w[:1] != '-'), len(args)):], dollar_names | _JUDGED)
    judged = [j for j, w in enumerate(args[:-1]) if _program(w) in _JUDGED or _program(w) in HOOKS_MUTATORS]
    if len(judged) > _MAX_TAILS:
        block('Tul sok parancsnev egyetlen parancs argumentumai kozott (%d): a kapu nem tudja vegigkovetni, ezert nem engedi at.' % len(judged))
    for j in range(len(args) - 1, -1, -1):
        w = args[j]
        if j in judged:
            out.append(_command_line(args[j:]))
        elif re.search(r'\s', w.strip()) and not _data_word(args, j, name):
            glued = re.match(r'(?:--?[\w-]+=|-[A-Za-z])(.*)', w, re.S)      # --command='rm -rf x', -c'rm -rf x'
            out += [w] + ([glued.group(1)] if glued else [])
    return out


# OPENFORMS (48484f3f): forms that the readings above take for data or cannot follow. Each reader only adds: what it returns is
# checked too, and what it cannot follow it leaves alone.
def _command_word(words):
    """The index of the command word: behind the keywords and the assignments."""
    k = 0
    while k < len(words) and (words[k] in _KEYWORDS or re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', words[k])):
        k += 2 if words[k] == 'function' else 1
    return k


def _run_word(words, names, version=False):
    """The index of the first word that runs one of `names`, the command word or behind a command that does not take data; None if none."""
    k = _command_word(words)
    for j in range(k, len(words)):
        name = _program(words[j])
        if (name.rstrip('.0123456789') if version else name) in names:
            return j if j == k or _program(words[k]) not in _DATA_HEADS else None
    return None


def _interpreter_words(commands):
    """The code that `python3.12 -c`, `python3 '-c'` or `perl -ne` takes, read from the words of the command."""
    out = {}
    for words in commands:
        j = _run_word(words, ('python', 'node', 'perl', 'ruby', 'php'), version=True)
        if j is None:
            continue
        flag = False
        for i in range(j + 1, len(words)):
            w = words[i]
            if w == '--' or not (w.startswith('-') or flag):      # the script file: what follows are its arguments
                break
            flag = w.startswith('-')
            if not flag:
                continue
            if w.startswith('--'):
                name, eq, value = w.partition('=')
                if name in ('--eval', '--print', '--command'):
                    out[value if eq else ''.join(words[i + 1:i + 2])] = None
                continue
            m = re.match(r'-[A-Za-z0-9]*?[ceEpr](.*)', w, re.S)
            if m:
                out[m.group(1)] = None
                if w[-1] in 'ceEpr':
                    out[''.join(words[i + 1:i + 2])] = None
    # whole comment lines do not run, the same rule as in interpreter_payloads
    return [p for p in (_blank_ranges(p, _comment_ranges(p)) for p in out) if p.strip()]


def _alias_scripts(commands):
    """`alias x='rm -rf ~'`: the text is a script, and so is the text with the arguments where `x` stands as a command later."""
    aliases, out = {}, {}
    for words in commands:
        k = _command_word(words)
        if words[k:k + 1] and words[k] in ('builtin', 'command'):
            k += 1
        if k >= len(words):
            continue
        if words[k] == 'alias':
            for w in words[k + 1:]:
                name, eq, value = w.partition('=')
                if eq and not name.startswith('-'):
                    aliases[name], out[value] = value, None
        elif words[k] in aliases:
            out[aliases[words[k]] + ' ' + _command_line(words[k + 1:])] = None
            if len(out) > _MAX_TAILS:
                block('Tul sok alias-hasznalat egy parancsban: a kapu nem tudja vegigkovetni, ezert nem engedi at.')
    return list(out)


_POSITIONAL_RE = re.compile(r'"\$(?:\{([0-9@*])\}|([0-9@*]))"|\$(?:\{([0-9@*])\}|([0-9@*]))')
_MAX_FILLED = 200000                       # characters of filled-in scripts in one command; past that they are not written out


def _positional_scripts(commands):
    """`bash -c '$0 -rf ~' rm` and `set -- rm -rf ~; "$@"`: the script with the positional parameters filled in."""
    out, outer, spent = {}, [], 0

    def fill(script, values, size):
        nonlocal spent
        count = len(_POSITIONAL_RE.findall(script))
        if not count or not values or spent + len(script) + count * size > _MAX_FILLED:
            return

        def one(m):
            quoted = m.group(1) or m.group(2)
            n = quoted or m.group(3) or m.group(4)
            found = values[1:] if n in '@*' else values[int(n):int(n) + 1]
            if found == [None]:
                return m.group()
            return _command_line(found) if quoted else ' '.join(found)
        filled = _POSITIONAL_RE.sub(one, script)
        spent += len(filled)
        out[filled] = None

    outer_size = 0
    for words in commands:
        k = _command_word(words)
        if words[k:k + 1] == ['set']:
            rest = words[k + 1:]
            if '--' in rest or rest[:1] and rest[0][:1] not in ('-', '+'):
                outer = [None] + rest[rest.index('--') + 1 if '--' in rest else 0:]
                outer_size = sum(len(w) + 1 for w in outer[1:])
            continue
        if words[k:] and words[k].startswith('$'):
            fill(' '.join(words[k:]), outer, outer_size)
        for script in _command_scripts(words):
            if _POSITIONAL_RE.search(script):
                args = words[words.index(script) + 1:] if script in words else []
                fill(script, args, sum(len(w) + 1 for w in args))
                fill(script, outer, outer_size)
    return list(out)


_RANGE_RE = re.compile(r'(-?\d{1,18}|[A-Za-z])\.\.(-?\d{1,18}|[A-Za-z])(?:\.\.(-?\d{1,18}))?')
_MAX_BRACE_WORDS = 64
_ASSIGNED_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*=')
_MAX_BRACE_WORD = 256                      # a longer command word is not expanded


def _brace_group(word, strict=True):
    """The first brace group of `word` that expands: (start, end, alternatives), or None. A range over the limit is refused when
    `strict`, else it is no group."""
    opened, best = [], None
    for i, c in enumerate(word):
        if c == '{':
            opened.append((i, [], word[i - 1:i] == '$'))         # `${x}` is a variable, not a group
        elif c == ',' and opened:
            opened[-1][1].append(i)
        elif c == '}' and opened:
            a, commas, variable = opened.pop()
            if variable or best and best[0] < a:
                continue
            if commas:
                best = (a, i, [word[s + 1:e] for s, e in zip([a] + commas, commas + [i])])
                continue
            m = _RANGE_RE.fullmatch(word, a + 1, i)
            if not m or m.group(1).isalpha() != m.group(2).isalpha():
                continue
            number = str if m.group(1).isalpha() else int
            lo, hi = [ord(x) if number is str else number(x) for x in m.groups()[:2]]
            step = abs(int(m.group(3) or 1)) or 1
            step = step if hi >= lo else -step
            if (hi - lo) // step >= _MAX_BRACE_WORDS:
                if not strict:
                    continue
                _brace_refused()
            best = (a, i, [chr(x) if number is str else str(x) for x in range(lo, hi + (1 if step > 0 else -1), step)])
    return best


def _brace_refused():
    block('A kapcsos zarojeles parancsnev tobb mint %d szot ad: a kapu nem koveti vegig, ezert nem engedi at.' % _MAX_BRACE_WORDS)


def _brace_scripts(commands):
    """`{r..r}m -rf x`, `{{r,},}m -rf x`: the command with the braces of its command word expanded."""
    out = {}
    for words in commands:
        k, strict = _command_word(words), True
        if words[k:] and _program(words[k]) in _WRAPPERS:
            at = k + 1
            k = next((j for j in range(at, len(words)) if '{' in words[j] and not _ASSIGNED_RE.match(words[j])), len(words))
            # `time mkdir -p d/{1..80}`: an argument of the command behind the wrapper may be a long list
            strict = all(re.match(r'-|[\d.]+[smhd]?$', w) or _ASSIGNED_RE.match(w) or _program(w) in _WRAPPERS for w in words[at:k])
        if k >= len(words) or '{' not in words[k] or len(words[k]) > _MAX_BRACE_WORD:
            continue
        done, todo = [], [words[k]]
        while todo:                                              # left to right, as the shell lists them
            word = todo.pop()
            group = _brace_group(word, strict)
            if group is None:
                done.append(word)
                continue
            a, e, alternatives = group
            todo += [word[:a] + x + word[e + 1:] for x in reversed(alternatives)]
            if len(todo) + len(done) > _MAX_BRACE_WORDS:
                if strict:
                    _brace_refused()
                done = [words[k]]
                break
        if done != [words[k]]:
            out[_command_line([w for w in done if w] + words[k + 1:])] = None
    return list(out)


_SSH_OPTION_RE = re.compile(r'-[46AaCfGgKkMNnqsTtVvXxYy]*o(.*)', re.S)
_SSH_LOCAL_RE = re.compile(r'\s*(?:(?:proxycommand|localcommand|knownhostscommand)(?:\s*=\s*|\s+)|match\b.*?\bexec(?:\s*=\s*|\s+))(.*)', re.I | re.S)


def _ssh_scripts(commands):
    """`ssh -o ProxyCommand='rm -rf x' h`: the options whose text runs on this machine."""
    out = {}
    for words in commands:
        j = _run_word(words, ('ssh', 'scp', 'sftp'))
        for i in range(len(words) if j is None else j + 1, len(words)):
            flag = _SSH_OPTION_RE.fullmatch(words[i])
            option = flag and _SSH_LOCAL_RE.match(flag.group(1) or ''.join(words[i + 1:i + 2]))
            if option:
                text = option.group(1).strip()
                end = text.find(text[0], 1) if text[:1] in ('"', "'") else -1
                out[text[1:end] if end > 0 else text] = None
    return list(out)


def _git_alias_scripts(commands):
    """`git -c alias.x='push -f'`, `git config alias.x '!rm -rf y'`, `gh alias set x 'repo delete'`: what the alias runs."""
    out, known = {}, {}

    def add(program, text, args=(), shell=False):
        line = text.lstrip('!') if shell or text.startswith('!') else program + ' ' + text
        out[' '.join([line] + ([_command_line(args)] if args else []))] = None

    for words in commands:
        j = _run_word(words, ('git', 'gh'))
        if j is None:
            continue
        if _program(words[j]) == 'gh':
            if words[j + 1:j + 3] == ['alias', 'set']:
                pos = [w for w in words[j + 3:] if not w.startswith('-')]
                if len(pos) > 1:
                    add('gh', pos[1], shell='--shell' in words or '-s' in words)
            continue
        i, here = j + 1, {}
        while i < len(words) and words[i].startswith('-'):
            m = words[i] == '-c' and re.match(r'alias\.([^=]+)=(.*)', ''.join(words[i + 1:i + 2]), re.I | re.S)
            if m:
                here[m.group(1).lower()] = m.group(2)
                add('git', m.group(2))
            i += 2 if words[i] in _GIT_VALUE_FLAGS else 1
        if i >= len(words):
            continue
        if words[i] == 'config':
            for n in range(i + 1, len(words) - 1):
                if re.match(r'alias\.[^=\s]+$', words[n], re.I):
                    known[words[n][6:].lower()] = words[n + 1]
                    add('git', words[n + 1])
                    break
        else:
            text = here.get(words[i].lower(), known.get(words[i].lower()))
            if text is not None:
                add('git', text, words[i + 1:])
                if len(out) > _MAX_TAILS:
                    block('Tul sok git alias-hasznalat egy parancsban: a kapu nem tudja vegigkovetni, ezert nem engedi at.')
    return list(out)


def _variable_scripts(commands):
    """`P=push; git $P -f origin main`: a git or gh command whose subcommand is a variable that the same line sets to a literal."""
    values, out, spent = {}, {}, 0

    def variable(w):
        m = re.fullmatch(r'\$(\{)?([A-Za-z_]\w*)(?(1)\})', w)
        return m and values.get(m.group(2))

    for words in commands:
        k = next((i for i, w in enumerate(words) if w not in _KEYWORDS), len(words))
        declared = words[k:k + 1] and words[k] in ('export', 'local', 'declare', 'typeset', 'readonly')
        rest = [w for w in words[k + 1:] if w[:1] != '-'] if declared else words[k:]
        if rest and all(re.match(r'[A-Za-z_]\w*=', w) for w in rest):
            for name, _eq, value in (w.partition('=') for w in rest):
                values[name] = None if re.search(r'[$`]', value) else value
            continue
        j = _run_word(words, ('git', 'gh')) if values else None
        if j is None:
            continue
        i = j + 1
        while i < len(words) and words[i].startswith('-'):
            i += 2 if words[i] in _GIT_VALUE_FLAGS or words[i] in ('-R', '--repo') else 1
        if not any(variable(w) for w in words[i:i + (2 if _program(words[j]) == 'gh' else 1)]):
            continue
        filled = []
        for w in words[j:]:
            value = variable(w)
            filled += [w] if value is None else value.split()
            spent += len(value or w)
            if spent > _MAX_FILLED:
                return list(out)
        out[_command_line(filled)] = None
    return list(out)


def _level_scripts(text):
    """`echo "$(echo ")"; rm -rf x)"`: inside `$(` in double quotes a new level of quoting starts."""
    text = _blank_ranges(text, [r for r in _shell_lex(text)[1] if text[r[0]] == '#'])
    out, quoted, i, n = [], False, 0, len(text)
    while i < n:
        c = text[i]
        if c == '\\':
            i += 2
        elif c == "'" and not quoted:
            e = text.find("'", i + 1)
            i = n if e < 0 else e + 1
        elif quoted and text.startswith('$(', i) and not text.startswith('$((', i):
            end = _subst_end(text, i + 1)
            body = text[i + 2:end - 1 if text[end - 1:end] == ')' else end]
            if '"' in body or "'" in body:               # without a quote the other readings have the same text
                out.append(body)
            i = max(end, i + 2)
        else:
            quoted = quoted != (c == '"')
            i += 1
    return out


def _expansion_quotes(text):
    """`"${X:-'}")'}"; rm -rf x`: the text with what two apostrophes hold inside `${...}` in double quotes blanked."""
    ranges, quoted, braces, i, n = [], False, 0, 0, len(text)
    while i < n:
        c = text[i]
        if c == '\\':
            i += 2
            continue
        if c == "'" and (braces or not quoted):
            e = text.find("'", i + 1)
            if e >= 0:
                if braces:
                    ranges.append((i, e + 1))
                i = e
        elif c == '"':
            quoted = not quoted
        elif quoted and text.startswith('${', i):
            braces += 1
            i += 1
        elif c == '}' and braces:
            braces -= 1
        i += 1
    return _blank_ranges(text, ranges)


_TICK_BODY_RE = re.compile(r'(?:[^\\`]+|\\.)*', re.S)


def _tick_spans(text):
    """(start, end) of what stands between two backticks and has a quote in it. The shell looks for the closing backtick first, so a lone
    quote in there opens nothing outside."""
    text = _blank_ranges(text, [(a, b) for a, b, runs in _shell_lex(text)[0] if not runs] + _foreign_ranges(text, True))
    out, quoted, i, n = [], False, 0, len(text)
    while i < n:
        c = text[i]
        if c == '\\':
            i += 2
            continue
        if c == "'" and not quoted:
            e = text.find("'", i + 1)
            i = n if e < 0 else e
        elif c == '"':
            quoted = not quoted
        elif c == '#' and not quoted and (i == 0 or text[i - 1] in ' \t\n;|&()'):
            e = text.find('\n', i)
            i = n if e < 0 else e
        elif c == '`':
            e = _TICK_BODY_RE.match(text, i + 1).end()
            if text[e:e + 1] != '`':
                break
            if '"' in text[i:e] or "'" in text[i:e]:
                out.append((i + 1, e))
            i = e
        i += 1
    return out


def _brace_hashes(text):
    """The `#` inside a closed `${...}` that stand where a comment would start: `${x# #}`."""
    out, opened = [], []
    for m in re.finditer(r'\\.|\$\{|[}#]', text, re.S):
        t = m.group()
        if t == '${':
            opened.append([])
        elif t == '}' and opened:
            found = opened.pop()
            out += found
        elif t == '#' and opened and text[m.start() - 1] in ' \t;|&()`':   # a line of its own: see QUOTEDHASH
            opened[-1].append(m.start())
    return out


def _quoted_tags(cmd):
    """`cat <<"it's"`: the delimiter has a quote in it. Its closing line is no shell text: blanked with the body and the `<<`."""
    bodies, _plain, opens = _shell_lex(cmd)[:3]
    ranges = []
    for (a, b, _runs), (_line, at, end, _eol, _ticks) in zip(bodies, opens):
        dash = cmd.startswith('<<-', at)
        word = _heredoc_word(cmd, at + 2 + dash + len(re.match(r'[ \t]*', cmd[at + 2 + dash:end]).group()))[0]
        if '"' in word or "'" in word:
            close = cmd.find('\n', b)
            ranges += [(at, end), (a, len(cmd) if close < 0 else close)]
    return _blank_ranges(cmd, ranges)


def _open_scripts(commands):
    return (_alias_scripts(commands) + _positional_scripts(commands) + _brace_scripts(commands) + _ssh_scripts(commands)
            + _git_alias_scripts(commands) + _variable_scripts(commands))


# FEDPROG (575910f8, a5e0592b): a shell or an interpreter whose program is not written in the line takes it from there: a heredoc,
# echo, printf, a here-string. With such a consumer in the line that data is read as its program too.
_FED_SHELLS = _SHELLS + ('fish', 'su', 'runuser', 'ssh')
_STDIN_NAMES = ('-', '/dev/stdin', '/dev/fd/0')
_CODE_FLAGS = {'python': 'c', 'node': 'ep', 'perl': 'eE', 'ruby': 'e', 'php': 'r'}
_CODE_VALUE_FLAGS = {'python': ('-W', '-X'), 'node': ('-r', '--require'), 'perl': ('-I',), 'ruby': ('-I', '-r'), 'php': ('-c', '-d')}
_PRINT_FORMAT_RE = re.compile(r'(?:%[-+ #0-9.]*[a-zA-Z%]|\\[ntr]|\s)*')
_SSH_VALUE_LETTERS = 'BbcDEeFIiJLlmOopPQRSWw'
# `cat <<EOF && bash`: the body is the input of the first command, and nothing feeds that bare shell.
_UNFED_RE = re.compile(r'(<<-?[ \t]*[\'"]?\w+[\'"]?[ \t]*)(?:&&|\|\|)[ \t]*(?:ba|z|da|k)?sh[ \t]*(?=\n|\Z)')


def _substituted(word):
    """Is this word of _shell_words a command substitution? An unquoted `$(` leaves a bare `$`."""
    return word == '$' or word.lstrip().startswith(('$(', '`'))


def _ssh_command(args):
    """The words behind the host of `ssh`; None when this ssh runs no command there (-N, -W, -O, -G, -V, -Q, no host)."""
    host, i = False, 0
    while i < len(args):
        w = args[i]
        if w.startswith('-') and len(w) > 1:
            if w != '--':
                for n, c in enumerate(w[1:], 1):
                    if c in 'NWOGVQ':
                        return None
                    if c in _SSH_VALUE_LETTERS:
                        i += n == len(w) - 1
                        break
            i += 1
        elif host:
            break
        else:
            host, i = True, i + 1
    return args[i:] if host else None


_CONTAINER_VALUE_FLAGS = {
    '-e', '--env', '--env-file', '-u', '--user', '-w', '--workdir', '-v', '--volume', '-p', '--publish', '--name', '--network', '--net',
    '--entrypoint', '-h', '--hostname', '-m', '--memory', '--mount', '-l', '--label', '--platform', '--restart', '--cpus', '--detach-keys',
    '--add-host', '--pull', '--gpus', '--device', '--cap-add', '--cap-drop', '--security-opt', '--shm-size', '--tmpfs', '--volumes-from'}


def _remote_scripts(commands):
    """What `ssh h ...`, `docker exec c ...` and `docker run img ...` run over there: a command line of its own, in an unknown folder."""
    out = {}
    for words in commands:
        j = _run_word(words, ('ssh', 'docker', 'podman', 'docker-compose', 'podman-compose', 'nerdctl'))
        if j is None:
            continue
        args = words[j + 1:]
        if _program(words[j]) == 'ssh':
            out[' '.join(_ssh_command(args) or [])] = None           # the far shell reads the words again
            continue
        i = next((n + 1 for n, w in enumerate(args) if w in ('exec', 'run')), len(args))
        while i < len(args) and args[i].startswith('-'):
            i += 2 if args[i] in _CONTAINER_VALUE_FLAGS else 1
        out[_command_line(args[i + 1:])] = None                       # behind the container: the words as they are
    return [s for s in out if s.strip()]


def _shell_takes_input(args):
    """Is the program of a shell with these arguments not written in them?"""
    code, rest = False, iter(args)
    for w in rest:
        if w in _STDIN_NAMES:
            return True
        if w == '--':
            continue
        if w[:1] in ('-', '+') and len(w) > 1:
            if w in ('--version', '--help'):
                return False
            if w.startswith('--'):
                if w in ('--rcfile', '--init-file'):
                    next(rest, None)
                elif w.startswith('--command'):
                    value = w.partition('=')[2] or next(rest, '$')
                    return _substituted(value)
                continue
            if 's' in w:
                return True
            code = code or 'c' in w
            for _o in re.findall('[oO]', w):
                next(rest, None)
            continue
        return code and (_substituted(w) or w == '{}')          # else a script file, or a literal -c text
    return True                                                 # no operand: stdin, `<(...)`, or what xargs appends


def _code_takes_input(lang, args):
    """The same for python, node, perl, ruby and php."""
    codes, values, rest = _CODE_FLAGS[lang], _CODE_VALUE_FLAGS[lang], iter(args)
    for w in rest:
        if w in _STDIN_NAMES:
            return True
        if w == '--':
            continue
        if not w.startswith('-'):
            return False
        if w in ('--version', '--help', '-V', '-h') or w == '-v' and len(args) == 1 or lang == 'python' and w.startswith('-m'):
            return False
        if w.startswith('--'):
            name, eq, value = w.partition('=')
            if name in ('--eval', '--print'):
                return _substituted(value if eq else next(rest, '$'))
        else:
            m = re.match(r'-[A-Za-z0-9]*?[%s](.*)' % codes, w, re.S)
            if m:
                return _substituted(m.group(1) or next(rest, '$'))
        if w in values:
            next(rest, None)
    return True


def _fed_kinds(commands):
    """{'sh', 'code'}: does a shell, or an interpreter, among the commands take its program from outside its words?"""
    kinds, todo, spent = set(), list(commands), 0
    while todo:
        words = todo.pop()
        k = _command_word(words)
        if words[k:k + 1] in (['builtin'], ['command']) and words[k + 1:k + 2] not in (['-v'], ['-V']):
            words, k = words[k + 1:], 0                         # `command grep bash` is a grep
        if k >= len(words) or words[k] == 'command':
            continue
        if words[k] in ('eval', 'source', '.'):
            args = words[k + 1:]
            if not args or (_substituted(args[0]) if words[k] == 'eval' else args[0] in _STDIN_NAMES):
                kinds.add('sh')
            continue
        j = _run_word(words, _FED_SHELLS)
        if j is None and _is_shell(words[k]):                  # $SHELL, $BASH
            j = k
        if j is not None:
            name, args = _program(words[j]), words[j + 1:]
            if name == 'ssh':
                remote = _ssh_command(args)
                if remote == []:
                    kinds.add('sh')
                elif remote:                                    # `ssh h bash -s`: the far words are a command line again
                    line = ' '.join(remote)
                    spent += len(line)
                    if spent <= _MAX_FILLED:
                        todo += _shell_words(line)
            elif name in ('su', 'runuser'):
                given = [m.group(1) or m.group(2) or ''.join(args[n + 1:n + 2]) for n, m in
                         ((n, re.match(r'^(?:--(?:session-)?command(?:=(.*))?|-[A-Za-bd-z]*c(.*))$', w, re.S)) for n, w in enumerate(args)) if m]
                if not given or any(_substituted(g) for g in given):
                    kinds.add('sh')
            elif _shell_takes_input(args):
                kinds.add('sh')
            continue
        j = _run_word(words, tuple(_CODE_FLAGS), version=True)
        if j is not None:
            lang = _program(words[j]).rstrip('.0123456789')
            if lang in _CODE_FLAGS and _code_takes_input(lang, words[j + 1:]):
                kinds.add('code')
    return kinds


def _fed_texts(cmd, text):
    """The literal data of the line: the heredoc bodies of `cmd`; in `text` (its bodies blank) the arguments of echo and printf and the
    here-strings, those inside `$(...)` and backticks in double quotes too."""
    out = {}
    bodies, _plain, opens = _shell_lex(cmd)[:3]
    foreign = set(_foreign_ranges(cmd, True))                # the program of a python or node is no data
    for (a, b, _runs), (_line, at, end, _eol, _ticks) in zip(bodies, opens):
        if (a, b) in foreign:
            continue
        out[cmd[a:b]] = None
        if not re.search(r'[\'"\\]', cmd[at:end]):
            out[re.sub(r'\\([\\$`\n])', lambda m: m.group(1).strip('\n'), cmd[a:b])] = None
    todo, budget = [text], 4 * len(text) + 1000
    while todo:
        for words in _shell_words(todo.pop().replace('<<<', ' \x02 ')):      # the mark stands for the redirection of a here-string
            for n, w in enumerate(words):
                if w == '\x02':
                    out[''.join(words[n + 1:n + 2])] = None
                if '$(' not in w and '`' not in w:
                    continue
                inner, pos = re.findall(r'`([^`]*)`', w), w.find('$(')
                while pos >= 0:
                    e = _subst_end(w, pos + 1)
                    inner.append(w[pos + 2:e - 1 if w[e - 1:e] == ')' else e])
                    pos = w.find('$(', e)
                for s in inner:
                    budget -= len(s)
                    if budget >= 0 and s != w:
                        todo.append(s)
            j = _run_word(words, ('echo', 'printf'))
            if j is None:
                continue
            args = words[j + 1:]
            if '\x02' in args:
                args = args[:args.index('\x02')]
            skip = 0
            if _program(words[j]) == 'echo':
                while skip < len(args) and re.fullmatch('-[neE]+', args[skip]):
                    skip += 1
                args = args[skip:]
            else:
                args = args[2:] if args[:1] == ['-v'] else args[args[:1] == ['--']:]
                args = [w for w in args if not _PRINT_FORMAT_RE.fullmatch(w)]
            for w in args + [' '.join(args)]:
                out[w] = None
                if '\\n' in w:
                    out[w.replace('\\n', '\n')] = None
    return [t for t in out if t.strip()]


def _under(path, root):
    """True, ha a (mar abszolut) path a root ALATT van. A root maga NEM szamit bele."""
    root = os.path.normpath(root)
    path = os.path.normpath(path)
    return path.startswith(root + os.sep)


def _resolve(arg, cwd):
    """A torlendo argumentum abszolut alakja, vagy None ha nem eldontheto.

    Symlinkre SZANDEKOSAN nem oldunk fel: az `rm link` magat a linket torli, tehat a
    cel helye nem szamit. A szulokonyvtar viszont szamit, ezert azt feloldjuk -- egy
    munkakonyvtarba mutato symlink-konyvtaron keresztul kulonben kifele lehetne torolni.
    """
    if not arg or any(c in arg for c in RM_UNRESOLVABLE):
        return None
    arg = os.path.expanduser(arg)
    if not os.path.isabs(arg):
        if cwd is None:
            return None
        arg = os.path.join(cwd, arg)
    arg = os.path.normpath(arg)
    parent, base = os.path.split(arg)
    try:
        parent = os.path.realpath(parent)
    except OSError:
        return None
    return os.path.normpath(os.path.join(parent, base))


def _rm_allowed(toks, argstart, cwd):
    """(engedett?, indoklas) -- a torles minden celpontja a munkakonyvtar alatt van-e.

    Alapertelmezesben ENGEDETT a PROJECT_ROOT alatti torles (PR #1357). A korabbi,
    feltetel nelkuli tiltas nem kockazatot csokkentett, hanem atfogalmazast tanitott:
    a sajat munkajat takarito agens megkerulesi alakokat keresett. Amit a kapu tovabbra
    sem enged at, az a ROOT-on KIVULRE mutato torles es minden alak, amirol nem tudja
    eldonteni, hova mutat -- ez utobbi nem szigor, hanem a kapu egyetlen tisztesseges
    valasza arra, amit nem lat at.
    """
    # The live-install check runs LAST, not first: the verdict is identical (a live
    # root never allows rm), but the REASON must name what actually stops this
    # command. Checked first, it reported "deletion UNDER the working dir" for a
    # target OUTSIDE the root too (measured 2026-10-07, card 67433099: an rm in the
    # session scratchpad under /tmp was blamed on the live root, which sent the
    # diagnosis the wrong way).
    paths, skip = [], 0
    for tok, quoted_space in toks[argstart:]:
        if skip:
            skip -= 1
            continue
        if quoted_space:              # szokozos idezett szoveg: nem utvonal (lasd ba856d56)
            return False, 'idezett, szokozt tartalmazo argumentum'
        if tok == '--':
            continue
        if tok.startswith('-') and tok != '-':
            continue
        paths.append(tok)
    if not paths:
        return False, 'nem latszik, MIT torolne (pl. csovezetekbol vagy -exec {}-bol jon a lista)'
    for raw in paths:
        abspath = _resolve(raw, cwd)
        if abspath is None:
            return False, 'nem eldontheto utvonal: %s' % raw[:60]
        if not _under(abspath, PROJECT_ROOT):
            return False, 'a munkakonyvtaron KIVULRE mutat: %s' % abspath
        rel = tuple(os.path.relpath(abspath, PROJECT_ROOT).split(os.sep))
        for prot in RM_PROTECTED:
            n = min(len(rel), len(prot))
            # fnmatch es nem ==: a shell a globot a kapu VERDIKTJE UTAN terjeszti ki,
            # tehat egy `rm -rf *` a vedett nevekre IS kiterjed. A '*' szegmens ezert
            # ugy szamit, mintha a vedett nevre illene -- kulonben a vedett lista egy
            # csillaggal megkerulheto. (Merve 2026-09-25, 9e34a3b7: a javitas elott
            # `rm -rf *` a gyoker alatt ATMENT, es vele a store/, a .git es maga a kapu.)
            if all(fnmatch.fnmatch(prot_seg, rel_seg)
                   for rel_seg, prot_seg in zip(rel[:n], prot[:n])):
                return False, 'vedett utvonal a munkakonyvtaron belul: %s' % '/'.join(prot)
    if _live_install(PROJECT_ROOT):
        return False, ('ez ELES telepites gyokere (%s), itt a munkakonyvtar alatti '
                       'torles nem szabad -- lasd _live_install()' % PROJECT_ROOT)
    return True, ''


# ---- OWNAREA1226 (card 1f42a49d): the own, disposable work areas of a sub-agent ---------------
# On a LIVE root _rm_allowed() denies every rm (see _live_install), and mv is banned everywhere, so an agent could not
# clean up its own scratch files. Measured on 7 days of real calls of 10 sub-agents: that was most of the denials, and
# none of them pointed at the home root, the live store/ or a backup. What is let through is only this, and only when the
# whole command shows where it points:
#   - <root>-wt/<one tree> and what is below it (never the -wt root, never a glob over the trees);
#   - the caller's OWN session scratchpad: /private/tmp/claude-<uid>/<own project>/<session>/scratchpad/...;
#   - single files in the caller's OWN agent folder: nothing recursive, no settings, identity, token or memory file.
# Everything the reading below is not sure of stays denied: a variable, a substitution, "..", a glob above the last
# name, a wrapper, a nested shell, a symlink made in the same command, a relative path after a cd that may not have run.
# A deletion inside a script FILE is not seen at all (docs/destructive-gate.md): a brake, not an OS boundary.
WORKTREES = PROJECT_ROOT + '-wt'
SCRATCH_BASE = '/private/tmp/claude-%d' % os.getuid()
_AREA_CHARS = re.compile(r'^(?:~/|/)?[\w.@%+,*?\[\]-][\w./@%+=:,*?\[\]-]*$')
_GLOB = re.compile(r'[*?\[\]]')
_NULL_REDIRECT = re.compile(r'^(?:[0-9]?>{1,2}|&>)/dev/null$|^[0-9]>&[0-9]$')
AREA_HINT = ('\nTakaritani itt szabad, szo szerint kiirt uttal (valtozo, "..", burkolo es atiranyitas nelkul): a sajat '
             'worktree-d (%s/<fa>; sajat .git mappaval biro teljes klon es a felso szintu fajlok nem), a sajat scratchpaded, es a sajat agens-mappadban egyes fajlok (nem rekurzivan, '
             'beallitas-, token- es memoria-fajl nem). A takaritas KULON hivasban menjen: mv, cp, git, tar, python vagy sajat '
             'szkript utan, ugyanabban a parancsban nem engedett.' % WORKTREES)
_OWN_PROTECTED = ('.claude', '.git', '.mcp', '.dashboard-token', '.env', 'claude.md', 'soul.md', 'agents.md', 'memory.md',
                  'ceges-terkep.md', 'agent-config')
_OWN_PROTECTED_EXACT = ('memory',)
_CWD_OPAQUE = {'pushd', 'popd', 'chdir', 'builtin', 'eval', 'source', '.', 'alias', 'trap'}


_FIND_WRITES = {'-exec', '-execdir', '-ok', '-okdir', '-fprint', '-fprint0', '-fprintf', '-fls'}
# Commands that cannot put a symlink in the way of the cleanup that follows them.
_CALM_CMDS = {'cd', 'ls', 'echo', 'printf', 'pwd', 'true', 'false', ':', 'test', '[', '[[', 'exit', 'cat', 'head', 'tail', 'grep',
              'wc', 'stat', 'du', 'df', 'date', 'sleep', 'basename', 'dirname', 'realpath', 'readlink', 'diff', 'cmp', 'shasum',
              'rm', 'rmdir', 'unlink', 'mkdir', 'touch', 'find'}
_BLOCK_WORDS = {'{', '}', 'if', 'then', 'elif', 'else', 'fi', 'for', 'while', 'until', 'do', 'done', 'case', 'esac', 'select',
                'function', 'coproc', 'repeat', 'foreach', 'end', 'always'}
_CALM_KEYWORDS = {'if', 'then', 'elif', 'else', 'fi', '!', '{', '}'}


def _calm_segment(seg):
    """Is this one of the plain commands above, under its own name? A wrapper, a variable, a path of its own: no."""
    toks = _bare_tokens(seg)
    k = 0
    while k < len(toks) and toks[k][0] in _CALM_KEYWORDS:
        k += 1
    if k >= len(toks):
        return True
    if all(re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', w) for w, _sp in toks[k:]):
        return not any(re.match(r'^(?:PATH|IFS|ENV|BASH_ENV|ZDOTDIR|CDPATH)=', w) for w, _sp in toks[k:])
    name = re.sub(r'^/(?:usr/)?bin/', '', toks[k][0])
    return name in _CALM_CMDS and not (name == 'find' and {w for w, _sp in toks} & _FIND_WRITES)


def _calm_before(cmd, text, foreign, shell=False):
    """For every segment: can nothing that runs before it change where a path leads (LINKSWAP1226)?

    The gate resolves links when the hook runs. `mv link q && rm -f q/x`, or a python, cp, tar or git call before the rm,
    makes the link only after that. Where the order of the text is not the order of the run (a function, a
    subshell, a background job, a block or a heredoc next to a pipe), every other segment counts as "before"; in a plain pipeline the
    other members do.
    """
    split = _split_at(text, foreign)
    segs = [text[a:b] for _d, a, b in split]
    if '<<' in cmd and ('$(' in cmd or '`' in cmd):
        return [False] * len(segs)           # a heredoc body is not in the text, but its $(...) runs
    if any(not _calm_segment(s) for sub in _quoted_substitutions(text, foreign) for s in segments(sub)):
        return [False] * len(segs)
    data, code = _heredoc_body_ranges(cmd, shell)
    closers = {b for _a, b in data + code}   # the line that ends a heredoc is no command
    calm = [a + len(s) - len(s.lstrip()) in closers or _calm_segment(s) for (_d, a, _b), s in zip(split, segs)]
    state = _quote_map(text)
    unordered = any(not state[i] and (c in '()`' or (c == '&' and '&' not in (text[i - 1:i], text[i + 1:i + 2])
                                                     and '>' not in (text[i - 1:i], text[i + 1:i + 2])))
                    for i, c in enumerate(text))
    piped = ['|' in d for d, _a, _b in split]
    if any(piped):                           # a pipe can join a whole block: { ...; } | mv, if ...; fi | mv
        # and `rm x | cat <<EOF |` takes the command AFTER the body into the pipeline
        unordered = unordered or '<<' in cmd.replace('\\\n', '') or any(w in _BLOCK_WORDS for s in segs for w, _sp in _bare_tokens(s))
    if unordered:                            # a loop or `function f` opens with a segment that is not calm by itself
        loud = calm.count(False)
        return [loud == (not c) for c in calm]
    # Otherwise a segment waits for everything before its own pipeline, and runs together with the members of that.
    out, so_far, k = [], True, 0
    while k < len(calm):
        end = k + 1
        while end < len(calm) and piped[end]:
            end += 1
        loud = calm[k:end].count(False)
        out += [so_far and loud == (not c) for c in calm[k:end]]
        so_far = so_far and not loud
        k = end
    return out


def _own_agent_dir():
    """The calling sub-agent's own folder, or None. The harness sets CLAUDE_PROJECT_DIR for the hook, not the command."""
    d = os.path.normpath(os.environ.get('CLAUDE_PROJECT_DIR') or '/')
    base = os.path.join(PROJECT_ROOT, 'agents')
    if os.path.dirname(d) != base or not re.match(r'^[a-z0-9][a-z0-9_-]*$', os.path.basename(d)):
        return None
    return d if os.path.realpath(d) == os.path.realpath(base) + os.sep + os.path.basename(d) else None


def _fold(name):
    return unicodedata.normalize('NFKC', name).casefold()


def _own_protected(name):
    n = _fold(name)
    return n in _OWN_PROTECTED_EXACT or n.startswith(_OWN_PROTECTED)


def _glob_hits_protected(folder, pattern):
    """Can this glob reach a protected name of the agent folder? Both the known names and what stands there now."""
    if len(re.sub(r'\[[^\]]*\]|[^\w]', '', pattern)) < 2:
        return True                      # "*", "*.*", "?": it names nothing
    names = list(_OWN_PROTECTED) + list(_OWN_PROTECTED_EXACT) + ['CLAUDE.md.bak', 'agent-config.json', '.mcp.json', '.claude-config']
    try:
        names += [n for n in os.listdir(folder) if _own_protected(n)]
    except OSError:
        return True
    return any(fnmatch.fnmatchcase(_fold(n), _fold(pattern)) for n in names)


def _area_paths(tok, cwds, follow=False):
    """Every absolute place this argument can mean, or None when the text does not tell.

    follow: for a tool that goes INTO a symlink it is given (find, rsync), both the name and the place it leads to.
    """
    if not _AREA_CHARS.match(tok):
        return None
    parts = tok.split('/')
    if '..' in parts or any(_GLOB.search(p) for p in parts[:-1]):
        return None
    if tok.startswith(('~/', '/')):
        bases = [None]
    elif not cwds or None in cwds:
        return None
    else:
        bases = sorted(cwds)
    out = []
    for b in bases:
        p = os.path.expanduser(tok) if b is None else os.path.join(b, tok)
        parent, name = os.path.split(os.path.normpath(p))
        full = os.path.join(os.path.realpath(parent), name)
        # "link/" and "link/." are the folder the link points at, not the link.
        into = parts[-1] in ('', '.')
        if follow or into:
            out.append(os.path.realpath(full))
        if not into:
            out.append(full)
    return out


def _in_area(path, recursive, tree_itself=True, goes=True):
    """Is this absolute path inside one of the three areas? goes: the path itself is deleted or moved away."""
    if _under(path, WORKTREES):
        rel = os.path.relpath(path, WORKTREES).split(os.sep)
        if _GLOB.search(rel[0]) or (len(rel) == 1 and not tree_itself):
            return False
        # OWNCLONE1226: a linked worktree leaves its commits in the shared .git; a full clone holds the only copy of what
        # was not pushed. A loose file (or link) at the top belongs to no tree: a review, a report, somebody's script.
        if goes and not os.path.islink(path) and os.path.isdir(os.path.join(path, '.git')):
            return False
        if goes and len(rel) == 1 and os.path.lexists(path) and (os.path.islink(path) or not os.path.isdir(path)):
            return False
        return not any(_fold(c) == '.git' or (c.startswith('.') and _GLOB.search(c) and fnmatch.fnmatchcase('.git', c))
                       for c in rel[1:])
    own = _own_agent_dir()
    if own is None:
        return False
    if _under(path, SCRATCH_BASE):
        rel = os.path.relpath(path, SCRATCH_BASE).split(os.sep)
        return (len(rel) >= 4 and rel[0] == re.sub(r'[^A-Za-z0-9]', '-', own) and not _GLOB.search(rel[1])
                and rel[2] == 'scratchpad')
    if _under(path, own) and not recursive:
        rel = os.path.relpath(path, own).split(os.sep)
        if any(_own_protected(c) for c in rel):
            return False
        return not (_GLOB.search(rel[-1]) and _glob_hits_protected(os.path.dirname(path), rel[-1]))
    return False


def _area_args(toks, argstart, short, long_ok):
    """(options, operands) of a plain call, or None for an option or a word this reading does not know."""
    opts, args, only_args = set(), [], False
    for tok, quoted_space in toks[argstart:]:
        if quoted_space:
            return None
        if not only_args and _NULL_REDIRECT.match(tok):
            continue
        if not only_args and tok == '--':
            only_args = True
        elif tok.startswith('-') and only_args:
            return None
        elif tok.startswith('--'):
            if tok not in long_ok:
                return None
            opts.add(tok)
        elif tok.startswith('-'):
            if len(tok) < 2 or not set(tok[1:]) <= set(short):
                return None
            opts |= set(tok[1:])
        else:
            args.append(tok)
    return opts, args


def _is_handoff(path):
    """The caller's own HANDOFF.md, also through a glob. Only `rm` asks. A `mv` over it is how a new
    handoff is put in place; the old text is lost then too, on purpose."""
    own = _own_agent_dir()
    return own is not None and os.path.dirname(path) == own and fnmatch.fnmatchcase('handoff.md', _fold(os.path.basename(path)))


def _area_rm(toks, argstart, cwds):
    got = _area_args(toks, argstart, 'rRfdviIPx', ('--recursive', '--force', '--verbose', '--dir', '--one-file-system'))
    if not got or not got[1]:
        return False
    recursive = bool(got[0] & {'r', 'R', '--recursive'})
    for tok in got[1]:
        paths = _area_paths(tok, cwds)
        if not paths or not all(_in_area(p, recursive) and not _is_handoff(p) for p in paths):
            return False
    return True


def _area_mv(toks, argstart, cwds):
    """Both ends in an own area: the source leaves its place, and the target may be overwritten."""
    got = _area_args(toks, argstart, 'finvh', ('--force', '--no-clobber', '--verbose'))
    if not got or len(got[1]) < 2:
        return False
    dests = _area_paths(got[1][-1], cwds)
    if not dests or _GLOB.search(got[1][-1]):
        return False
    for tok in got[1][:-1]:
        paths = _area_paths(tok, cwds)
        if not paths or not all(_in_area(p, False) for p in paths):
            return False
    for d in dests:
        real = os.path.realpath(d)
        if os.path.isdir(real) or len(got[1]) > 2 or got[1][-1].endswith('/'):
            # into a folder: what is written is <folder>/<name of the source>
            targets = [os.path.join(real, os.path.basename(os.path.normpath(t))) for t in got[1][:-1]]
        else:
            targets = [d]
        if not all(_in_area(t, False, tree_itself=False) for t in targets):
            return False
    return True


def _area_find(toks, argstart, cwds):
    """find <start>... <expression> -delete: no global option, no -follow, every start named."""
    starts = []
    for tok, quoted_space in toks[argstart:]:
        if tok.startswith(('-', '(', '!')):
            break
        if quoted_space:
            return False
        starts.append(tok)
    words = {t for t, _sp in toks[argstart:]}
    if not starts or words & {'-follow', '-L', '-H', '-f'} or words & _FIND_WRITES:
        return False
    for tok in starts:
        paths = _area_paths(tok, cwds, follow=True)
        if not paths or not all(_in_area(p, True) for p in paths):
            return False
    return True


def _cwd_sets(text, entry, foreign=()):
    """For every segment: the set of folders a relative path can start from there. None in a set: not known.

    `cd X && rm y` runs in X or not at all. `cd X; rm y` runs in X only if the cd worked, so X has to exist now;
    `a && cd X; rm y` can run in both. Where a cd may run in another shell (a group, a pipe, a background job, a
    substitution) or in a branch or a loop, no relative path is trusted in the whole command.
    """
    split = _split_at(text, foreign)
    state = _quote_map(text)
    opaque = any(not state[i] and (c in '()`' or (c == '&' and '&' not in (text[i - 1:i], text[i + 1:i + 2])
                                                 and '>' not in (text[i - 1:i], text[i + 1:i + 2])))
                 for i, c in enumerate(text)) or 'CDPATH' in text
    rows = []
    for k, (delims, a, b) in enumerate(split):
        toks = _bare_tokens(text[a:b])
        idx = 0
        while idx < len(toks) and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', toks[idx][0]):
            idx += 1
        first = os.path.basename(toks[idx][0]) if idx < len(toks) else ''
        if first in _CWD_OPAQUE or first in _KEYWORDS:
            opaque = True
        words = [t for t, _sp in toks[idx:]]
        if 'cd' in words and first != 'cd' and (first in _WRAPPERS or first in MULTICALL_CMDS):
            opaque = True
        after = split[k + 1][0] if k + 1 < len(split) else ()
        if first == 'cd' and ('|' in delims or '|' in after):
            opaque = True
        rows.append((delims, first, toks[idx + 1:]))
    if opaque:
        return [{None}] * len(rows)
    cur, alt, out = {entry}, set(), []
    for delims, first, args in rows:
        chained = '&&' in delims and set(delims) <= {'&&', '\n'}
        if not chained:
            cur, alt = cur | alt, set()
        out.append(cur)
        if first != 'cd':
            continue
        names = [t for t, _sp in args if not _NULL_REDIRECT.match(t) and t not in ('-P', '-L', '--')]
        new = {None}
        if len(names) == 1 and not any(sp for _t, sp in args) and not names[0].startswith('-') and not _GLOB.search(names[0]):
            got = [_area_paths(names[0], {c}) if c or names[0].startswith(('/', '~/')) else None for c in cur]
            if all(got):
                new = {os.path.realpath(p) for g in got for p in g}
        sure = not chained and '||' not in delims and None not in new and all(os.path.isdir(p) for p in new)
        if not sure:
            alt = alt | cur
        cur = new
    return out


_RSYNC_VALUE = {'-e', '--rsh', '--exclude', '--include', '--filter', '-f', '--exclude-from', '--include-from', '--files-from',
                '--bwlimit', '--timeout', '--chmod', '--log-file', '--max-delete', '--port', '--rsync-path', '--out-format'}
_RSYNC_FLAG = {'--archive', '--verbose', '--recursive', '--links', '--perms', '--times', '--compress', '--checksum', '--stats',
               '--progress', '--human-readable', '--itemize-changes', '--quiet', '--ignore-existing', '--update', '--hard-links',
               '--force', '--partial', '--prune-empty-dirs', '--numeric-ids', '--delay-updates', '--whole-file'}


def _check_rsync(toks, argstart, cwds, plain, cwd):
    """RSYNCDELETE1226: `rsync --delete` empties the target of whatever the source does not hold; an empty or mistyped
    source makes it an rm -rf of the target. `--remove-source-files` is a mv: it empties the sources. Allowed only where
    the same rm -r would be, and as a dry run."""
    deletes = lambda o: o.startswith('--del') and not o.startswith('--dela')   # noqa: E731 (openrsync takes prefixes)
    removes = lambda o: o.startswith('--rem') and not o.startswith('--remot')  # noqa: E731 (also --remove-sent-files)
    into = any(deletes(t) for t, _sp in toks[argstart:])
    away = any(removes(t) for t, _sp in toks[argstart:])
    if not into and not away:
        return
    operands, skip, known, dry = [], False, True, False
    for tok, quoted_space in toks[argstart:]:
        if skip:
            skip = False
        elif _NULL_REDIRECT.match(tok) or deletes(tok) or removes(tok) or tok.split('=', 1)[0] in _RSYNC_FLAG:
            continue
        elif tok.startswith('--dry-run'):
            dry = True
        elif tok in _RSYNC_VALUE:
            skip = True
        elif tok.startswith('--'):
            known = known and tok.split('=', 1)[0] in _RSYNC_VALUE and '=' in tok
        elif tok.startswith('-') and len(tok) > 1:
            known = known and set(tok[1:]) <= set('avzhrltpgoDnPHAXuxcWSiqEO')
            dry = dry or 'n' in tok
        else:
            known = known and not quoted_space
            operands.append((tok, quoted_space))
    if known and dry:
        return
    if known and len(operands) >= 2:
        emptied = (operands[-1:] if into else []) + (operands[:-1] if away else [])
        if _live_install(PROJECT_ROOT):
            got = [_area_paths(t, cwds, follow=True) if plain and not _GLOB.search(t) else None for t, _sp in emptied]
            if all(got) and all(_in_area(p, True) for g in got for p in g):
                return
        elif _rm_allowed(emptied, 0, cwd)[0]:
            return
    block('rsync %s. Csak a sajat worktree-d (%s/<fa>) vagy a sajat scratchpaded urulhet igy, szo szerint kiirt uttal. '
          'Probafutas (--dry-run) szabad.'
          % ('--delete: a celmappabol mindent torol, ami a forrasban nincs; ures vagy elirt forrasnal ez a teljes cel torlese'
             if into else '--remove-source-files: a forrasfajlokat a masolas utan torli, tehat athelyezes, mint az mv', WORKTREES))


def _clean_is_dry(args):
    """Does git read this as a dry run? In `-en`, `-e -n` and `--exclude -n` the n is a pattern, not the option."""
    dry, k = False, 0
    while k < len(args) and args[k] != '--':
        a, value = args[k], False
        if a.startswith('--'):
            if a == '--dry-run':
                dry = True
            elif '=' not in a and '--exclude'.startswith(a):       # git takes a shortened long option too
                value = True
            elif a not in ('--force', '--quiet') and not a.startswith('--exclude='):
                return False                                       # --no-dry-run, or one this reading does not know
        elif a.startswith('-'):
            flags, _e, rest = a[1:].partition('e')
            dry, value = dry or 'n' in flags, bool(_e) and not rest
        if value:
            k += 1
            if k < len(args) and re.search(r'[$`]', args[k]):
                return False                                       # an empty variable would make the next word the pattern
        k += 1
    return dry


def _check_git_clean(toks, argstart, cwds, plain, cwd):
    """GITCLEAN1226: `git clean -f` deletes untracked work, which git cannot give back (with -x also the ignored files: on
    a live root the store/). Allowed in a disposable worktree only."""
    i, dirs, clear = argstart, list(cwds), plain
    while i < len(toks) and toks[i][0].startswith('-'):
        t = toks[i][0]
        if t == '-C' and i + 1 < len(toks):
            got = [_area_paths(toks[i + 1][0], {d}) if not toks[i + 1][1] else None for d in dirs]
            dirs = [p for g in got for p in (g or [None])]
        elif t not in ('--no-pager', '-P'):
            clear = False                # --git-dir, --work-tree, -c: another tree, or another meaning of clean
        i += 2 if t in _GIT_VALUE_FLAGS else 1
    if i >= len(toks) or toks[i][0] != 'clean':
        return
    if _clean_is_dry([t for t, _sp in toks[i + 1:]]):
        return
    if clear and dirs and None not in dirs:
        if _live_install(PROJECT_ROOT):
            if all(_in_area(os.path.realpath(d), True, goes=False) and _under(d, WORKTREES) for d in dirs):
                return
        elif cwd is not None and all(d == PROJECT_ROOT or _under(d, PROJECT_ROOT) for d in dirs):
            return
    block('git clean: a nem kovetett fajlokat a git nem tudja visszaadni (-x mellett az ignoraltakat sem, eles gyokeren '
          'ez a store/). Csak eldobhato worktree-ben szabad (%s/<fa>); az elonezet (git clean -n) mindenhol.' % WORKTREES)


_SSH_KEY = re.compile(r'^(?:~|\$HOME|%s)/\.ssh/[\w.-]+$' % re.escape(HOME))


def _without_ssh_keys(text):
    """SSHKEYUSE1226: the text without the key names given to `ssh/scp/sftp -i`. Naming the key there uses it, it does not
    read it out. Only an option that stands BEFORE the host counts; the same path anywhere else stays in the text."""
    cut = []
    for _delims, a, b in _split_at(text):
        seg = text[a:b]
        words = [(m.start(), m.group(0)) for m in re.finditer(r'\S+', seg)]
        k = 0
        while k < len(words) and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=[\w./:-]*$', words[k][1]):
            k += 1
        if k >= len(words) or words[k][1] not in ('ssh', 'scp', 'sftp'):
            continue
        k += 1
        while k < len(words) and words[k][1].startswith('-'):
            w = words[k][1]
            if w == '-i' and k + 1 < len(words) and _SSH_KEY.match(words[k + 1][1]):
                cut.append((a + words[k + 1][0], a + words[k + 1][0] + len(words[k + 1][1])))
            # options with a value: skip it, so that it is not taken for the host
            k += 2 if len(w) == 2 and w[1] in 'BbcDEeFIiJLlmOoPpQRSWwX' else 1
    return _blank_ranges(text, cut)


def _cd_target(toks, argstart, cwd):
    """A `cd` uj munkakonyvtara, vagy None ha nem kovetheto.

    Miert kell: a szegmensekre bontas utan a `cd /etc && rm foo` masodik fele ugy nezne
    ki, mintha az agens sajat konyvtaraban torolne. Ez nem elmeleti -- ez AZ eset,
    amiert a munkakonyvtar-alapu engedely kulonben egy sorban megkerulheto lenne.
    """
    args = [t for t, _sp in toks[argstart:] if not t.startswith('-')]
    if not args:
        return HOME                  # a puszta `cd` a HOME-ba visz
    tgt = _resolve(args[0], cwd)
    return tgt


# The global options of git with a value in a word of its own. The rules skip the first ones. The later ones (git 2.50) are taken out of
# the rewritten line only, so the first reading of a command stays as it was.
_GIT_VALUE_FLAGS = ('-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path')
_GIT_LATER_VALUE_FLAGS = ('--config-env', '--attr-source')
_GIT_DIR_RE = re.compile(r'\bGIT_(?:COMMON_)?DIR\b')


def _git_script(commands, cmd):
    """GITWORDS1226: the git and gh commands among `commands`, written out from the words the shell gets: `git pu\\sh`, `git branch "-"D x`,
    `gh repo dele\\te` and `env GIT_D''IR=x git ...` are what they run as. Every one of them: the same text elsewhere in `cmd` may be a comment or an `echo`."""
    env = [w for words in commands for w in words if re.match(r'GIT_(?:COMMON_)?DIR=', w)][:1]
    lines = []
    for words in commands:
        k = 0
        while k < len(words) and (words[k] in _KEYWORDS or re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', words[k])):
            k += 1
        j = next((j for j in range(k, len(words)) if _program(words[j]) in ('git', 'gh')), None)
        if j is None or j > k and _program(words[k]) not in _WRAPPERS:       # behind an unknown command: TAILCHECK1226
            continue
        words, j = list(words), j + 1
        while j < len(words) and words[j].startswith('-'):
            if words[j] in _GIT_LATER_VALUE_FLAGS:
                del words[j:j + 2]
            else:
                j += 2 if words[j] in _GIT_VALUE_FLAGS else 1
        lines.append(_command_line(env + words))
    return '\n'.join(dict.fromkeys(lines))


@functools.lru_cache(maxsize=16)
def _dash_c_words(cmd):
    """The words after a `-C` in `cmd`, by length."""
    out = {}
    for words in _shell_words(cmd):
        for flag, w in zip(words, words[1:]):
            if flag == '-C':
                out.setdefault(len(w), set()).add(w)
    return out


def _git_common_dir(path):
    """The shared `.git` of the repository around `path`: '' if there is none, None if it cannot be told."""
    d = os.path.realpath(path)
    try:
        if not os.path.isdir(d):
            return None                      # not there yet: the same command may make it, `git worktree add x && git -C x ...`
        while not os.path.lexists(os.path.join(d, '.git')):
            if os.path.dirname(d) == d:
                return ''
            d = os.path.dirname(d)
        git = os.path.join(d, '.git')
        if os.path.isdir(git):
            return os.path.realpath(git)
        m = re.match(r'gitdir: (.+)', open(git, encoding='utf-8').read())
        git = os.path.realpath(os.path.join(d, m.group(1).strip()))
        parent = os.path.dirname(git)
        return os.path.dirname(parent) if os.path.basename(parent) == 'worktrees' else git
    except (OSError, ValueError, AttributeError):
        return None


def _check_git_branch(toks, argstart, cwds, cmd):
    """BRANCHDELETE1226: `git branch -D` drops a branch that is merged nowhere. All worktrees share the branches of the install,
    so it is refused in every one of them, and where the repository cannot be told. `-d` keeps unmerged work, it passes."""
    i, dirs = argstart, list(cwds)
    clear = not _GIT_DIR_RE.search(cmd)
    while i < len(toks) and toks[i][0].startswith('-'):
        t = toks[i][0]
        if t == '-C' and i + 1 < len(toks):
            to = os.path.expanduser(toks[i + 1][0])
            if toks[i + 1][1]:               # a quoted word with a space in it is blank here: take it from the words of the shell
                same = _dash_c_words(cmd).get(len(to), ())
                to = next(iter(same)) if len(same) == 1 else '$'
            known = not any(c in to for c in RM_UNRESOLVABLE + ('*', '?', '[', '{'))
            dirs = [os.path.join(d or '/', to) if known and (d is not None or os.path.isabs(to)) else None for d in dirs]
        elif t.startswith('--git-dir'):
            clear = False
        i += 2 if t in _GIT_VALUE_FLAGS else 1
    name, args = toks[i][0] if i < len(toks) else '', [t for t, _sp in toks[i + 1:]]
    if '--' in args:
        args = args[:args.index('--')]
    short = ''.join(a[1:].split('u')[0] for a in args if re.match(r'-[A-Za-z]', a))       # -u takes the rest as its value
    long = [a for a in args if len(a) > 2 and a.startswith('--')]
    if name == 'branch':
        delete = 'd' in short or any('--delete'.startswith(a) for a in long)
        if not ('D' in short or delete and ('f' in short or any('--force'.startswith(a) for a in long))):
            return
    elif name == 'update-ref':
        plain = [a for k, a in enumerate(args) if a[:1] != '-' and args[k - 1:k] != ['-m']]
        if 'd' not in short and not re.fullmatch('0{40}|0{64}', ''.join(plain[1:2])):         # all zeros as the new value: a deletion
            return
    else:
        return
    install = _git_common_dir(PROJECT_ROOT)
    if install == '':
        return
    for d in dirs if clear else [None]:
        common = _git_common_dir(d) if d is not None else None
        try:
            if common == '' or common and install and not os.path.samefile(common, install):
                continue
        except OSError:
            pass
        block('git %s: be nem olvasztott ag torlese a telepites repojaban (az agak minden worktree-ben kozosek), vagy olyan helyen, '
              'amelyet a kapu nem tud eldonteni. A beolvasztott ag torlese (git branch -d) szabad; mas repoban add meg a mappat szo '
              'szerint: git -C <mappa> branch -D <ag>.' % ' '.join([name] + args)[:80])


def _git_push_index(toks, argstart):
    """A 'push' alparancs indexe, a git sajat kapcsoloin (-C ut, -c kulcs=ertek) atlepve."""
    i = argstart
    while i < len(toks):
        t = toks[i][0]
        if t in _GIT_VALUE_FLAGS:
            i += 2
            continue
        if t.startswith('-'):
            i += 1
            continue
        return i if t == 'push' else None
    return None


# A `git push` HOSSZU kapcsoloi (git 2.46). A git minden EGYERTELMU roviditest elfogad
# (`--force-w` = `--force-with-lease`), a kapu pedig eddig pontos nevre illesztett: a rovidites
# athaladt. Egy ketertelmu rovidites (`--no-ver`: verify/verbose) a gitnel hiba, tehat nincs push.
_PUSH_BOOL_LONG = ['all', 'branches', 'prune', 'mirror', 'delete', 'tags', 'follow-tags',
                   'atomic', 'dry-run', 'porcelain', 'force', 'force-with-lease',
                   'force-if-includes', 'thin', 'progress', 'verbose', 'quiet', 'set-upstream',
                   'signed', 'verify', 'recurse-submodules']
PUSH_LONG_OPTIONS = set(_PUSH_BOOL_LONG) | {'no-' + o for o in _PUSH_BOOL_LONG} | {
    'repo', 'receive-pack', 'exec', 'push-option', 'ipv4', 'ipv6'}


def _resolve_push_long(flag):
    """A `--kapcsolo[=ertek]` teljes neve, vagy None, ha ismeretlen/ketertelmu."""
    name = flag[2:].split('=', 1)[0]
    if name in PUSH_LONG_OPTIONS:
        return name
    cands = [o for o in PUSH_LONG_OPTIONS if o.startswith(name)]
    return cands[0] if len(cands) == 1 else None


# A `.git/hooks` MUTALASA: a push-kapuk fajljai (pre-push, pre-push.d/*, pre-commit.d/*). A
# dispatcher ma mar hibanak veszi a nem futtathato tagot, de a tag TORLESE/atirasa/lecserelese
# ugyanazt a kapu-kikapcsolast jelenti, ezert azokat a parancsokat tiltja a kapu, amelyek
# fajlt irnak, mozgatnak, torolnek vagy jogot valtoztatnak. Olvasas (cat, ls, grep) szabad.
HOOKS_MUTATORS = {'chmod', 'chown', 'chattr', 'mv', 'rm', 'cp', 'ln', 'install', 'truncate',
                  'tee', 'sed', 'dd', 'touch', 'rmdir', 'unlink', 'rsync', 'patch', 'perl', 'awk'}
# A kapuk fajljai, ES minden fajl, amelybe a core.hooksPath-t be lehet irni: a repo configja
# (`.git/config`, `config.worktree`) es a felhasznaloi gitconfig. A `printf ... >> .git/config`
# ugyanolyan tartos kikapcsolas, mint a `git config core.hooksPath X`, csak a parancsnev nem
# `git` (Sam, SULYOS 2).
# NAMECASE1226: the macOS disk does not tell `RM` from `rm`, so a program name is compared folded. A subcommand and a flag are not: `git PUSH`
# and `find -DELETE` do not run. Neither are the names in _DATA_HEADS: folding those would let more through.
_PROGRAM_NAMES = frozenset(_JUDGED | HOOKS_MUTATORS | set(_WRAPPERS) | INTERPRETERS | MULTICALL_CMDS | {'csh', 'tcsh', 'ssh'})
_NAME_RE = re.compile(r"""[^\s;|&()<>'"`\\{},=$]+""")


def _program(word):
    """The program that `word` runs: its last part, in the gate's own spelling if it is a name that the gate knows."""
    base = os.path.basename(word)
    if base.isascii() and base == base.lower():
        return base
    name = _fold(base)
    return name if name in _PROGRAM_NAMES or name.rstrip('.0123456789') in _PROGRAM_NAMES else base


def _fold_names(text):
    """`text` with the known program names in the gate's own spelling."""
    if text.isascii() and text == text.lower():
        return text
    return _NAME_RE.sub(lambda m: m.group()[:m.group().rfind('/') + 1] + _program(m.group()), text)


_GITCFG = (r'(\.git/(hooks(/|$|[\s\'"])|config($|[\s\'"]|\.worktree))'
           r'|\.gitconfig($|[\s\'"])|\.config/git/config($|[\s\'"]))')
_HOOKS_PATH = re.compile(r'(^|[\s/\'"=])' + _GITCFG)
_HOOKS_REDIRECT = re.compile(r'>{1,2}\s*[^\s;|&<>]*(\.git/(hooks/|config)|\.gitconfig|\.config/git/config)')
_FIND_ACTIONS = {'-delete', '-exec', '-execdir', '-ok', '-okdir', '-fprint', '-fprintf', '-fls'}


_REDIRECT_TARGET = re.compile(r'>{1,2}\s*([^\s;|&<>]+)')


def _is_gate_path(tok, cwd):
    """Mutat-e ez az argumentum a kapuk fajljaira (.git/hooks, a git config fajlok)?

    A nyers szoveg ES a munkakonyvtarhoz kepest feloldott ut is szamit: a `cd .git && ... >> config`
    es a `cd .git/hooks/pre-push.d && find . -delete` alakban az ut relativ, a szoveg onmagaban
    nem tartalmazza a `.git/...` reszt (Sam, 2. kor). Ismeretlen cwd + relativ ut: csak a nyers
    szoveg illesztese tortenik meg.
    """
    if _HOOKS_PATH.search(' ' + tok + ' '):
        return True
    if tok.startswith('-') or not tok:
        return False
    resolved = _resolve(tok, cwd)
    return bool(resolved and _HOOKS_PATH.search(' ' + resolved + ' '))


def _check_hooks_dir(base, toks, argstart, seg, cwd=None):
    for target in _REDIRECT_TARGET.findall(seg):
        if _is_gate_path(target, cwd):
            block('Atiranyitas a .git/hooks vagy egy git config fajl ala: a push/commit kapuk '
                  'fajljainak atirasa. Nem az ugynok dontese.')
    args = [t for t, _sp in toks[argstart:]]
    touches = any(_is_gate_path(t, cwd) for t in args)
    if base == 'find' and touches and any(t in _FIND_ACTIONS for t in args):
        block('find ... -delete/-exec a .git/hooks vagy a git config fajlokon: a push/commit kapuk '
              'eltavolitasa vagy atirasa. Nem az ugynok dontese.')
    if base in HOOKS_MUTATORS and touches:
        block('%s a .git/hooks alatt: a push/commit kapuk (force-guard, szemelyes-adat kapu, '
              'secret-gate) fajljainak modositasa vagy eltavolitasa. Nem az ugynok dontese.' % base)


_READ_CONFIG_FLAGS = {'--get', '--get-all', '--get-regexp', '--unset', '--unset-all', '--list', '-l'}


_CONFIG_VALUE_FLAGS = {'--file', '-f', '--blob', '--type', '-t', '--default'}
_TAMPER_KEYS = ('core.hookspath', 'include.path', 'includeif.')


def _hooks_tamper_git(toks, argstart=0):
    """core.hooksPath BARMELY git-hivasban: a pre-push/pre-commit kapuk kikapcsolasa.

    A korabbi szabaly csak a `git push` szegmensen BELUL lato `-c core.hooksPath=` alakot fogta;
    a `git config core.hooksPath X` kulon parancs TARTOSAN kikapcsolta a kapukat, utana a sima
    push mar tiszta volt (Sam, 013b1bb9). Olvasas es a beallitas TOROLESE (visszaallitas) szabad:
    `git config core.hooksPath` (csak a kulcs), `git config get ...`, `--get`, `--unset`, `--list`.
    """
    text = ' '.join(t for t, _sp in toks).lower()
    # Az `include.path` / `includeIf.*` ugyanazt tudja, mint a core.hooksPath: egy MASIK fajlbol
    # huzza be, tehat a `git config include.path /tmp/g` tartosan, kozvetve kapcsolja ki a kapukat
    # (Sam, 2. kor).
    if not any(k in text for k in _TAMPER_KEYS):
        return
    # a git sajat globalis kapcsoloi: `-c core.hooksPath=X` mindig iras (arra az egy hivasra is)
    i = argstart
    while i < len(toks):
        t = toks[i][0]
        if t == '-c' and i + 1 < len(toks) and any(k in toks[i + 1][0].lower() for k in _TAMPER_KEYS):
            block('git -c core.hooksPath=...: a pre-push/pre-commit kapukat kikapcsolo alak. '
                  'Nem az ugynok dontese.')
        if t in _GIT_VALUE_FLAGS:
            i += 2
            continue
        if t.startswith('-'):
            i += 1
            continue
        break
    if i < len(toks) and toks[i][0] == 'config':
        pos, skip = [], False
        for t, _sp in toks[i + 1:]:
            if skip:
                skip = False
                continue
            if t in _CONFIG_VALUE_FLAGS:
                skip = True
                continue
            if not t.startswith('-'):
                pos.append(t)
        if (pos and pos[0] in ('get', 'list')) or len(pos) == 1:
            return                      # olvasas: csak a kulcs, vagy `get`/`list`
    if any(t in _READ_CONFIG_FLAGS for t, _sp in toks):
        return
    block('git + core.hooksPath / include.path: a pre-push/pre-commit kapukat (force-guard, '
          'szemelyes-adat kapu, secret-gate) kikapcsolo beallitas. Nem az ugynok dontese.')


# A pre-push dispatcher jelolo sora: scripts/install-secret-gate-hook.sh PUSH_MARK irja a
# <common-dir>/hooks/pre-push fajlba. Ebbol tudja a kapu, hogy a repo-ban EGYALTALAN telepitve
# vannak-e a push-kapuk, es hogy a git tenylegesen hasznalt hook-konyvtara az-e, amelyikben.
_PUSH_DISPATCHER_MARK = 'marveen-pre-push-dispatcher'


def _dispatcher_installed(hooks_dir):
    """True / False: all-e a dispatcher a <hooks_dir>/pre-push-ban; None: a fajl van, de nem olvashato."""
    try:
        with open(os.path.join(hooks_dir, 'pre-push'), 'r', errors='replace') as fh:
            return _PUSH_DISPATCHER_MARK in fh.read()
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return False
    except OSError:
        return None


def _effective_hooks_path(toks, argstart, pi, cwd, cmd_idx):
    """A core.hooksPath TENYLEGES erteke ahhoz a pushhoz, amit a parancs inditana.

    A parancsszoveg-mintazas mindig egy irasmoddal le van maradva (Sam, 2. kor: alternativ
    config-fajl, include.path, cd utani relativ ut). Ez a lepes nem az IRAST nezi, hanem az
    EREDMENYT: ugyanazzal a `-C` / inline kornyezettel lekerdezi, mit latna a git.

    Nem minden hooksPath a kapuk kikapcsolasa (Szotasz, PR #1957 review): egy repo, amelyben
    a push-kapuk sosem voltak telepitve (husky `.husky/_`), vagy amelynek a hooksPath-ja a
    sajat `.git/hooks`-ara mutat, ugyanugy futtatja (vagy ugyanugy nem futtatja) a kapukat,
    mint hooksPath nelkul. Ezert ha van hooksPath, a kapu a gittol kerdezi meg, hol keresne
    TENYLEGESEN a hookokat (`rev-parse --path-format=absolute --git-path hooks`), es hol a
    kozos `.git` (`--git-common-dir`), ahova a telepito a dispatchert irja. Blokk CSAK akkor,
    ha a dispatcher a `<common>/hooks`-ban telepitve van, es a git egy MASIK konyvtarban
    keresne: akkor a telepitett kapuk nem futnanak. Egy masik konyvtarba masolt dispatcher
    nem oldja fel: a konyvtarnak kell egyeznie, nem a jelolo sornak. Ha a git valasza nem
    ertelmezheto (regi git, nem repo, hiba): blokk, mint eddig (fail-closed).

    Amit NEM lat: egy fajl, amely CSAK ugyanabban a parancsban jon letre (`printf > /tmp/g &&
    GIT_CONFIG_GLOBAL=/tmp/g git push`). Ezt a kornyezeti-valtozo szabaly fogja (a
    GIT_CONFIG_GLOBAL / _SYSTEM / XDG_CONFIG_HOME / HOME atiranyitas maga tiltott), ez a ketto egyutt zar.
    """
    env = dict(os.environ)
    if cmd_idx is not None:
        for t, _sp in toks[:cmd_idx]:
            m = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)=(.*)$', t)
            if m:
                env[m.group(1)] = m.group(2)
    globalflags, i = [], argstart
    while i < pi:
        t = toks[i][0]
        if t in ('-C', '--git-dir', '--work-tree') and i + 1 < pi:
            globalflags += [t, toks[i + 1][0]]
            i += 2
            continue
        i += 1 if not t in ('-c', '--namespace', '--exec-path') else 2
    import subprocess
    try:
        r = subprocess.run(['git'] + globalflags + ['config', '--show-origin', '--get-all', 'core.hooksPath'],
                           cwd=cwd or None, env=env, capture_output=True, text=True, timeout=8)
    except (subprocess.TimeoutExpired, OSError):
        block('git push: a core.hooksPath tenyleges erteket nem sikerult lekerdezni, a kapu ezert '
              'nem tudja, futnanak-e a push-kapuk. Nem engedi at.')
        return
    if r.returncode != 0 or not r.stdout.strip():
        return                          # nincs hooksPath sehonnan: a git a <common>/hooks-ot hasznalja
    origin = r.stdout.strip().splitlines()[0].split('\t')[0][:80]
    # Van hooksPath. Hol keresne a git a hookokat, es hol a kozos .git (a telepito celja)?
    # `--path-format=absolute` kotelezo: nelkule a valasz a cwd-hez kepest relativ (merve git 2.53:
    # `../.git/hooks` egy alkonyvtarbol), es egy regi git a kapcsolot nem ismeri (rc 128 -> blokk).
    try:
        p = subprocess.run(['git'] + globalflags + ['rev-parse', '--path-format=absolute',
                                                     '--git-path', 'hooks', '--git-common-dir'],
                           cwd=cwd or None, env=env, capture_output=True, text=True, timeout=8)
    except (subprocess.TimeoutExpired, OSError):
        p = None
    lines = p.stdout.splitlines() if p is not None and p.returncode == 0 else []
    if len(lines) != 2 or not lines[0].strip() or not lines[1].strip():
        block('git push: a core.hooksPath BE VAN ALLITVA (%s), es a kapu nem tudta lekerdezni, hol '
              'keresne a git a hookokat (rev-parse --git-path hooks). Nem engedi at.' % origin)
        return
    effective = os.path.realpath(lines[0].strip())
    installed_dir = os.path.realpath(os.path.join(lines[1].strip(), 'hooks'))
    installed = _dispatcher_installed(installed_dir)
    if installed is None:
        block('git push: a core.hooksPath BE VAN ALLITVA (%s), es a telepitett pre-push (%s) nem '
              'olvashato, a kapu ezert nem tudja, futnanak-e a push-kapuk. Nem engedi at.'
              % (origin, installed_dir))
        return
    if not installed:
        return                          # ebben a repo-ban nincsenek push-kapuk: nincs mit kikapcsolni
    if effective == installed_dir:
        return                          # a hooksPath oda mutat, ahol a kapuk vannak: futnak
    block('git push: a core.hooksPath (%s) nem a push-kapuk konyvtarara mutat: a kapuk (force-guard, '
          'szemelyes-adat kapu) itt vannak telepitve: %s, a git viszont itt keresne: %s, tehat nem '
          'futnanak. Nem az ugynok dontese.' % (origin, installed_dir, effective))


def _check_git(toks, argstart, cwd=None, cmd_idx=None):
    """git push: nem tiltott onmagaban (PR #1357), de harom alakja igen.

    Amit a kapu MEGTART: a tortenet ujrairasat (--force es tarsai, '+' refspec), a
    tavoli ref torleset, es a vedett agakra (main/master) iranyulo push-t. Ezek
    kifele mutatnak es mas munkajat is elvihetik -- ezt nem egy agens donti el.
    Amit ELENGED: a sajat munkaag push-a, ami eddig is a munka resze volt, csak
    jovahagyason keresztul.
    """
    _hooks_tamper_git(toks, argstart)
    pi = _git_push_index(toks, argstart)
    if pi is None:
        return
    _effective_hooks_path(toks, argstart, pi, cwd, cmd_idx)
    args, skip = [], 0
    for tok, _sp in toks[pi + 1:]:
        if skip:
            skip -= 1
            continue
        if tok in PUSH_VALUE_FLAGS:
            skip = 1
            continue
        args.append(tok)
    flags = [a for a in args if a.startswith('-')]
    positional = [a for a in args if not a.startswith('-')]

    # A push-ellenorzo kapuk (pre-push.d: force-guard, szemelyes-adat kapu) git hookok;
    # a hookot kikapcsolo alak egy ugynok kezeben a kapu kikapcsolasa lenne. A szoveg-szintu
    # tiltas csak az ugynok sajat hivasait fogja; a hook maga (git-szint) minden egyeb alakot lat.
    # Mindketto kell. (A core.hooksPath-t a _hooks_tamper_git mar elbiralta.)
    for f in flags:
        base = f.split('=', 1)[0]
        resolved = _resolve_push_long(f) if f.startswith('--') else None
        if resolved == 'no-verify':
            block('git push %s: a pre-push kapukat (force-guard, szemelyes-adat kapu) '
                  'kihagyo kapcsolo. Nem az ugynok dontese; javitsd a talalatot.' % f[:20])
        # Egybeirt rovid kapcsolok (`-fu`, `-df`): a kapcsolo-csomag barmelyik betuje szamit.
        if (not f.startswith('--') and len(base) > 2 and not base.startswith('-o')
                and ('f' in base[1:] or 'd' in base[1:])):
            block('git push %s: egybeirt rovid kapcsolo, amelyben -f (eroltetett) vagy -d '
                  '(torles) van. Sima push szabad, eroltetett/torlo nem.' % base[:12])
        if resolved in ('force', 'force-with-lease', 'force-if-includes', 'mirror') \
                or base in PUSH_FORCE_FLAGS:
            block('git push %s: a tavoli tortenet ujrairasa mas munkajat is elviheti. '
                  'Sima push szabad, eroltetett nem.' % base)
        if resolved in ('delete', 'prune') or base in PUSH_DELETE_FLAGS:
            block('git push %s: tavoli ag torlese. A torles nem az agens dontese.' % base)
        if resolved == 'all' or base == '--all':
            block('git push --all: minden agat kitolja, a vedetteket is. '
                  'Nevezd meg, melyik agra pusholsz.')

    refspecs = positional[1:]          # az elso pozicionalis a remote (vagy URL)
    if not refspecs:
        block('git push cel-ag nelkul: a kapu nem tudja eldonteni, melyik agra menne '
              '(az upstream nem latszik a parancsbol). Nevezd meg: '
              'git push <remote> HEAD:<ag>.')
    for spec in refspecs:
        # Az ures forras-refspec (`:ag`) ugyanaz a muvelet, mint a --delete: torli a
        # tavoli agat. 2026-09-24-en merve, a szabaly atvitelekor: a kapcsolos alakot
        # tiltotta, a ketpontosat atengedte. Ugyanaz a dontes, ugyanaz a verdikt.
        if spec.startswith(':') or spec.startswith('+:'):
            block('git push %s: ures forras-refspec, azaz tavoli ag torlese. '
                  'A torles nem az agens dontese.' % spec[:40])
        if spec.startswith('+'):
            block('git push +%s: a "+" eloterjesztes eroltetett push. '
                  'Eroltetett push nem az agens dontese.' % spec[1:][:40])
        dest = spec.split(':', 1)[1] if ':' in spec else spec
        if dest.rsplit('/', 1)[-1] in PROTECTED_BRANCHES and not dest.startswith('refs/tags/'):
            block('git push a(z) "%s" agra: vedett ag, ide review-n keresztul megy '
                  'valami. Pusholj sajat munkaagra.' % dest)


# A lathatosag-valtas (privat -> publikus) a repo TELJES tortenetet kiteszi, nem egy
# push-nyi valtoztatast. A push-kapu (szemelyes-adat) csak azt latja, ami egy pushban
# megy ki; a valtas utan mar az egesz regi tortenet nyilvanos. Ezert a valtas maga
# nem az ugynok dontese (013b1bb9, the owner's decision 4181). A "privatra" valtas biztonsagos irany,
# az atmegy. A PUBLIKUS letrehozas ugyanez: uj, mar nyilvanos repo.
GH_PUBLIC_VALUES = {'public', 'internal'}
# Kapcsolok, amelyek erteke KULON szoban all: kulonben az ertek (PATCH, a mezo) pozicionalis
# szonak latszana, es a `gh api <ut>` utat eltolna.
GH_VALUE_FLAGS = {'-R', '--repo', '--hostname', '-X', '--method', '-f', '-F', '--field',
                  '--raw-field', '-H', '--header', '--input', '--jq', '-q', '--template',
                  '-t', '--cache'}
GH_FIELD_FLAGS = {'-f', '-F', '--field', '--raw-field'}
_VIS_FIELD = re.compile(r'(^|[&\s])(private\s*=\s*false|visibility\s*=\s*(public|internal))\b', re.I)


def _flag_value(args, name):
    """A kapcsolo erteke (`--x v` vagy `--x=v`), vagy None, ha a kapcsolo nincs jelen."""
    for k, a in enumerate(args):
        if a == name:
            return args[k + 1] if k + 1 < len(args) else ''
        if a.startswith(name + '='):
            return a.split('=', 1)[1]
    return None


def _check_gh(toks, argstart, cmd=''):
    raw = [t for t, _sp in toks[argstart:]]
    # Az egybeirt rovid kapcsolo (`-XPATCH`, `-Fprivate=false`, `-X=PATCH`) ugyanaz, mint a
    # kulon szavas: a pflag igy is elfogadja (tipp, gh-val nem futtattam), a kapu pedig ne.
    args = []
    for a in raw:
        m = re.match(r'^(-[XfFHqt])=?(.+)$', a)
        if m and not a.startswith('--'):
            args.extend([m.group(1), m.group(2)])
        else:
            args.append(a)
    words, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a in GH_VALUE_FLAGS:
            skip = True
            continue
        if a.startswith('-'):
            continue
        words.append(a)

    # GHDELETE1226: a repository or a remote ref that is gone cannot be given back. `git push --delete` is refused as well.
    if words[:2] == ['repo', 'delete'] and '--help' not in args:
        block('gh repo delete: a repo torlese nem az ugynok dontese.')
    if words[:2] == ['repo', 'edit']:
        vis = _flag_value(args, '--visibility')
        if vis is not None:
            v = vis.strip().lower()
            if v in GH_PUBLIC_VALUES or not v or any(c in v for c in RM_UNRESOLVABLE):
                block('gh repo edit --visibility %s: a lathatosag-valtas a repo teljes '
                      'tortenetet kiteszi. Nem az ugynok dontese.' % (vis[:20] or '(ures)'))
        return
    if words[:2] == ['repo', 'create']:
        if '--public' in args or '--internal' in args:
            block('gh repo create --public/--internal: uj, azonnal nyilvanos repo. '
                  'Nem az ugynok dontese; privatkent szabad.')
        return
    if words[:1] == ['api'] and len(words) >= 2:
        path = words[1].lstrip('/')
        method = _flag_value(args, '-X')
        if method is None:
            method = _flag_value(args, '--method')
        fields = [args[k + 1] for k, a in enumerate(args[:-1]) if a in GH_FIELD_FLAGS]
        fields += [a.split('=', 1)[1] for a in args
                   if a.startswith(('--field=', '--raw-field='))]
        has_input = _flag_value(args, '--input') is not None
        if method is None:
            method = 'POST' if (fields or has_input) else 'GET'
        methods = [b for a, b in zip(args, args[1:]) if a in ('-X', '--method')] + [a.split('=', 1)[1] for a in args if a.startswith('--method=')]
        if 'DELETE' in [m.upper() for m in methods]:             # which of two counts is up to gh: one is enough
            for w in words[1:]:
                w = re.sub(r'^(?:https?://[^/]+)?/*(?:api/v3/+)?', '', re.sub('%2f', '/', w, flags=re.I), flags=re.I)
                w = re.sub(r'/(?:\.?/)+|/\.$', '/', w)
                if w[:1] in '$`' or re.match(r'(?:repos/[^/]+(?:/[^/?]+)?|repositories/[^/?]+)/*(?:\?|$)|.*/git/refs(?:/|$)', w, re.I):
                    block('gh api DELETE %s: repo vagy tavoli ag/cimke torlese, vagy olyan ut, amelyet a kapu nem lat. '
                          'Nem az ugynok dontese.' % w[:60])
        if any(re.search(r'(?:^|/)graphql/*$', w, re.I) for w in words[1:]) and re.search(r'\b(?:delete(?:Repository|Ref)|updateRefs)\b', cmd or ' '.join(raw)):    # updateRefs deletes too
            block('gh api graphql deleteRef/deleteRepository: repo vagy tavoli ag torlese. Nem az ugynok dontese.')
        if method.upper() == 'GET':
            return
        if re.match(r'^repos/[^/]+/[^/]+/?$', path):
            if has_input:
                block('gh api %s %s --input: a torzset a kapu nem latja, es ez a vegpont '
                      'a repo lathatosagat is allitja. Mezokkel (-f) add meg.' % (method, path[:40]))
            for f in fields:
                if _VIS_FIELD.search(f):
                    block('gh api %s %s: lathatosag-valtas (publikus/internal). '
                          'Nem az ugynok dontese.' % (method, path[:40]))


# --- Az ERTELMEZO-PAYLOAD belseje (efccadab) ---------------------------------
# Istvan jovahagyta 2026-09-21 04:01, a lean-chief eloterjesztesere. A kapu eddig a
# PARANCSNEVET es az UTVONAL-MINTAT nezte; ha ugyanaz a torles egy `python3 -c`
# egysoron vagy egy `python3 - <<PY` torzsben allt, a kapu nem latott bele. A modul
# fejlece ezt 2026-09-20 ota ISMERT es NYITOTT resként nevezi meg -- ez a szakasz
# zarja be.
#
# A SCOPE-OT A LEAN CHIEF SZABTA MEG, es szandekosan szuk: "ne vezess be uj
# tiltasokat azon tul, amit a kapu ma is tilt. A cel ugyanaz a szabalykeszlet, csak
# az interpreter-burok mogott is." Ezert a tabla minden sora egy MA IS TILTOTT
# parancs megfeleloje, es a sor ki is mondja, MELYIKE:
#     os.remove / shutil.rmtree / fs.unlinkSync / File.delete ...  ->  rm
#     os.rename / shutil.move  / fs.renameSync  / FileUtils.mv ...  ->  mv
# Ami ma NEM tiltott, az itt sem lesz az. Kifejezetten KIMARAD, noha a 2026-09-20-as
# probaban atment es kezenfekvo volna felvenni:
#     open(f,'w')      csonkitas -- a `: > fajl` alak ma is atmegy, tehat nem szabaly
#     sqlite3 DELETE   DB-tartalom -- a kapu sosem nezett SQL-t
#     urllib POST      kifele iranyulo forgalom -- az az egress-deny dolga, mas kapu
#     .ssh ut darabolt osszefuzessel -- obfuszkacio, kulon dontes kell hozza
# Ez nem feledekenyseg: mindegyik UJ tiltas volna, es a kartya kifejezetten tiltja.
#
# A shell-kihivast (os.system, subprocess, child_process, Ruby backtick...) NEM kulon
# szabalylistaval kezeljuk, hanem VISSZAVEZETJUK a check_bash-re. Igy a burkon beluli
# parancsra pontosan ugyanaz a szabalykeszlet all, es nem keletkezik egy masodik,
# lassan elkulonbozo lista. Ez a kartya kovetelmenyenek szo szerinti alakja.
_PAYLOAD_RULES = (
    # (minta, a ma is tiltott parancs, amelynek ez a megfeleloje)
    (r'\bos\.(remove|unlink|rmdir|removedirs)\s*\(',            'rm'),
    (r'\bshutil\.rmtree\s*\(',                                  'rm'),
    (r'\bos\.(rename|renames|replace)\s*\(',                    'mv'),
    (r'\bshutil\.(move|copyfile)\s*\(',                         'mv'),
    (r'\.unlink\s*\(',                                          'rm'),   # pathlib.Path
    (r'\bPath\([^)]*\)\.(rmdir|rename|replace)\s*\(',           'mv'),
    # Node. A `Sync` vegu nevek maguktol is egyertelmuek, ezert NEM kerul ele
    # pont-tilto elonezet: a leggyakoribb alak `require('fs').rmSync(...)`, ahol a
    # nevet epp egy pont elozi meg. Merve: pont-tiltassal mind a harom node-alak
    # atment a kapun. A pont NELKULI nevek (`rm`, `unlink`, `rename`) tul altalanosak,
    # azok tovabbra is megnevezett fs-objektumot vagy require-t kernek.
    (r'(?<![\w$])(?:rmSync|unlinkSync|rmdirSync)\s*\(',          'rm'),
    (r'(?<![\w$])renameSync\s*\(',                               'mv'),
    (r'\b(?:fs|fsp|fsPromises)\.(?:promises\.)?(?:rm|unlink|rmdir)\s*\(', 'rm'),
    (r'\b(?:fs|fsp|fsPromises)\.(?:promises\.)?rename\s*\(',    'mv'),
    (r'require\(\s*[\'"]fs(?:/promises)?[\'"]\s*\)\s*\.\s*(?:rm|unlink|rmdir)\s*\(', 'rm'),
    (r'require\(\s*[\'"]fs(?:/promises)?[\'"]\s*\)\s*\.\s*rename\s*\(', 'mv'),
    (r'\bFile(?:Utils)?\.(delete|unlink|rm|rm_r|rm_rf|remove_entry|remove_entry_secure)\b', 'rm'),
    (r'\bDir\.(delete|rmdir|unlink)\b',                         'rm'),
    (r'\bFile(?:Utils)?\.(rename|mv|move)\b',                   'mv'),
    (r'\b(rmtree|remove_tree)\s*\(',                            'rm'),   # Perl File::Path
    # Perl builtin, zarojellel vagy anelkul (unlink "x", unlink $f, unlink @l, unlink <*.t>,
    # unlink glob ...): DESTRUNLINK1130, a zarojel nelkuli alak atment.
    (r'(?<![\w.])unlink(?:\s*[(\'"$@<]|\s+glob\b)',             'rm'),
    # ... and without a visible argument or with a list form (Samu, #3259): `unlink qw(...)`, `unlink for @ARGV`,
    # `unlink map {...} @ARGV`, `unlink shift`, a bare `unlink` ($_) at the end of a statement.
    (r'(?<![\w.])unlink(?:\s+(?:qw|for|foreach|map|grep|shift|pop|sort|reverse|keys|values)\b|\s*(?:[;}),\x27\x22]|$))', 'rm'),
    (r'(?<![\w.])rename\s*\(',                                  'mv'),   # Perl builtin
)
_PAYLOAD_RE = tuple((re.compile(p), c) for p, c in _PAYLOAD_RULES)

# Ahonnan a payload SHELLT hiv. A zarojeles argumentumbol kiszedjuk a
# karakterlanc-literalokat, szokozzel osszefuzzuk, es visszaadjuk a check_bash-nek.
# A lista-alak (`subprocess.run(['rm','-rf',p])`) igy "rm -rf" lesz -- a parancsnev
# az ELSO szo marad, tehat a meglevo felismeres valtozatlanul all ra.
_SHELLOUT_RE = re.compile(
    # Ket elonezet-osztaly, szandekosan kulon. A megkulonboztetheto nevek (`execSync`,
    # `spawnSync`, `execFileSync`) elott allhat pont -- `require('child_process').execSync`
    # a leggyakoribb node-alak, es a pont-tilto elonezet EPP ezt engedte at (merve).
    # A puszta `system`, `exec`, `qx` viszont tul altalanos: azok elott a pont-tiltas marad,
    # kulonben minden `foo.exec(` talalat lenne.
    r'(?:(?<![\w$])(?:execSync|spawnSync|execFileSync)|'
    r'require\(\s*[\'"]child_process[\'"]\s*\)\s*\.\s*'
    r'(?:exec|execFile|spawn|execSync|execFileSync|spawnSync)|'
    r'(?<![\w.])(?:os\.system|os\.popen|os\.exec[lv]?[pe]*|subprocess\.(?:run|call|'
    r'check_call|check_output|Popen|getoutput)|child_process\.(?:exec|execSync|'
    r'execFile|execFileSync|spawn|spawnSync)|IO\.popen|'
    r'Open3\.(?:capture2|capture3|popen3)|system|exec|qx))\s*\(')
_STR_LIT_RE = re.compile(r"(['\"])((?:\\.|(?!\1).)*)\1")


def _balanced_arg(text, open_idx):
    """A nyito zarojeltol a hozza tartozo zarojelig terjedo szoveg. Ha nincs parja
    (csonka payload), a szoveg vegeig -- egy le nem zart hivast nem engedunk at
    csak azert, mert elgepeltek."""
    depth, i = 0, open_idx
    while i < len(text):
        if text[i] == '(':
            depth += 1
        elif text[i] == ')':
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
        i += 1
    return text[open_idx + 1:]


def interpreter_payloads(cmd, shell=False):
    """Minden szovegdarab, amit egy ERTELMEZO fog vegrehajtani.

    Harom forras, mind a harom a kartyan nevesitve:
      1. `-c` / `-e` / `-E` / `-p` utani idezett szkript,
      2. az ertelmezonek adott heredoc TORZSE (`python3 - <<PY`), amit a
         _heredoc_body_ranges mar ma is megkulonboztet az adat-heredoctol,
      3. a `-` STDIN-alak csovon at (`echo "..." | python3 -`): ilyenkor az ELOZO
         csoszakasz idezett szovegei a kod. A prozaszures kulonben pont ezeket
         mosna ki, mert szokozt tartalmaznak.
    A kommentsorok es az ADAT-heredocok itt is ki vannak fehérítve, mielott
    barmit kinyernenk: egy kikommentezett sor a payloadon belul sem fut le.
    """
    data, code = _heredoc_body_ranges(cmd, shell)
    text = _blank_ranges(cmd, data)
    text = _blank_ranges(text, _comment_ranges(text))
    out = [text[a:b] for a, b in code]
    out += [text[a:b] for a, b in _script_arg_ranges(text)]
    out += [text[a:b] for a, b in _stdin_pipe_ranges(text)]
    return [p for p in out if p.strip()]


def _stdin_pipe_ranges(text):
    """`echo "<kod>" | python3 -` -- az ertelmezo a STDIN-rol olvas.

    Csak akkor ad vissza tartomanyt, ha a cso EGYIK szakaszanak parancsa ertelmezo
    ES a szakaszban ott all a puszta `-`. Enelkul minden idezett szoveget kodnak
    kellene tekinteni, ami a prozaszures ellentetje volna.
    """
    state = _quote_map(text)
    bars = [i for i in range(len(text)) if not state[i] and text[i] == '|'
            and not text.startswith('||', i) and not (i and text[i - 1] == '|')]
    if not bars:
        return []
    bounds = [0] + [b + 1 for b in bars] + [len(text)]
    parts = [(bounds[k], bounds[k + 1] - (1 if k + 1 <= len(bars) else 0))
             for k in range(len(bounds) - 1)]
    out = []
    for k, (a, b) in enumerate(parts):
        toks = [t for t, _sp in _tokens(text[a:b])]
        if not toks or k == 0:
            continue
        if os.path.basename(toks[0]) in INTERPRETERS and '-' in toks[1:]:
            pa, pb = parts[k - 1]
            prev_state = _quote_map(text[pa:pb])
            i = 0
            while i < pb - pa:
                if prev_state[i]:
                    j = i
                    while j < pb - pa and prev_state[j] == prev_state[i]:
                        j += 1
                    out.append((pa + i, pa + j))
                    i = j
                else:
                    i += 1
    return out


def check_payload(payload, _depth=0, cwd=None):
    """A ma is tiltott muveletek az ertelmezo-burkon BELUL."""
    for rx, equivalent in _PAYLOAD_RE:
        m = rx.search(payload)
        if m:
            block('Ertelmezo-payloadban allo, visszafordithatatlan muvelet: "%s" -- ez a '
                  '"%s" megfeleloje, amit a kapu a shellben is tilt. A burok nem valtoztat '
                  'a dontesen.\n(a payload reszlete: %s)'
                  % (m.group(0).strip(), equivalent, payload[:160]))
    for m in _SHELLOUT_RE.finditer(payload):
        arg = _balanced_arg(payload, payload.index('(', m.end() - 1))
        words = [g2 for _g1, g2 in _STR_LIT_RE.findall(arg)]
        if not words:
            continue
        inner = ' '.join(words).strip()
        if not inner or _depth >= _MAX_NEST:
            continue
        # Ugyanaz a szabalykeszlet, nem egy masodik lista: a kihivott parancs
        # visszamegy a check_bash-be.
        check_bash(inner, _depth + 1, cwd)


# DESTRUNLINK1130 (Samu, #3259 review): the start paths of a find stand AFTER its global options. GNU: -H -L -P,
# -D <debugopts>, -O<level>; BSD: -E -X -d -s -x (combinable), and -f <path>, which names a start path itself.
# "--" ends the options. Without skipping them, `find -L /tmp -delete` was read as a find of the cwd.
_FIND_GLOBAL_FLAGS_RE = re.compile(r'^-[HLPEXdsx]+$')


def _find_start_paths(toks, argstart):
    """The start paths of a find whose arguments begin at argstart (empty: none given, the cwd)."""
    i, starts = argstart, []
    while i < len(toks):
        t = toks[i][0]
        if t == '--':
            i += 1
            break
        if t == '-f' and i + 1 < len(toks):
            starts.append(toks[i + 1])
            i += 2
            continue
        if t == '-D':
            i += 2
            continue
        if re.match(r'^-O\d*$', t) or _FIND_GLOBAL_FLAGS_RE.match(t):
            i += 1
            continue
        break
    while i < len(toks) and not toks[i][0].startswith(('-', '(', '!')):
        starts.append(toks[i])
        i += 1
    return starts


# The segmenter splits a command at a substitution, so `find $(echo /tmp) -delete` reaches the rule as a find with no
# start and a -delete in another segment. A find whose span holds a substitution and a -delete is not decidable here.
# A "find" right after a quote is text (a label, a test string), not a command: a quoted shell script is checked on
# its own (the -c payload), where its find stands at the start.
_FIND_DELETE_SUBST_RE = re.compile(r'(?<![\w/.\-"\x27])find\b[^;&|\n]*(?:\$\(|`)[^;&|\n]*-delete\b|'
                                   r'(?<![\w/.\-"\x27])find\b[^;&|\n]*-delete\b[^;&|\n]*(?:\$\(|`)')


def check_bash(cmd, _depth=0, cwd=None, shell=False, _written_out=False, _hashes=True, _ticks=True, _quotes=True):
    # COMMENTQUOTE1226: `ls # don't` opens no quote, `$'\\''` closes none: the next line runs. Checked without those marks too,
    # not instead.
    if not _depth:
        _tails_seen.clear()
    # HEREDOCSUBST1226: what a bare heredoc runs while its body is written. Checked too, not instead.
    for sub in _heredoc_substs(cmd):
        where = None if re.search(r'\bcd\b', cmd) else cwd
        if sub == cmd or (sub, where) in _tails_seen:
            continue
        if _depth >= _MAX_NEST:
            block('Tul melyen agyazott parancs (%d szint): a kapu nem tudja vegigkovetni, ezert nem engedi at.' % _depth)
        _hints.append(HEREDOC_HINT)
        try:
            check_bash(sub, _depth + 1, where)
        finally:
            _hints.pop()
        _tails_seen.add((sub, where))
    if not shell:
        # NAMECASE1226: `RM -rf x` runs rm. Checked with the names folded too, not instead.
        folded = _fold_names(cmd)
        if folded != cmd:
            check_bash(folded, _depth, cwd, _hashes=False)
        bare_cmd = list(cmd)
        for a, b in _shell_lex(cmd)[1]:
            bare_cmd[a:b] = [' ' if c in '\'"`\\' else c for c in bare_cmd[a:b]]
        if ''.join(bare_cmd) != cmd:
            check_bash(''.join(bare_cmd), _depth, cwd, _hashes=False)
        # HEREDOCQUOTE1226: a body that only the shell reading knows (`<<\EOF`, `<<1`, `<<'my eof'`) stays in the text, and a
        # lone quote in it would hide the lines after it. Checked with the bodies of that reading too, not instead.
        if [sorted(r) for r in _heredoc_body_ranges(cmd, True)] != [sorted(r) for r in _heredoc_body_ranges(cmd)]:
            check_bash(cmd, _depth, cwd, True, _hashes=False)
        # A body that runs (`python3 - <<PY`) is in the text of both, with its quotes: `# don't`. So the lines around the bodies
        # are checked by themselves as well, in the shell's reading: the old one takes the end of a `<<\EOF` for a command.
        around = _blank_ranges(cmd, [(a, b) for a, b, _runs in _shell_lex(cmd)[0]])
        if around != cmd:
            check_bash(around, _depth, cwd, True, _hashes=False)
        # QUOTEDTAG (575910f8): a delimiter with a quote in it, `<<"it's"`. Checked without that heredoc too.
        tagged = _quoted_tags(cmd)
        if tagged != cmd:
            check_bash(tagged, _depth, cwd, True, _hashes=False)
        # SHELLBODY1226: and the body that a shell runs is a script of its own, with its own comments and heredocs.
        script = _shell_script(cmd)
        if script is not None and script != cmd:
            check_bash(script, _depth, cwd, True)
        # OPENFORMS (48484f3f): an apostrophe inside `${...}` in double quotes may quote a `"` or a `}`. Checked too, not instead.
        # Only at the two outer levels: with `_level_scripts` it would double the readings at every level.
        unquoted = _expansion_quotes(cmd) if _quotes and _hashes and _depth < 2 else cmd
        if unquoted != cmd:
            check_bash(unquoted, _depth, cwd, _quotes=False)
    # QUOTEDHASH1226: `echo 'a\n# b'`: that line is no comment, and blanking it takes the end of the quote away, so what follows
    # would be prose. Checked with only the text in the quote blanked too, not instead. The variants above do not start it again
    # (`_hashes`): it has the same variants itself.
    # In `${x:-...}` the text may end at the `}`: with that end too, as a reading of its own, each shows what the other hides.
    hashes, shorter = _shell_lex(cmd)[3:] if _hashes else ([], {})
    if hashes:
        check_bash(_blank_ranges(cmd, hashes), _depth, cwd, shell, _written_out, _ticks=False)
    if shorter:
        check_bash(_blank_ranges(cmd, [(a, shorter.get(a, b)) for a, b in hashes]), _depth, cwd, shell, _written_out, _ticks=False)
    # TICKHASH1226: a comment in backticks ends at the closing one, and what stands behind it runs. A third reading, only added:
    # the two above stay as they are, and this one does not start itself again.
    ticks = _shell_lex(cmd, True)[3] if _hashes and _ticks and '`' in cmd else hashes
    if ticks != hashes:
        check_bash(_blank_ranges(cmd, ticks), _depth, cwd, shell, _written_out, _ticks=False)
    # BRACEHASH (f7ea1e4a): a `#` inside `${...}` starts no comment. Checked with a letter in its place too.
    marks = _brace_hashes(cmd) if _hashes and '${' in cmd and '#' in cmd else []
    if marks:
        lettered = list(cmd)
        for i in marks:
            lettered[i] = 'x'
        check_bash(''.join(lettered), _depth, cwd, shell, _written_out)
    # TICKQUOTE (36defd92): a lone quote between backticks. Checked with those contents blanked too, and each content as a script.
    spans = _tick_spans(cmd) if _hashes and '`' in cmd else []
    if spans:
        check_bash(_blank_ranges(cmd, spans), _depth, cwd, shell, _written_out, _ticks=False)
        where = None if re.search(r'\bcd\b', cmd) else cwd
        for a, b in spans:
            sub = _in_backticks(cmd[a:b])
            if (sub, where) in _tails_seen:
                continue
            if _depth >= _MAX_NEST:
                block('Tul melyen agyazott parancs (%d szint): a kapu nem tudja vegigkovetni, ezert nem engedi at.' % _depth)
            check_bash(sub, _depth + 1, where)
            _tails_seen.add((sub, where))
    text = scannable(cmd, shell)
    if _FIND_DELETE_SUBST_RE.search(text):
        block('find -delete egy parancs-helyettesitessel ($(...) vagy backtick) a soraban: a kiindulo utat a kapu '
              'nem tudja eldonteni, ezert nem engedi at.')
    # A munkakonyvtar szegmensrol szegmensre valtozhat (`cd X && rm y`), ezert
    # vegigvisszuk. Ismeretlen (None) cwd eseten a relativ utak nem eldonthetok, es a
    # nem eldonthetot a kapu nem engedi at.
    if cwd is not None:
        cwd = os.path.normpath(os.path.expanduser(cwd))
    entry_cwd, saw_cd, checked = cwd, False, []
    foreign = _foreign_ranges(cmd, shell)
    segs = segments(text, foreign)
    cwd_sets = _cwd_sets(text, entry_cwd, foreign)
    # Own-area cleanup (OWNAREA1226): only in the command itself, and not next to a symlink it makes.
    areas = (_depth == 0 and len(cwd_sets) == len(segs) and _live_install(PROJECT_ROOT)
             and not re.search(r'(?<![\w.-])(?:ln|symlink)\b', text))
    calm = _calm_before(cmd, text, foreign, shell) if _live_install(PROJECT_ROOT) else [True] * len(segs)
    for seg_no, seg in enumerate(segs):
        toks = _bare_tokens(seg)
        idx, wrap_scripts = _wrapper_walk(toks)
        cwds = cwd_sets[seg_no] if len(cwd_sets) == len(segs) else {None}
        # No wrapper before the command: only assignments and shell keywords.
        bare = idx is not None and all(re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', t) or t in _KEYWORDS for t, _sp in toks[:idx])

        # A vizsgalando parancsnevek: a szegmens sajat parancsa, plusz a find -exec
        # utan allo parancs (az nem a szegmens elejen all, ezert kulon). Az argumentumok
        # kezdoindexe is kell, mert a feltetelesen engedett parancsok (rm, git) esetén
        # nem a nev, hanem az ARGUMENTUMOK dontik el a verdiktet.
        names = []
        # Az idezojelen belul SZOKOZT tartalmazo szo nem parancsnev, hanem karakterlanc
        # (teszteset-lista, uzenet-szoveg, regex-minta) -- lasd ba856d56.
        if idx is not None and not toks[idx][1]:
            names.append((toks[idx][0], idx + 1))
        for j, (t, _sp) in enumerate(toks):
            if t in _FIND_EXEC and j + 1 < len(toks) and not toks[j + 1][1]:
                names.append((toks[j + 1][0], j + 2))

        # A git config HELYET (vagy tartalmat) atiranyito kornyezeti valtozok: az atiranyitott fajl
        # barmit mondhat, es a tenyleges-ertek lekerdezes nem latja azt a fajlt, amelyet ugyanez a
        # parancs hoz letre. Sima munkafolyamathoz nem kellenek, ezert maguk tiltottak (Sam, 2. kor).
        if re.search(r'(^|[\s;&|(])(export\s+)?(GIT_CONFIG_(GLOBAL|SYSTEM|NOSYSTEM|COUNT|PARAMETERS'
                     r'|KEY_\d+|VALUE_\d+)|GIT_CONFIG|XDG_CONFIG_HOME)=', seg):
            block('GIT_CONFIG_* / XDG_CONFIG_HOME kornyezeti valtozo: a git config forrasat atiranyito '
                  'alak, a pre-push/pre-commit kapukat kikapcsolhatja. Nem az ugynok dontese.')
        if idx is not None and os.path.basename(toks[idx][0]) == 'git' and any(
                re.match(r'^HOME=', t) for t, _sp in toks[:idx]):
            block('HOME= atiranyitas a git elott: a felhasznaloi gitconfig helyet cserelne le. '
                  'Nem az ugynok dontese.')

        for name, argstart in names:
            base = _program(name.replace('\\', ''))      # \rm is rm without its alias
            plain = bare and argstart == idx + 1 and calm[seg_no]
            if base in MULTICALL_CMDS and argstart < len(toks) and not toks[argstart][1]:
                base, argstart = _program(toks[argstart][0]), argstart + 1
            if base == 'find' and any(t == '-delete' for t, _sp in toks[argstart:]):
                # DESTRUNLINK1130: a `find -delete` a kiindulo utak alatt torol, tehat azokra
                # all az rm szabalya. A kiindulo utak a kifejezes elso eleme elott allnak;
                # ha nincs ilyen, a find a cwd-bol indul.
                starts = _find_start_paths(toks, argstart) or [('.', False)]
                ok, why = _rm_allowed(starts, 0, cwd)
                if not ok and not (areas and plain and base == toks[idx][0] and _area_find(toks, argstart, cwds)):
                    block('find -delete, amit a kapu nem engedhet at: %s.\n(a teljes szegmens: %s)'
                          % (why, seg[:160]))
            _check_hooks_dir(base, toks, argstart, seg, cwd)
            if base == 'git':
                _check_git_clean(toks, argstart, cwds, plain and _depth == 0, cwd)
                _check_git_branch(toks, argstart, cwds, cmd)
                _check_git(toks, argstart, cwd, idx)
                continue
            if base == 'rsync':
                _check_rsync(toks, argstart, cwds, plain and _depth == 0, cwd)
            if base == 'gh':
                _check_gh(toks, argstart, cmd)
                continue
            if base in RM_LIKE_CMDS:
                ok, why = _rm_allowed(toks, argstart, cwd)
                if not ok and not (areas and plain and base == 'rm' and _area_rm(toks, argstart, cwds)):
                    if _live_install(PROJECT_ROOT) and why.startswith('ez ELES'):
                        extra = ('Ez ELES telepites gyokere (%s): itt a torles nem a '
                                 'munkakonyvtar-szabaly ala esik.' % PROJECT_ROOT)
                    elif _live_install(PROJECT_ROOT):
                        extra = ('Raadasul ez ELES telepites gyokere (%s): itt a '
                                 'munkakonyvtar ALATTI torles sem engedett.' % PROJECT_ROOT)
                    else:
                        extra = ('A munkakonyvtar (%s) ALATTI torles alapbol szabad; ezen '
                                 'kivul, illetve a vedett utvonalakon (%s) nem.'
                                 % (PROJECT_ROOT,
                                    ', '.join('/'.join(p) for p in RM_PROTECTED)))
                    if _live_install(PROJECT_ROOT):
                        extra += AREA_HINT
                    block('Torles, amit a kapu nem engedhet at: %s.\n%s\n'
                          '(a teljes szegmens: %s)' % (why, extra, seg[:160]))
                continue
            if base == 'mv' and areas and plain and _area_mv(toks, argstart, cwds):
                continue
            if base in BANNED_CMDS:
                block('A tiltott parancs: "%s" (a teljes szegmens: %s)%s'
                      % (base, seg[:160], AREA_HINT if base == 'mv' and _live_install(PROJECT_ROOT) else ''))

        # A `cd` a KOVETKEZO szegmensek munkakonyvtarat allitja. Nem eldontheto cel
        # eseten a cwd ismeretlenne valik, ami a kesobbi relativ torleseket blokkolja.
        if idx is not None and not toks[idx][1] and os.path.basename(toks[idx][0]) == 'cd':
            cwd = _cd_target(toks, idx + 1, cwd)
            saw_cd = True

        for sub in wrap_scripts + _sub_scripts(toks, idx):
            if not sub or sub == cmd:
                continue
            if _depth >= _MAX_NEST:
                block('Tul melyen agyazott parancs (%d szint): a kapu nem tudja '
                      'vegigkovetni, ezert nem engedi at.' % _depth)
            if (sub, cwd, _depth) not in _tails_seen:        # the other readings of this command have the same scripts
                check_bash(sub, _depth + 1, cwd)
                _tails_seen.add((sub, cwd, _depth))
            checked.append(sub)

    # SHELLWORDS1226: the prose filter above drops a quoted script that it does not find by its shape (`bash '-c' '...'`), and
    # `\\bash` or `find -exec bash` is no shell to the walk. So the scripts are read from the words of the unfiltered command too.
    if not shell:
        commands = _shell_words(around if script is None else script)
        cds = [k for k, words in enumerate(commands) if words[0] == 'cd']
        for sub in [s for words in commands for s in _command_scripts(words)]:
            if not sub.strip() or sub == cmd or sub in checked:
                continue
            if _depth >= _MAX_NEST:
                block('Tul melyen agyazott parancs (%d szint): a kapu nem tudja vegigkovetni, ezert nem engedi at.' % _depth)
            where = cwd if cds in ([], [0]) else None
            if (sub, where, _depth) not in _tails_seen:
                check_bash(sub, _depth + 1, where)
                _tails_seen.add((sub, where, _depth))
            checked.append(sub)
        # GITWORDS1226: and the git and gh commands as the words the shell gets. Checked too, not instead.
        script_of_git = '' if _written_out else _git_script(commands, cmd)
        if script_of_git not in ('', cmd):
            check_bash(script_of_git, _depth, cwd if cds in ([], [0]) else None, _written_out=True)
        # TAILCHECK1226: and what stands behind a command that the gate does not know.
        dollar_names = _dollar_names(around if script is None else script)
        for sub in [s for words in commands for s in _tail_scripts(words, dollar_names)] + _open_scripts(commands) + _level_scripts(
                around if script is None else script):
            where = cwd if cds in ([], [0]) else None
            if not sub.strip() or sub == cmd or (sub, where) in _tails_seen:
                continue
            if _depth >= _MAX_NEST:
                block('Tul melyen agyazott parancs (%d szint): a kapu nem tudja vegigkovetni, ezert nem engedi at.' % _depth)
            check_bash(sub, _depth + 1, where)
            _tails_seen.add((sub, where))
        for payload in _interpreter_words(commands):
            where = cwd if cds in ([], [0]) else None
            if ('payload', payload, where, _depth) not in _tails_seen:
                check_payload(payload, _depth, where)
                _tails_seen.add(('payload', payload, where, _depth))
        # REMOTECMD (575910f8): the folder over there is not known, so a relative path cannot be judged. Checked too, not instead.
        for sub in _remote_scripts(commands):
            if sub == cmd or (sub, None) in _tails_seen or not re.search(r'\s', sub.strip()):    # `ssh h rm` has no target
                continue
            if _depth >= _MAX_NEST:
                block('Tul melyen agyazott parancs (%d szint): a kapu nem tudja vegigkovetni, ezert nem engedi at.' % _depth)
            check_bash(sub, _depth + 1, None)
            _tails_seen.add((sub, None))
        # FEDPROG (575910f8, a5e0592b): a consumer in the line makes its data a program. Checked too, not instead.
        kinds = _fed_kinds(_shell_words(_UNFED_RE.sub(r'\1', around)))
        for data in _fed_texts(cmd, around) if kinds else ():
            if 'sh' in kinds and data != cmd and (data, None) not in _tails_seen:
                if _depth >= _MAX_NEST:
                    block('Tul melyen agyazott parancs (%d szint): a kapu nem tudja vegigkovetni, ezert nem engedi at.' % _depth)
                check_bash(data, _depth + 1, None)
                _tails_seen.add((data, None))
            if 'code' in kinds and ('payload', data, None, _depth) not in _tails_seen:
                check_payload(_blank_ranges(data, _comment_ranges(data)), _depth, None)
                _tails_seen.add(('payload', data, None, _depth))

    for sub in _quoted_substitutions(text, foreign):
        if _depth >= _MAX_NEST:
            block('Tul melyen agyazott parancs (%d szint): a kapu nem tudja vegigkovetni, ezert nem engedi at.' % _depth)
        check_bash(sub, _depth + 1, None if saw_cd else entry_cwd)

    # Az ertelmezo-burkon beluli payload (efccadab). A szegmens-ciklus UTAN fut,
    # mert nem a parancsnevrol szol: a burok parancsneve legitim (python3), a
    # payload tartalma nem. A payload a TELJES parancsbol jon, nem egy szegmensbol,
    # ezert ha barhol allt benne `cd`, a munkakonyvtar nem eldontheto -- None.
    for a, b, broken in _shell_c_ranges(text):
        if broken:                           # the segments end at that line break, so none of them has both the shell and its script
            if _depth >= _MAX_NEST:
                block('Tul melyen egymasba agyazott shell-szkript: a kapu nem koveti vegig, ezert nem engedi at.')
            check_bash(text[a:b], _depth + 1, None if saw_cd else entry_cwd)
    for payload in interpreter_payloads(cmd, shell):
        check_payload(payload, _depth, None if saw_cd else entry_cwd)

    # A mutalo parancs csovezetekbol kapja a listat: a hook-ut nem az o argumentuma.
    if _HOOKS_PATH.search(' ' + text + ' ') and re.search(r'\b(xargs|parallel)\b', text):
        block('xargs/parallel egy .git/hooks vagy git config utat tartalmazo parancsban: a push/commit '
              'kapuk eltavolitasa vagy atirasa lehet. Nem az ugynok dontese.')

    # Hitelesito fajlok kiolvasasa barmilyen parancson keresztul.
    m = PROTECTED_RE.search(_without_ssh_keys(text))
    if m:
        block('Hitelesito adatokat tartalmazo konyvtar: .%s' % m.group(1))
    if ENV_RE.search(text):
        block('.env fajl: hitelesito adatokat tartalmaz.')


def check_read(path):
    path = _fold(path)
    m = PROTECTED_RE.search(path if path.endswith('/') else path + '/')
    if m:
        block('Hitelesito adatokat tartalmazo konyvtar: .%s' % m.group(1))
    if os.path.basename(path) == '.env':
        block('.env fajl: hitelesito adatokat tartalmaz.')


def check_search(tool, inp, cwd):
    """SEARCHREAD1226: Grep prints the lines of the files it finds, Glob their names: the same credential files, another tool.

    A protected name in the path, or in the pattern (a wildcard that can mean it too), or a link that leads there. Grep reads
    hidden folders, so it may not start ABOVE a protected folder either.
    """
    path = os.path.expanduser(str(inp.get('path') or cwd or ''))
    if path and not os.path.isabs(path):
        path = os.path.join(cwd or '/', path)
    pattern = str(inp.get('glob' if tool == 'Grep' else 'pattern') or '')
    places = {path, os.path.normpath(path), os.path.realpath(path)} if path else set()
    for p in places:
        check_read(p)
    for part in re.split(r'[/,{}]', _fold(pattern)):
        if part.startswith(('.', '[.')) and any(fnmatch.fnmatchcase(n, part) for n in PROTECTED_READ + ('.env',)):
            block('Hitelesito adatokat tartalmazo konyvtar vagy fajl a keresesi mintaban: %s' % part[:60])
    if tool == 'Grep' and any(_fold(HOME + '/.ssh').startswith(_fold(p).rstrip('/') + '/') for p in places):
        block('Grep a home-on vagy folotte (%s): a rejtett konyvtarakat is olvassa, koztuk a ~/.ssh-t. Adj meg szukebb '
              'konyvtarat a path-ban.' % path)


def main():
    raw = sys.stdin.read()
    try:
        ev = json.loads(raw)
    except Exception:
        # A tobbi governance-kapu is fail-closed ebben a repoban: ha a kapu nem tudja
        # elolvasni, mit engedelyezne, akkor nem engedelyez.
        sys.stderr.write('DESTRUKTIV-KAPU: a bemenet nem olvashato, ezert BLOKKOL.\n')
        sys.exit(2)
    if not isinstance(ev, dict):
        sys.stderr.write('DESTRUKTIV-KAPU: a bemenet nem JSON-objektum, ezert BLOKKOL.\n')
        sys.exit(2)
    tool = ev.get('tool_name') or ''
    inp = ev.get('tool_input') or {}
    # FAIL-CLOSED a kapu SAJAT hibajara is. A block() SystemExit-tel lep ki, azt a
    # BaseException-kent az "except Exception" nem fogja meg, tehat a valodi blokkolas
    # atmegy. Minden mas kivetel (rekurzio, regex, elgepeles egy kesobbi javitasban)
    # eddig NEM 2-es kilepessel vegzodott volna, vagyis a muvelet ATMENT volna: egy
    # elhasalt kapu csendben engedelyezove valik. Ez az egyetlen hibamod, amit egy
    # kapunal nem szabad megengedni.
    try:
        if tool == 'Bash':
            # A PreToolUse esemeny cwd-je a relativ utak feloldasahoz kell. Ha
            # hianyzik vagy nem a telepites alatt van, NEM helyettesitjuk a gyokerrel:
            # akkor a relativ torlesek egyszeruen nem eldonthetok, es blokkolodnak.
            ev_cwd = ev.get('cwd')
            if not (isinstance(ev_cwd, str) and ev_cwd.strip()):
                ev_cwd = None
            check_bash(str(inp.get('command') or ''), cwd=ev_cwd)
        elif tool in ('Read', 'Edit', 'Write', 'NotebookEdit'):
            for key in ('file_path', 'notebook_path'):
                check_read(str(inp.get(key) or ''))
        elif tool in ('Grep', 'Glob'):
            ev_cwd = ev.get('cwd')
            check_search(tool, inp, ev_cwd if isinstance(ev_cwd, str) else None)
    except Exception as exc:
        sys.stderr.write('DESTRUKTIV-KAPU: a kapu maga hibara futott (%s: %s), ezert '
                         'BLOKKOL. Ez a kapu hibaja, nem a tied -- szolj a fo agensnek (%s).\n'
                         % (type(exc).__name__, exc, MAIN_AGENT))
        sys.exit(2)
    sys.exit(0)


if __name__ == '__main__':
    # HOOKVERDICT1202: the main branch ran. The launcher lets an exit 0 through only with this mark. The own (protected)
    # hooks dir goes to the END of sys.path, so it shadows nothing the gate imports.
    # A missing helper leaves no mark (the launcher then denies); it never breaks the gate itself.
    import os, sys
    sys.path.append(os.path.dirname(os.path.realpath(__file__)))
    try:
        import gate_verdict
        gate_verdict.mark_entered()
    except Exception:
        pass
    main()
