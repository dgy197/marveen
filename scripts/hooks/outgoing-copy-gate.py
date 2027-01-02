#!/usr/bin/env python3
"""PreToolUse gate on the MAIN agent's outbound email: Hungarian copy QA.

Why this exists (Szabi, 2026-08-10 12:57): a licence-delivery email went out to a
client with every accent stripped ("Szia Balint, itt van a Marveen licenckulcsod
es a telepito"). It was the second accent incident that day -- the first was a
client-facing spreadsheet the same morning. Szabi asked for a gate that inspects
outgoing copy BEFORE the send and rejects it if something is wrong.

Note the seam this fills. `scripts/email-send-gate.mjs` already gates outbound
email, but it gates SUB-AGENTS (it is wired by writeAgentSettingsFromProfile()
guarded by `name !== MAIN_AGENT_ID`) and it is a hard deny, not a content check.
Nothing at all ran on the main agent's own sends -- and the main agent is the one
that actually writes to customers.

What it checks, all three from standing owner rules in CLAUDE.md:
  1. Hungarian text that is missing its accents (the incident above). Known limit (KAPUES1018): a text with fewer
     than 3 distinct HU markers can pass with an accentless 'es'; see the KNOWN LIMIT comment above
     AMBIGUOUS_TRIGGER.
  2. Em dash (U+2014) -- forbidden in every deliverable.
  3. Owner-specific NAME rules (misspelled surnames etc.) -- loaded from an
     untracked local rules file (GATEPERSIST816), never hardcoded here.

FAIL-CLOSED ON AN UNREADABLE BODY. If the call looks like a send but the body
cannot be recovered (e.g. `send.py ... < $SP/body.txt`, where $SP is a shell
variable this hook cannot resolve), the gate BLOCKS. A send whose content cannot
be inspected defeats the point of the gate, so "I could not read it" must not
mean "let it through". The block message says how to make it inspectable.

Contract: PreToolUse. Reads the hook payload on stdin, exit 0 = allow,
exit 2 = block (stderr goes back to the model).
"""
import bisect
import bisect
import functools
import html
import json
import os
import re
import stat
import sys
import unicodedata

# --- what counts as an email send -------------------------------------------
# KAPUHATOKOR822 (2026-08-22, NEGY hamis pozitiv egy delutanon, HAROM
# muvelet-tipuson: inter-agent uzenet, sqlite-iras, fajl-OLVASAS): a korabbi
# szures a TELJES parancs-stringben kereste a kuldes-mintakat, igy egy
# inter-agent curl JSON-torzse ('"to":' a boritekban + 'send.py' a szoveg
# TARTALMABAN), egy hirlevel-szoveget iro sqlite-parancs vagy a send-script
# puszta elolvasasa is kuldesnek latszott. A kapu levelnek olvasta azt, ami
# uzenet A RENDSZERROL -- es pont arrol a temarol nemitotta volna el a
# flottat, amirol a legfontosabb beszelni (Iris tetje: egy valodi incidenst
# nem lehetne jelenteni rola).
#
# A szures ezert PARANCS-POZICIORA megy, nem tartalomra: elobb kivagjuk a
# heredoc-torzseket es az idezett stringeket (a tartalom igy nem tud parancs-
# nak latszani), majd pipeline/szekvencia-szegmensenkent a MEGHIVOTT programot
# nezzuk. Kuldes az, ahol a kuldo program fut:
#   - sendmail / msmtp / swaks a program-pozicioban (ezek csak kuldeni tudnak);
#   - send.py TENYLEGES futtatasa (python vagy kozvetlen ut) --to cimzettel a
#     SAJAT szegmenseben (a --help/olvasas igy nem trigger);
#   - graph-mail futtatasa `send` alparanccsal; es (graph-forward, Brainy 2958)
#     minden graph-mail futtatas, amelynek alparancsa NEM verify/list/show;
#     (r3, Brainy 3092: ezt a kerdest a main()-ben a graph-mail FEHERLISTA dont el
#     ELOSZOR -- email_extract.classify_graph_mail --, ez a lista csak az olyan
#     parancsra fut, amely nem emliti a graph-mail-t);
#   - curl/wget, amelynek IDEZETLEN URL-tokenje az api.resend.com-ra mutat
#     (a -d payloadban idezett elofordulas nem szamit -- az tartalom);
#   - (kartya f2d5627b) a gog CLI levelkuldese: `gog [globalis kapcsolok]
#     (gmail|mail|email) send` vagy `gog send`, a globalis kapcsolok erteket
#     atugorva (gog_send_invocation). A jovahagyas-kapu ezt egyetlen szigoru
#     alakban horgonyozza (email_extract.classify_gog_mail: --to --subject
#     --body, opcionalisan --cc --bcc, alapfiok, -a/--account es --client
#     nelkul), minden mas gog-kuldest tilt.
#   Amit ez a felismeres NEM lat (maradek, a szabaly tartja, nem a gep):
#   szkriptfajlba zart kuldes, settings- vagy chat-uton meno uzenet, naptar-
#   meghivo (gog calendar), es a gog-piszkozat letrehozasa (drafts create: nem
#   kuldes; a drafts send|post viszont kuldes, es a jovahagyas-kapu tiltja).
# MASODIK KOR (Marveen adverzarialis merese, msg 14282): az elso valtozat a
# quoted stringeket VAKON vagta ki, ezert ket hamis negativot nyitott -- az
# IDEZOJELES URL a curl sajat argumentum-helyen (a curl SZOKASOS irasmodja!)
# es a burkolo hejj `-c` string-argumentuma atment. A gyoker: az idezojel a
# TARTALOM ellen jo hatar, de nem mondja meg, hogy a token URL- vagy
# PROGRAM-POZICIOBAN all-e. Ezert a kivagas helyett QUOTE-TUDATOS tokenizalas
# fut (shlex): az idezett token EGY tokenkent, poziciojaval egyutt erkezik --
# a curl idezojeles URL-argumentuma igy vizsgalhato, mikozben egy -d payload
# belsejeben emlitett domain tovabbra is csak tartalom (az URL-minta a token
# ELEJERE horgonyzott). A wrapper hejj (`sh -c "..."`) string-argumentuma
# rekurzivan elemzodik.
# A heredoc-kivagas SORREND-FUGGETLEN (Marveen 3. kore, msg 14286): a
# hatarolo utani SOR-MARADEK (pl. atiranyitas: <<EOF > fajl) a parancs
# resze es MEGMARAD -- csak a torzs esik ki. Enelkul (a) forditott
# sorrendnel a torzs parancsnak latszott (FP), (b) a bevezeto sor
# eldobasa a heredoc-taplalt VALODI kuldot vesztette volna el (FN).
# CCDA9C57: the marker may be quoted -- WORD, 'WORD', "WORD" or \WORD (quoted = no expansion in the
# body) -- and the quote pair must match: `<<"EOF'` and `<<'EOF` are not markers. The quote
# is checked by lookahead and left to the rest of the opening line, so group 1 (the opening
# line) and group 2 (the bare WORD, the closing line) keep their numbers for every user of
# the match (the body is cut at m.end(1) + 1 .. m.end() - len(m.group(2))). Mirrored in
# email-send-gate.mjs (HEREDOC_RE).
_HEREDOC = re.compile(r"""(<<-?\s*(?:'(?=\w+')|"(?=\w+")|\\|(?!['"\\]))(\w+)[^\n]*)\n(?:.*?\n)??\2(?=\s|$)""", re.S)
# CCDA9C57-R1 (A1): with `<<-` the shell strips LEADING TABS from the closing line, so a TAB-indented marker
# closes the heredoc (and may be the very first body line). Same groups as _HEREDOC; _heredoc_at picks it.
_HEREDOC_DASH = re.compile(r"""(<<-\s*(?:'(?=\w+')|"(?=\w+")|\\|(?!['"\\]))(\w+)[^\n]*)\n(?:.*?\n)??\t*\2(?=\s|$)""", re.S)


# HEREDOCTAG1221 (card 2ff2428c K6): the SHELL reading of a heredoc is a further reading next to the one above and
# never in its place: the delimiter is the shell's whole word, the body ends at the line that is exactly it (after <<-
# leading tabs only), and after a `<<` whose word cannot be told (`$`, a backtick, an open quote) no further heredoc is
# taken out. _read_both_ways runs it only when the two readings met a `<<` they read differently; a send in either
# reading is a send, so it only adds denials. Twin: SHELL_HEREDOCS / heredocAtShell in email-send-gate.mjs.
_SHELL_HEREDOCS = False
_HEREDOCS_DIFFER = False
_SHELL_META = " \t\n;&|()<>"
_SHELL_PLAIN_TAG = re.compile(r"""\w[^ \t\n;&|()<>'"\\]*""", re.A)
_SHELL_DELIM_LIMIT = 256


def _heredoc_end_rx(tag: str, tabs: bool):
    """The line that ends a heredoc as the shell reads it; hooks/heredoc-end-cases.json binds the copies."""
    return re.compile(("^\t*" if tabs else "^") + re.escape(tag) + "$", re.M)


def _heredoc_delimiter(cmd: str, j: int):
    """(the delimiter word that starts at j with its quotes removed, index after it), or None when it cannot be told."""
    word, k, n = [], j, len(cmd)
    while k < n and cmd[k] not in _SHELL_META:
        if k - j > _SHELL_DELIM_LIMIT:
            return None
        c = cmd[k]
        if c in "'\"":
            e = cmd.find(c, k + 1, j + _SHELL_DELIM_LIMIT + 1)
            if e == -1:
                return None
            part = cmd[k + 1:e]
            if "\n" in part or (c == '"' and any(x in part for x in "\\$`")):
                return None
            word.append(part)
            k = e + 1
        elif c == "\\":
            if k + 1 >= n or cmd[k + 1] == "\n":
                return None
            word.append(cmd[k + 1])
            k += 2
        elif c in "$`":
            return None
        else:
            word.append(c)
            k += 1
    return None if k == j else ("".join(word), k)


def _shell_line_index(cmd: str):
    """line text -> [(line start, text start)] for every line after the first: as written, and without leading tabs."""
    exact, tabs = {}, {}
    pos = cmd.find("\n")
    while pos != -1:
        p = pos + 1
        pos = cmd.find("\n", p)
        line = cmd[p:len(cmd) if pos == -1 else pos]
        bare = line.lstrip("\t")
        exact.setdefault(line, []).append((p, p))
        tabs.setdefault(bare, []).append((p, p + len(line) - len(bare)))
    return exact, tabs


class _ShellHeredoc:
    """A heredoc of the shell reading, read like a match of _HEREDOC: group(0) the operator to the end of its closing
    tag, group(1) the operator line, group(2) the tag; start(), end(), end(1), string."""
    __slots__ = ("string", "_start", "_end", "_intro", "_tag")

    def __init__(self, string, start, end, intro, tag):
        self.string, self._start, self._end, self._intro, self._tag = string, start, end, intro, tag

    def group(self, i=0):
        return (self.string[self._start:self._end], self._intro, self._tag)[i]

    def start(self, i=0):
        return self._start

    def end(self, i=0):
        return self._end if i == 0 else self._start + len(self._intro)


def _heredoc_at_shell(cmd: str, i: int, ctx: dict, stop: bool = True, plain: bool = False):
    """The heredoc whose `<<` is at i as the shell reads it, or None. ctx: shared by the calls on ONE cmd string.
    stop: an untellable `<<` ends the search for this cmd. plain: only WORD, 'WORD' and "WORD" are read (the shared
    rule of heredoc-end-cases.json)."""
    if i >= ctx.get("stop_at", len(cmd)):
        return None
    dash = cmd[i + 2:i + 3] == "-"
    j = i + (3 if dash else 2)
    while cmd[j:j + 1] in (" ", "\t"):
        j += 1
    d = _heredoc_delimiter(cmd, j)
    if d and plain:
        raw = cmd[j:d[1]]
        if not _SHELL_PLAIN_TAG.fullmatch(d[0]) or raw not in (d[0], f"'{d[0]}'", f'"{d[0]}"'):
            d = None
    if not d:
        if stop:
            ctx["stop_at"] = i
        return None
    word, we = d
    # the next newline is remembered: one find per opener on a long line was quadratic
    if not (we >= ctx.get("nl_from", len(cmd) + 1) and (ctx["nl"] == -1 or ctx["nl"] >= we)):
        ctx["nl_from"], ctx["nl"] = we, cmd.find("\n", we)
    nl = ctx["nl"]
    if nl == -1:
        return None
    if "lines" not in ctx:
        ctx["lines"] = _shell_line_index(cmd)
    found = ctx["lines"][1 if dash else 0].get(word)
    if not found:
        return None
    k = bisect.bisect_left(found, (nl + 1,))
    if k == len(found):
        return None
    return _ShellHeredoc(cmd, i, found[k][1] + len(word), cmd[i:nl], word)


def _heredoc_matches(cmd: str) -> list:
    """The heredocs of a command (every `<<`, quoted ones included) under the shell's rule. Twin: the exported
    heredocMatches of email-send-gate.mjs (heredoc-end-conformance.test.ts)."""
    out, ctx, at = [], {}, cmd.find("<<")
    while at != -1:
        if cmd.startswith("<<<", at):
            at = cmd.find("<<", at + 3)
            continue
        m = _heredoc_at_shell(cmd, at, ctx, plain=True)
        if m:
            out.append(m)
            at = cmd.find("<<", m.end())
        elif "stop_at" in ctx:
            return out
        else:
            at = cmd.find("<<", at + 2)
    return out


def _heredoc_at(cmd: str, i: int, ctx: dict, plain_close: bool = False):
    """The heredoc match whose `<<` is at index i (the `<<-` form closes at a tab-indented marker line; plain_close:
    _HEREDOC's own reading, a column-0 marker only), in the reading that is running."""
    global _HEREDOCS_DIFFER
    if _SHELL_HEREDOCS:
        return _heredoc_at_shell(cmd, i, ctx, stop=not plain_close)
    rx = _HEREDOC_DASH if not plain_close and cmd.startswith("<<-", i) else _HEREDOC
    m = rx.match(cmd, i)
    if _READING and not _HEREDOCS_DIFFER:
        s = _heredoc_at_shell(cmd, i, ctx, stop=not plain_close)
        if (s.group(0) if s else None) != (m.group(0) if m else None) or (s and s.group(2) != m.group(2)):
            _HEREDOCS_DIFFER = True
    return m


def _heredoc_raw_matches(cmd: str):
    """PERFMEMO502 (card 502aae6b): the matches of _HEREDOC.finditer(cmd), the same ones in the same order. A match
    starts at a `<<` and needs a newline after it, so no `<<` after the last newline can open one: the scan stops
    there instead of retrying the regex at every later `<<` (each retry read to the end: 'x<<<' x 50000 took 20 s)."""
    out, ctx = [], {}
    last_nl = cmd.rfind("\n")
    pos = 0
    while True:
        i = cmd.find("<<", pos)
        if i == -1 or i > last_nl:
            return out
        m = _heredoc_at(cmd, i, ctx, plain_close=True)
        if m:
            out.append(m)
            pos = max(m.end(), i + 1)
        else:
            pos = i + 1


# CCDA9C57: a quoted marker (a quote or a backslash right after `<<` / `<<-`) means the shell
# expands nothing in the body.
_HEREDOC_QUOTED = re.compile(r"""<<-?\s*['"\\]""")


def _heredoc_intros(cmd: str) -> str:
    """cmd with every raw heredoc (quoted `<<` included) cut to its operator line: _HEREDOC.sub(r"\1", cmd) in the
    reading that is running. Twin: cutRawHeredocBodies."""
    out, last = [], 0
    for m in _heredoc_raw_matches(cmd):
        out.append(cmd[last:m.start()] + m.group(1))
        last = m.end()
    return "".join(out) + cmd[last:]
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z_0-9]*=")
# KWSPLIT924: shell reserved words that put the NEXT word in command position.
# The segmenter splits on operators only, so `if true; then sendmail x; fi`
# gave the segment [then, sendmail, x] whose "program" was `then`: the send was
# not recognised and the copy audit was silently skipped (same for do / else /
# elif / { / !, and the condition after if / while / until). They are stripped
# ONLY at the head of a segment, i.e. in command position, never as separators:
# `echo then sendmail x` stays a single echo. `in` is deliberately NOT here: the
# words after it are data, and `for m in sendmail msmtp; do which $m; done` must
# stay false. `for` / `case` are not here either: the word after them is a name
# or a subject, not a command. Mirrored in email-send-gate.mjs (CMD_POSITION_KEYWORDS);
# the shared send-invocation-cases.json binds the two.
_CMD_POSITION_KEYWORDS = frozenset(("if", "then", "else", "elif", "do", "while", "until", "{", "}", "!", "always"))
_SENDER_PROG = re.compile(r"^(sendmail|msmtp|swaks)$", re.I)
# MAILGATEAPIB1027 (Samu 50983): mail / mailx / s-nail send when given an address, a subject, a cc/bcc/from/attach
# option or any operand (a recipient); with none of these (`mail`, `mail -f mbox`, `mail -u user`) they read mail.
_MAIL_PROG = re.compile(r"^(mail|mailx|s-nail)$", re.I)
_MAIL_SEND_OPT = re.compile(r"^-[A-Za-z]*[sbcrtaAq]")
_CURL_SMTP = re.compile(r"^(?:smtps?://|--mail-(?:rcpt|from)(?:=|$))", re.I)


def _mail_prog_sends(rest) -> bool:
    skip = False
    for t in rest:
        if skip:
            skip = False
            continue
        if "@" in t:
            return True
        if t in ("-f", "-u"):
            skip = True
            continue
        if t.startswith("-"):
            if _MAIL_SEND_OPT.match(t):
                return True
            continue
        return True
    return False


# KNOWNLIMITS1127 (card 2104b499; backfill card 31fbe508): mail clients that passed in plain form. mutt / neomutt send or
# open the composer, except for exactly `mutt -f <one literal mailbox word>` on a line with no pipe, `<`, quote, `#`,
# parenthesis, brace, xargs / exec / env / command word, and with mutt at a command start; himalaya with a `send`
# word; gws with a `send` or `+send` word; osascript whose own words or whole line name `Mail` and `send`.
# _MUA_CTX holds the texts of the whole line (the text of every nested -c / eval string too), set in _is_send_invocation_line.
# Every pattern is anchored or a single-class scan: linear.
_MUA_CTX = [[]]
_MUA_SCAN = {}   # text -> (first word ok, has input chars), reset with _MUA_CTX at the start of a line
_MUA_PROG = re.compile(r"^(mutt|neomutt)$", re.I)
_MUA_INPUT = re.compile(r"""[|<(){}'"`#]|\b(?:xargs|exec|env|command)\b""", re.I)
_MUA_PLAIN = re.compile(r"[^\s$`(){}\[\]*?;&|<>\\'\"]+")
_MUA_WORD = re.compile(r"(?:neo)?mutt", re.I)
_MUA_FIRST_TAIL = re.compile(r"mutt[ \t]+-f[ \t]+(?!-)[^\s$`(){}\[\]*?;&|<>\\'\"#]+[ \t]*(?:$|;|\n|&&|\|\|)")
_OSA_MAIL = re.compile(r"\bMail\b", re.I)
_OSA_SEND = re.compile(r"\bsend\b", re.I)


def _mua_first_word_ok(texts) -> bool:
    for s in texts:
        for m in _MUA_WORD.finditer(s):
            j = m.start()
            while j > 0 and s[j - 1] in " \t":   # no slice per match: a line of many mutt words stays linear
                j -= 1
            if not (j == 0 or s[j - 1] in ";\n" or s[max(0, j - 2):j] in ("&&", "||")):
                return False
            if not _MUA_FIRST_TAIL.match(s, m.start()):
                return False
    return True


def _mua_head_sends(prog: str, rest) -> bool:
    p = prog.lower()
    if _MUA_PROG.match(p):
        # exactly `-f <literal mailbox>`; anything else, or a line text that could feed it, is a send
        if len(rest) != 2 or rest[0] != "-f" or not _MUA_PLAIN.fullmatch(rest[1]) or rest[1].startswith("-"):
            return True
        for s in _MUA_CTX[0]:   # each text is scanned once per line (_MUA_SCAN): k heads stay linear
            r = _MUA_SCAN.get(s)
            if r is None:
                r = _MUA_SCAN[s] = (_mua_first_word_ok([s]), bool(_MUA_INPUT.search(s)))
            if not r[0] or r[1]:
                return True
        return False
    if p == "himalaya":
        return "send" in rest
    if p == "gws":   # gog has its own path reader (_gog_sends)
        return any(w in ("send", "+send") for w in rest)
    if p == "osascript":
        return any(_OSA_MAIL.search(s) and _OSA_SEND.search(s) for s in [" ".join(rest)] + list(_MUA_CTX[0]))
    return False


# card f2d5627b (N1): the `gog` Gmail CLI sends mail from the command line (`gog gmail send`, the top-level alias
# `gog send`, `gog gmail drafts send|post <id>`), and it also reads calendars, Drive and mail, so it is NOT a
# _SENDER_PROG: the verdict reads the command path, like _mail_prog_sends reads the arguments. Mirrored in
# email-send-gate.mjs (GOG_PROG / gogSends); the shared send-invocation-cases.json binds the two (`gog:` cases).
#   1. Global options may stand in front of / between the path words. Value-taking ones (`-a --account --client
#      --color --enable-commands --select`) swallow the next word (`--x=V` and a glued `-aV` are one word), so
#      `--enable-commands send calendar list` and `-a send@x.hu calendar list` stay reads.
#   2. The path decides EARLY: the first word that cannot continue a send path ends it as "not a send"
#      (`calendar`, `drive`, `ls`, `search send`, `gmail search send`, `gmail get send`, `drafts get send`).
#   3. An unknown option in path position is undecidable: a later `send` / `post` word then counts as a send. A
#      shell variable, substitution, glob or brace in path position (`gog gmail $V`, `se?d`, `{send,}`) is a send by
#      itself (card a0ce5102, R2a, fail-closed): the word may expand to the verb.
#   4. Help: after a send verb, only help and value-less global options (at least one help) is no send; `--dry-run`
#      still sends. A help flag BEFORE the verb does not exempt (`gog --help gmail send --to x` stays a send).
#   5. A redirection word in path position (`gog 2>/dev/null gmail send`) is stepped over, not read as a path word.
_GOG_PROG = re.compile(r"^gog$", re.I)
_GOG_VALUE_OPTS = frozenset(("-a", "--account", "--client", "--color", "--enable-commands", "--select"))
_GOG_PLAIN_OPTS = frozenset((
    "-h", "--help", "-j", "--json", "-p", "--plain", "--results-only", "-n", "--dry-run",
    "-y", "--force", "--no-input", "-v", "--verbose", "--version",
))
_GOG_HELP_OPTS = frozenset(("-h", "--help"))
_GOG_HIDDEN_PATH_WORD = re.compile(r"[$`?*\[{]")


# card 1f664dd1 (M7, BE b344b936): the gog path reading as ONE backward table over the word list. w_t[i][k] answers
# "the words from i on, with k path words already read (0..2), read as a send?", t_t[j][h] answers the tail after the
# verb (h: a help flag already seen). Every entry looks only at entries to its right, so one right-to-left pass fills
# both: linear, no recursion, no memo. A value option takes its value BOTH ways, a union (fail-closed): the next word
# (the redirection itself, which zsh `12>x` and bash 3.2 `{fd}>x` pass as an argument) OR the next word that is no
# redirection (what the shell gives gog for `-a 2>/dev/null me`). The rest is the grammar of the old walk, unchanged.
# Mirrored in email-send-gate.mjs (gogPathTable).
# card 1f664dd1 (M7b): an fd prefix that a shell may pass as a word (zsh: a multi-digit fd, `12> /dev/null`; bash 3.2:
# `{fd}> /dev/null`): the value of a value option can be that prefix, the operator and its target being the redirection
# card ead3e80b (M10): gog v0.11.0 also takes hidden alias flags (measured by the BE with strings and `gog <flag> --version`).
# Known in the STRICT reading only, where an unknown option is no send; the normal reading keeps its fail-closed
# "unknown option, then a later send word" rule, so adding them cannot turn a DENY into an ALLOW. Mirrored in the JS twin.
_GOG_STRICT_PLAIN_OPTS = frozenset(("--yes", "--assume-yes", "--dryrun", "--noop", "--preview", "--non-interactive",
                                    "--noninteractive", "--machine"))
_GOG_STRICT_VALUE_OPTS = frozenset(("--acct",))
# BE e16a28d2: more aliases whose arity is not measured: read both as a value option and as a plain one (a union)
_GOG_STRICT_EITHER_OPTS = frozenset(("--tsv", "--pick", "--project"))
# BE e16a28d2: the `--flag=value` form of a value-less flag (`--yes=true`), strict reading only
_GOG_STRICT_BOOL_EQ = frozenset({o for o in _GOG_PLAIN_OPTS if o.startswith("--")} | _GOG_STRICT_PLAIN_OPTS | _GOG_STRICT_EITHER_OPTS)
# card c811d144 (M11b, BE-289406b0 B1): any case, like _GOG_REC_FLAG, or `--Reply-All --to x` takes `--to` as its
# value; re.ASCII: no Unicode case folding (`--recıpient`, `--to-ſ`), the same as the JS twin's /i without u
_GOG_REPLY_ALL = re.compile(r"^--reply-all(?:=|$)", re.I | re.ASCII)
# card c811d144 (M11): the recipient flags of the any-position recipient branch, any case
_GOG_REC_FLAG = re.compile(r"^--(?:to|t|cc|bcc|to[-_][a-z0-9_-]+|recipients?|reply-all)(?:=|$)", re.I | re.ASCII)  # card c811d144 M11b
# card 554c99d6 (M12): `>&` / `<&` (fd prefix allowed) with a SPACED target (`>& /dev/null`, `<& 0`) is one
# redirection of two words to the shell; _REDIR_HEAD reads it as `>` glued to the target `&` (one word), so the
# target was taken as a path word. Read both ways in the gog table (a union). Mirrored in the JS twin.
_GOG_BARE_DUP = re.compile(r"^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?[<>]&\Z")
_GOG_FD_PREFIX = re.compile(r"^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})[<>]")


def _gog_path_table(toks):
    # card a1b53633 (M8): a third index, st, the STRICT reading after a hidden start word: there a hidden path word or
    # an unknown option is no send, and the bare `send` alias needs one more non-plain word (`echo $X send`, `cp *.txt
    # send`, `ls HANDOFF*.md store/HANDOFF*` stay reads); `gmail send` and the drafts verbs keep the normal tail.
    # card c811d144: a documented limit (Brainy 13525): `arch $G send` with no argument stays no send, nothing to send.
    n = len(toks)
    later = [False] * (n + 2)
    for k in range(n - 1, -1, -1):
        later[k] = later[k + 1] or toks[k].lower() in ("send", "post")
    ar = [0] * (n + 2)
    ar[n], ar[n + 1] = n, n + 1
    rws = [0] * n
    for i in range(n - 1, -1, -1):
        rws[i] = _redir_width(toks, i)
        ar[i] = ar[i + rws[i]] if rws[i] else i
    # M12: dup[i] a bare `>&` / `<&` with a target word after it (two words to the shell); fdt[i] the index after the
    # inner redirection when the target of a bare operator is itself an fd-prefixed operator (`> 12> x`), else 0;
    # ar2 is ar with every dup read as two words.
    # card 554c99d6 (M12b, BE-cafbbfb8): fdtb[i] the index after an inner bare dup that is the target of a bare operator
    # (`> 12>& x`: the target is `12`, then `>& x` is two words), else 0; ar3 is the zsh walk over redirections, every
    # dup two words and every fd-prefixed operator target stepped over (fdtb, else fdt): `-a > 12> x me`,
    # `-a >& x > 12> y me`, `--pick >& x me` take `me` as the value.
    dup = [False] * (n + 2)
    fdt = [0] * (n + 2)
    fdtb = [0] * (n + 2)
    ar2 = [0] * (n + 2)
    ar2[n], ar2[n + 1] = n, n + 1
    ar3 = [0] * (n + 2)
    ar3[n], ar3[n + 1] = n, n + 1
    for i in range(n - 1, -1, -1):
        dup[i] = (rws[i] == 1 and i + 1 < n and not isinstance(toks[i], _QuotedTok)
                  and bool(_GOG_BARE_DUP.match(toks[i])))
        if rws[i] == 2 and rws[i + 1] and _GOG_FD_PREFIX.match(toks[i + 1]):
            fdt[i] = i + 1 + rws[i + 1]
            if dup[i + 1]:
                fdtb[i] = i + 3
        ar2[i] = ar2[i + (2 if dup[i] else rws[i])] if rws[i] else i
        ar3[i] = ar3[fdtb[i] or fdt[i] or i + (2 if dup[i] else rws[i])] if rws[i] else i
    t_t = [[[False, False], [False, False]] for _ in range(n + 2)]   # t_t[j][h][st]
    for j in (n, n + 1):
        t_t[j] = [[True, False], [False, False]]
    w_t = [[[False, False] for _ in range(3)] for _ in range(n + 2)]   # w_t[i][k][st]
    for i in range(n - 1, -1, -1):
        rw = rws[i]
        w = toks[i]
        for st in (0, 1):
            for h in (0, 1):
                if rw:
                    r = (t_t[i + rw][h][st] or (dup[i] and t_t[i + 2][h][st])
                         or (fdt[i] > 0 and t_t[fdt[i]][h][st]) or (fdtb[i] > 0 and t_t[fdtb[i]][h][st]))
                elif w in _GOG_HELP_OPTS:
                    r = t_t[i + 1][1][st]
                elif w in _GOG_PLAIN_OPTS:
                    r = t_t[i + 1][h][st]
                else:
                    r = True
                t_t[i][h][st] = r
        lw = w.lower()
        for st in (0, 1):
            for k in (0, 1, 2):
                if rw:
                    r = (w_t[i + rw][k][st] or (dup[i] and w_t[i + 2][k][st])
                         or (fdt[i] > 0 and w_t[fdt[i]][k][st]) or (fdtb[i] > 0 and w_t[fdtb[i]][k][st]))
                elif w.startswith("-"):
                    if st and w in _GOG_STRICT_EITHER_OPTS:
                        r = (w_t[i + 1][k][st] or w_t[i + 2][k][st] or w_t[ar[i + 1] + 1][k][st]
                             or w_t[ar2[i + 1] + 1][k][st] or w_t[ar3[i + 1] + 1][k][st])   # M12b: ar2, ar3
                    elif st and w.startswith("--") and "=" in w and w.split("=", 1)[0] in _GOG_STRICT_BOOL_EQ:
                        r = w_t[i + 1][k][st]
                    elif w in _GOG_VALUE_OPTS or (st and w in _GOG_STRICT_VALUE_OPTS):
                        r = (w_t[i + 2][k][st] or w_t[ar[i + 1] + 1][k][st] or w_t[ar2[i + 1] + 1][k][st]   # M12: ar2
                             or w_t[ar3[i + 1] + 1][k][st])   # M12b: ar3
                        # M7b: the third reading -- the value is the fd prefix of the operator at i+1, the redirection
                        # ends after its target
                        if not r and i + 1 < n and rws[i + 1] and _GOG_FD_PREFIX.match(toks[i + 1]):
                            r = w_t[i + 1 + rws[i + 1]][k][st]
                    elif w in _GOG_PLAIN_OPTS or (st and w in _GOG_STRICT_PLAIN_OPTS):
                        r = w_t[i + 1][k][st]
                    elif w.startswith("--") and "=" in w and (w.split("=", 1)[0] in _GOG_VALUE_OPTS
                                                              or (st and w.split("=", 1)[0] in _GOG_STRICT_VALUE_OPTS)):
                        r = w_t[i + 1][k][st]
                    elif w.startswith("-a") and not w.startswith("--") and len(w) > 2:
                        r = w_t[i + 1][k][st]
                    else:
                        r = False if st else later[i]
                elif _GOG_HIDDEN_PATH_WORD.search(w):   # card a0ce5102 (R2a); strict: no send, except after a literal
                    r = (not st) or k >= 1             # path word (card 71750834: `$G gmail $V`)
                elif k == 0:
                    r = t_t[i + 1][0][st] if lw == "send" else (w_t[i + 1][1][st] if lw in ("gmail", "mail", "email") else False)
                elif k == 1:
                    r = t_t[i + 1][0][0] if lw == "send" else (w_t[i + 1][2][st] if lw in ("drafts", "draft") else False)
                else:
                    r = t_t[i + 1][0][0] if lw in ("send", "post") else False
                w_t[i][k][st] = r
    return w_t


def _gog_sends(rest) -> bool:
    return bool(rest) and _gog_path_table(list(rest))[0][0][0]


def _gog_later_send_word(rest, i) -> bool:
    return any(w.lower() in ("send", "post") for w in rest[i:])


# card daaae666 (M5): a gog send behind a program the head walk does not know as a wrapper (`arch -arm64`,
# `taskset 1`, `sandbox-exec -n x`, `strace -f`, `op run --`, `at now <<<` ...) was no send: the head was the unknown
# program, and _gog_sends only reads the words after a gog in PROGRAM position. Fail-closed, additive: a `gog` word
# at ANY later position of a head (a redirection target too) whose following words _gog_sends reads as a send is a
# send. _WRAPPERS stays as it is; it only decides where the head starts, this rule does not depend on it. One word,
# `echo gog gmail send ...`, is over-blocked on purpose; a quoted string (one word) is not read here. Linear: the walk
# of _gog_sends is run on the whole list with indices (no slice per start), every (index, path length) state and
# every tail start is decided once (memo), and the "send/post later" test is one suffix array. Mirrored in
# email-send-gate.mjs (gogAnyPositionSends).
def _gog_any_position_sends(toks) -> bool:
    # card a1b53633 (M8): a HIDDEN program word behind an unknown wrapper (`arch -arm64 $(which gog) gmail send`, `$G`,
    # `g?g`, `{gog,x}`) is judged like the hidden head in program position: the gog path after it is read (the strict
    # reading, st = 1, of the same table), and a --to / --t whose value is an address or hidden, after it, is a send
    # unless the fleet-agent exception holds. Not on a gog head (its own grammar reads its arguments: `gog calendar events
    # $C --from D --to D` is a read). The exception only gets stricter on a longer list, so it is decided once: linear.
    # Mirrored in email-send-gate.mjs.
    n = len(toks)
    table = None
    rec = None
    rec_done = bool(n) and bool(_GOG_PROG.match(_basename(toks[0])))

    # card c811d144 (M11): the recipient flags after a hidden word are the wide set (any case, --cc / --bcc / --to-<x>,
    # --reply-all). A flag counts when its value -- read both ways, the next word or the next word that is no
    # redirection (M10) -- is an address (also `%40`) or hidden, or EMPTY, or when the line is not clean for the fleet
    # exception (_LINE_EXEMPT_OK: an address, a `~` word or --cc / --bcc anywhere on the line). A plain value on a clean
    # line stays a non-recipient: `poetry run python report.py "$OUT" --to 2026-10-20` (a pinned MAILGATEUV1020
    # control) and `gog calendar ... --to <date>` are reads.
    def addrish(v):
        return "@" in v or "%40" in v.lower() or bool(_GOG_HIDDEN_PATH_WORD.search(v))

    nr = []

    def nr_at(j):
        if not nr:
            arr = [0] * (n + 2)
            arr[n], arr[n + 1] = n, n + 1
            for x in range(n - 1, -1, -1):
                w = _redir_width(toks, x)
                arr[x] = arr[x + w] if w else x
            nr.append(arr)
        return nr[0][j]

    def rec_val(k):
        t = _tok(toks[k])
        if _GOG_REPLY_ALL.match(t) or not _LINE_EXEMPT_OK[0]:
            return True
        if "=" in t:
            v = t.split("=", 1)[1]
            return v == "" or addrish(v)
        j = nr_at(k + 1)
        if j >= n:
            return True   # an empty value: the flag is the last word
        return (k + 1 < n and addrish(_tok(toks[k + 1]))) or addrish(_tok(toks[j]))

    # M10: from position 0 for a hidden head too (`$G gmail send --reply-all ...`, `nice $G ...`): the strict reading and
    # the recipient branch; a literal gog head is judged by _head_is_send's own _gog_sends
    for g in range(0, n):
        hid = bool(_GOG_HIDDEN_PATH_WORD.search(toks[g]))
        named = g > 0 and bool(_GOG_PROG.match(_basename(toks[g])))
        if not hid and not named:
            continue
        if table is None:
            table = _gog_path_table(toks)
        # BE 72f599a5: a word that is gog by name AND hidden (`$HOME/bin/gog`, `/opt/*/bin/gog`) keeps the normal
        # reading; the strict one is added for the hidden word (a union), never put in its place
        if (named and table[g + 1][0][0]) or (hid and table[g + 1][0][1]):
            return True
        if hid and not rec_done:
            if rec is None:
                # [narrow, wide] suffix arrays: position 0 keeps the program-position flag set (a pinned
                # FLEETTOFLAG1025 control: `$X --cc a@x --body B` is no send), a later hidden word gets the wide one
                nw = [False] * (n + 1)
                wd = [False] * (n + 1)
                for k in range(n - 1, -1, -1):
                    t = _tok(toks[k])
                    nw[k] = nw[k + 1] or ((_recipient_flag(toks[k]) or bool(_GOG_REPLY_ALL.match(t))) and rec_val(k))
                    # card c811d144 (M6b): a short -t / glued -tV with a literal address value is a wide recipient flag too
                    wd[k] = wd[k + 1] or (bool(_GOG_REC_FLAG.match(t)) and rec_val(k)) or _short_t_addr(toks, k, nr_at)
                rec = (nw, wd)
            if rec[0 if g == 0 else 1][g + 1]:
                if g > 0:
                    rec_done = True
                if not _fleet_to_exempt(toks[g + 1:]):
                    return True
    return False


# card f2d5627b (N2): set by the gog rules above (a gog head that sends, gog argv in exec-capable code) during one
# is_send_invocation walk; read by gog_send_invocation. Only a record: no verdict depends on it.
_GOG_SEEN = [False]


def gog_send_invocation(cmd: str) -> bool:
    """card 9c19cb70 (A4-fix3): read both ways (_read_both_ways); see _gog_send_invocation_impl."""
    return bool(_read_both_ways(lambda: _gog_send_invocation_impl(cmd)))


def _gog_send_invocation_impl(cmd: str) -> bool:
    """Is a gog send among the reasons this command is a send? The approval gate routes such a command to its strict
    gog reader (email_extract.classify_gog_mail) instead of the general extractor, by the RECOGNISER, not by a text
    mention: a quote-split head (g''og, "g"og) is a gog send here too.
    B1 (BE r1): the walk stops at the first send it finds, so a decoy sender before the gog head
    (`false && sendmail x ; gog gmail send ... --body-html y`) left the gog segment unmarked and the general extractor
    anchored a letter that is not the one gog sends. So a send line that, with quotes and backslashes removed, holds a
    gog word followed later by a send/post word is marked too; the strict reader then refuses its operators.
    Fail-closed on purpose: another sender whose text merely mentions `gog ... send` is refused as well.
    Known limit, closed by card a0ce5102 (R1): a gog head this reader cannot resolve (`${X:-gog}`, `g[o]g`) is no gog
    word here; send_route below refuses it instead, and the approval gate routes by send_route, not by this alone."""
    _GOG_SEEN[0] = False
    sends = bool(is_send_invocation(cmd))
    seen, _GOG_SEEN[0] = _GOG_SEEN[0], False
    return sends and (seen or _gog_word_then_send(cmd))


_GOG_WORD = re.compile(r"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9_.~-]*/)*gog(?![A-Za-z0-9_.-])", re.I)
_GOG_SEND_WORD = re.compile(r"(?<![A-Za-z0-9_.-])(?:send|post)(?![A-Za-z0-9_.-])", re.I)


def _gog_word_then_send(cmd: str) -> bool:
    """B1: a gog word (bare or with a path, any case) and a later send/post word, read with quotes and backslashes
    removed (so g''og, "g"og, g\\og count). Text only; never raises on a string."""
    if not isinstance(cmd, str):
        return False
    flat = cmd.replace("'", "").replace('"', "").replace("\\", "")
    # The first gog word has the smallest end, so a later send word exists for some gog word iff one follows the
    # first: one scan, not one per gog word (card fa01a108: 25k gog words in 100 KB took 14 s).
    m = _GOG_WORD.search(flat)
    return bool(m and _GOG_SEND_WORD.search(flat, m.end()))


# card a0ce5102 (R1): the routing of a send by NEGATIVE proof. The general extractor anchors flag text whatever program
# runs, so it may anchor a command only when every sending segment names a literal sender from today's tables (K1: no
# new names here). A program word the reader cannot resolve ($, backtick, glob, brace, backslash left in the word) in a
# sending segment is "unreadable"; a resolved gog head anywhere, or a gog send by the recogniser, is "gog" (the strict
# reader); any other resolved sending head (python3 -c, bash -c, curl, a script runner) is "unreadable" too.
_UNRESOLVED_WORD = re.compile(r"[$`?*\[{\\]")


def _anchorable_head(h) -> bool:
    prog = _basename(h[0])
    if _SENDER_PROG.match(prog) or _MAIL_PROG.match(prog) or _SENDPY.match(prog) or _GRAPHMAIL.match(prog):
        return True
    words = [t for t in h[1:] if not t.startswith("-")]
    if _PYTHON3_NAME.match(prog):   # the first program word, never a -c / -m string
        return bool(words) and not any(t in ("-c", "-m") for t in h[1:h.index(words[0])]) and bool(_SENDPY.match(_basename(words[0])))
    return bool(_GRAPHMAIL_RUNNER.match(prog)) and any(_GRAPHMAIL.match(_basename(t)) for t in words)


_SHELL_C_FLAG = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")


def _route_walk(cmd: str, depth: int, acc: dict) -> None:
    """Fills acc (unresolved / gog / other / sender) over every segment of both readings and of the flat reading.
    One level deeper: a shell's -c string, a double-quoted substitution, a heredoc body whose opening line names a
    shell. A $ / backtick head counts in ANY segment (a decoy sender must not make the rest look anchorable); a glob,
    brace or backslash head only in a sending one (`[ -f x ]` is a test). Raises on what it cannot read."""
    if depth >= _HEAD_DEPTH:
        raise ValueError("depth")
    for q in _quoted_substitutions(cmd):
        _route_walk(q, depth + 1, acc)
    for m in _heredoc_quoted_matches(cmd):
        opener = cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start()] + m.group(1)
        words, body = re.split(r"[\s|;&()]+", opener), cmd[m.end(1) + 1:m.end() - len(m.group(2))]
        if any(_WRAPPER_SHELL.match(_basename(w)) or w == "eval" for w in words):
            _route_walk(body, depth + 1, acc)
        elif any(_PYTHON.match(_basename(w)) or _NODEISH.match(_basename(w)) for w in words) and _CODE_EXECISH.search(body):
            acc["other"] = True   # a code body that starts processes, as for a -c / -e string below
    bare = _strip_heredoc_bodies(cmd)
    texts = [cmd] + ([flatten_substitutions(bare)] if flatten_substitutions(bare) != bare else [])
    for text in texts:
        # The segmenter decodes $'..' / $".." (g$'o'g reads `gog`); the raw view keeps a `$` in such a word, so a
        # head spelled that way is unresolved. Same quoting, so the same segments; a different count fails closed.
        raw = text.replace("$'", "\\$'").replace('$"', '\\$"')
        for comments in (True, False):
            segs = _segments_tokens(text, comments)
            rsegs = _segments_tokens(raw, comments) if raw != text else segs
            if len(rsegs) != len(segs):
                raise ValueError("raw view")
            for toks, rtoks in zip(segs, rsegs):
                sends = _segment_is_send(toks, depth)
                for rh in _command_heads(_fold_subst_values(rtoks)):
                    if rh and (re.search(r"[$`]", rh[0]) or (sends and _UNRESOLVED_WORD.search(rh[0]))):
                        acc["unresolved"] = True
                for h in _command_heads(_fold_subst_values(toks)):
                    if h is None:
                        raise ValueError("depth")
                    if not h:
                        continue
                    prog = _basename(h[0])
                    cflag = [k for k in range(1, len(h) - 1) if _SHELL_C_FLAG.match(h[k])][:1]
                    if _WRAPPER_SHELL.match(prog) and cflag:
                        _route_walk(h[cflag[0] + 1], depth + 1, acc)
                    if _UNRESOLVED_WORD.search(h[0]):
                        acc["unresolved"] = acc["unresolved"] or sends or bool(re.search(r"[$`]", h[0]))
                    elif _GOG_PROG.match(prog):
                        acc["gog"] = True
                    elif sends:
                        acc["sender" if _anchorable_head(h) else "other"] = True
                    elif (_PYTHON.match(prog) or _NODEISH.match(prog)) and any(_CODE_EXECISH.search(t) for t in h[1:]):
                        acc["other"] = True   # code that starts processes: what it runs is out of sight here


# card f46c91ba (a0ce5102 BE B2 + B4): the strict check a "general" route must pass as well.
# B2: a decoy sender next to a program the extractor cannot see into (`false && sendmail ... ; bash ./evil.sh`) anchored
# the decoy. Now every command that starts at a real separator (; && || | & NL) must be a known sender or on a closed list
# of programs that run nothing; any other program makes the route unreadable. Only the first segment of each piece is
# read: the segmenter also cuts at `&>` / `>!` / `>|`, and the word after such a redirection is no program.
# B4: the sender must be this project's own: send.py only as <root>/scripts/support-mail/send.py (absolute, or relative
# with the cwd, or a literal `cd <root>` before it, equal to the root, by realpath); a system sender by bare name or a
# known absolute path. graph-mail keeps its own classifier.
_ROUTE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Card 2983b19d (f46c91ba BE F1-F3): a closed-list program, a helper's shell and a system sender count only by their own
# name (closed list, shell) or a known absolute path (sender: a bare name trusts the PATH); awk, sort (they start programs),
# read, export, local (they set the environment), case, esac and function (a branch or a body the walk does not read) are
# off the list. In front of the walk: a command substitution, process substitution or function definition anywhere in the
# line (or a substitution in an unquoted heredoc body), and an assignment at a command word (`PATH=/x sendmail`, `X=1;`),
# make the route unreadable. A literal cd sets the cwd only as the first command of a line with no subshell, pipe,
# background or `||`.
# Card 9c19cb70 (2983b19d delta-BE M-1..M-5, R4): `[[` (its arithmetic runs a substitution held in a value), unset (an
# array subscript), sed (GNU `e`, `w FILE`) and for (its variable is an assignment) are off the list; set takes only an
# allow-list of flags, printf only a plain first word; a `${` other than `${NAME}`, `$[`, `$~`, `((` and a `(` glued to a
# word (also after `)` or an escaped character) make the route unreadable.
_ROUTE_CLOSED = frozenset((
    "echo", "printf", "true", "false", ":", "test", "[", "cd", "pwd", "set", "sleep", "date",
    "ls", "cat", "mkdir", "wc", "head", "tail", "grep", "shift", "tee", "uniq", "cut", "tr",
    "jq", "stat", "touch", "basename", "dirname", "realpath", "readlink", "which", "type", "mktemp",
    "shasum", "fi", "done", "{", "}", "then", "else", "elif", "do", "if", "while", "until", "in", "!"))
_ROUTE_LOOPS = frozenset(("for", "select", "foreach", "repeat", "always"))
_ROUTE_EXPAND_RISK = re.compile(r"\$\[|\$[\^=~]*~|\(\(|\$\{(?![A-Za-z_][A-Za-z0-9_]*\}|[0-9@*#?$!-]\})")
_ROUTE_SET_FLAGS = re.compile(r"^[-+](?=[euxvo])[euxv]*o?$")
_ROUTE_SET_OPTS = frozenset(("pipefail", "errexit", "nounset", "xtrace", "verbose"))
_ROUTE_PRINTF_FMT = re.compile(r"^(?:--|[A-Za-z0-9%@#:,._/+='\" ][^$`*?\[{]*)?$", re.S)
_ROUTE_SYS_ABS = frozenset(("/usr/sbin/sendmail", "/usr/lib/sendmail", "/usr/bin/sendmail", "/usr/bin/mail",
                            "/usr/bin/mailx"))
_ROUTE_HELPERS = ("scripts/agent-msg.sh", "scripts/marveen-api.sh", "scripts/agent-msg-close.sh")
_ROUTE_CD_UNSURE = re.compile(r"[$`*?\\[{~]")
_ROUTE_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
_ROUTE_OPENERS = frozenset(("!", "{", "}", "(", "then", "do", "else", "elif", "if", "while", "until", "time",
                            "always"))   # card 9c19cb70 (A4): `} always { repeat 3 S; }` reaches the loop check
# card 9c19cb70 (A4-fix3): the prod set (0215fb67), used while the prod reading runs (_READ_CUT false)
_ROUTE_OPENERS_PROD = frozenset(("!", "{", "(", "then", "do", "else", "elif", "if", "while", "until", "time"))
# card 2983b19d (BE R1-R3): searched in the raw text with the backslash-newlines removed (inside single quotes too, a
# `[[ 'x[$(...)]' ]]` or `printf -v 'x[$(...)]'` runs it); `=(` is zsh's process substitution; a `(` glued to a word is a
# zsh glob qualifier (`./x(e:'...':)`).
_ROUTE_EXEC_SYNTAX = re.compile(r"\$\(|`|<\(|>\(|=\(")
_ROUTE_GLOB_QUAL = re.compile(r"[^\s;&|<>($=]\(")
_ROUTE_FUNC_DEF = re.compile(r"\(\s*\)")
_ROUTE_CD_SPLIT = re.compile(r"[()]|\|\||(?<![|>])\|(?!\|)|(?<![&<>])&(?![&>])")


def _route_set_ok(args) -> bool:
    """card 9c19cb70 (M-2): `set` with only -e -u -x -v clusters and -o / +o one of _ROUTE_SET_OPTS (no `--`, no
    positional word, no -A, no other option name in any spelling)."""
    k = 0
    while k < len(args):
        t = args[k]
        if not _ROUTE_SET_FLAGS.match(t):
            return False
        k += 1
        if t.endswith("o"):
            if k < len(args) and args[k] not in _ROUTE_SET_OPTS:
                return False
            k += 1
    return True


def _route_skeleton(text: str, keep_dq: bool, esc: str = " ") -> str:
    """`text` with the single-quoted contents and the escaped characters blanked (an escape becomes `esc` twice), and
    unless keep_dq the double-quoted contents too: what is left is what the shell reads as syntax (inside double quotes
    `$(` and a backtick still run)."""
    out, q, i, n = [], "", 0, len(text)
    while i < n:
        c = text[i]
        if q == "'":
            out.append("'" if c == "'" else " ")
            if c == "'":
                q = ""
        elif c == "\\":
            out.append(esc * 2)
            i += 2
            continue
        elif q == '"':
            out.append(c if keep_dq or c == '"' else " ")
            if c == '"':
                q = ""
        else:
            if c in "'\"":
                q = c
            out.append(c)
        i += 1
    return "".join(out)


def _route_own_file(word: str, cwd, rel: str) -> bool:
    """`word` names <root>/<rel>: absolute, or relative to a cwd that is the root, compared by realpath."""
    canon = os.path.realpath(_ROUTE_ROOT + "/" + rel)
    if not word.startswith("/"):
        if cwd is None or os.path.realpath(cwd) != os.path.realpath(_ROUTE_ROOT):
            return False
        word = cwd + "/" + word
    return os.path.realpath(word) == canon


def _route_anchor_strict(h, cwd) -> bool:
    prog = _basename(h[0])
    if _SENDPY.match(prog):
        return _route_own_file(h[0], cwd, "scripts/support-mail/send.py")
    if _SENDER_PROG.match(prog) or _MAIL_PROG.match(prog):
        return h[0] in _ROUTE_SYS_ABS   # card 2983b19d (F2): a bare name is whatever the PATH finds
    if _GRAPHMAIL.match(prog):
        return True
    words = [t for t in h[1:] if not t.startswith("-")]
    if _PYTHON3_NAME.match(prog):
        return bool(words) and _route_own_file(words[0], cwd, "scripts/support-mail/send.py")
    return bool(_GRAPHMAIL_RUNNER.match(prog)) and any(_GRAPHMAIL.match(_basename(t)) for t in words)


def _route_pieces(text: str):
    """The text cut at the real command separators (; && || | |& & NL), quote- and escape-aware; `&>`, `>&`, `<&`, `>|`
    stay."""
    out, start, q, i, n = [], 0, "", 0, len(text)
    while i < n:
        c = text[i]
        if q == "'":
            if c == "'":
                q = ""
        elif c == "\\":
            i += 1
        elif q == '"':
            if c == '"':
                q = ""
        elif c in "'\"":
            q = c
        elif c in ";\n" or (c == "|" and text[i - 1:i] != ">") or (c == "&" and text[i - 1:i] not in ("<", ">") and text[i + 1:i + 2] != ">"):
            out.append(text[start:i])
            if text[i + 1:i + 2] in ("|", "&") and c in "|&":
                i += 1
            start = i + 1
        i += 1
    out.append(text[start:])
    return out


def _route_strict(cmd: str, cwd) -> bool:
    """True when every command of the line passes B2 and every sending command passes B4 (see above). Raises on what it
    cannot read (the caller fails closed)."""
    bare = _strip_heredoc_bodies(cmd)
    # card 2983b19d (F1 d, e): a program the walk cannot see (substitution, process substitution, function body)
    skel = _route_skeleton(bare, False)
    raw = bare.replace("\\\n", "")
    if (_ROUTE_EXEC_SYNTAX.search(raw) or _ROUTE_FUNC_DEF.search(skel) or _ROUTE_GLOB_QUAL.search(skel)
            or _ROUTE_EXPAND_RISK.search(raw) or _ROUTE_GLOB_QUAL.search(_route_skeleton(bare, False, "x"))):
        return False
    for m in _heredoc_quoted_matches(cmd):
        body = cmd[m.end(1):m.end()].replace("\\\n", "")
        if not _HEREDOC_QUOTED.search(m.group(1)) and (re.search(r"\$\(|`", body) or _ROUTE_EXPAND_RISK.search(body)):
            return False   # an unquoted heredoc body expands its substitutions (and arithmetic)
    cd_line = not _ROUTE_CD_SPLIT.search(skel)
    texts = [bare] + ([flatten_substitutions(bare)] if flatten_substitutions(bare) != bare else [])
    for text in texts:
        for comments in (True, False):
            cw = cwd if isinstance(cwd, str) else None
            for k, piece in enumerate(_route_pieces(text)):
                segs = _segments_tokens(piece, comments)
                if not segs:
                    continue
                for seg in segs:   # card 2983b19d (F1 c): an assignment at a command word sets PATH, BASH_ENV, ...
                    j = 0
                    while j < len(seg) and seg[j] in (_ROUTE_OPENERS if _READ_CUT else _ROUTE_OPENERS_PROD):
                        j += 1
                    if j < len(seg) and (_ROUTE_ASSIGN.match(seg[j]) or seg[j] in _ROUTE_LOOPS or seg[j] == "-"):
                        return False   # card 9c19cb70 (M-3): a loop variable is an assignment too
                toks = segs[0]
                sends = _segment_is_send(toks, 0)
                for hi, h in enumerate(_command_heads(_fold_subst_values(toks))):
                    if h is None:
                        raise ValueError("depth")
                    if not h or h[0].startswith("#"):
                        continue
                    if h[0] in toks and any(_ROUTE_ASSIGN.match(t) for t in toks[:toks.index(h[0])]):
                        return False   # card 2983b19d (F1 c): behind a wrapper (`env BASH_ENV=x bash`, `sudo PATH=x`)
                    prog = _basename(h[0])
                    # card 2983b19d (BE R2): `printf -v NAME` assigns, `set -a` / `-k` / `-o allexport|keyword` export
                    # card 9c19cb70 (M-1, M-2): printf's first word plain (a `$1`, glob or brace may be `-v`), set by
                    # allow-list; bash 5 `test -v` / `[ -R` evaluate an array subscript
                    if (h[0] == "printf" and (any(t.startswith("-v") for t in h[1:])
                                              or (len(h) > 1 and not _ROUTE_PRINTF_FMT.match(h[1])))) or (
                            h[0] == "set" and not _route_set_ok(h[1:])) or (
                            h[0] in ("test", "[") and any(t in ("-v", "-R") for t in h[1:])):
                        return False
                    if prog == "cd":
                        lit = len(h) == 2 and h[1].startswith("/") and not _ROUTE_CD_UNSURE.search(h[1])
                        # card 2983b19d (F1 e): elsewhere the cd may run in a subshell or be skipped
                        cw = (h[1].rstrip("/") or "/") if lit and cd_line and k == 0 and hi == 0 else None
                        continue
                    if sends:
                        if not _route_anchor_strict(h, cw):
                            return False
                    elif h[0] == "-":
                        return False   # card 9c19cb70 (A2): zsh's `-` modifier, never a closed-list option word
                    elif h[0] in _ROUTE_CLOSED or h[0].startswith("-"):
                        continue   # an option word is no program: a redirection took the word before it (`>! sendmail -t`)
                    elif _WRAPPER_SHELL.match(h[0]) and len(h) >= 2 and any(_route_own_file(h[1], cw, r) for r in _ROUTE_HELPERS):
                        continue
                    else:
                        return False
    return True


def _merge_routes(a: str, b: str) -> str:
    """card 9c19cb70 (A4-fix3): the two readings' routes: equal -> that route; one "none" -> the other; else "unreadable"."""
    if a == b:
        return a
    if a == "none":
        return b
    if b == "none":
        return a
    return "unreadable"


def send_route(cmd: str, cwd=None) -> str:
    """card 9c19cb70 (A4-fix3): read both ways (_read_both_ways), the routes merged by _merge_routes."""
    return _read_both_ways(lambda: _send_route_impl(cmd, cwd), _merge_routes, lambda r: r == "unreadable")


def _send_route_impl(cmd: str, cwd=None) -> str:
    """"none" (no send), "general" (the general extractor may anchor), "gog" (the strict gog reader) or "unreadable"
    (refused). See the block above; any error is "unreadable" (fail-closed). Python only: the JS twin never anchors."""
    try:
        gog = gog_send_invocation(cmd)
        if not gog and not is_send_invocation(cmd) and not script_run_sends(cmd, cwd):
            return "none"
        acc = {"unresolved": False, "gog": False, "other": False, "sender": False}
        _route_walk(cmd, 0, acc)
    except Exception:  # noqa: BLE001 -- a parse error, the depth bound, anything: fail-closed
        return "unreadable"
    if acc["unresolved"]:
        return "unreadable"
    if gog or acc["gog"]:
        return "gog"
    if acc["other"] or not acc["sender"]:
        return "unreadable"
    # card f46c91ba (a0ce5102 BE B2, B4): "general" only after the strict check below; it can only turn general into
    # unreadable, never the other way.
    try:
        return "general" if _route_strict(cmd, cwd) else "unreadable"
    except Exception:  # noqa: BLE001 -- fail-closed
        return "unreadable"


_SENDPY = re.compile(r"^send\.py$", re.I)
# SUBAGENTMAILGATE1016: a version-suffixed interpreter (python3.12, python3.13t) is the same python.
# 9593e4c5 (T6): python2 and pypy run the same programs. _PYTHON3_NAME stays where a match means "no send" (or grants
# the anchored route): the wider name there would turn today's deny (`python2 $SENDER $ARGS`) into an allow.
_PYTHON = re.compile(r"^(?:python(?:2(?:\.\d+)?|3(?:\.\d+t?)?)?|pypy(?:2|3)?(?:\.\d+)?)$", re.I)
_PYTHON3_NAME = re.compile(r"^python(3(\.\d+t?)?)?$", re.I)
# REPOMAILSEND930: the Bash-side recognition only looked at the names above, so an install's own mail script run with
# its `send` subcommand passed BOTH gates (measured 2026-09-30 on an install, before such a command existed).
# A script whose name says mail/smtp is a sender when its FIRST positional argument is `send`. The strict anchor is on
# purpose: a search reads and a draft script makes a draft, and those must not be blocked.
# Twin: REPO_MAILPY in scripts/email-send-gate.mjs (same cases in send-invocation-cases.json).
_REPO_MAILPY = re.compile(r"^[a-z0-9_-]*(mail|smtp)[a-z0-9_-]*\.(py|mjs|js|ts)$", re.I)
# A ket kapu (ez + scripts/email-send-gate.mjs) SZANDEKOSAN azonos
# felismeres-szemantikat visel, es ezt kozos eset-lista orzi
# (send-invocation-cases.json + konformancia-teszt): a divergencia
# teszt-hibakent jelenjen meg, ne incidenskent (Marveen, msg 14289).
_NODEISH = re.compile(r"^(node|nodejs|tsx|ts-node|deno|bun|npx|zx)$", re.I)   # card c811d144 (M7a): nodejs is node
_GRAPHMAIL = re.compile(r"^graph-mail(\.ts|\.js)?$", re.I)
# graph-forward (Brainy 2958): the Graph CLI learned a second outbound subcommand
# (forward), and the old rule above knew only the word `send` -- a forward, an
# unknown or a missing subcommand all read as "not a send", so both gates let
# them through. The CLI dispatches on the ONE word after its own file name
# (process.argv[2], exact match), so the classifier reads that same word and
# ALLOWLISTS the reads: verify, list and show are not sends, every other word
# is (forward, send, FORWARD, `--`, a flag, a $VAR, nothing at all). A new
# outbound subcommand is therefore a send from day one, not a fail-open.
# The rule applies only where the CLI actually RUNS: the file in program
# position (shebang), or behind a node-like runner. Package runners count as
# node-like here (npm exec / pnpm / yarn / bunx / pnpx run tsx just as npx
# does), so `npm exec -- tsx graph-mail.ts forward` is not a way around it.
# A program that only reads the file (cat, sed, grep, git) keeps today's
# verdict. Accepted false positive, fail-closed: a non-runner npx tool on the
# file (`npx tsc graph-mail.ts`) counts as a send. Mirrored in
# email-send-gate.mjs (GRAPHMAIL_READS / GRAPHMAIL_RUNNER).
# dmarc-sweep (card 8ae9de1f) is the fourth non-send word: it reads the inbox and moves report mails into
# the DMARC folder, nothing is sent.
_GRAPHMAIL_READS = frozenset(("verify", "list", "show", "dmarc-sweep"))
_GRAPHMAIL_RUNNER = re.compile(r"^(node|nodejs|tsx|ts-node|deno|bun|bunx|npx|pnpx|npm|pnpm|yarn)$", re.I)
# The shell set is shared by the `-c` rule, the heredoc-to-shell rules and the pipe rule below
# (card 11f53410: ksh, mksh, csh, tcsh and fish were not shells to the gate).
_WRAPPER_SHELL = re.compile(r"^(sh|bash|zsh|dash|ksh|mksh|csh|tcsh|fish)$", re.I)
_CURLISH = re.compile(r"^(curl|wget|https?|xhs?)$", re.I)   # `https` is httpie's alias too (card bea25259 HT); xh / xhs take the same shape (CURLMAILAPI1118)
# Interpreter kod-string argumentum (python -c / node -e): az interpreternek
# atadott kod MUVELET, nem tartalom -- a kod-szintu kuldes-hivasokra szurunk.
#
# KIMONDOTT HATAR (Marveen, msg 14298): tetszoleges interpreter-kod statikus
# elemzese eldonthetetlen -- ez a kapu a VELETLEN kuldest fogja meg, nem egy
# elszant kikerulot. A lenti exec-heurisztika a NAIV alakokat fedi (a kod
# process-inditast ES kuldo-programnevet egyutt tartalmaz); ennel tobbet nem
# allit, es nem is allithat.
# forwardMail: the Graph sender's second outbound export (graph-forward, Brainy 2958).
_CODE_SEND = re.compile(
    r"\bsmtplib\b|SMTP\s*\(|\bsendMail\s*\(|\bforwardMail\s*\(|\bsendEmail\b|\bmail\.send\b", re.I
)
# Issue #1853 (stylnet): the support-mail sender LOADED AS A MODULE, not run by its
# file name -- `import send`, `from send import main`, runpy, __import__/import_module,
# or a spec built from send.py. The file-name rule below never saw these, so the call
# went past the approval gate. Case-sensitive on purpose (Python names are), and
# `send` must be the whole module name: `import sendgrid_x` or a "send" word in a
# string stays out. Mirrored in email-send-gate.mjs (CODE_SEND_MODULE).
_CODE_SEND_MODULE = re.compile(
    r"\bimport\s+(?:[\w.]+\s*,\s*)*send\b(?![\w.])"
    r"|\bfrom\s+send\s+import\b"
    r"|\brunpy\b[^\n]*\bsend\b"
    r"|\b(?:__import__|import_module)\s*\(\s*['\"]send['\"]"
    r"|\bspec_from_file_location\b[^\n]*\bsend\.py\b"
    # The same class on the Graph sender (src/graph-mail.ts, export sendMail): renamed on
    # import, or reached by a string key -- the call itself then never reads `sendMail(`.
    r"|\bsendMail\s+as\b|\[\s*['\"]sendMail['\"]\s*\]"
    # ... and on its forward export (graph-forward, Brainy 2958).
    r"|\bforwardMail\s+as\b|\[\s*['\"]forwardMail['\"]\s*\]"
)
_CODE_EXECISH = re.compile(
    r"\bsubprocess\b|os\.system|\bpopen\b|child_process|\bexec[A-Za-z]*\s*\(|\bspawn[A-Za-z]*\s*\("
    r"|\beval\s*\(|\bcompile\s*\(|\bFunction\s*\("
    # card 95f8cf68 (M2): the underscore names (\b does not split create_subprocess_ / loop.subprocess_ /
    # posix_spawn), Deno and Bun.$ also as ?. and [".."], destructured from Deno / Bun, and a bun import
    r"|subprocess_(?:shell|exec)\b|\bposix_spawnp?\b|\}\s*=\s*(?:Deno|Bun)\b"
    # card 6a527354 (M4 N1): Deno / Bun also reached by `?.[`, a template-literal key (Deno[`Command`]), globalThis /
    # self / window (`globalThis["Deno"]`), `Bun["spawn"]` / `Bun?.["spawnSync"]`, a plain alias (`= Bun;`),
    # Reflect.get(Deno ...), and the zx / execa / bun packages by from / require / import("..."); pexpect's runners.
    r"|\b(?:globalThis|self|window)\s*(?:\?\.\s*(?:\[\s*['\"\x60]\s*)?|\.\s*|\[\s*['\"\x60]\s*)(?:Deno|Bun)\b"
    r"|\bDeno\s*(?:\?\.\s*(?:\[\s*['\"\x60]\s*)?|\.\s*|\[\s*['\"\x60]\s*)(?:Command|run)\b"
    r"|\bBun\s*(?:\?\.\s*(?:\[\s*['\"\x60]\s*)?|\.\s*|\[\s*['\"\x60]\s*)(?:\$|spawn(?:Sync)?\b)"
    r"|=\s*(?:Deno|Bun)\s*(?:[;,)\n]|$)|\bReflect\s*\.\s*get\s*\(\s*(?:Deno|Bun)\b"
    r"|from\s*['\"](?:bun|zx|execa)['\"]|\b(?:require|import)\s*\(\s*['\"\x60](?:bun|zx|execa)['\"\x60]\s*\)"
    r"|\bpexpect\s*\.\s*(?:run|spawn|popen_spawn)\b"
    # card 1db8bc72 (M3): system( (from os import system, os . system), fork_exec, process from-imports
    r"|\bsystem\s*\(|\bfork_exec\b|\bfrom\s+(?:os|posix|subprocess|pty|_posixsubprocess)\s+import\b|(?<![\w$.])\$`",
    re.I,
)
# card bb81ffdf (BE2-B1): code that runs a STRING as code. The prose masker blanks string literals with
# whitespace, so `exec("import smtplib\n...")` or `eval(compile("...", "x", "exec"))` would hide the send
# from the masked scan. When such a runner is in the code, the send markers are also read on the raw text.
_CODE_RUNS_STRING = re.compile(r"\bexec\s*\(|\beval\s*\(|\bcompile\s*\(|\bFunction\s*\(|\brunpy\b", re.I)


def _string_code_sends(masked: str, raw: str) -> bool:
    return bool(_CODE_RUNS_STRING.search(masked) and (_CODE_SEND.search(raw) or _CODE_SEND_MODULE.search(raw)))
_CODE_SENDER_LIT = re.compile(r"sendmail|msmtp|swaks|send\.py", re.I)
# card f2d5627b (N1): the gog CLI as a QUOTED argv item (bare or by path) AND a quoted `send` / `post` item in the
# same code, behind an exec-capable call: `subprocess.run(['gog', 'gmail', 'send', ...])`. Since card a0ce5102 (R2b)
# a shell string (`os.system("gog gmail send")`) is read as well. Mirrored in email-send-gate.mjs (codeGogSends).
_CODE_GOG_ARGV = re.compile(r"""['"](?:[^'"\s]*/)?gog['"]""", re.I)
_CODE_GOG_VERB = re.compile(r"""['"](?:send|post)['"]""", re.I)


# card fa01a108 (N1): a gog send whose program word or verb is hidden by shell expansion inside exec-capable code.
#   H1 hidden head: a command position (start, newline, quote, backtick, ; & | ( ) then a hidden word (`$G`,
#      `${X:-gog}`, `$(echo gog)`, a backtick word, `%s`, `{}`, `{a,b}`, a glob like `g?g` / `g[o]g`), plain words,
#      then a send / post / gmail word: `os.system("${X:-gog} gmail send ...")`, f"{G} send", "%s send" % G.
#   H2 hidden verb: a literal gog word (quotes removed), only flags / gmail / --account X, then a hidden word:
#      `gog gmail se?d`, `gog $V`. A plain word (`calendar`, `search`) ends it, so `gog gmail search $Q` is no send.
#   H3 argv list: `[G, "gmail", "send"]` (identifier head) or `["gog", "gmail", V]` (identifier verb).
# RESIDUAL (named), both twins, not regressions (BE on 7bf78d91, found by code reading):
#   M1 (card 86bd9a81 walked a short prefix list; card 6a527354 M4 N1 closed the rest with tier 2, see _code_hid_any):
#      CLOSED: a hidden head behind ANY prefix word or option (`exec -a nm`, `env -u X`, `timeout 5`, `if`, `2> /dev/null`,
#      `/usr/bin/env`, `A=$(date)`, `case x in x)`, `\exec`, `{fd}>/dev/null`, `xargs -n 1`, `coproc`), a quoted head, a
#      quoted subcommand, an `=` flag with a quoted value, `${IFS}` / `$IFS` as blanks, a backslash-newline deleted, an empty
#      quote pair inside a word (`gm""ail`) -- when the text then reads `gmail` ... `send`. STILL a stated limit: a head
#      with no `gmail` word before the send (`${X:-gog} send`) is read only at a command position (tier 1); a rest word
#      with `{`, `(`, `;`, `&`, `|` or a backtick ends the walk (the hidden word on the way is its own start).
#   String assembly: Python / JS string building is not read: `"g"+"og"`, adjacent literals, `\x67`, chr(), a head
#      built in a variable and concatenated, `os.system(cmd)`. The gate catches the naive forms only (see the
#      stated limit above _CODE_SEND).
#   Open, card 6d637454 (review of card 6a527354, round 1; not regressions, base the same): an at / batch / su here-doc
#      runner after a reserved word (`then`, `do`, `{`) or after a quoted env value with a blank is not read (R2);
#      one word `${X:-gog} [a[a[a...` is quadratic in the glob test (py 15.9 s at 32 KB).
#      Card 6d637454 N1 closed: a node / bun template-literal sender (Bun.$`sendmail x`, zx, execa, execSync) and the tmux
#      exec paths run-shell / respawn-pane / respawn-window / if-shell / pipe-pane / display-popup (and `tmux -c STR`), by exact
#      name, alias or unambiguous prefix. STILL RESIDUAL: tmux send-keys (the keys go to the target pane's program, which the
#      text does not show: the fleet's own delivery types prose into agent panes, so reading keys as shell text would
#      misfire); a second tmux command after `\;`; a tmux command nested more than one level (if-shell in if-shell,
#      run-shell -C in if-shell); detach-client -E,
#      bind-key / set-hook / confirm-before / command-prompt / display-menu commands and #() formats; tmux commands read from stdin
#      (`tmux -C` fed by a heredoc or a pipe, `source-file -`): the text of the commands is not on the command line (B4, base the same).
# Mirrored in email-send-gate.mjs (codeHiddenGog).
# Linear (a regex that finds a shape INSIDE a word backtracks cubically on a run of backticks or `$(`): a word is found
# once (non-overlapping), then tested with bounded checks; the rest is walked word by word from the word's end, and the
# walk's answer is kept per position, so the rest is read once per call, not once per start (card 86bd9a81 F1: matching
# the rest from every start was quadratic, over 20 s at 32 KB). The {a,b} part takes no comma before its first comma: one
# way to split, so no backtracking on "({,,,," (fa01a108 L2).
_HID_SHAPE = re.compile(r"\$[A-Za-z_{(]|`|%[sr(]|\{[A-Za-z0-9_]*\}|\{[^\s'\"{},]*,[^\s'\"{}]*\}")
_HID_CP = "`;&|("
_HID_GLOB_FULL = re.compile(r"[A-Za-z0-9_.~/\[\]?*-]+")
_HID_GLOB_HAS = re.compile(r"[?*]|\[[A-Za-z0-9]+\]")
_HID_GLOB_CLASS = re.compile(r"\[[A-Za-z0-9]+\]")
_HID_ALNUM = re.compile(r"[A-Za-z0-9]")
# A word: a whole $(...) or `...` span (as the old shape regex read it), else a run up to a blank or quote. The rest takes
# plain words only (no backtick: a run of "`$a " must not rescan the tail once per word, fa01a108 L2).
_CODE_HID_START = re.compile(r"(?:^|['\"`;&|(\n])[ \t]*(\$\([^()'\"\n]*\)[^\s'\"]*|`[^`'\"\n]*`[^\s'\"]*|[^\s'\"]+)")
# card 86bd9a81 (M1): the rest may open with the closing quote of a quoted head (`"\\"${X:-gog}\\" gmail send"`), a word may
# be quoted (`"gmail" "send"`), and a flag word may hold `=` (`--account=me`). A superset of the old rest. One way to read
# every string: a flag word starts with "-", a plain word does not; a word's closing quote group is the quote alone (a
# backslash before it stays in the word), so `w\\"` has one reading. With an optional backslash there, a run of
# `\\"w\\" \\"w\\" ...` backtracked exponentially (measured: over 15 s at 2 KB before this rule).
# card 86bd9a81 (F1): the rest is OPEN? STEP* END, read in pieces: OPEN the optional opening quote, STEP one blank-led
# word, END the blank-led send / post / gmail word. A word has one reading, so a STEP from a position has one end, and
# the answer at a position holds for every start that reaches it (memoised in _code_hid_head).
_CODE_HID_REST_OPEN = re.compile(r"\\?[\"']")
# card 6a527354 (M4 N1): a flag may carry an `=`-quoted value (`--account='me'`, `--account="me"`): after the quote-free flag
# class, one optional quoted run without blanks, so the flag still has one reading.
_CODE_HID_REST_STEP = re.compile(
    r"[ \t]+(?:-[^\s'\"`;&|({},]*(?:\\?[\"'][^\s'\"`;&|({},\\]*\\?[\"'])?"
    r"|(?:\\?[\"'])?[^\s'\"`;&|({},=-][^\s'\"`;&|({},=]*[\"']?)"
)
_CODE_HID_REST_END = re.compile(r"[ \t]+(?:\\?[\"'])?(?:send|post|gmail)(?![A-Za-z0-9_.-])", re.I)


def _code_hid_rest(code: str, p: int, memo: dict) -> bool:
    """Whether OPEN? STEP* END matches `code` at p (the old one-regex rest). Iterative, so a long chain of words does not
    hit the recursion limit; every position on the walked chain gets the chain's answer."""

    def walk(q: int) -> bool:
        path = []
        while True:
            if q in memo:
                res = memo[q]
                break
            path.append(q)
            if _CODE_HID_REST_END.match(code, q):
                res = True
                break
            s = _CODE_HID_REST_STEP.match(code, q)
            if not s:
                res = False
                break
            q = s.end()
        for x in path:
            memo[x] = res
        return res

    if walk(p):
        return True
    o = _CODE_HID_REST_OPEN.match(code, p)
    return bool(o) and walk(o.end())
# card 86bd9a81 (M1): words that may stand before the command word (exec, env, command, nohup, then, a brace, an
# assignment, a redirection, an option of those), and one step of the walk over them (an optional opening quote is
# taken, so `exec \\"${X:-gog}\\" gmail send` reads the head).
_HID_PREFIX = re.compile(
    r"(?:exec|env|command|nohup|then|do|else|time|nice|sudo|builtin|xargs|\{|!"
    r"|[A-Za-z_][A-Za-z0-9_]*=[^\s'\"`;&|()]*|[0-9]*[<>][<>&]?[^\s'\"`;&|()]*|-[^\s'\"`;&|()]*)"
)
_HID_WALK = re.compile(r"[ \t]+(?:\\?[\"'])?([^\s'\"]+)")
_GOG_HID_VERB = re.compile(r"(?:[ \t]+(?:(?:-a|--account|--client)[ \t]+\S+|-\S*|gmail))*[ \t]+([^\s'\"]+)", re.I)


def _hid_glob(w: str) -> bool:
    return bool(_HID_GLOB_FULL.fullmatch(w) and _HID_GLOB_HAS.search(w) and _HID_ALNUM.search(_HID_GLOB_CLASS.sub("", w)))


def _hid_word(w: str) -> bool:
    """A word hidden by shell expansion: a shape anywhere in it, or a glob (the whole word, or the part after its last
    command-position character, as in `os.system(sys.argv[1]`)."""
    if _HID_SHAPE.search(w):
        return True
    cut = max(w.rfind(c) for c in _HID_CP)
    return _hid_glob(w) or (cut >= 0 and _hid_glob(w[cut + 1:]))


def _code_hid_head(code: str) -> bool:
    # A word may swallow a command-position character ("true;" before " ${X:-gog} ... send"): the next search starts at
    # the word's last such character, so it anchors the following word (fa01a108 L1). A leading newline stands in for
    # the string start (the same anchor), so every match consumes a prefix character before its word and the start
    # strictly increases; with a bare ^ a code opening with "(" re-found the same word forever (fa01a108 L3).
    # card 86bd9a81 (M1): after a word that may stand before the command word, the walk reads the next word as the
    # head. A walk position is visited once (seen), so overlapping starts do not re-walk. card 86bd9a81 (F1): the rest
    # test shares one memo per call (_code_hid_rest), so a start that reaches a walked position costs O(1) there.
    code = "\n" + code
    pos = 0
    seen = set()
    memo: dict = {}
    while True:
        m = _CODE_HID_START.search(code, pos)
        if not m:
            return False
        w = m.group(1)
        if _hid_word(w) and _code_hid_rest(code, m.end(), memo):
            return True
        cur, p = w, m.end()
        while _HID_PREFIX.fullmatch(cur) and p not in seen:
            seen.add(p)
            n = _HID_WALK.match(code, p)
            if not n:
                break
            cur, p = n.group(1), n.end()
            if _hid_word(cur) and _code_hid_rest(code, p, memo):
                return True
        cut = max(w.rfind(c) for c in _HID_CP)
        pos = m.start(1) + cut if cut >= 0 else m.end()
    return False
_CODE_ID = r"[A-Za-z_][A-Za-z0-9_.\[\]]*"
_CODE_HID_ARGV = re.compile(
    r"\[\s*" + _CODE_ID + r"\s*,\s*['\"](?:gmail|send|post)['\"]"
    r"|\[\s*['\"](?:[^'\"\s]*/)?gog['\"]\s*,\s*(?:['\"](?:gmail|-[^'\"]*)['\"]\s*,\s*)*" + _CODE_ID + r"\s*[,\]]",
    re.I,
)


# card 6a527354 (M4 N1), tier 2: a hidden word at ANY word position, followed by plain words to a `gmail` word and, further
# on, a `send` word. Tier 1 (above) reads a head only at a command position (or behind a short prefix walk); a longer
# prefix-word list would never end (`exec -a nm`, `timeout 5`, `if`, `2> /dev/null`, `/usr/bin/env`, `A=$(date)`,
# `case x in x)`, `\exec`, `{fd}>`, `xargs -n 1`, `coproc`, ...), so any word position counts here. The stricter end
# (gmail ... send) keeps `curl $URL -X POST` and `git log $REV --grep fix` out. Linear, as tier 1: each word is found once
# (finditer), and the walk's answer is kept per (position, state before / after the gmail word), so a chain of plain
# words is read once per call. No cap on the word count and no fixed lookahead window (padding would become a bypass).
# The normalised copy (_code_hid_norm) makes `${IFS}` / `$IFS` and a backslash-newline a blank and drops an empty quote
# pair inside a word (`gm""ail`, `e""xec`); it is judged in addition to the raw text, never instead of it.
# STATED LIMITS, both twins: the rest walks plain words only (a `{`, `(`, `;`, `&`, `|` or backtick ends it, and a hidden
# word reached on the way is its own start); the end is `gmail` then `send` (not `post`, not a bare `send`: tier 1 has those
# at a command position); string assembly is still not read.
_HID_NORM = re.compile(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])|\\\r?\n|(?<=[^\s'\"])(?:\"\"|'')+")
# A plain blank / quote delimited run, not a whole $(...) or `...` span: a span would swallow a hidden head written inside it
# (`echo $(exec -a n ${X:-gog} gmail send)`); `$(echo` and a word closing a backtick span are hidden words themselves.
_HID2_WORD = re.compile(r"[^\s'\"]+")
_HID2_GMAIL = re.compile(r"[ \t]+(?:\\?[\"'])?gmail(?![A-Za-z0-9_.-])(?:\\?[\"'])?", re.I)
_HID2_SEND = re.compile(r"[ \t]+(?:\\?[\"'])?send(?![A-Za-z0-9_.-])", re.I)


def _code_hid_norm(code: str) -> str:
    # card 6a527354 (M4 R3): a backslash-newline is a line continuation, deleted as the shell and a Python string do
    # (`gm\\<newline>ail` reads as gmail); ${IFS} / $IFS stand for a blank; an empty quote pair is dropped.
    return _HID_NORM.sub(lambda m: " " if m.group(0)[0] == "$" else "", code)


def _code_hid_walk2(code: str, p: int, memo: dict) -> bool:
    """From p: plain words to a gmail word, then plain words to a send word. Iterative; every (position, state) on the
    walked chain gets the chain's answer."""
    q, s = p, 0
    path = []
    while True:
        k = (q, s)
        if k in memo:
            res = memo[k]
            break
        path.append(k)
        if s:
            if _HID2_SEND.match(code, q):
                res = True
                break
        else:
            g = _HID2_GMAIL.match(code, q)
            if g:
                q, s = g.end(), 1
                continue
        st = _CODE_HID_REST_STEP.match(code, q)
        if not st:
            res = False
            break
        q = st.end()
    for k in path:
        memo[k] = res
    return res


def _code_hid_any(code: str) -> bool:
    memo: dict = {}
    for m in _HID2_WORD.finditer(code):
        if not _hid_word(m.group(0)):
            continue
        p = m.end()
        if _code_hid_walk2(code, p, memo):
            return True
        o = _CODE_HID_REST_OPEN.match(code, p)
        if o and _code_hid_walk2(code, o.end(), memo):
            return True
    return False


def _code_hidden_gog(code: str) -> bool:
    if _code_hid_head(code) or _CODE_HID_ARGV.search(code):
        return True
    norm = _code_hid_norm(code)
    if (norm != code and _code_hid_head(norm)) or _code_hid_any(norm):
        return True
    flat = code.replace("'", "").replace('"', "").replace("\\", "")
    for m in _GOG_WORD.finditer(flat):
        v = _GOG_HID_VERB.match(flat, m.end())
        if v and _hid_word(v.group(1)):
            return True
    return False


def _code_gog_sends(code: str) -> bool:
    # card a0ce5102 (R2b): a shell-string gog send in the code (`os.system("gog gmail send ...")`, an exec string)
    # counts too: the flattened gog-word-then-send reading of the approval gate (B1), behind the same exec call.
    return (
        bool(_CODE_GOG_ARGV.search(code) and _CODE_GOG_VERB.search(code))
        or _gog_word_then_send(code)
        or _code_hidden_gog(code)
    )


# MAILGATESCRIPT1027: a Microsoft Graph send endpoint (sendMail, or send/reply/replyAll/forward of a message)
# MAILGATESCRIPT1027 R2: no ASCII word character, '-' or non-ASCII letter may follow the action word (the same rule in
# both twins), so send-preview, or reply followed by an accented letter, is no action; any punctuation ends it.
# MAILGATESCRIPT1027 R1: a send needs the endpoint shape AND Graph evidence in the same text (an application
# route of the same shape is no send); `\/` is normalised to `/` first (JSON-escaped URLs).
_GRAPH_SEND = re.compile(
    r"/(?:me|users/[^\n]{1,120}?)/(?:sendMail(?![A-Za-z0-9_-]|[^\x00-\x7f])|messages/[^\n]{1,160}?/(?:send|reply|replyAll|forward)(?![A-Za-z0-9_-]|[^\x00-\x7f]))",
    re.I,
)
# The national clouds count too (the US DoD host contains the US one).
_GRAPH_EVIDENCE = re.compile(
    r"graph\.microsoft\.(?:com|us|de)|microsoftgraph\.chinacloudapi\.cn|microsoft-graph-client|msgraph|\.api\s*\(", re.I)


def _graph_sends(text: str) -> bool:
    t = text.replace("\\/", "/")
    return bool(_GRAPH_SEND.search(t) and _GRAPH_EVIDENCE.search(t))


# MAILGATEHTTPAPI1027: an HTTP mail API reached from a script (Marveen 50920: a Gmail REST send from
# urllib went past the approval gate, because only SMTP, nodemailer and Graph were known). Each provider
# needs its own evidence AND a send shape in the same text, so a Gmail read (messages list, profile) or a
# text that only names the provider is no send. The evidence is a literal API host or a client call or
# package name, never the bare provider word: after the `\/` normalisation a gate's own regex source and
# comments carry the shapes, and a gate file must not count as a sender. Mirrored in email-send-gate.mjs
# (MAIL_API_RULES); scripts/hooks/mail-api-send-cases.json binds the two twins.
_ACTION_END = r"(?![A-Za-z0-9_-]|[^\x00-\x7f])"
_MAIL_API_RULES = (
    # Gmail: the REST host (also when the URL is assembled from a base) or the Python or Node gmail client;
    # the send shapes are the messages or drafts send call.
    (re.compile(r"gmail\.googleapis\.com|[/]gmail[/]v1[/]|\bbuild\s*\(\s*['\"]gmail['\"]|\bgoogle\.gmail\s*\(|['\"]@googleapis/gmail['\"]", re.I),
     re.compile(r"/(?:messages|drafts)/send" + _ACTION_END + r"|\.(?:messages|drafts)\s*(?:\(\s*\))?\s*\.send\s*\(", re.I)),
    # Resend: the emails endpoint on the API host (and its batch), or the SDK's emails.send( on a client
    # of any name (Samu 50950 A1: `const client = new Resend(k)`), the package being the evidence.
    (re.compile(r"api\.resend\.com|['\"]resend['\"]|\bimport\s+resend\b", re.I),
     re.compile(r"api\.resend\.com/emails(?:/batch)?" + _ACTION_END + r"|\.emails\.send\s*\(", re.I)),
    # SendGrid: v3 mail send on the API host, or the mail client.
    (re.compile(r"api\.sendgrid\.com|['\"]@sendgrid/mail['\"]|\bSendGridAPIClient\s*\(", re.I),
     re.compile(r"api\.sendgrid\.com/v3/mail/send" + _ACTION_END + r"|['\"]@sendgrid/mail['\"]|\bSendGridAPIClient\s*\(", re.I)),
    # Mailgun: the API host with a v3 domain messages path (an assembled URL too), or the client's
    # messages.create( next to the package name. A bare "/messages" is no evidence: the dashboard's own
    # /api/messages is one.
    (re.compile(r"mailgun\.net|['\"]mailgun(?:\.js)?['\"]", re.I),
     re.compile(r"/v3/[^\n]{1,200}?/messages(?:\.mime)?" + _ACTION_END + r"|\.messages\.create\s*\(", re.I)),
    # Postmark: the email endpoints on the API host (single, batch, with a template), or the SDKs (MAILGATEAPIB1027,
    # Samu 50950 B1): the node client's sendEmail family, python postmarker's emails.send family.
    (re.compile(r"api\.postmarkapp\.com|['\"]postmark['\"]|\bpostmarker\b", re.I),
     re.compile(r"api\.postmarkapp\.com/email(?:/batch|/withTemplate)?" + _ACTION_END
                + r"|\.sendEmail(?:Batch|WithTemplate|BatchWithTemplates)?\s*\(|\.emails\.send(?:_batch|_with_template)?\s*\(", re.I)),
    # Amazon SES: the REST host (FIPS too), a boto3 SES client, the node packages or the old SDK's SES class; the
    # outbound paths, boto3's send calls, or the node send commands and method family.
    (re.compile(r"email(?:-fips)?\.[a-z0-9-]{1,40}\.amazonaws\.com|(?:\b|_)client\s*\(\s*['\"]ses(?:v2)?['\"]|\bservice_name\s*=\s*['\"]ses(?:v2)?['\"]|['\"]@aws-sdk/client-ses(?:v2)?['\"]|\bAWS\.SES(?:V2)?\b|['\"]aws-sdk/clients/ses(?:v2)?['\"]", re.I),
     re.compile(r"/v2/email/outbound-(?:bulk-)?emails" + _ACTION_END
                + r"|\.send_(?:(?:raw|templated|bulk|bulk_templated|custom_verification)_)?email\s*\(|\bSend[A-Za-z]{0,30}Email[A-Za-z]{0,10}Command\b|\.send(?:Raw|Templated|Bulk|BulkTemplated|CustomVerification)?Email\s*\(", re.I)),
    # Mailjet: the send paths on the API host, or the node and python clients' send call.
    (re.compile(r"api\.(?:us\.)?mailjet\.com|['\"]node-mailjet['\"]|\bmailjet_rest\b", re.I),
     re.compile(r"api\.(?:us\.)?mailjet\.com/v3(?:\.1)?/send" + _ACTION_END + r"|\.send\.create\s*\(|\.post\s*\(\s*['\"]send['\"]", re.I)),
    # Brevo (formerly Sendinblue): the transactional path on either API host, or the clients' send call.
    (re.compile(r"api\.(?:brevo|sendinblue)\.com|['\"]@getbrevo/brevo['\"]|['\"]sib-api-v3-sdk['\"]|\bsib_api_v3_sdk\b|\.send_?transac_?email\b", re.I),
     re.compile(r"api\.(?:brevo|sendinblue)\.com/v3/smtp/email" + _ACTION_END + r"|\.sendTransacEmail\s*\(|\.send_transac_email\s*\(", re.I)),
)

def _mail_api_sends(text: str) -> bool:
    t = text.replace("\\/", "/")
    return any(ev.search(t) and send.search(t) for ev, send in _MAIL_API_RULES)


def _web_mail_sends(text: str) -> bool:
    """A Microsoft Graph send or an HTTP mail API send in a code string or a script file."""
    return _graph_sends(text) or _mail_api_sends(text)


# MAILGATEHEREDOCFP1027: a send marker that only sits in DATA is no send. A heredoc or a -c string that writes an
# inter-agent message or a probe file carries the sender's words in a string literal ("the gate knows smtplib",
# "client.emails.send(...)"), and the rules, read on the raw text, refused it every day. The interpreter's code is
# read with its prose blanked: a string literal whose text holds whitespace (a sentence, a JSON body, a docstring)
# and every comment become spaces, the length and the line breaks kept. A literal without whitespace stays as it is,
# because that is how a real send carries its evidence: a URL, a package name, a 'sendmail' argv item, 'send'. The
# interpolations of an f-string or a template literal are code and stay. An unterminated literal is left raw, so a
# cut text is judged as before. Not a parser: a JS regex literal holding a quote can shift the scan (stated limit).
# Mirrored in email-send-gate.mjs (maskProseLiterals); scripts/hooks/prose-literal-cases.json binds the two.
_PY_STR_PREFIX = re.compile(r"(?i)(?:rb|br|fr|rf|r|b|u|f)$")


def _mask_prose_literals(text: str, lang, comments_only=False) -> str:
    if lang not in ("py", "js"):
        return text
    out = []
    i, n = 0, len(text)

    def blank(s):
        return "".join(c if c == "\n" else " " for c in s)

    while i < n:
        c = text[i]
        if lang == "py" and c == "#":
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(blank(text[i:j]))
            i = j
            continue
        if lang == "js" and text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(blank(text[i:j]))
            i = j
            continue
        if lang == "js" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j == -1:
                out.append(text[i:])
                break
            out.append(blank(text[i:j + 2]))
            i = j + 2
            continue
        if c in "'\"" or (lang == "js" and c == "`"):
            prefix = ""
            if lang == "py":
                k = i
                while k > 0 and text[k - 1].isalpha() and i - k < 2:
                    k -= 1
                if k < i and _PY_STR_PREFIX.match(text[k:i]) and (k == 0 or not (text[k - 1].isalnum() or text[k - 1] == "_")):
                    prefix = text[k:i].lower()
            triple = lang == "py" and text.startswith(c * 3, i)
            quote = c * 3 if triple else c
            interp = (lang == "js" and c == "`") or "f" in prefix
            multiline = triple or (lang == "js" and c == "`")
            j = i + len(quote)
            parts = []  # (is_code, text) between the quotes
            buf = []
            closed = False
            while j < n:
                ch = text[j]
                if ch == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                if text.startswith(quote, j):
                    closed = True
                    break
                if ch == "\n" and not multiline:
                    break
                if interp and ((lang == "js" and text.startswith("${", j)) or (lang == "py" and ch == "{" and not text.startswith("{{", j))):
                    start = j + (2 if lang == "js" else 1)
                    depth, k = 1, start
                    while k < n and depth:
                        if text[k] == "{":
                            depth += 1
                        elif text[k] == "}":
                            depth -= 1
                        k += 1
                    if depth:
                        break
                    parts.append((False, "".join(buf)))
                    buf = []
                    parts.append((True, text[j:k]))
                    j = k
                    continue
                if interp and lang == "py" and text.startswith("{{", j):
                    buf.append("{{")
                    j += 2
                    continue
                buf.append(ch)
                j += 1
            if not closed:
                # Raw up to where the scan stopped: its text is not read again as code (a `//` in it is no comment).
                out.append(text[i:j])
                i = j
                continue
            if comments_only:   # FIX1: comments blanked, every literal kept raw
                out.append(text[i:j + len(quote)])
                i = j + len(quote)
                continue
            parts.append((False, "".join(buf)))
            # ASCII whitespace only, the same set in both twins (str.isspace and JS \s differ outside ASCII).
            prose = any(any(ch in " \t\n\r\f\v" for ch in s) for code, s in parts if not code)
            out.append(quote)
            for code, s in parts:
                out.append(s if code or not prose else blank(s))
            out.append(quote)
            i = j + len(quote)
            continue
        out.append(c)
        i += 1
    return "".join(out)


# NFKCPYIDENT1116 (card 9b8e0141): python NFKC-normalizes identifiers, so `import <math-bold smtplib>` imports smtplib.
# Python code text is therefore scanned raw AND NFKC-normalized (only when NFKC changes it); either hit is a send.
# Only python code text goes through this, never the shell command text (fullwidth punctuation must not become syntax).
def _nfkc_variant(text: str, lang):
    if lang != "py":
        return None
    n = unicodedata.normalize("NFKC", text)
    return n if n != text else None


def _bom_variant(text: str):
    # card 1db8bc72 (M3): JS reads U+FEFF as a blank (`Bun<BOM>.$`, `c.exec<BOM>(`) and so does the JS twin's \s; a
    # Python \s does not, so the body is judged once more with the BOM as a blank (twin parity, fail-closed).
    return text.replace("\ufeff", " ") if "\ufeff" in text else None


_U_ESC = re.compile(r"\\u(?:([0-9A-Fa-f]{4})|\{([0-9A-Fa-f]{1,8})\})")


def _uescape_variant(text: str):
    # card 6a527354 (M4 N1): JS reads `Bun.\u0024` / `Deno.C\u006fmmand` as the plain identifier. Only the identifier
    # characters (ASCII letters, digits, `_`, `$`) are decoded, so a quote or a backslash never changes how the text is
    # masked; the body is judged once more with them decoded (twin parity, fail-closed).
    if "\\u" not in text:
        return None

    def rep(m):
        cp = int(m.group(1) or m.group(2), 16)
        c = chr(cp) if cp < 128 else ""
        return c if c and (c.isalnum() or c in "_$") else m.group(0)

    n = _U_ESC.sub(rep, text)
    return n if n != text else None


def _code_string_sends(code: str, lang=None) -> bool:
    if _code_string_sends_raw(code, lang):
        return True
    u = _uescape_variant(code)
    if u is not None and _code_string_sends_raw(u, lang):
        return True
    b = _bom_variant(code)
    if b is not None and _code_string_sends_raw(b, lang):
        return True
    n = _nfkc_variant(code, lang)
    return n is not None and _code_string_sends_raw(n, lang)


def _code_string_sends_raw(code: str, lang=None) -> bool:
    masked = _mask_prose_literals(code, lang)
    if _CODE_EXECISH.search(masked) and _code_gog_sends(code):
        _GOG_SEEN[0] = True   # card f2d5627b (N2): recorded before the early returns below; the verdict is unchanged
    if _CODE_SEND.search(masked) or _CODE_SEND_MODULE.search(masked) or _web_mail_sends(masked):
        return True
    if _string_code_sends(masked, code):
        return True
    return bool(_CODE_EXECISH.search(masked) and (_CODE_SENDER_LIT.search(code) or _code_gog_sends(code)))
# Token-ELEJERE horgonyzott cel-minta: egy URL-argumentum vagy csupasz
# domain/utvonal illik ra; egy JSON-payload ('{...api.resend.com...}') nem.
_RESEND_TARGET = re.compile(r"^(https?://)?([^/@\s]*\.)?api\.resend\.com(/|$|\s|$)", re.I)

# RESENDGATE826: a resend-celu curl/wget csak akkor KULDES, ha a METODUS az.
# A korabbi minta metodus-vak volt, es egy read-only GET /domains (nincs torzs,
# nincs cimzett) ugyanugy fail-closed elutasitast kapott -- pont egy domain-
# verifikacios MERES akadt el rajta. A szukites iranya szigoru: a metodust
# FELISMERNI kell (explicit -X/--request/--method, vagy implicit POST a
# torzs-flagekbol); ha nem allapithato meg (valtozo, config-fajl, csonka flag),
# marad a fail-closed. Egy "nincs felismerheto torzs -> atmegy" szabaly a
# kaput utne ki, ezert ILYEN AG NINCS.
_CURL_BODY_OPTS = {
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
    "--data-ascii", "-F", "--form", "--form-string", "--json",
    "-T", "--upload-file",
    # wget torzs-flagek
    "--post-data", "--post-file", "--body-data", "--body-file",
}
_SAFE_METHODS = {"GET", "HEAD"}


# RESENDGETTWIN1010: a httpie (`http`) metodusa POZICIONALIS (http POST URL),
# a torzse `kulcs=ertek` / `kulcs:=json` elem -- egyiket sem ismeri az alabbi
# curl/wget flag-olvaso, ezert a `http POST .../emails to=...` "read" lett, es a
# kapu atengedte. A httpie-re a metodus itt nem dontheto: fail-closed.
_HTTPIE = re.compile(r"^(?:https?|xhs?)$", re.I)


def _curl_unexpand(t):
    """MAILAPICURL-EV B2 (card bea25259): curl's `--expand-X` option reads like `--X` (prefix case-insensitive)."""
    return "--" + t[9:] if t[:9].lower() == "--expand-" else t


def _curl_resend_verdict(prog, rest):
    """'read' | 'send' | 'unknown' -- unknown a hivo oldalon fail-closed."""
    if _HTTPIE.match(prog):
        return "unknown"
    method = None
    has_body = False
    get_forced = False
    i, n = 0, len(rest)
    while i < n:
        raw = rest[i]
        t = _curl_unexpand(raw)
        if t in ("-X", "--request", "--method"):
            if i + 1 >= n or not rest[i + 1].isalpha():
                return "unknown"  # csonka vagy valtozo ($METHOD) -- nem dontheto
            method = rest[i + 1].upper()
            i += 2
            continue
        if t.startswith("--request=") or t.startswith("--method="):
            m = t.split("=", 1)[1]
            if not m.isalpha():
                return "unknown"
            method = m.upper()
            i += 1
            continue
        if raw in ("-G", "--get"):   # the raw token: an `--expand-get` never forces a GET (B2 only tightens)
            get_forced = True
            i += 1
            continue
        if t in ("-K", "--config"):
            return "unknown"  # a config-fajl rejtett metodust/torzset hordozhat
        if t in _CURL_BODY_OPTS or any(
            t.startswith(o + "=") for o in _CURL_BODY_OPTS if o.startswith("--")
        ):
            has_body = True
            i += 1
            continue
        if t.startswith("-") and not t.startswith("--") and len(t) > 1:
            # egy-kotojeles cluster (-sS, -sX POST, -sd '{}'): a betuk kotegelve
            letters = t[1:]
            if "X" in letters:
                after = letters.split("X", 1)[1]
                if after:
                    if not after.isalpha():
                        return "unknown"
                    method = after.upper()
                else:
                    if i + 1 >= n or not rest[i + 1].isalpha():
                        return "unknown"
                    method = rest[i + 1].upper()
                    i += 1
            elif "d" in letters or "F" in letters or "T" in letters:
                has_body = True
            elif "G" in letters:
                get_forced = True
            elif "K" in letters:
                return "unknown"
            i += 1
            continue
        i += 1
    if method is not None and method not in _SAFE_METHODS:
        return "send"
    if has_body and not get_forced:
        # implicit POST (curl -d/-F/--json/-T alapertelmezese), vagy egy
        # gyanus "GET torzzsel" alak -- mindketto kuldeskent kezelve
        return "send"
    return "read"


# MAILAPICURL1116 (card 6618665d): a curl/wget/httpie call aimed at a real mail-API send endpoint (Microsoft Graph and its
# national clouds, Gmail, SendGrid, Mailgun, Postmark) is a send like the Resend target above, and the same method
# verdict decides (_curl_resend_verdict: a read passes, a send or an undecidable method is denied). The host and the send
# shape must sit in the SAME url token, the host anchored at its start (userinfo, port and a trailing dot are allowed;
# `<host>.evil.invalid` is not the host). The path is read raw AND once percent-decoded, byte-wise (the JS twin does the
# same). Drafts (POST /me/messages, createReply, PATCH) are no send. On a host-proven token an undecidable path counts as a
# hit (dot segments, `//`, curl glob chars, Graph $batch, Gmail /batch/, --request-target); --expand-url with a `{{` value
# counts on any token (the host comes from a variable). STATED LIMITS, no code: Outlook REST (outlook.office.com/api),
# Graph calendar forwards, SendGrid singlesend schedule, a url built from a variable, an IP literal, a proxy,
# X-HTTP-Method-Override, --dns-servers / --doh-url, /etc/hosts, an IP-literal url without a rerouting flag.
# MAILAPICURL-EV C (card bea25259): --connect-to / --resolve / a Host: header (a REROUTE sign) is closed, fail-closed: a token
# holding a mail-API host, or any token whose path has a send shape, is a hit (_curl_reroute_target); the verdict decides.
# Mirrored in email-send-gate.mjs (CURL_MAIL_HOSTS); curlrc-default-cases.json binds the twins.
_CURL_MAIL_ANCHOR = (r"^(?:https?://)?(?:[^/@?# \t\r\n\f\v]*@)?(?:[^/@?#: \t\r\n\f\v]*\.)?(?:%s)\.?(?::[0-9]*)?(?![^/?#])")
_CURL_MAIL_SPEC = (
    (r"graph\.microsoft\.(?:com|us)|dod-graph\.microsoft\.us|microsoftgraph\.chinacloudapi\.cn",
     r"/(?:microsoft\.graph\.)?sendMail" + _ACTION_END
     + r"|/messages(?:/[^\n]{1,200}?|\('[^'\n]{1,200}?'\))/(?:microsoft\.graph\.)?(?:send|reply|replyAll|forward)" + _ACTION_END
     + r"|/\$batch" + _ACTION_END),
    (r"(?:gmail|www)\.googleapis\.com", r"/gmail/v1(?:/[^\n]{0,200}?)?/(?:messages|drafts)/send" + _ACTION_END + r"|/batch/"),
    (r"sendgrid\.com", r"/v3/mail/send" + _ACTION_END),
    (r"mailgun\.net", r"/v3/[^\n]{1,200}?/messages(?:\.mime)?" + _ACTION_END),
    (r"api\.postmarkapp\.com", r"^/email" + _ACTION_END),
)
_CURL_MAIL_HOSTS = tuple((re.compile(_CURL_MAIL_ANCHOR % h, re.I | re.A), re.compile(s, re.I | re.A)) for h, s in _CURL_MAIL_SPEC)
_CURL_MAIL_ODD = re.compile(r"/\.{1,2}(?![^/])|//|[{}\[\]]")


# MAILAPICURL-EV B1 (card bea25259): a curl URL glob in the AUTHORITY part (`https://{G,x}/..`, `gr[a-a]ph..`) cannot be
# decided statically, so such a token is a hit and the method verdict decides. The head is the scheme + authority (or the
# front of a `{https://G/..,x}` token); a candidate holds `://`, or a `.` and none of space, quote, `=` (a body that
# parses as JSON is no URL). IPv6 literals, `\{` / `\[` escapes and `${..}` are no glob; the last -g / --globoff /
# --no-globoff decides (a cluster such as -sg is not recognised: fail-closed). The twin is curlGlobUndecidable.
_CURL_GLOB_HEAD = re.compile(r"^(?:[^/]*:/{1,3})?[^/?#]*")
_CURL_GLOB_NOT_URL = re.compile("[ \t\r\n\f\v\"'=]")
_CURL_GLOB_SKIP = re.compile(r"\\[\s\S]|\$\{[^{}]*\}|\[(?=[0-9A-Fa-f.]*:)[0-9A-Fa-f:.]+(?:%25[^\]]+)?\]")
# BE2-B1: curl flags that take no value; a -g token right after any other option may be that option's value, so it does not count.
_CURL_NOVALUE_FLAGS = frozenset(
    "-s -S -k -L -v -i -f -g -I -G -# -0 -1 -2 -3 -4 -6 -N -q -n -j -l -R -Z "
    "--silent --show-error --insecure --location --verbose --include --fail --globoff --no-globoff "
    "--head --get --no-buffer --compressed".split()
)


def _curl_glob_switch_counts(crest, i):
    # A switch token counts only when the token before it cannot be an option that takes it as its VALUE.
    if i == 0:
        return True
    prev = crest[i - 1]
    if not prev.startswith("-") or prev in _CURL_NOVALUE_FLAGS or (prev.startswith("--") and "=" in prev):
        return True
    return bool(re.fullmatch(r"-[A-Za-z0-9#]+", prev)) and all("-" + c in _CURL_NOVALUE_FLAGS for c in prev[1:])


def _curl_glob_undecidable(crest):
    # --no-globoff always counts (f51604b4 F1): dropping it would let an earlier -g win, a loosening, not fail closed.
    flags = [t for i, t in enumerate(crest)
             if t == "--no-globoff" or (t in ("-g", "--globoff") and _curl_glob_switch_counts(crest, i))]
    if flags and flags[-1] != "--no-globoff":
        return False
    for t in crest:
        head = _CURL_GLOB_HEAD.match(t).group(0)
        if "{" not in head and "[" not in head:
            continue
        if "://" not in head and ("." not in head or _CURL_GLOB_NOT_URL.search(head)):
            continue
        if t[:1] in ("{", "[") and _is_json_data(t):
            continue
        if re.search(r"[{\[]", _CURL_GLOB_SKIP.sub("", head)):
            return True
    return False


def _is_json_data(t):
    try:
        return isinstance(json.loads(t), (dict, list))
    except ValueError:
        return False


def _curl_mail_api_target(crest):
    hit = False
    for i, t in enumerate(crest):
        if t[:10].lower() == "--expand-u" and "{{" in "".join(crest[i:i + 2]):
            return True
        t = _curl_unexpand(t)   # B2: `--expand-url=..` and `--expand-request-target` read like the unprefixed option
        u = t[6:] if t[:6].lower() == "--url=" else t
        for anchor, shape in _CURL_MAIL_HOSTS:
            m = anchor.match(u)
            if not m:
                continue
            hit = True
            path = re.split(r"[?#]", u[m.end():], maxsplit=1)[0]
            dec = re.sub(r"%([0-9A-Fa-f]{2})", lambda x: chr(int(x[1], 16)), path)
            if any(shape.search(p) or _CURL_MAIL_ODD.search(p) for p in (path, dec)):
                return True
    return hit and any(_curl_unexpand(t)[:11].lower() == "--request-t" for t in crest)


_CURL_ANY_HOST = re.compile(r"(?<![A-Za-z0-9-])(?:" + "|".join(h for h, _ in _CURL_MAIL_SPEC) + r"|api\.resend\.com)\.?(?![A-Za-z0-9-])", re.I | re.A)
_CURL_SEND_PATH = re.compile("|".join(s for _, s in _CURL_MAIL_SPEC) + r"|^/emails(?:/batch)?" + _ACTION_END, re.I | re.A)
_CURL_REROUTE = re.compile(r"^(?:--(?:connect-to|resolve)(?:=|$)|(?:-H|--header=)?\s*host\s*:)", re.I)


def _curl_reroute_target(crest):
    toks = [_curl_unexpand(t) for t in crest]
    if not any(_CURL_REROUTE.match(t) for t in toks):
        return False
    for t in toks:   # C-a: a token holds a mail-API host; C-b: any token's path (raw or once decoded) has a send shape
        path = re.split(r"[?#]", t[_CURL_GLOB_HEAD.match(t).end():], maxsplit=1)[0]
        dec = re.sub(r"%([0-9A-Fa-f]{2})", lambda x: chr(int(x[1], 16)), path)
        if _CURL_ANY_HOST.search(t) or any(_CURL_SEND_PATH.search(p) for p in (path, dec)):
            return True
    return False


# CURLMAILAPI1118 (card 31fbe508, U1b): the URL operands of an HTTP client (curl, wget, httpie, xh), read as the client
# reads them: option values skipped, the scheme with one to many slashes or backslashes, the authority normalised (percent
# escapes, ideographic dots, soft hyphen, NFKC, userinfo, port, blanks). On a mail-only API host (_MAIL_API_HOSTS) a
# non-read call is a send whatever the path, a read only when the path is a plain read path with no glob or variable; a
# variable URL on a line that names a mail host (_line_has_mail_host) cannot be told and counts as a send unless the call is
# a plain read. Twin: mailApiUrlSends in email-send-gate.mjs. Every pattern below is anchored or class-bounded; the host,
# path and port are cut by str methods and one-class scans, not by a scan per opener.
_SEG = r"(?:/[^/]+)"
_GMAIL_READ = re.compile(r"^/gmail/v1/users/[^/]+" + _SEG + r"*\Z")
_GMAIL_SEND = re.compile(r"/users/[^/]+/(?:messages|drafts)/send\Z|/batch/gmail(?:/v1)?\Z")
# (host, path precondition or None, a plain read path, a send path)
_MAIL_API_HOSTS = (
    (re.compile(r"gmail\.googleapis\.com\Z"), None, _GMAIL_READ, _GMAIL_SEND),
    (re.compile(r"(?:www\.)?googleapis\.com\Z"), re.compile(r"/(?:upload/|batch/)?gmail(?:/|\Z)"), _GMAIL_READ, _GMAIL_SEND),
    (re.compile(r"api\.resend\.com\Z"), None, re.compile("^" + _SEG + r"+\Z"), re.compile(r"/emails(?:/batch)?\Z")),
    (re.compile(r"api(?:\.[a-z0-9-]+)?\.sendgrid\.com\Z"), None, re.compile("^/v3" + _SEG + r"*\Z"), re.compile(r"/v3/mail/send\Z")),
    (re.compile(r"(?:[a-z0-9-]+\.)*mailgun\.net\Z"), None, re.compile("^/v[345]" + _SEG + r"*\Z"), re.compile(r"/v3/[^/]+/messages(?:\.mime)?\Z")),
    (re.compile(r"api\.postmarkapp\.com\Z"), None, re.compile("^" + _SEG + r"+\Z"),
     re.compile(r"/email(?:/batch|/withTemplate|/batchWithTemplates)?\Z")),
    (re.compile(r"email(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com\Z"), None, re.compile("^/v2/email" + _SEG + r"*\Z"),
     re.compile(r"/v2/email/outbound-(?:bulk-)?emails\Z")),
    (re.compile(r"api\.mailjet\.com\Z"), None, re.compile(r"^/v3(?:\.1)?" + _SEG + r"*\Z"), re.compile(r"/v3(?:\.1)?/send\Z")),
    (re.compile(r"api\.(?:brevo|sendinblue)\.com\Z"), None, re.compile("^/v3" + _SEG + r"*\Z"), re.compile(r"/v3/smtp/email\Z")),
)
# the line names a mail-only API host (a variable URL on it can be that host)
_MAIL_API_HOST = re.compile(
    r"gmail\.googleapis\.com|googleapis\.com(?::[0-9]+)?/(?:upload/|batch/)?gmail(?:/|\b)|api\.resend\.com"
    r"|api\.(?:[a-z0-9-]+\.)?sendgrid\.com|mailgun\.net|api\.postmarkapp\.com|email(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com"
    r"|api\.mailjet\.com|api\.(?:brevo|sendinblue)\.com", re.I | re.A)
_URL_SCHEME = re.compile(r"(?:[Hh][Tt][Tt][Pp][Ss]?(?=:[/\\])|[A-Za-z][A-Za-z0-9+.-]*(?=://)):[/\\]+")
_URL_START = re.compile(r"(?:[Hh][Tt][Tt][Pp][Ss]?:[/\\]|[A-Za-z][A-Za-z0-9+.-]*://|[$`])")
_URL_BLANK = re.compile(r"\s")
_URL_PATH_START = re.compile(r"[/?#]")
_URL_QUERY_START = re.compile(r"[?#]")
_URL_PCT = re.compile(r"%([0-9A-Fa-f]{2})")
_URL_VALUE_SHORT = "AbcCdDeEFHKmoQrTuUwxXYyz"   # curl: -O and -a take no value
_URL_VALUE_LONG = frozenset((
    "--header", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json", "--form",
    "--form-string", "--upload-file", "--user", "--output", "--output-document", "--user-agent", "--referer",
    "--cookie", "--cookie-jar", "--config", "--write-out", "--max-time", "--connect-timeout", "--request",
    "--method", "--oauth2-bearer", "--proxy", "--cacert", "--cert", "--key", "--post-data", "--post-file",
    "--body-data", "--body-file", "--auth", "--password", "--http-user", "--http-password"))
_WGET_VALUE_SHORT = "oaeiBtOTwQPUlARDIXn"
_WGET_VALUE_LONG = frozenset((
    "--output-document", "--output-file", "--append-output", "--post-data", "--post-file", "--body-data", "--body-file",
    "--input-file", "--directory-prefix", "--tries", "--timeout", "--wait", "--execute", "--base", "--header",
    "--user-agent", "--method", "--referer", "--user", "--password", "--http-user", "--http-password", "--load-cookies",
    "--save-cookies", "--ca-certificate", "--certificate", "--private-key"))
_HTTPIE_VALUE_SHORT = "aAops"
_HTTPIE_VALUE_LONG = frozenset((
    "--auth", "--auth-type", "--output", "--print", "--pretty", "--style", "--session", "--session-read-only",
    "--timeout", "--max-redirects", "--cert", "--cert-key", "--verify", "--proxy", "--format-options",
    "--response-charset", "--response-mime", "--boundary", "--ssl", "--ciphers", "--default-scheme"))
# U+3002, U+FF0E, U+FF61 (the dots of IDN input) and U+00AD (the soft hyphen), written as code points
_URL_DOTS = {0x3002: ".", 0xFF0E: ".", 0xFF61: ".", 0xAD: None}


def _value_word_in(prev, longs, shorts):
    if prev.startswith("--"):
        return prev in longs
    if len(prev) < 2 or not prev.startswith("-"):
        return False
    # a short cluster: the first letter that takes a value takes the rest of the word (-XPOST) or, last, the next word
    for j in range(1, len(prev)):
        if prev[j] in shorts:
            return j == len(prev) - 1
    return False


def _option_value_word(prev, p):
    """The word after `prev` is that option's value (a header, a body, a user, an output file), not a URL; wget, httpie and
    xh take a value only when BOTH the curl list and their own list say so. p: the lower-cased program name."""
    shared = _value_word_in(prev, _URL_VALUE_LONG, _URL_VALUE_SHORT)
    if p == "wget":
        return shared and _value_word_in(prev, _WGET_VALUE_LONG, _WGET_VALUE_SHORT)
    if _HTTPIE.match(p):
        return shared and _value_word_in(prev, _HTTPIE_VALUE_LONG, _HTTPIE_VALUE_SHORT)
    return shared


def _norm_host(auth):
    """The host as the client resolves it: escapes decoded, IDN dots, NFKC, userinfo and port off, blanks trimmed."""
    h = _URL_PCT.sub(lambda m: chr(int(m.group(1), 16)), auth).translate(_URL_DOTS)
    h = unicodedata.normalize("NFKC", h).rsplit("@", 1)[-1].strip()
    k = h.rfind(":")
    if k >= 0 and (h[k + 1:] == "" or (h[k + 1:].isascii() and h[k + 1:].isdigit())):
        h = h[:k]
    return h.lower().rstrip(".")


def _norm_path(path):
    """%-escapes decoded once, empty and `.` segments dropped, `..` resolved."""
    segs = []
    for s in _URL_PCT.sub(lambda m: chr(int(m.group(1), 16)), path).split("/"):
        if s == "..":
            if segs:
                segs.pop()
        elif s != "" and s != ".":
            segs.append(s)
    return "/" + "/".join(segs)


def _mail_api_provider(host, path):
    for row in _MAIL_API_HOSTS:
        if row[0].match(host) and (row[1] is None or row[1].match(path)):
            return row
    return None


# the texts of the line (_MUA_CTX) are read for a mail-only host once each: [how many are done, one of them has it]
_MUA_HOST = [0, False]


def _words_mail_host(cmd):
    try:
        return any(_MAIL_API_HOST.search(str(w)) for seg in _segments_tokens(cmd) for w in seg)
    except ValueError:
        return False


def _line_has_mail_host():
    """A mail-only API host in any text of the line (the raw text, or a word once the quotes are resolved)."""
    st, texts = _MUA_HOST, _MUA_CTX[0]
    while not st[1] and st[0] < len(texts):
        t = texts[st[0]]
        st[0] += 1
        st[1] = bool(_MAIL_API_HOST.search(t)) or _words_mail_host(t)
    return st[1]


def _mail_api_url_sends(prog, rest):
    p = prog.lower()
    verdict = None   # the method verdict, asked once and only when a URL operand needs it
    cannot_tell = False
    for i, raw in enumerate(rest):
        if i and _option_value_word(str(rest[i - 1]), p):
            continue
        t = str(raw)
        u = t[6:] if t.startswith("--url=") else t
        if _URL_BLANK.search(u) and not _URL_START.match(u):
            continue   # a header or a sentence; a URL or a variable word may hold a blank
        sm = _URL_SCHEME.match(u)
        body = u[sm.end():] if sm else u
        m = _URL_PATH_START.search(body)
        a = m.start() if m else len(body)
        m = _URL_QUERY_START.search(body, a)
        b = m.start() if m else len(body)
        auth, path, query = body[:a], body[a:b], body[b:]
        npath = _norm_path(path)
        if "$" in auth or "`" in auth:
            if (sm or u.startswith(("$", "`"))) and (_line_has_mail_host() or any(r[3].search(npath) for r in _MAIL_API_HOSTS)):
                cannot_tell = True
            continue
        row = _mail_api_provider(_norm_host(auth), npath)
        if row is None:
            continue
        if verdict is None:
            verdict = _curl_resend_verdict(prog, rest)
        if (verdict != "read" or "$" in path or "`" in path or "{" in path or "[" in path or "{" in query or "[" in query
                or not row[2].match(npath)):
            return True
    if cannot_tell:
        if verdict is None:
            verdict = _curl_resend_verdict(prog, rest)
        return verdict != "read"
    return False


# A tovabbi kuldes-jellegu literalok, amikre a parse-hiba eseten (es CSAK
# akkor) konzervativan visszaesunk -- lasd is_send_invocation vegen.
# graph-forward T3 (Brainy 2958, measured 2026-10-18): graph-mail was NOT here, so
# `echo $'it\'s'; npx tsx scripts/graph-mail.ts send ...` -- shlex cannot split the
# ANSI-C quote, bash runs it -- read as "not a send", and the approval gate let a
# Graph send out with no approval. On an unparseable command the subcommand cannot
# be located, so ANY mention of graph-mail counts (fail-closed: a `list` hidden
# behind an unbalanced quote is a false positive, never a silent send). The JS twin
# falls back to the same literal (email-send-gate.mjs SEND_PATTERNS). That ANSI-C
# quote now parses (QUOTEPARITY1018, _mask_subshell_markers); the fallback stays
# for every other command shlex cannot split.
_FALLBACK_LITERALS = re.compile(
    r"send\.py|api\.resend\.com|\bsendmail\b|\bmsmtp\b|\bswaks\b"
    r"|\bsmtplib\b|\bsendMail\s*\(|\bforwardMail\s*\(|\bgraph-mail\b", re.I
)


def _basename(tok: str) -> str:
    return tok.rsplit("/", 1)[-1]


def _ansi_c_end(cmd: str, i: int) -> int:
    """Index of the quote that closes the ANSI-C string opened by `$'` at i, or -1."""
    j, n = i + 2, len(cmd)
    while j < n:
        if cmd[j] == "\\" and j + 1 < n:
            j += 2
            continue
        if cmd[j] == "'":
            return j
        j += 1
    return -1


_ANSI_C_ESC = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|(c[@ `])|(.))", re.S)
_ANSI_C_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"',
                  "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}   # MEDIUM-3: \v \f split GNU `env -S`


def _ansi_c_decode(body: str) -> str:
    """NF-1 (card c1585240): the text of a `$'...'` literal with its standard escapes decoded, as the shell
    reads it (\\n \\t \\r \\\\ \\' \\" \\xHH \\NNN \\uHHHH \\UHHHHHHHH); any other escape stays as written. An
    octal escape is one byte (\\563 is `s`, \\400 is NUL). A NUL (any spelling; \\c@, \\c<space> and \\c<backtick>
    too, bash's control-character rule) ends the value: the text after it is gone, ONE NUL stays at the end as a
    marker (_nul_segments drops it for an exec'd command, keeps it for eval / source: a send there). A
    value the text cannot carry (our own marker characters \\x01-\\x06, a lone byte >= 0x80, a surrogate, a
    code point past U+10FFFF) stays as written. Mirrored in email-send-gate.mjs (ansiCDecode)."""
    def one(m):
        x, u, U, o, nul, c = m.groups()
        if nul:
            return "\0"
        if c is not None:
            return _ANSI_C_SIMPLE.get(c, m.group(0))
        v = int(x or u or U or o, 8 if o else 16)
        if o:
            v &= 0xFF   # MEDIUM-1: bash and zsh keep one byte of an octal escape (measured: \563 is `s`, \400 is NUL)
        if v == 0:
            return "\0"
        return chr(v) if 7 <= v <= 0x10FFFF and not 0xD800 <= v <= 0xDFFF and (u or U or v < 0x80) else m.group(0)
    out = _ANSI_C_ESC.sub(one, body)
    z = out.find("\0")
    return out if z < 0 else out[:z + 1]


# A word starts after one of these (or at the start of the command): the place
# where the shell reads `#` as the start of a comment.
_WORD_BREAK = " \t\n;&|()<>`"


# CCDA9C57 (N4b): two readings of a nested construct the lexer used to get wrong.
# (N) Quotes nested in a double-quoted `$( )` / backtick: the shell parses the inner text afresh, shlex
#     ended the outer quote at the first inner `"` and cut garbage words (`) | $(grep ..)`). The inner
#     text of such a substitution is rewritten with its `\` and `"` escaped, so shlex returns it as ONE
#     word holding the original inner text. Only a span that holds an unescaped inner `"` is rewritten.
# (S) The word after the closing `)` of an unquoted `$( )`, `<( )`, `>( )`, a backtick pair or an
#     arithmetic `$(( ))` / `(( ))` is an ARGUMENT of the same command, but the `;` the mask writes for the
#     opener makes it a segment of its own. The mask marks the segment that starts right there with a
#     one-character word (_CONT) that _segments_tokens turns into `.cont` on the segment: the word
#     rules R1/R2 (not the older rules) skip it -- the flat reading (flatten_substitutions) holds the
#     same words in their right place. The marker is OURS: the same character in the input is replaced.
# Mirrored in email-send-gate.mjs (dqSubstSpan / arithClose / maskSubshellMarkers / segmentsTokens).
_CONT = "\x01"
# GLUEDREDIR1108: a one-character word the mask writes in front of the `&` of `&>` and the `|` of `>|`. Each is a
# separator for a shell that does not know the operator (the old reading, kept) and the middle of a redirection
# for one that does: _segments_tokens also yields the segment that runs on across it. OURS: input is scrubbed.
_AMP = "\x06"
# s5b: a `$` inside single quotes (or an ANSI-C literal) expands nothing. The mask writes it as this one-character marker,
# _segments_tokens restores the `$` and keeps the marked text on the word (_RawTok.raw), so the parameter-reference scan
# (_param_uncertain) can tell it from a live one. OURS: input is scrubbed. Mirrored in email-send-gate.mjs (INERT).
_INERT = "\x05"
_CASE_WORD = re.compile(r"\bcase\b")
# CCDA9C57-R1 (A2): the first unquoted `)` closes a `$(` only when the inner text holds neither the word `case`
# (a pattern `)`) nor a comment (`#` at a word start): then the close is not trusted and the substitution runs to the end.
_SUBST_UNSURE = re.compile(r"\bcase\b|(?:^|[\s;&|()<>`])#")


def _case_between(cases, cmd: str, a: int, b: int) -> bool:
    """True when the word `case` sits in cmd[a:b] (a case pattern's `)` is no substitution closer).
    cases is filled once per call; one bisect per closer keeps a deep nest linear."""
    if not cases:
        cases.append(-1)
        cases.extend(m.start() for m in _CASE_WORD.finditer(cmd))
    k = bisect.bisect_left(cases, a)
    return k < len(cases) and cases[k] < b


class _Seg(list):
    """A segment (list of words) that continues a command: see (S) above."""
    cont = True


class _PipeSeg(list):
    """A segment (list of words) that is the right side of a `|` / `|&` (card c1585240, review MEDIUM-1).
    grp: the left side was a closed group (`( ... ) | bash`), whose output the segment list cannot name (HIGH-2)."""
    grp = False


def _mk_seg(cur, cont, piped, grp):
    """The segment object for the words in cur: a continuation, the right side of a pipe, or a plain list."""
    if cont:
        return _Seg(cur)
    if piped:
        seg = _PipeSeg(cur)
        seg.grp = grp
        return seg
    return cur


def _arith_close(cmd: str, j: int) -> int:
    """j = index of the second `(` of `((` / `$((`. The index k of the `)` that matches it when the next
    character is `)` too (arithmetic), else -1. Quoted text and escaped characters are skipped."""
    n, depth = len(cmd), 0
    while j < n:
        c = cmd[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            k = cmd.find("'", j + 1)
            if k < 0:
                return -1
            j = k + 1
            continue
        if c == '"':
            k = j + 1
            while k < n and cmd[k] != '"':
                k += 2 if cmd[k] == "\\" else 1
            if k >= n:
                return -1
            j = k + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j if j + 1 < n and cmd[j + 1] == ")" else -1
        j += 1
    return -1


def _arith_expansion(cmd: str, i: int):
    """CCDA9C57-R1 (replay): (end, inner) when the `$((` at i is an arithmetic expansion without a double quote
    inside, else None. Its text is no command: only a substitution NESTED in it runs."""
    k = _arith_close(cmd, i + 2)
    if k == -1 or '"' in cmd[i + 3:k]:
        return None
    return k + 2, cmd[i + 3:k]


def _bracket_close(cmd: str, j: int) -> int:
    """CCDA9C57-R1 (B3): j = index just after the `[` of a legacy arithmetic `$[`. The index of the `]` that
    closes it (nested brackets counted, a backslash escapes), else -1."""
    n, depth = len(cmd), 1
    while j < n:
        c = cmd[j]
        if c == "\\":
            j += 2
            continue
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


_NEST_DEPTH = 8


def _dq_end(cmd: str, j: int, nest: int):
    """Index past the double quote that closes the double-quoted text starting at j, or None."""
    n = len(cmd)
    if nest > _NEST_DEPTH:
        return None
    while j < n:
        c = cmd[j]
        if c == "\\":
            j += 2
        elif c == '"':
            return j + 1
        elif c == "$" and cmd.startswith("$(", j):
            e = _paren_end(cmd, j + 2, nest + 1)
            if e is None:
                return None
            j = e[0]
        elif c == "`":
            k = j + 1
            while k < n and cmd[k] != "`":
                k += 2 if cmd[k] == "\\" else 1
            if k >= n:
                return None
            j = k + 1
        else:
            j += 1
    return None


def _paren_end(cmd: str, j: int, nest: int = 0):
    """(index past the `)` that closes the `$(` whose inner text starts at j, saw_dq) or None. saw_dq: the
    inner text holds an unescaped double quote."""
    n, depth, saw = len(cmd), 1, False
    if nest > _NEST_DEPTH:
        return None
    while j < n:
        c = cmd[j]
        if c == "\\":
            j += 2
        elif c == "'":
            k = cmd.find("'", j + 1)
            if k < 0:
                return None
            j = k + 1
        elif c == '"':
            saw = True
            e = _dq_end(cmd, j + 1, nest)
            if e is None:
                return None
            j = e
        elif c == "`":
            k = j + 1
            while k < n and cmd[k] != "`":
                k += 2 if cmd[k] == "\\" else 1
            if k >= n:
                return None
            j = k + 1
        elif c == "(":
            depth += 1
            j += 1
        elif c == ")":
            depth -= 1
            j += 1
            if depth == 0:
                return j, saw
        else:
            j += 1
    return None


def _dq_subst_span(cmd: str, i: int):
    """(end, text) for the dollar-paren or backtick substitution at i INSIDE double quotes when its inner text
    holds an unescaped double quote: text is the substitution with the inner backslashes and double quotes
    escaped (see (N) above); else None."""
    n = len(cmd)
    if cmd[i] == "`":
        k, saw = i + 1, False
        while k < n and cmd[k] != "`":
            if cmd[k] == '"':
                saw = True
            k += 2 if cmd[k] == "\\" else 1
        if k >= n or not saw:
            return None
        return k + 1, "`" + cmd[i + 1:k].replace("\\", "\\\\").replace('"', '\\"') + "`"
    e = _paren_end(cmd, i + 2)
    if e is None or not e[1]:
        return None
    return e[0], "$(" + cmd[i + 2:e[0] - 1].replace("\\", "\\\\").replace('"', '\\"') + ")"


_FD_PREFIX = re.compile(r"[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\}")
# ZSHCLOBBER1116 (card 36478d30): zsh `>!` / `>>!` (also `&>!`, `N>!`) is the noclobber override, the same role as `>|` / `>>|`: the `!`
# belongs to the operator, so a spaced target (`>! /tmp/o sendmail`) is a target and the word after it is the head word again.
# A lone `!` (history / negation) is no operator. Mirrored in email-send-gate.mjs (REDIR_HEAD).
_REDIR_HEAD = re.compile(r"(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?(?:<<<|<<|<>|>>!?|>!?|<)(.*)\Z", re.S)


class _RawTok(str):
    """s5b: a word with a single-quoted `$`. Same text as a plain str; .raw is the text with each such `$` written as
    _INERT. A word rebuilt from it is plain (its `$` then counts as live: fail-closed)."""
    raw = ""


class _QuotedTok(str):
    """A word that reads like a redirection (`>x`, `2>x`) but whose `<` / `>` was quoted or backslash-escaped, so
    it is an ordinary argument (`flock '>x' sendmail`). Same text as a plain str; only _redir_width looks at the
    type. Made in _segments_tokens; a word from any other source stays plain and is judged by its text alone."""


_EMPTY_HS = "\x0f"   # 9593e4c5 (T3): the mask's note that a quote opens the word right after `<<<`


class _EmptyHsTok(str):
    """9593e4c5 (T3): a `<<<` whose operand is an empty quoted word (`<<<''`): shlex drops the quotes, so the operator
    looks as if it took the next word. Same text as a plain str; only _marked_width looks at the type."""


def _redir_width(toks, i: int) -> int:
    """GLUEDREDIR1108: how many words the redirection at toks[i] takes: 1 with its target glued on (`>/dev/null`,
    `2>x`), 2 for a bare operator (`>`, then the target word), 0 when toks[i] is no redirection (or its operator was
    quoted, see _QuotedTok). The head-word finder steps over these in front of a command and after a wrapper.
    Mirrored in email-send-gate.mjs (redirWidth)."""
    if isinstance(toks[i], _QuotedTok):
        return 0
    m = _REDIR_HEAD.match(toks[i])
    if m is None:
        return 0
    return 1 if m.group(1) else min(2, len(toks) - i)


def _after_redirs(toks, j: int) -> int:
    """GLUEDREDIR1108: j moved past the redirections that stand at j. An option's value is the next word that is
    no redirection: `sudo --user>x root` / `bash -c>x 'STR'` take `root` / 'STR', not `>x`. Mirrored in
    email-send-gate.mjs (afterRedirs)."""
    while j < len(toks) and _redir_width(toks, j):
        j += _redir_width(toks, j)
    return j


def _value_end(toks, i: int, starts: list) -> int:
    """GLUEDREDIR1108: the index after the value of the option at toks[i]. A redirection in the value slot is read
    both ways: stepped over (the shell does), the value being the word behind it, and as the value itself; the
    command start of the second reading goes to starts, so either one being a send counts. The caller caps
    how many it takes (_ALT_STARTS_MAX). Mirrored in email-send-gate.mjs (valueEnd)."""
    if i + 1 < len(toks) and _redir_width(toks, i + 1):
        starts.append(i + 2)
    return _after_redirs(toks, i + 1) + 1


def _word_index(toks):
    """The indices of the words of toks that are no redirection. Mirrored in email-send-gate.mjs (wordIndex)."""
    out, i = [], 0
    while i < len(toks):
        rw = _redir_width(toks, i)
        if rw:
            i += rw
        else:
            out.append(i)
            i += 1
    return out


def _glued_before_redir(out) -> bool:
    """GLUEDREDIR1108: True when the word being built in out is not empty and is not the fd prefix of the
    redirection that follows (`2` in `2>f`, `{fd}` in `{fd}>f`). An unquoted `<` / `>` then ends that word, as if a
    space stood there: `sendmail>/dev/null` is `sendmail` + `>/dev/null`, not one unknown program word.
    Mirrored in email-send-gate.mjs (gluedBeforeRedir)."""
    w = ""
    for piece in reversed(out):
        for c in reversed(piece):
            if c in _WORD_BREAK:
                return bool(w) and not _FD_PREFIX.fullmatch(w)
            w = c + w
            if len(w) > 64:
                return True
    return bool(w) and not _FD_PREFIX.fullmatch(w)


def _mask_subshell_markers(cmd: str, comments: bool = True) -> str:
    """Idezojelen KIVULI ujsor/`$(`/backtick -> `;` szeparator, hogy a shlex
    szegmens-hatarkent lassa; idezojelen BELUL a szoveg erintetlen (tartalom).

    QUOTEPARITY1018 (graph-forward, Brainy 2958): places where shlex and the shell
    disagreed on WHERE a quote or a command ends, each of which hid a send from the
    classifier. Measured on the base, 2026-10-18:
      - `$'...'` (ANSI-C): the shell reads `\\'` inside it as an escaped quote,
        shlex as the end of the string, so `echo $'a\\'b' ; sendmail x ; echo \\'`
        is one quoted echo argument to shlex and a sendmail run to the shell. It is
        rewritten here into a plain single-quoted string with the same boundaries.
        `$$` is consumed first: in `$$'...'` the quote is an ordinary one.
      - `$"..."`: the shell drops the `$`; shlex kept it in the token, so
        `$"sendmail" x` did not name the program.
      - backslash-newline outside quotes is a line continuation (removed by the
        shell); kept, it glued the next line's first word into a token starting
        with a newline.
      - comments: shlex's own '#' rule fired in mid-word and, the newlines being
        masked already, swallowed the REST OF THE COMMAND (`# note<LF>sendmail x`
        and `echo a#b; sendmail x` were "not a send"). With comments=True a `#`
        at the start of a word skips to the end of ITS line, raw, as the shell
        does (quotes inside a comment are not quotes, a backslash before the
        newline is not a continuation). comments=False reads every word instead:
        the reading for a shell that does not take `#` as a comment.
    MAINGATENLCOMMENT1104 / Bence 69701: a `)` that closes a `$(` / `$((` / `<(` ends no word, so a `#` right after
    it is no comment (`echo $(echo a)#x; sendmail y` runs the sendmail); a `)` that closes a plain `(` still does.
    Mirrored in email-send-gate.mjs (maskSubshellMarkers)."""
    cmd = cmd.replace(_CONT, "\x02").replace("\x03", "\x02").replace("\x04", "\x02").replace(_AMP, "\x02").replace(_INERT, "\x02").replace(_EMPTY_HS, "\x02")   # the markers are ours alone
    if _READ_CUT:   # card 9c19cb70 (A4-fix2); the prod reading (A4-fix3) has no such mark
        cmd = cmd.replace(_CUT_MARK, "\x02")
    out = []
    q = None  # None | "'" | '"'
    i, n = 0, len(cmd)
    stack = []     # open parentheses outside quotes: (kind, index), kind "P" group or "S" substitution
    arith = {}     # index of an arithmetic closing `)` -> True when it is the last one (a continuation follows)
    bt = False     # inside an unquoted backtick pair
    cases = []     # the positions of the word `case`, found once on the first substitution closer
    subst_close_at = -1   # index of the last `)` that closed a substitution: a `#` right after it starts no comment
    arith_subst = set()   # the indices of the last `)` of a `$((...))`
    ar_to = -1     # index of the last `)` of the arithmetic text being read: a `<` / `>` up to there is no redirection
    while i < n:
        ch = cmd[i]
        if q:
            if ch == "\\" and q == '"' and i + 1 < n:
                out.append(cmd[i:i + 2]); i += 2; continue
            if q == '"' and (ch == "`" or (ch == "$" and cmd.startswith("$(", i))):
                span = _dq_subst_span(cmd, i)
                if span is not None:
                    out.append(span[1]); i = span[0]; continue
            if ch == q:
                q = None
            out.append(_INERT if ch == "$" and q == "'" else ch); i += 1; continue   # s5b: a single-quoted `$` expands nothing
        if comments and ch == "#" and (i == 0 or (cmd[i - 1] in _WORD_BREAK and subst_close_at != i - 1)):
            j = cmd.find("\n", i)
            i = n if j == -1 else j  # the newline itself stays: it ends the command
            continue
        if ch in "'\"":
            q = ch; out.append(ch); i += 1; continue
        if ch == "\\" and i + 1 < n and cmd[i + 1] == "\n":
            i += 2; continue
        if ch == "\\" and i + 1 < n:
            out.append(cmd[i:i + 2]); i += 2; continue
        if ch == "\n":
            out.append(";"); i += 1; continue
        if ch == "`":
            out.append("; " + _CONT + " " if bt else ";"); bt = not bt; i += 1; continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            if cmd.startswith("$((", i):
                k = _arith_close(cmd, i + 2)
                if k != -1:
                    out.append(";( " + _CONT + " "); arith[k] = False; arith[k + 1] = True; arith_subst.add(k + 1); ar_to = max(ar_to, k + 1); i += 3; continue
            stack.append(("S", i)); out.append(";"); i += 2; continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "$":
            out.append("$$"); i += 2; continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == '"':
            i += 1; continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            j = _ansi_c_end(cmd, i)
            if j != -1:
                out.append("'" + _ansi_c_decode(cmd[i + 2:j]).replace("$", _INERT).replace("'", "'\"'\"'") + "'")
                i = j + 1
                continue
        if ch == "(":
            if cmd.startswith("((", i):
                k = _arith_close(cmd, i + 1)
                if k != -1:
                    out.append("(( " + _CONT + " "); arith[k] = False; arith[k + 1] = True; ar_to = max(ar_to, k + 1); i += 2; continue
            stack.append(("S" if i > 0 and cmd[i - 1] in "<>" else "P", i)); out.append("("); i += 1; continue
        if ch == ")":
            if i in arith:
                if i in arith_subst:
                    subst_close_at = i
                out.append(") " + _CONT + " " if arith[i] else ")"); i += 1; continue
            if stack:
                kind, at = stack.pop()
                if kind == "S" and not _case_between(cases, cmd, at, i):
                    subst_close_at = i
                    out.append("; " + _CONT + " "); i += 1; continue
        if ch == "&" and i > ar_to and cmd.startswith("&>", i) and cmd[i - 1:i] != "&":
            out.append(" " + _AMP + " & "); i += 1; continue   # GLUEDREDIR1108: `&>` is a separator (as before) AND a redirection: _segments_tokens reads both
        if ch in "<>":
            if i > ar_to and not cmd.startswith("(", i + 1) and _glued_before_redir(out):
                out.append(" ")   # GLUEDREDIR1108: an unquoted redirection operator ends the word before it (`<(` / `>(` stays as it was)
            out.append("\x04")   # an unquoted operator: _segments_tokens reads the marker (a quoted `>x` word has none)
        out.append(ch); i += 1
        if ch == "<" and out[-6:] == ["\x04", "<"] * 3 and cmd.startswith(("'", '"', "$'", '$"'), i):
            out.append(_EMPTY_HS)   # 9593e4c5 (T3): _segments_tokens marks the word when the quoted operand is empty
        if ch in "<>" and i > ar_to and cmd.startswith("&", i) and not cmd.startswith("&&", i):
            out.append("\x03"); i += 1   # GLUEDREDIR1108: the `&` of `>&` / `<&` is part of the operator, not a background `&`
        elif ch == ">" and i > ar_to and cmd.startswith("|", i) and cmd[i - 2:i - 1] != "<":
            out.append(" " + _AMP + " | "); i += 1   # GLUEDREDIR1108: the clobber `>|` is a pipe (as before) AND a redirection (`<>|` is a pipe only)
    return "".join(out)


@functools.lru_cache(maxsize=8)
def _heredoc_quoted_matches(cmd: str) -> tuple:
    """The heredocs of cmd, in order: _HEREDOC matches whose `<<` is NOT inside quotes.
    A quoted `<<` (`echo "<<EOF"`) is text, and taking it for a heredoc dropped the
    commands after it as a body (H1, card 11f53410). The quote scan skips each heredoc
    BODY it finds, so an apostrophe in prose does not flip the state for the next one.
    Read with and without shell comments like the classifier itself, and the matches
    of both readings are united: a `<<` counts as text only when BOTH readings see it
    quoted (a `# don't` comment must not hide a real heredoc). Mirrored in
    email-send-gate.mjs (heredocMatches)."""
    found = {}
    n = len(cmd)
    ctx = {}
    for comments in (True, False):
        i, q = 0, None
        while i < n:
            ch = cmd[i]
            if q:
                if ch == "\\" and q == '"':
                    i += 2
                    continue
                if ch == q:
                    q = None
                i += 1
                continue
            if ch == "\\":
                i += 2
                continue
            if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
                j = _ansi_c_end(cmd, i)
                if j != -1:
                    i = j + 1
                    continue
            if ch in "'\"":
                q = ch
                i += 1
                continue
            if comments and ch == "#" and (i == 0 or cmd[i - 1] in _WORD_BREAK):
                j = cmd.find("\n", i)
                i = n if j == -1 else j
                continue
            if ch == "$" and cmd.startswith("$((", i):
                # CCDA9C57-R1 (B3): `<<` inside an arithmetic expression is a shift, not a heredoc opener
                k = _arith_close(cmd, i + 2)
                if k != -1:
                    i = k + 2
                    continue
            if ch == "$" and cmd.startswith("$[", i):
                k = _bracket_close(cmd, i + 2)
                if k != -1:
                    i = k + 1
                    continue
            if ch == "(" and cmd.startswith("((", i):
                k = _arith_close(cmd, i + 1)
                if k != -1:
                    i = k + 2
                    continue
            if ch == "<" and cmd.startswith("<<<", i):
                # CCDA9C57: `<<<` is a here-string, never a heredoc opener: step over the whole
                # run, or its 2nd and 3rd `<` would open `<<EOF` / `<<"EOF"` and swallow the
                # next lines as a body. Mirrored in email-send-gate.mjs (heredocMatches).
                while i < n and cmd[i] == "<":
                    i += 1
                continue
            if ch == "<" and cmd.startswith("<<", i):
                m = _heredoc_at(cmd, i, ctx)
                if m:
                    found.setdefault(m.start(), m)
                    i = m.end()
                    continue
            i += 1
    out, last_end = [], 0
    for start in sorted(found):
        if start >= last_end:
            out.append(found[start])
            last_end = found[start].end()
    return tuple(out)


def _strip_heredoc_bodies(cmd: str) -> str:
    """cmd with every heredoc body cut and its opening line kept (was _HEREDOC.sub(r"\\1"))."""
    out, last = [], 0
    for m in _heredoc_quoted_matches(cmd):
        out.append(cmd[last:m.start()])
        out.append(m.group(1))
        last = m.end()
    out.append(cmd[last:])
    return "".join(out)


_CUT_MARK = "\x0e"   # card 9c19cb70 (A4-fix2): its own character; \x05 is _INERT

# card 9c19cb70 (A4-fix3): the reading mode. True = the A4-fix2 cut reading (_mark_cut_words, \x0e scrub, the wider
# _ROUTE_OPENERS); False = the exact prod reading (0215fb67). Every public send detector (is_send_invocation,
# script_run_sends, gog_send_invocation, send_route) reads a command BOTH ways and reports a send if either does, so this
# tree can never be less strict than prod. _READING is set while a reading runs: nested and recursive calls inherit the
# mode and never start a second pair. Mirrored in email-send-gate.mjs (READ_CUT, withBothReadings).
_READ_CUT = True
_READING = False


def _read_both_ways(run, merge=None, settled=bool):
    """run() once per reading (cut first, then prod); merge(r_cut, r_prod), default `or`. No except: an exception from
    either reading propagates exactly as before, the mode is restored in the finally.
    HEREDOCTAG1221: when that pair met a heredoc the shell reads otherwise, and its result is not yet final
    (`settled`), the pair runs once more with the shell reading; merge(shell, wide), so wide stays where it decided."""
    global _READ_CUT, _READING, _SHELL_HEREDOCS, _HEREDOCS_DIFFER
    if _READING:
        return run()
    prev = _READ_CUT

    def pair():
        global _READ_CUT
        _heredoc_quoted_matches.cache_clear()   # its result depends on the heredoc reading, and a hit compares nothing
        _READ_CUT = True
        r1 = run()
        _READ_CUT = False
        r2 = run()
        return merge(r1, r2) if merge else (r1 or r2)

    _READING = True
    try:
        _HEREDOCS_DIFFER = False
        wide = pair()
        if not _HEREDOCS_DIFFER or settled(wide):
            return wide
        _SHELL_HEREDOCS = True
        shell = pair()
        return merge(shell, wide) if merge else (shell or wide)
    finally:
        _READ_CUT = prev
        _SHELL_HEREDOCS = False
        _READING = False
        _heredoc_quoted_matches.cache_clear()


def _mark_cut_words(s: str) -> str:
    """card 9c19cb70 (A4-fix): `s` with a \\x0e in front of each unquoted, unescaped, standalone `}` / `]]` word that
    closes an open `{` / `[[` word, so only such a word cuts a command (a quoted or escaped `}` / `]]` option value
    never does). Mirrored in email-send-gate.mjs (markCutWords)."""
    out, q, i, n, brace, dbr, start = [], "", 0, len(s), 0, 0, True
    while i < n:
        c = s[i]
        if q == "'":
            out.append(c)
            q = "" if c == "'" else q
            i, start = i + 1, False
            continue
        if c == "\\":
            out.append(s[i:i + 2])
            i, start = i + 2, False
            continue
        if q == '"':
            out.append(c)
            q = "" if c == '"' else q
            i, start = i + 1, False
            continue
        if c in "'\"":
            q = c
            out.append(c)
            i, start = i + 1, False
            continue
        if start:
            hit = None
            for w in ("[[", "]]", "{", "}"):
                e = i + len(w)
                if s.startswith(w, i) and (e == n or s[e] in " \t\n;&|)"):
                    hit = w
                    break
            if hit:
                if hit == "{":
                    brace += 1
                elif hit == "[[":
                    dbr += 1
                elif hit == "}" and brace > 0:
                    brace -= 1
                    out.append(_CUT_MARK)
                elif hit == "]]" and dbr > 0:
                    dbr -= 1
                    out.append(_CUT_MARK)
                out.append(hit)
                i, start = i + len(hit), False
                continue
        out.append(c)
        start = c in " \t\n;&|("
        i += 1
    return "".join(out)


def _segments_tokens(cmd: str, comments: bool = True):
    """[[token, ...], ...] szegmensenkent -- quote-tudatosan, poziciot orizve.
    comments: see _mask_subshell_markers (the send classifier reads BOTH ways)."""
    import shlex
    masked = _mask_subshell_markers(_strip_heredoc_bodies(cmd), comments)
    if _READ_CUT:   # card 9c19cb70 (A4-fix3): the prod reading (_READ_CUT false) cuts nothing here
        masked = _mark_cut_words(masked)
    lex = shlex.shlex(masked, posix=True, punctuation_chars="();|&")
    lex.whitespace_split = True
    lex.whitespace = " \t\n"   # CR7625: shlex also splits on a carriage return; bash (and the JS twin) keep it inside the word
    # QUOTEPARITY1018: comments are the mask's job (above); shlex's own '#' rule
    # fires in mid-word and runs to the end of the masked string, so it is off.
    lex.commenters = ""
    segments, cur, cont = [], [], False
    chain, amp = None, False   # GLUEDREDIR1108: the words before a separator that is also half a redirection (_AMP)
    piped = False   # the segment being read is the right side of a pipe (MEDIUM-1)
    pgrp = False    # HIGH-2: that pipe's left side was a closed group `( ... )`
    last_close = False   # the previous word was a `)`
    after_dbr = False    # card 9c19cb70 (A4-fix): the previous word was a marked `]]`
    for tok in lex:
        # SEGSPLIT923: shlex(punctuation_chars) returns a RUN of operator
        # characters as ONE token, so `$(date); sendmail ...` (after the
        # subshell mask: `;date); sendmail`) yielded the token ");" -- not in
        # the list, so it did not split, `sendmail` landed mid-segment, and the
        # send was NOT recognised: the copy audit was silently skipped. The JS
        # twin (email-send-gate.mjs) said true on the same input; nothing in
        # the conformance list covered it. A token made ONLY of operator
        # characters is always an operator sequence, so it separates.
        if tok in ("|", "||", "&", "&&", ";", "(", ")", ";;", "|&") or (tok and set(tok) <= set("();|&")):
            was_empty = not cur
            if cur:
                # M-1 (a): the newline (or comment) after the `{` that follows a pipe is whitespace: the group's first
                # command reads the pipe, so the lone `{` is no segment and the pipe stays pending
                # s5b: after a pipe, a comment line (read without comments) is whitespace too. A line that is only `\r`
                # is NOT: bash reads `\r` as a command word that takes the pipe (s5b review, measured in a real shell)
                if not (piped and not cont and not tok.strip(";")
                        and (cur == ["{"] or cur[0].startswith("#"))):
                    segments.append(_mk_seg(cur, cont, piped, pgrp))
                    piped = False
            # HIGH-1 (delta review of b31e181e): a newline after the pipe is a line continuation; the mask wrote it
            # as `;`, so the operator run reads `|;` -- the pipe is still pending, the `;` is only the newline.
            # H-1: a `(` glued to the pipe (`|(`, `|&(`, `|;(` after a newline) is the next token in the spaced form
            core = tok.rstrip(";(")
            if core.endswith("|&") or (core.endswith("|") and not core.endswith("||")):
                left = core[:-2] if core.endswith("|&") else core[:-1]
                # HIGH-2: `( ... ) | bash`, `(...)|bash`: the left side is a closed group (a `)` token just before the pipe)
                pgrp = ")" in left or (was_empty and last_close and not left.strip(";"))
                piped = True
            last_close = tok.rstrip(";(").endswith(")")
            if amp:
                if chain is None:
                    chain = []
                chain.extend(cur)
            else:
                if chain:
                    segments.append(chain + cur)   # the reading in which `&>` / `>|` is a redirection: the command runs on
                chain = None
            cur, cont, amp = [], False, False
        elif tok == _AMP:
            amp = True
        elif tok == _CONT:
            last_close = False
            if not cur:   # CCDA9C57 (N4b, S): the segment that starts here continues a command
                cont = True
        else:
            last_close = False
            t, k = tok.replace("\x03", "&"), tok.find("\x04")
            t = t.replace("\x04", "")
            hs = _EMPTY_HS in t
            t = t.replace(_EMPTY_HS, "")
            cutw = _READ_CUT and t.startswith(_CUT_MARK)
            if cutw:
                t = t[1:]
            raw = t if _INERT in t else None
            if raw is not None:
                t = t.replace(_INERT, "$")
            if _REDIR_HEAD.match(t) and not (k != -1 and (k == 0 or _FD_PREFIX.fullmatch(t[:k]))):
                t = _QuotedTok(t)   # reads like a redirection, but its operator was quoted or escaped
            elif raw is not None:
                t = _RawTok(t)
                t.raw = raw
            elif hs and t.endswith("<<<") and _HERESTR_OP.match(t):
                t = _EmptyHsTok(t)
            if not _READ_CUT:
                # card 9c19cb70 (A4-fix3): the prod reading (0215fb67), verbatim: only the A3 `{` after `]]` cuts
                if t == "{" and cur and cur[-1] == "]]" and not amp:
                    segments.append(_mk_seg(cur, cont, piped, pgrp))
                    piped, cur, cont = False, [], False
            elif cur and not amp and ((cutw and t == "}") or after_dbr):
                # card 9c19cb70 (A3, A4): zsh `if [[ c ]] cmd` / `{ cmd }`: any word after `]]` starts a new command
                # (elsewhere `[[ ]] word` is a parse error), and a lone `}` is a reserved word anywhere
                # (`{ true } always { cmd }`, `} else {`): it ends the command before it
                segments.append(_mk_seg(cur, cont, piped, pgrp))
                piped, cur, cont = False, [], False
            cur.append(t)
            after_dbr = cutw and t == "]]"
    if cur:
        segments.append(_mk_seg(cur, cont, piped, pgrp))
    if chain:
        segments.append(chain + cur)
    segments = _bang_readings(segments)
    return _nul_segments(segments) if "\0" in masked else segments


# ZSHCLOBBER1116 r2 (BE-B1): bare >! read both ways (zsh 2 words, bash 1 word)
# zsh reads `>! word` as one clobber redirection (target `word`); bash reads `>` with the target `!`, so the next word is the
# command. The segments keep the zsh reading; a segment with such a word also gets the bash reading, as its own segment.
_BARE_CLOBBER = re.compile(r"(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?>>?!\Z")


def _bang_readings(segments):
    extra = []
    for seg in segments:
        if not any(_BARE_CLOBBER.match(t) and not isinstance(t, _QuotedTok) for t in seg):
            continue
        words = []
        for t in seg:
            if _BARE_CLOBBER.match(t) and not isinstance(t, _QuotedTok):
                words += [t[:-1], "!"]
            else:
                words.append(t)
        alt = seg.__class__(words)
        if hasattr(seg, "grp"):
            alt.grp = seg.grp
        extra.append(alt)
    return segments + extra


_NUL_TEXT_CMDS = frozenset(("eval", "source", ".", "builtin", "trap", "emulate"))


def _nul_head_unresolved(seg) -> bool:
    """MEDIUM-2: True when the command word of the segment is not a literal (`$e`, `"$E"`, `${E:-x}`, a backtick) or
    the head walk gave up: the shell decides what runs, and zsh's `e=eval; $e STR` evaluates STR like a literal eval
    does. The NUL marker stays then, like it does for a literal eval."""
    return any(h is None or (h and ("$" in h[0] or "`" in h[0])) for h in _command_heads(seg))


def _nul_segments(segments):
    """A NUL marker (see _ansi_c_decode) is dropped from an exec'd command's words: execve cuts the C string
    there, so the part the decoder dropped is gone too. A segment with eval / source / `.` / builtin / trap /
    emulate (zsh's `emulate SHELL -c STR` is an eval), or whose command word is not a literal (MEDIUM-2:
    `$e STR`), interprets the text itself and may keep the NUL (zsh: not measured): the marker stays and
    _segment_is_send reads it as a send (fail-closed)."""
    for seg in segments:
        if any("\0" in t for t in seg) and not _NUL_TEXT_CMDS.intersection(seg) and not _nul_head_unresolved(seg):
            seg[:] = [t.__class__(t.replace("\0", "")) for t in seg]
    return segments


# card 354b8fc7 (S1, B8): the ONE table of the sudo / doas options (man sudo), read by the shell head (_sudo_shell_head) and by
# the consumer walk (_consumer_walk) through _sudo_short_cluster / _sudo_long_resolve, so the two walks cannot disagree on where
# a value or a cluster ends. short_val: short options with a value (separate or attached); short_host: `h` in a cluster is help
# ONLY as its last char, any chars after it are the host value (`-hHOST`, `-shHOST`) and the cluster ends there; flags: the rest
# (any other char is ignored); help: the chars that print and exit, for the shell head; list_forms: the same for the consumer
# walk (`-K` is no stop there, as before); long_val: long options that take a value (`--opt v` or `--opt=v`); long_flags: long
# flags; long_eq_val: a value only in the `=` form (`--preserve-env=list`). doas has no help forms and no long options.
# Mirrored in email-send-gate.mjs (SUDO_OPT_TABLE).
_SUDO_OPT_TABLE = {
    "sudo": {
        "short_val": "CDgpRrTtUu",
        "short_host": "h",
        "flags": "ABbEeHiKklNnPSsVv",
        "help": "hVlvK",
        "list_forms": "hVlv",
        "long_val": ("auth-type", "chdir", "chroot", "close-from", "command-timeout", "group", "host", "other-user", "prompt",
                     "role", "type", "user"),
        "long_flags": ("askpass", "background", "bell", "edit", "help", "list", "login", "no-update", "non-interactive",
                       "preserve-groups", "remove-timestamp", "reset-timestamp", "set-home", "shell", "stdin", "validate",
                       "version"),
        "long_eq_val": ("preserve-env",),
    },
    "doas": {"short_val": "uC", "short_host": "", "flags": "Lns", "help": "", "list_forms": "", "long_val": (),
             "long_flags": (), "long_eq_val": ()},
}
_SUDO_SHORT_VALUED = _SUDO_OPT_TABLE["sudo"]["short_val"] + _SUDO_OPT_TABLE["sudo"]["short_host"]   # S2/S3 (S1-R1): the short sudo options that take a value, host `h` included; _WRAPPERS and _CHDIR_SPECS read it

# SENDWRAP924: a wrapper in front of the sender -- `sudo sendmail x`,
# `time -p sendmail x`, `env -i sendmail x`, `timeout 10 sendmail x` -- made
# the wrapper the "program", so the send was not recognised and the copy audit
# was silently skipped (13 measured shapes, both copies). A wrapper is stepped
# over WITH its own flags: a flag that takes a value consumes it, so in
# `sudo -u sendmail true` the program is `true`, not `sendmail`.
# name -> (short flags taking a value, long flags taking a value, positional
# arguments before the command). An UNKNOWN long flag without `=` may or may
# not take a value, so both readings are tried and either one being a send
# counts: an unknown flag errs toward auditing, never toward skipping.
# `command -v/-V` looks a name up and runs nothing. `function NAME` and
# `coproc [NAME]` put their body in command position. Mirrored in
# email-send-gate.mjs (WRAPPERS / commandHeads); send-invocation-cases.json
# binds the two.
_WRAPPERS = {
    "time": ("fo", ("format", "output"), 0),
    "sudo": (_SUDO_SHORT_VALUED, ("user", "group", "host", "prompt", "close-from", "other-user",
                             "role", "type", "chdir", "chroot", "command-timeout"), 0),
    # ENVOPTHEAD1104: env is read by _env_heads (a structural parser); the entry keeps env a wrapper for the depth bound
    "env": ("uCSPaLU", ("unset", "chdir", "split-string", "argv0"), 0),
    "nohup": ("", (), 0),
    "nice": ("n", ("adjustment",), 0),
    "exec": ("a", (), 0),
    "command": ("", (), 0),
    # CCDA9C57: builtin runs the next word as a shell builtin (`builtin eval STR` is `eval STR`);
    # noglob and nocorrect are zsh precommand modifiers. Stepped over like `command`. Mirrored in
    # email-send-gate.mjs (WRAPPERS).
    "builtin": ("", (), 0),
    "noglob": ("", (), 0),
    "nocorrect": ("", (), 0),
    # card 9c19cb70 (A2): zsh's `-` modifier runs the next word with a dash-prefixed argv[0], like exec -l
    "-": ("", (), 0),
    # card 9c19cb70 (A3): zsh's `repeat N cmd` runs cmd N times
    "repeat": ("", (), 1),
    # EVALXARGSMAIL1126: -J is BSD's replace string (a value, like -I); GNU's --replace takes only an attached value
    # (`--replace=R`), so the word after it is the command
    "xargs": ("ILnPsdEaJ", ("arg-file", "delimiter", "eof", "max-lines", "max-args",
                            "max-procs", "max-chars", "process-slot-var"), 0),
    "timeout": ("sk", ("signal", "kill-after"), 1),
    # setsid: for future use and symmetry. NOT measured local traffic: the hits the
    # first count found all sat inside quoted remote (ssh) command strings or heredoc
    # bodies, and that pattern was not quote-aware (Marveen's correction, 2026-09-24).
    "setsid": ("", (), 0),
    # Card 11f53410: more programs that run their trailing words. caffeinate -w/-t, stdbuf
    # -i/-o/-e, doas -u/-C take a value; unbuffer's -p is a plain flag; busybox runs the
    # next word as the applet; flock and script take one positional (the lock / log file)
    # before the command. script's value flags are the union of the BSD and util-linux
    # ones, and the `-c STR` of flock and script is a command string (see _command_heads).
    "caffeinate": ("wt", (), 0),
    "stdbuf": ("ioe", ("input", "output", "error"), 0),
    "unbuffer": ("", (), 0),
    "doas": ("uC", (), 0),
    "busybox": ("", (), 0),
    "flock": ("wE", ("timeout", "wait", "conflict-exit-code"), 1),
    "script": ("FtcEIOBTmo", ("command", "log-in", "log-out", "log-io", "log-timing",
                              "logging-format", "timing", "output-limit", "echo"), 1),
    # watch hands its words, joined by spaces, to `sh -c`: the joined rest is judged as a string.
    "watch": ("nq", ("interval", "equexit"), 0),
    # ENVOPTHEAD1104 (Bence 69481): launchers whose value options were read as the program, so the command behind
    # them was never judged (measured on develop: all four were no send in front of a real sender).
    "ionice": ("cnpPu", ("class", "classdata", "pid", "pgid", "uid"), 0),
    "chrt": ("TPD", ("sched-runtime", "sched-period", "sched-deadline"), 1),  # then the priority, then the command
}
# JSCDSEND1104 (Bence 69588, Samu 69591): the homebrew coreutils install the GNU launchers with a g prefix (genv,
# gtimeout, gnohup, gnice, gstdbuf); each reads as its pair. (chroot is no wrapper here, so gchroot has no pair.)
_G_PREFIXED = ("env", "timeout", "nohup", "nice", "stdbuf")
for _n in _G_PREFIXED:
    _WRAPPERS["g" + _n] = _WRAPPERS[_n]
_JOIN_WRAPPERS = frozenset(("watch",))
_COMMAND_STRING_WRAPPERS = frozenset(("flock", "script"))
_FIND_EXEC = frozenset(("-exec", "-execdir", "-ok", "-okdir"))
_HEAD_DEPTH = 8
_ALT_STARTS_MAX = 3


def _find_exec_heads(toks):
    """The command of every -exec / -execdir / -ok / -okdir of a find line: the words up to the
    `;` (a `\\;` is a `;` token once dequoted; the python segmenter has already split there)
    or `+`, or to the end. Scanning resumes AFTER the terminator, so a head that itself
    holds a find is that head's business, not a rescan of the same tail (no blow-up)."""
    heads, i, n = [], 0, len(toks)
    while i < n:
        if toks[i] in _FIND_EXEC:
            j = i + 1
            while j < n and toks[j] not in (";", "+"):
                j += 1
            heads.append(toks[i + 1:j])
            i = j + 1
        else:
            i += 1
    return heads


_GNU_ENV_BLANKS = "\n\v\f\r"


def _split_words(value: str, gnu: bool = False):
    """The words `env -S` makes of its string (shell quoting rules, no operators); an
    unbalanced quote falls back to blank splitting. The macOS env splits on space and tab ONLY, so a CR /
    LF stays inside its word (card c1585240, review HIGH-1); GNU env (gnu=True) also splits on
    \\n \\v \\f \\r (MEDIUM-3: the fleet may run on Linux, so _command_heads judges both readings)."""
    import shlex
    blanks = " \t" + (_GNU_ENV_BLANKS if gnu else "")
    lex = shlex.shlex(value, posix=True)
    lex.whitespace_split, lex.whitespace, lex.commenters = True, blanks, ""
    try:
        return list(lex)
    except ValueError:
        return [w for w in re.split("[" + blanks + "]+", value) if w]


def _env_split_string(toks, i):
    """(value, next index) when toks[i] is env's -S / -SSTR / --split-string[=STR] (any
    unambiguous prefix of the long name, as getopt_long takes it), else None."""
    t = toks[i]
    if t.startswith("--"):
        name, eq, val = t[2:].partition("=")
        if name and "split-string".startswith(name):
            if eq:
                return val, i + 1
            j = _after_redirs(toks, i + 1)
            return (toks[j] if j < len(toks) else ""), j + 1
        return None
    if t.startswith("-") and len(t) > 1:
        k = next((x for x, ch in enumerate(t[1:], 1) if ch in "uCS"), -1)
        if k != -1 and t[k] == "S":
            if k < len(t) - 1:
                return t[k + 1:], i + 1
            j = _after_redirs(toks, i + 1)
            return (toks[j] if j < len(toks) else ""), j + 1
    return None


def _parallel_heads(toks):
    """GNU parallel runs its command template through a shell; the template is every word up
    to the first `:::` / `::::`. The options' value flags are not listed, so each word of the
    option run that could be the template is judged (an unknown option errs toward
    auditing); more than six candidates is an unreadable option run: audit (None)."""
    starts, x, n, prev_dash = [], 1, len(toks), False
    while x < n:
        t = toks[x]
        if t == "--":
            starts.append(x + 1)
            break
        if _redir_width(toks, x):   # GLUEDREDIR1108: a redirection is no option, no value and no template word
            x += _redir_width(toks, x)
            continue
        if t.startswith("-") and len(t) > 1:
            prev_dash = True
            x += 1
            continue
        starts.append(x)
        if not prev_dash:
            break
        prev_dash = False
        x += 1
    heads = []
    for s in starts[:6]:
        words = []
        for t in toks[s:]:
            if t.startswith(":::"):
                break
            words.append(t)
        if words:
            heads.append(["sh", "-c", _QuotedTok(" ".join(words))])
    if len(starts) > 6:
        heads.append(None)
    return heads

# MAILGATEUV1020: a project launcher's `run` subcommand in front of the sender --
# `uv run python .../send.py --to x`, `uv run send.py --to x`, `uv run -m send
# --to x`, `pipx run send.py --to x`, `poetry run python send.py --to x` -- made
# the launcher the "program", so the send was not recognised by either copy
# (measured on develop a6325a49: 26 launcher shapes, all passed; found by the
# #2081 negative control). The launcher is stepped over like a wrapper, past its
# subcommand and its own options, and the word after them is judged as the
# command: `uv run` and `pipx run` take a script path directly, so `send.py`
# there is the program. `uv run -m X` is `python3 -m X`.
# name -> (subcommand, short flags taking a value, long flags taking a value,
# module flags, flag lists measured as complete). uv and pipx: the value flags
# are read from `uv run --help` (uv 0.10.2) and `pipx run --help` (pipx 1.11.1)
# on the dev host. The others were not installed there, so their flags are not
# listed, and every word of their option run that could be the program is
# judged as one (a word after an option may be its value or the command): an
# unknown option errs toward auditing, as with _WRAPPERS.
# Not covered: `uvx` / `uv tool run` (they run an installed package's entry
# point, not a script path), and a module flag inside a short cluster (`-qm`).
# Mirrored in email-send-gate.mjs (LAUNCHERS / launcherHeads);
# send-invocation-cases.json binds the two.
_UV_RUN_LONG_VAL = (
    "extra", "no-extra", "group", "no-group", "only-group", "env-file", "with",
    "with-editable", "with-requirements", "package", "python-platform", "index", "default-index",
    "index-url", "extra-index-url", "find-links", "index-strategy", "keyring-provider",
    "upgrade-package", "resolution", "prerelease", "fork-strategy", "exclude-newer",
    "exclude-newer-package", "no-sources-package", "reinstall-package", "link-mode",
    "config-setting", "config-settings-package", "no-build-isolation-package", "no-build-package",
    "no-binary-package", "cache-dir", "refresh-package", "python", "color", "allow-insecure-host",
    "directory", "project", "config-file",
)
_LAUNCHERS = {
    "uv": ("run", "wifPCp", _UV_RUN_LONG_VAL, ("-m", "--module"), True),
    "pipx": ("run", "", ("index-url", "pip-args", "python", "spec", "with"), (), True),
    **{n: ("run", "", (), (), False)
       for n in ("poetry", "pdm", "hatch", "pipenv", "rye", "conda", "mamba", "micromamba")},
}


def _launcher_heads(toks, spec, _d: int):
    sub, short_val, long_val, module_flags, complete = spec
    # GLUEDREDIR1108: the option run is read without its redirections (`uv --directory>x d run`); a head
    # is cut from the full list, tail(), so the quoted-operator flag and the words after it stay.
    full, keep = toks, _word_index(toks)
    toks = [full[k] for k in keep]

    def tail(x):
        return full[keep[x]:] if x < len(keep) else []
    # The subcommand may follow the launcher's global options (`uv --directory d run`):
    # every word before it is an option or the value right after one.
    j = -1
    for x in range(1, len(toks)):
        if toks[x] == sub:
            j = x
            break
        if not toks[x].startswith("-") and not (x > 1 and toks[x - 1].startswith("-")):
            break
    if j < 0:
        return [full]
    heads = []
    if not complete:
        # An unmeasured launcher's options are unknown, so every word in its option
        # run that could be the program is judged as the program: the word after an
        # option may be that option's value, or the command (Dani's #2086 review:
        # `conda run --no-capture-output -n base python send.py` mixes a flag and a
        # value option, which no single reading of all options fits).
        for x in range(j + 1, len(toks)):
            if toks[x] == "--":
                heads.append(tail(x + 1))
                break
            if toks[x].startswith("-") and len(toks[x]) > 1:
                continue
            heads.append(tail(x))
            if not (x > j + 1 and toks[x - 1].startswith("-") and len(toks[x - 1]) > 1):
                break
        if not heads:
            heads.append([])
    else:
        i, head = j + 1, None
        while i < len(toks):
            t = toks[i]
            if t == "--":
                i += 1
                break
            if t in module_flags:
                head = ["python3", "-m"] + tail(i + 1)
                break
            if t.startswith("--"):
                eq = t.find("=")
                if eq > 0 and t[:eq] in module_flags:
                    head = ["python3", "-m", t[eq + 1:]] + tail(i + 1)
                    break
                i += 2 if eq < 0 and t[2:] in long_val else 1
                continue
            if t.startswith("-") and len(t) > 1:
                k = next((x for x, ch in enumerate(t[1:], 1) if ch in short_val), -1)
                i += 2 if k == len(t) - 1 else 1
                continue
            break
        heads.append(head if head is not None else tail(i))
    out = []
    for h in heads:
        out += _command_heads(h, _d + 1)
    return out


_HEADS_BUDGET = 128  # _command_heads calls for one segment: more is an unreadable nest of wrappers (audit)
_heads_state = [0, 0]   # [nesting level, calls since the outermost call began]


def _deno_eval_head(h):
    """card 1db8bc72 (M3): `deno eval [options] CODE` runs CODE as `deno -e CODE` would; the gate read `eval` as a script
    name and never saw the code. The answer is a list of readings: the head itself, and next to it the code reading,
    where every word after eval is a code string (an option or an option value too: fail-closed; `--` itself is
    dropped, the words after it are code even with a leading minus). Also when option-value pairs stand before eval
    (`deno --config x eval CODE`, `deno -L debug -L info eval CODE`). M3 BE fixes: the head is kept next to the code
    reading, so the address flags of the head still count (F1); only the outermost _command_heads call reads, so a
    trailing `eval` word cannot erase the code under a wrapper (F2); a code word after `--` with a leading minus is kept
    (F3); several option values before eval (F4). 2ad06215 BE: no text-shaped "already read" guard (`deno -e x eval`
    was let through by it, BE 2); a $-word in the subcommand slot (`S=eval; deno $S CODE`) is read as eval too,
    fail-closed (BE 4). The code words keep their _QuotedTok type, so a quoted `1>0;...` is no redirection."""
    if not h or _basename(str(h[0])).lower() != "deno":
        return [h]
    k = None
    for i in range(1, len(h)):
        w = str(h[i])
        if w == "eval" or (not w.startswith("-") and "$" in w):   # 32c01e2d BE 2: a word that only CONTAINS a $ (`e$X`) too
            k = i
            break
        if w.startswith("-"):
            continue
        prev = str(h[i - 1])
        if i > 1 and prev.startswith("-") and "=" not in prev:
            continue
        break
    if k is None:
        return [h]
    out = [h[0]]
    for w in h[k + 1:]:
        if str(w) != "--":
            out += ["-e", w]
    return [h, out]


def _command_heads(toks, _d: int = 0):
    """_command_heads_walk under a call budget: the depth bound limits the nesting, not the fan-out, so a
    wrapper chain with a redirection in every value slot could make millions of calls. Past the budget every
    further call answers [None] (counts as a send, fail-closed). Mirrored in email-send-gate.mjs (commandHeads)."""
    st = _heads_state
    if not st[0]:
        st[1] = 0
    st[0] += 1
    st[1] += 1
    try:
        if st[1] > _HEADS_BUDGET:
            return [None]
        heads = _command_heads_walk(toks, _d)
        # card 1db8bc72 (M3 BE F2): the deno eval reading runs once, in the outermost call, not at every nesting level
        return [r for h in heads for r in _deno_eval_head(h)] if st[0] == 1 else heads
    finally:
        st[0] -= 1


# card 687fe463 (U1): `sudo -s` / `sudo -i` / `doas -s` (also --shell / --login, grouped `-Es`, `-iu user`) with NO command word
# start the user's shell, and that shell reads the segment's stdin as its program, exactly like `su` (_user_runner_head): the
# segment gets one more head, `sh` + its redirections (here-string, `< FILE`; a pipe in comes with the segment). A form that
# prints or validates (-h, -l, -v, -K, -V and their long names) starts nothing and stays as it was. An unknown long
# option without `=` may or may not take a value: both readings are tried, either one reading stdin counts (fail-closed).
# Mirrored in email-send-gate.mjs (sudoShellHead).
_SUDO_HELP_LONG = ("help", "version", "list", "validate", "remove-timestamp")   # BE B3: -k (--reset-timestamp) is no help form


def _sudo_short_cluster(t, is_sudo):
    """One short-option word (`-sEhHOST`): (the flag chars in order, up to the first value option or the host `h`; whether the
    value is the next word)."""
    o = _SUDO_OPT_TABLE["sudo" if is_sudo else "doas"]
    flags, value_next = [], False
    for k, ch in enumerate(t[1:], 1):
        if o["short_host"] and ch == o["short_host"]:
            if k == len(t) - 1:
                flags.append(ch)   # `-h` at the end of the cluster is the help form
            break                  # else the rest is the host
        if ch in o["short_val"]:
            value_next = k == len(t) - 1
            break
        flags.append(ch)
    return flags, value_next


def _sudo_long_resolve(name, is_sudo):
    '''BE B2: a long sudo option as sudo reads it, an unambiguous prefix included (`--sh` = --shell, `--logi` = --login); None
    when the name is unknown or ambiguous (and always for doas).'''
    if not is_sudo:
        return None
    if name in _SUDO_LONG_OPTIONS:
        return name
    cands = [o for o in _SUDO_LONG_OPTIONS if o.startswith(name)]
    return cands[0] if len(cands) == 1 else None


def _sudo_shell_head(toks, lead):
    """toks starts with sudo / doas; lead is the stepped-over prefix (assignments, keywords, redirections). Returns the
    `sh` head that reads the segment's stdin, or None."""
    wi = _word_index(toks)
    wset = set(wi)
    words = [toks[i] for i in wi[1:]]
    is_sudo = _basename(toks[0]) == "sudo"
    opt = _SUDO_OPT_TABLE["sudo" if is_sudo else "doas"]
    shell_reading = False
    for unknown_takes_value in (False, True):
        shell, help_, i = False, False, 0   # BE B3: help is decided in the option walk, so an option VALUE (`sudo -p -V -s`) is no help word
        while i < len(words):
            w = words[i]
            if w == "--":
                i += 1
                break
            if w.startswith("--"):
                nm = _sudo_long_resolve(w[2:].partition("=")[0], is_sudo)
                if nm in ("shell", "login"):
                    shell = True
                if nm is not None and nm in _SUDO_HELP_LONG:
                    help_ = True
                if "=" in w:
                    i += 1
                elif nm is not None:
                    i += 2 if nm in _SUDO_OPT_TABLE["sudo"]["long_val"] else 1
                else:
                    i += 2 if unknown_takes_value else 1
                continue
            if w.startswith("-") and len(w) > 1:
                flags, value_next = _sudo_short_cluster(w, is_sudo)
                for ch in flags:
                    if ch in "si":
                        shell = True
                    elif ch in opt["help"]:
                        help_ = True
                if value_next:
                    i += 1   # the value is the next word
                i += 1
                continue
            break
        if shell and not help_ and i >= len(words):
            shell_reading = True
            break
    if not shell_reading:
        return None
    pre, j = [], 0
    while j < len(lead):   # the redirections in front of the command word (`< "$F" sudo -s`)
        if _ENV_ASSIGN.match(lead[j]) or lead[j] in _CMD_POSITION_KEYWORDS:
            j += 1
        else:
            rw = _redir_width(lead, j) or 1
            pre += lead[j:j + rw]
            j += rw
    return ["sh"] + pre + [toks[j] for j in range(1, len(toks)) if j not in wset]


def _command_heads_walk(toks, _d: int = 0):
    """Every token list that can be the real command of this segment, after the
    leading assignments, command-position keywords and wrappers are stepped over."""
    skip = 0   # one slice at the end: a long run of leading redirections must not copy the list per step
    while skip < len(toks):
        if _ENV_ASSIGN.match(toks[skip]) or toks[skip] in _CMD_POSITION_KEYWORDS:
            skip += 1
        elif _redir_width(toks, skip):   # GLUEDREDIR1108: a redirection in front of the command
            skip += _redir_width(toks, skip)
        else:
            break
    lead = toks[:skip]
    toks = toks[skip:] if skip else toks
    if not toks:
        return [toks]
    w = _basename(toks[0])
    if _d >= _HEAD_DEPTH:
        # Still a wrapper at the depth bound: the real command is out of sight,
        # so it counts as a send (None) -- the bound errs toward auditing, like
        # an unknown flag does. It used to return the wrapper itself, and nine
        # nested wrappers + sendmail was silently skipped (Samu, #1521 review).
        # find with an -exec is a wrapper too: the command it runs is out of sight here
        is_wrapper = (w in _WRAPPERS or w in _LAUNCHERS or w == "parallel" or w in ("function", "coproc")
                      or ((w == "find" or toks[0] in _FIND_EXEC) and bool(_find_exec_heads(toks))))
        return [None] if is_wrapper else [toks]
    if w == "function":
        return _command_heads(toks[2:], _d + 1)
    if w == "coproc":
        return _command_heads(toks[1:], _d + 1) + _command_heads(toks[2:], _d + 1)
    env_heads = []
    if w in ("env", "genv"):
        # Upstream's structural option reader (Samu 69521) AND the fork's wrapper reading below (redirections between
        # env's words, the macOS / GNU -S splits): a head either finds counts, so the verdict is never narrower than
        # either side's. The nested calls stay under the _command_heads budget.
        env_heads = _env_heads(toks, _d)
    launcher = _LAUNCHERS.get(w)
    if launcher is not None:
        return _launcher_heads(toks, launcher, _d)
    if w == "find" or toks[0] in _FIND_EXEC:
        # The find line itself stays a head (graph-mail words in its arguments are judged as
        # before); every -exec / -execdir / -ok / -okdir command is a head of its own. A
        # segment that STARTS with -exec is the tail of a `\;`-split find line (python only).
        found = [toks]
        for h in _find_exec_heads(toks):
            found += _command_heads(h, _d + 1)
        return found
    if w == "parallel":
        return [toks] + [x for h in _parallel_heads(toks) for x in ([None] if h is None else [h])]
    spec = _WRAPPERS.get(w)
    if spec is None:
        return [toks]
    short_val, long_val, positionals = spec
    i, starts, alts, extra = 1, [], [], []   # alts: the second readings of redirections in value slots
    while i < len(toks):
        t = toks[i]
        if t == "--":
            i += 1
            break
        rw = _redir_width(toks, i)
        if rw:   # GLUEDREDIR1108: a redirection between the wrapper's own words
            i += rw
            continue
        if w in ("env", "genv"):
            # env -S STR / -SSTR / --split-string=STR: STR is split into words that run as a
            # command line, in front of the words after it (a command string, card 11f53410).
            sv = _env_split_string(toks, i)
            if sv is not None:
                # env makes these words itself, no shell: a `>` / `<` in them is never a redirection
                # MEDIUM-3: macOS (space, tab) and GNU (also LF VT FF CR) split differently: both readings are heads
                readings = [_split_words(sv[0])]
                if any(ch in sv[0] for ch in _GNU_ENV_BLANKS):
                    readings.append(_split_words(sv[0], True))
                extra = []
                for words in readings:
                    extra += _command_heads(["env"] + [_QuotedTok(x) for x in words] + toks[sv[1]:], _d + 1)
                i = len(toks)
                break
        if t.startswith("--"):
            if "=" not in t and t[2:] in long_val:
                i = _value_end(toks, i, alts)
                continue
            if "=" not in t:
                starts.append(_value_end(toks, i, alts))
            i += 1
            continue
        if t.startswith("-") and len(t) > 1:
            if w == "command" and ("v" in t or "V" in t):
                return []
            k = next((j for j, ch in enumerate(t[1:], 1) if ch in short_val), -1)
            i = _value_end(toks, i, alts) if k == len(t) - 1 else i + 1
            continue
        break
    if len(alts) > _ALT_STARTS_MAX:   # an unreadable run of redirections in value slots: audit (fail-closed), as _parallel_heads
        return [None]
    starts = [i] + alts + starts
    heads = list(extra)
    for s in starts:
        rest = toks[s + positionals:]
        if w in _JOIN_WRAPPERS:
            if rest:
                heads.append(["sh", "-c", _QuotedTok(" ".join(rest))])
        else:
            heads += _command_heads(rest, _d + 1)
    if w in _COMMAND_STRING_WRAPPERS:
        # `flock FILE -c STR` / `script -c STR`: the option's value is a command string
        seen = set()
        for k, t in enumerate(toks[1:], 1):
            v = _after_redirs(toks, k + 1) if t in ("-c", "--command") else len(toks)
            cs = toks[v] if v < len(toks) else (
                t[10:] if t.startswith("--command=") else None)
            if cs is not None and cs not in seen:
                seen.add(cs)
                heads.append(["sh", "-c", _QuotedTok(cs)])
    if w in ("sudo", "doas"):
        sh = _sudo_shell_head(toks, lead)   # card 687fe463 (U1): sudo -s / -i without a command reads the stdin as its program
        if sh is not None:
            heads.append(sh)
    return heads + env_heads


# CCDA9C57 (N3): a program word that is not a plain literal -- `${s}mail`, `$s` after `s=$(...)`,
# `$(echo sendmail)`, `${!s}`. The shell decides what runs, the classifier must not guess wrong in
# the permissive direction. The line gets a NAME ENVIRONMENT (_new_names): the literal values of
# every NAME=value of the WHOLE line (order-independent: a loop may run a later assignment first),
# at most 8 per name, and the RUNTIME-VALUED names (the T set): NAME= with an empty or non-literal
# value (substitution, `$`, backtick, glob), NAME+=, NAME[i]=, read / mapfile / readarray / printf -v /
# getopts / for / select / let targets, declare|local|typeset -n, ${NAME:=...}, an assignment made
# inside an `eval` string. A name that is both literal and runtime-valued is runtime-valued.
# The program word of every command head (assignments, keywords, wrappers stepped over) is then judged:
#   R1 every reference is a plain $X / ${X} / ${X:-LIT} / ${X-LIT} with literal X: the word is
#      resolved with every value combination (at most 16, above that it is a send) and each result
#      is judged as the program (word split, wrappers stepped over);
#   R2 (strict, decision D2) a runtime-valued name, a command substitution or backtick, or any other
#      parameter expansion (${!X}, ${X/..}, ${a[0]} ...) in the program word is a SEND, whatever the
#      arguments are -- fail-closed;
#   R3 a name assigned nowhere in the line ($EDITOR, $PY) keeps today's rule (recipient flag only);
#   R4 the nested command strings (sh -c, eval, env -S, watch, heredoc shell bodies, quoted
#      substitutions) inherit a COPY of the name environment of the line around them.
# Mirrored in email-send-gate.mjs (segmentIsSend / collectNames / runtimeWordSends).
_ASSIGN_PREFIX = frozenset(("export", "declare", "readonly", "local", "typeset"))
_ASSIGN_ANY = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?)=(.*)", re.S)
_NAME_HEAD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NONLITERAL_VALUE = re.compile(r"[*?[{$`]")
_PARAM_ASSIGN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?=")
_REF_BODY = re.compile(r"([A-Za-z0-9_]+)(?::?-([^${}`]*))?")
_REF_NAME = re.compile(r"[A-Za-z0-9_]+")
_SUBST_WORD = "$__SUBST__"
# CCDA9C57-R1 (A4): flatten_substitutions writes the exact lookups `$(which fleet)` / `$(command -v fleet)` (and the
# backtick forms) as their own placeholder, so the one carve-out of R2 can tell them from any other substituted word
_SUBST_FLEET = "$__SUBST__FLEET"
_FLEET_LOOKUPS = frozenset(("which fleet", "command -v fleet"))
_FLEET_LOOKUP_WORDS = frozenset((_SUBST_FLEET, "$(which fleet)", "$(command -v fleet)", "`which fleet`", "`command -v fleet`"))
_IFS_SPLIT = re.compile(r"[ \t\n]+")   # the default IFS, ASCII only: the same in both twins
_MAX_VALUES = 8
_MAX_COMBINATIONS = 16
_NAME_EVAL_DEPTH = 3
# CCDA9C57-R1 (A3): names that hold a runtime value without a plain assignment: the last argument of the previous
# command, the regex match, the getopts argument; the positional parameters once the line can set them (`set`,
# `shift`, a function); a marker (not a legal name) for "the line assigns IFS" -- every reference is then runtime.
_ALWAYS_RUNTIME = ("_", "BASH_REMATCH", "OPTARG")
_POSITIONALS = tuple("123456789@*")
_POSITIONAL_SET = re.compile(r"(?:^|[ \t\n\r\f\v;&|(){}])(?:set|shift|function)(?![A-Za-z0-9_])|\)[ \t\n\r\f\v]*\{")
_IFS_SET = "\0IFS"
# card 354b8fc7 (S4/S5, B10): `unset NAME` leaves a marker in the runtime set (a key no shell name can have): a literal the
# line assigned and then unset no longer names a program for the hidden-head reading (_varargs_hidden_head). Twin: UNSET_MARK.
_UNSET_MARK = "\0UNSET:"
# A value that is only whitespace (and quote or backslash marks) expands to nothing when unquoted: `G=" "; $G $V` runs $V.
# The whitespace class is the JS `\s` one on purpose (see _JS_SPACE below), so the twins agree.
_BLANK_LITERAL = re.compile("^[\\t\\n\\v\\f\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff\"'\\\\]*\\Z")
# an IFS that is empty or only whitespace (also the `$'\n'` form as the lexer hands it over) splits a literal value
# no further than the default does -- `while IFS= read -r f` is everywhere and must not turn every reference runtime
_IFS_SAFE = re.compile(r"(?:[ \t\n]|\\[nt])*")


def _new_names(inherited=None):
    """A COPY of the inherited name environment (literal values per name, runtime-valued names):
    a nested string can add to it, never change what the caller sees (K7)."""
    if not inherited:
        return ({}, set())
    lit, rt = inherited
    return ({k: list(v) for k, v in lit.items()}, set(rt))


def _value_is_literal(val: str) -> bool:
    """CCDA9C57 (N4b, root cause L): a value is literal when, with the plain references ($X, ${X},
    ${X:-LIT}, ${X-LIT}) cut out, no `$`, backtick, glob or brace is left. The references stay in the
    stored value and are expanded when the name is USED (_expand_refs): a reference to a runtime-valued
    name makes the use runtime, a name assigned nowhere keeps its text (R3)."""
    if not _NONLITERAL_VALUE.search(val):
        return True
    refs, status = _word_refs(val)
    if status or not refs:
        return False
    rest, last = [], 0
    for s, e, _n, _d in refs:
        rest.append(val[last:s])
        last = e
    rest.append(val[last:])
    return not _NONLITERAL_VALUE.search("".join(rest))


def _expand_refs(text: str, names, seen=()):
    """(values, resolved) of the plain references in text: every combination, nested values expanded.
    values is None when a reference names a runtime-valued name, loops back to a name being expanded,
    or the combinations pass _MAX_COMBINATIONS -- the caller counts that as a send. A name assigned
    nowhere keeps its text (resolved stays False for it) -- except inside a stored value (seen is not
    empty), where it makes the value runtime: `R=$EDITOR; $R x` stays a send as in N3."""
    lit, rt = names if names else ({}, set())
    refs, status = _word_refs(text)
    if status:
        return None, False
    out, last, resolved = [""], 0, False
    for s, e, name, dflt in refs:
        if name in rt or name in seen:
            return None, False
        vals = []
        for v in lit.get(name, ()):
            sub, _r = _expand_refs(v, names, seen + (name,))
            if sub is None:
                return None, False
            vals += sub
        if dflt is not None:
            vals.append(dflt)
        if vals:
            resolved = True
        elif seen:
            return None, False   # a stored value built from a name assigned nowhere: runtime, as in N3
        else:
            vals = [text[s:e]]
        out = [o + text[last:s] + v for o in out for v in vals]
        if len(out) > _MAX_COMBINATIONS:
            return None, False
        last = e
    return [o + text[last:] for o in out], resolved


def _finalize_names(names) -> None:
    """CCDA9C57 (N4b): a name whose stored value refers to a runtime-valued name, to itself, or to a name
    assigned nowhere in the line is runtime-valued itself, whole-line like every runtime name (in N3 a `$`
    in a value made the name runtime; only a reference to a LITERAL name of the line is kept literal).
    Run until nothing changes. Mirrored in email-send-gate.mjs (finalizeNames)."""
    lit, rt = names
    changed = True
    while changed:
        changed = False
        for name, vals in lit.items():
            if name in rt:
                continue
            for v in vals:
                refs, _st = _word_refs(v)
                if any(r[2] in rt or r[2] == name or (r[2] not in lit and r[3] is None) for r in refs):
                    rt.add(name)
                    changed = True
                    break


def _record_assign(names, tok: str, nameref: bool = False) -> bool:
    """One NAME=value word into the environment; False when the word is no assignment."""
    m = _ASSIGN_ANY.fullmatch(tok)
    if m is None:
        return False
    name, idx, plus, val = m.groups()
    lit, rt = names
    if name == "IFS":
        if idx or plus or not _IFS_SAFE.fullmatch(val):
            rt.add(_IFS_SET)   # CCDA9C57-R1 (A3): the line sets a field separator that splits a literal value: no reference can be trusted
        else:
            return True        # an empty / whitespace IFS: nothing to record (an empty value would make IFS itself runtime)
    if not (nameref or idx or plus) and val in ("$" + name, "${" + name + "}"):
        return True   # CCDA9C57 (N4b): NAME=$NAME changes nothing (a heredoc body repeats the caller's line)
    if nameref or idx or plus or not val or not _value_is_literal(val):
        rt.add(name)
    elif name not in rt:
        vals = lit.setdefault(name, [])
        if val not in vals:
            if len(vals) < _MAX_VALUES:
                vals.append(val)
            else:
                rt.add(name)   # more values than tracked: fail-closed, never drop one
    return True


def _add_runtime(names, tok: str) -> None:
    m = _NAME_HEAD.match(tok)
    if m:
        names[1].add(m.group(0))


def _names_from_head(h, names, depth: int) -> None:
    """The names a command head makes runtime-valued (or literal, for the declaration builtins)."""
    w = h[0]
    if w in _ASSIGN_PREFIX:
        nameref = False
        for t in h[1:]:
            if t[:1] in "-+" and len(t) > 1 and not _ASSIGN_ANY.fullmatch(t):
                if t[0] == "-" and "n" in t[1:]:
                    nameref = True
                continue
            if not _record_assign(names, t, nameref) and nameref:
                _add_runtime(names, t)
    elif w in ("read", "mapfile", "readarray"):
        names[1].add("REPLY" if w == "read" else "MAPFILE")
        for t in h[1:]:
            if not t.startswith(("-", "<", ">")):
                _add_runtime(names, t)
    elif w in ("printf", "print"):
        k = 1
        while k < len(h):
            # card 09e84166: zsh `print -v NAME TEXT` sets NAME like printf -v; its v may stand behind other options (`-r -v`, `-rv`)
            v = re.match(r"-[abcDilmnNoOpPrRsSzv]*?v" if w == "print" else r"-v", h[k])
            if v and len(h[k]) > v.end():
                _add_runtime(names, h[k][v.end():])
                k += 1
            elif v and k + 1 < len(h):
                _add_runtime(names, h[k + 1])
                k += 2
            elif w == "print" and re.match(r"-[A-Za-z]+\Z", h[k]):
                k += 2 if h[k][-1] in "CfuxX" else 1
            else:
                break
    elif w == "getopts":
        if len(h) > 2:
            _add_runtime(names, h[2])
    elif w == "unset":
        for t in h[1:]:
            m = None if t.startswith("-") else _NAME_HEAD.match(t)
            if m:
                names[1].add(_UNSET_MARK + m.group(0))
    elif w in ("for", "select"):
        if len(h) > 1:
            _add_runtime(names, h[1])
    elif w == "let":
        for t in h[1:]:
            m = _ASSIGN_ANY.match(t)
            if m:
                names[1].add(m.group(1))
    elif w == "eval" and len(h) > 1 and depth < _NAME_EVAL_DEPTH:
        # eval runs in the same shell: what its string assigns is visible to the rest of the line
        inner = " ".join(h[1:])
        for comments in (True, False):
            try:
                _collect_names(_segments_tokens(inner, comments), names, depth + 1)
            except ValueError:
                pass


def _collect_names(segments, names, depth: int = 0) -> None:
    """The name environment of a whole line, before any segment is judged."""
    for toks in segments:
        i = 0
        while i < len(toks) and (toks[i] in _CMD_POSITION_KEYWORDS or _ASSIGN_ANY.fullmatch(toks[i])):
            if toks[i] not in _CMD_POSITION_KEYWORDS:
                _record_assign(names, toks[i])
            i += 1
        if i < len(toks) and _basename(toks[i]) in _WRAPPERS:
            # CCDA9C57-R1 (A3): `env s=sendmail sh -c '$s ...'`: the NAME=value words behind a wrapper reach
            # the program it runs; recorded line-wide (an over-estimate: more values only add sends)
            for t in toks[i + 1:]:
                _record_assign(names, t)
        for h in _command_heads(toks):
            if h:
                _names_from_head(h, names, depth)


def _fold_subst_values(toks):
    """flatten_substitutions writes `NAME=$(...)` as `NAME= $__SUBST__`: the placeholder after an
    empty-valued leading assignment is that assignment's value, not a program word."""
    n, i, out = len(toks), 0, []
    while i < n:
        t = toks[i]
        if t in _CMD_POSITION_KEYWORDS:
            out.append(t)
            i += 1
            continue
        m = _ASSIGN_ANY.fullmatch(t)
        if m is None:
            break
        out.append(t)
        i += 1
        if m.group(4) == "" and i < n and toks[i] in (_SUBST_WORD, _SUBST_FLEET):
            i += 1
    return out + toks[i:] if out else toks


def _word_refs(word: str):
    """(refs, status) of a program word: refs = [(start, end, name, default or None)] of the plain
    $X, ${X}, ${X:-LIT} and ${X-LIT} references. status 0 = resolvable, 1 = holds a command
    substitution (`$(`, backtick, the flatten placeholder), 2 = holds any other form R2 judges at
    once (another ${...}, a non-ASCII name); 2 wins over 1."""
    refs, i, n, status = [], 0, len(word), (1 if "`" in word else 0)
    while True:
        i = word.find("$", i)
        if i < 0 or i + 1 >= n:
            return refs, status
        c = word[i + 1]
        if c == "{":
            j = word.find("}", i + 2)
            m = _REF_BODY.fullmatch(word, i + 2, j) if j > 0 else None
            if m is None:
                return refs, 2
            refs.append((i, j + 1, m.group(1), m.group(2)))
            i = j + 1
        elif c == "(":
            status = max(status, 1)
            i += 2
        elif c.isascii() and (c.isalnum() or c == "_"):
            m = _REF_NAME.match(word, i + 1)
            if m.group(0).startswith("__SUBST__"):   # also the glued form `$__SUBST__b` (flatten_substitutions)
                status = max(status, 1)
            else:
                refs.append((i, m.end(), m.group(0), None))
            i = m.end()
        elif not c.isascii():
            return refs, 2
        elif c in "@*":
            refs.append((i, i + 2, c, None))   # CCDA9C57-R1 (A3): the positionals as a whole are a name (runtime after `set --`)
            i += 2
        else:
            i += 2   # $$ $? $! $# $- or a bare `$`: a parameter from outside, R3


def _runtime_word_sends(h, depth: int, names, prev=None, structural: bool = False) -> bool:
    """R1 + R2 on the program word h[0] (see the block above). s5a-r2: a resolved head that reads its program from stdin
    (`b=bash; cat f | $b`) is judged with the segment's stdin (prev, structural) like a literal head."""
    word = h[0]
    if "$" not in word and "`" not in word:
        return False
    rt = names[1] if names else set()
    strict = _WORD_RULES[0]   # CCDA9C57 (N4b, H2): off for the stdin DATA of a script file -- R1 only, no R2
    refs, status = _word_refs(word)
    if status == 2 or any(r[2] in rt for r in refs) or (strict and refs and _IFS_SET in rt):
        return strict
    if status == 1:
        # the one carve-out of the strict rule: an existing golden row (FLEETTOFLAG1025, `$(which fleet)
        # message post --to <agent>`) keeps the address rule for a SUBSTITUTED program word -- the
        # same exception as for any undecidable program: every --to value a known agent, no `@` on the line.
        # CCDA9C57-R1 (A4): only for the fleet lookup itself (`which fleet` / `command -v fleet`, exactly) and
        # the arguments `message post ...`: any other substituted program (`$(which sendmail) -t --to <agent>`
        # reads its recipients from the message file) is a send
        return strict and not (word in _FLEET_LOOKUP_WORDS and h[1:3] == ["message", "post"] and _fleet_to_exempt(h[1:]))
    words, resolved = _expand_refs(word, names)   # CCDA9C57 (N4b): nested values expand too
    if words is None:
        return strict
    if not resolved:
        return False
    for w in words:
        toks = [x for x in _IFS_SPLIT.split(w) if x] + h[1:]
        for h2 in _command_heads(toks, 1):
            if _head_is_send(h2, depth, names) or (h2 and _reads_program_from_stdin(h2) and _stdin_is_opaque(h2, prev, structural, names)):
                return True
    return False


_BARE_VAR_WORD = re.compile(r"""["']?\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})["']?\Z""")


def _opaque_var_head(h, names, prev, structural: bool) -> bool:
    """s5a-r2: the program word is a bare `$VAR` / `${VAR}` the line never assigns (`cat f | $SHELL`): what runs is
    unknown, and it gets a stdin that is not a literal -- fail closed. A resolved name is judged by _runtime_word_sends."""
    mt = _BARE_VAR_WORD.match(h[0])
    if not mt:
        return False
    if (mt.group(1) or mt.group(2)) in (names[0] if names else ()):
        return False
    if any(not t.startswith("-") for t in h[1:]):
        return False                       # a program with arguments of its own (`$F message post ...`, pinned FLEETTOFLAG1025 rows)
    return prev is not None and (structural or not _literal_producer(prev, names))


_HERESTR = re.compile(r"(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?<<<(.*)\Z", re.S)


def _herestring_operands(rest):
    """The operand of every `<<<` here-string among the words of rest."""
    out = []
    for i, t in enumerate(rest):
        m = None if isinstance(t, _QuotedTok) else _HERESTR.match(t)
        if m and (m.group(1) or i + 1 < len(rest)):
            out.append(m.group(1) or rest[i + 1])
    return out


# HIGH-2 (card c1585240, slice 4b; Brainy's ruling): a shell (or an interpreter) that READS ITS PROGRAM FROM STDIN, and gets
# a stdin this reader cannot read as a literal, is a send (fail-closed), whatever the producer is. A literal is an
# echo/printf argument, a here-string or a here-doc body (judged by _stdin_sends and the heredoc scanner). Anything else
# -- a filter or a group or curl on the left of the pipe, a process substitution, `< FILE`, `/dev/stdin` with no literal
# behind it, a nested shell that inherits such a stdin, xargs handing the command string over -- is DENY.
# Mirrored in email-send-gate.mjs (readsProgramFromStdin, stdinIsOpaque, xargsCommandFromStdin).
_STDIN_INHERITED = [False]   # judging the -c string of a segment that has a stdin: a bare shell inside reads that stdin
_OWN_STDIN_LITERAL = re.compile(r"(?:0|\{[A-Za-z_][A-Za-z0-9_]*\})?<<")        # <<< here-string, << here-doc
_STDIN_FILE_REDIRECT = re.compile(r"(?:0|\{[A-Za-z_][A-Za-z0-9_]*\})?<(?!<)")   # < FILE, <&N, <>FILE, and the `<` left by `<(...)`
_STDIN_ANY_REDIRECT = re.compile(r"(?:0|\{[A-Za-z_][A-Za-z0-9_]*\})?<")


def _plain_tok(t) -> bool:
    return not isinstance(t, _QuotedTok)


def _literal_stdin_in(words) -> bool:
    return any(_plain_tok(t) and _OWN_STDIN_LITERAL.match(t) for t in words)


def _file_stdin_in(words) -> bool:
    return any(_plain_tok(t) and _STDIN_FILE_REDIRECT.match(t) for t in words)


_HERESTR_OP = re.compile(r"(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?<<<(.*)\Z", re.S)


def _drop_herestrings(rest):
    """M7b2: the words of rest without a here-string operator and its operand (`python3 <<< "$P"` names no script: the
    body is its program). `<` stays (`python3 - < file` is pinned). Linear. Twin: dropHerestrings."""
    out, i = [], 0
    while i < len(rest):
        m = _HERESTR_OP.match(rest[i])
        if m:
            i += 1 if m.group(1) else 2
            continue
        out.append(rest[i])
        i += 1
    return out


def _marked_width(toks, i: int) -> int:
    """9593e4c5 (T3): _redir_width, the marked empty here-string (`<<<''`) taking one word. Twin: markedWidth."""
    return 1 if isinstance(toks[i], _EmptyHsTok) else _redir_width(toks, i)


def _bare_argv(rest):
    """9593e4c5 (T2, T3): the words of rest without the unquoted redirections and their operands (as _word_index reads
    them). Linear. Twin: bareArgv."""
    out, i = [], 0
    while i < len(rest):
        w = _marked_width(rest, i)
        if w:
            i += w
        else:
            out.append(rest[i])
            i += 1
    return out


def _stripped_argvs(rest):
    """The further argv readings of an interpreter: without the here-strings (T1), without any redirection (T2, T3).
    Twin: strippedArgvs."""
    here = any(_HERESTR_OP.match(t) for t in rest if not isinstance(t, _QuotedTok))
    out = [_drop_herestrings(rest)] if here else []
    bare = _bare_argv(rest)
    if len(bare) < len(rest):
        out.append(bare)
    return out


def _no_script_either(rest) -> bool:
    """M7b2 (BE-4cce85f5 F1): an interpreter takes its program from stdin when EITHER reading names no script: the word
    reading (a value option may take the here-string operator: `python3 -W <<< -$P -W x.py`) or the shell's argv
    without the here-string. Twin: noScriptEither."""
    return _python_script_operand(rest)[0] is None or _python_script_operand(_drop_herestrings(rest))[0] is None


def _reads_program_from_stdin(h) -> bool:
    """True when the head h takes its PROGRAM from stdin: a shell with no -c string and no script operand
    (`bash`, `bash -s`, `bash -`, `bash /dev/stdin`), `source` / `.` with no file or with the stdin device, an
    interpreter with no program operand. A script operand (`bash script.sh < in.txt`) makes stdin DATA. A word that
    starts with `#` at the command position (a shebang line in a here-doc body) is a comment, never a head (s5a-r2)."""
    if h[0].startswith("#"):
        return False
    prog, rest = _basename(h[0]), h[1:]
    if _WRAPPER_SHELL.match(prog):
        words = [rest[i] for i in _word_index(rest)]
        no_stdin, op, has_s = _shell_opts_scan(words)
        if no_stdin or _shell_command_strings(rest):
            return False
        if has_s or op >= len(words):
            return True                    # `bash`, `bash -s args`, `bash -eo pipefail`
        w = words[op]                      # the first operand: a script file, unless it is `-` or the stdin device
        return w == "-" or _stdin_operand_word(w)
    if prog in ("source", "."):
        words = [rest[i] for i in _word_index(rest)]
        if not words:
            # a bare `.` / `source` reads nothing ("filename argument required"); `source <(...)` leaves a `<` token
            return _file_stdin_in(rest)
        return _stdin_operand_word(words[0])
    # 9593e4c5 (T1): the word after `<<<` is the here-string's text, no flag (`python3 <<< -c <<< "$P"`): a second reading
    # takes the argv without the here-strings (T2: or without any redirection), and either reading may say "the program
    # comes from stdin"
    if _PYTHON.match(prog):
        if _code_string_execs_stdin_head(h):
            return True   # SENDGATESTDINEXEC1116
        for bare in _stripped_argvs(rest):
            if any(re.match(r"^-[cm]", t) for t in bare):
                continue
            b = _python_args(bare)
            if b["code"] is None and not b["module"] and _python_script_operand(bare)[0] is None:
                return True
        if any(re.match(r"^-[cm]", t) for t in rest):
            return False
        # EMAILGATEOPT1207 (card ff8723f2 A5c): a code string or module named inside an option cluster (`-uc CODE`,
        # `-Ic CODE`, `-um MOD`) is a program operand too; _python_args reports no script for it, so without this the
        # old control `cat f.json | python3 -uc 'json.load(sys.stdin)'` (stdin is DATA) read as a stdin program
        pa = _python_args(rest)
        if pa["code"] is not None or pa["module"]:
            return False
        return _no_script_either(rest)
    if prog.lower() in ("node", "nodejs"):
        if _code_string_execs_stdin_head(h):
            return True   # SENDGATESTDINEXEC1116
        for bare in _stripped_argvs(rest):
            if not any(t in ("-e", "--eval", "-p", "--print") for t in bare) and _python_script_operand(bare)[0] is None:
                return True
        return not any(t in ("-e", "--eval", "-p", "--print") for t in rest) and _no_script_either(rest)
    if _AT_PROG.match(prog):
        return _at_reads_stdin(rest)   # card 6a527354 (M4b)
    if prog in _USER_RUNNERS:
        ih = _user_runner_head(prog, rest)   # card 4637a9ac (M4d N2): su / runuser hand their stdin to the shell they start
        return ih is not None and _reads_program_from_stdin(ih)
    return False


# SENDGATESTDINEXEC1116 (card 508227e5): `python3 -c 'exec(sys.stdin.read())'` takes its PROGRAM from stdin although it has
# a -c string, so the HIGH-2 rule must judge its stdin (literal -> scanned, opaque -> deny). Reading stdin ALONE stays DATA:
# the fleet's `... | python3 -c 'import json,sys; print(json.load(sys.stdin)["a"])'` must keep passing. Only a code string
# with BOTH a stdin read AND a dynamic-execution primitive counts. Mirrored in email-send-gate.mjs (same two lists).
# Round 2 (B1/B2/N1/N2): stdin is read BY NAME (`from sys import stdin`, `import sys as s`, `__import__("sys").stdin`); bare
# __import__( and getattr( are not exec primitives (json.load(__import__("sys").stdin) stays data); option clusters count.
_Q = "[\"']"   # one quote class for both twins (a raw string would add the backslash)
_PY_STDIN_READ = re.compile(
    r"\bstdin\b|\binput\s*\(|\braw_input\s*\(|\bopen\s*\(\s*0\b|/dev/stdin|/dev/fd/0\b"
    r"|\bos\s*\.\s*(?:read|fdopen)\s*\(\s*0\b|\bio\s*\.\s*open\s*\(\s*0\b|\bfileinput\b"
)
_PY_DYN_EXEC = re.compile(
    r"\bexec\s*\(|\beval\s*\(|\bcompile\s*\(|\brunpy\b|\bimportlib\b"
    r"|\.\s*(?:system|popen|exec\w*|spawn\w*)\s*\(|\bsubprocess\b|\bpty\b"
    r"|\bcode\s*\.\s*interact\b|\bInteractiveInterpreter\b|\bInteractiveConsole\b|\b__builtins__\b|\bbuiltins\b"
)
_JS_STDIN_READ = re.compile(
    r"process\s*\.\s*stdin\b|readFileSync\s*\(\s*(?:0\b|" + _Q + r"/dev/stdin" + _Q + r"|process\s*\.\s*stdin\s*\.\s*fd\b)|/dev/fd/0\b"
)
_JS_DYN_EXEC = re.compile(
    r"\beval\s*\(|\bnew\s+Function\b|\bFunction\s*\(|\bvm\s*\.|require\s*\(\s*" + _Q + r"(?:node:)?vm" + _Q + r"|\bchild_process\b"
    r"|\bexecSync\b|\bspawnSync\b|\bspawn\s*\(|\bexec\s*\(|\bimport\s*\("
)


def _code_string_execs_stdin(code, read_re, exec_re) -> bool:
    return bool(read_re.search(code) and exec_re.search(code))


def _code_string_execs_stdin_head(h) -> bool:
    """h is a python / node head whose code string reads stdin AND executes dynamically (the SENDGATESTDINEXEC1116 case)."""
    prog, rest = _basename(h[0]), h[1:]
    if _PYTHON.match(prog):
        return any(_code_string_execs_stdin(c, _PY_STDIN_READ, _PY_DYN_EXEC) for c in _interp_code_strings(rest, False))
    if prog.lower() in ("node", "nodejs"):
        return any(_code_string_execs_stdin(c, _JS_STDIN_READ, _JS_DYN_EXEC) for c in _interp_code_strings(rest, True))
    return False


def _interp_code_strings(rest, is_node):
    """The code strings of an interpreter head, found as is_send_invocation finds them (-c / -e / --eval, the value
    being the word after the redirections that follow), plus python's glued -cCODE and node's -p / --print."""
    out = []
    flags = ("-e", "--eval", "-p", "--print") if is_node else ("-c",)
    for i, t in enumerate(rest):
        if t in flags:
            v = _after_redirs(rest, i + 1)
            if v < len(rest):
                out.append(str(rest[v]))
        elif isinstance(t, _QuotedTok):
            continue
        elif is_node:
            if re.match(r"^-[pe]{2,}$", t):   # -pe / -ep: the next word is the code
                v = _after_redirs(rest, i + 1)
                if v < len(rest):
                    out.append(str(rest[v]))
        else:
            # a cluster of no-arg flags then `c`: the code is what follows it (empty -> next word); W / X / m take an argument and end the cluster
            m = re.match(r"^-([A-Za-z]*?)c([\s\S]*)$", t)
            if not m or re.search(r"[WXm]", m.group(1)):
                continue
            if m.group(2):
                out.append(str(m.group(2)))
            else:
                v = _after_redirs(rest, i + 1)
                if v < len(rest):
                    out.append(str(rest[v]))
    return out


def _shell_opts_scan(words):
    """s5a-r2: the leading options of a shell (words = its non-redirection words). Returns (no_stdin, first operand
    index, has -s). no_stdin: `-n` / `-o noexec` reads and runs nothing (the LAST toggle wins: `-n +n` runs, and so do
    `-o noexec +o noexec`, `-xon pipefail +n`), and a `-c` whose string is missing (the `&` reading of `bash -c &>x 'str'`)
    exits with an error. An option cluster with `o` / `O` (`-eo pipefail`, `-On extglob`) takes the next word as its
    argument; `-onoexec` glued carries the `n`. An unknown long option takes an argument (`zsh --emulate sh`: fail
    closed -- `sh` is then not read as the script). Only the options before the first operand count."""
    i, has_c, has_s, noexec = 0, False, False, False
    while i < len(words):
        w = words[i]
        if w == "--":
            i += 1
            break
        if w == "-":
            break                          # the operand `-`: the script is stdin
        if re.fullmatch(r"[-+][A-Za-z]+", w):
            on, body = w[0] == "-", w[1:]
            if "n" in body:
                noexec = on
            if on:
                has_c, has_s = has_c or "c" in body, has_s or "s" in body
            if re.search(r"[oO]", body):
                if i + 1 < len(words) and words[i + 1] == "noexec" and body.endswith("o"):
                    noexec = on
                i += 2
            else:
                i += 1
            continue
        if w.startswith("--"):
            i += 1 if "=" in w or w in _SHELL_NOARG_LONG else 2
            continue
        break
    return noexec or (has_c and i >= len(words)), i, has_s


_SHELL_NOARG_LONG = frozenset(("--norc", "--noprofile", "--posix", "--login", "--restricted", "--verbose", "--version", "--help",
                               "--noediting", "--debugger", "--dump-strings", "--dump-po-strings", "--pretty-print", "--protected"))


# s5b: a parameter reference the line does not assign makes the text at run time -- `bash -c 'echo "$1" | bash' _ ARG`,
# `echo "$X" | bash`. Uncertain: an unquoted or double-quoted `$0`-`$9`, `$@`, `$*`, `${N}`, any `$NAME` / `${NAME...}` not
# assigned a literal earlier on the line (names), `$(...)`, a backtick. Single-quoted text is literal (the word's .raw marks
# those `$`). Mirrors paramUncertain in email-send-gate.mjs; the here-string twin is _herestring_nonliteral.
_PARAM_REF = re.compile(r"\$(?:\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*)|([0-9@*])|(\())|`")
_PLAIN_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def _param_uncertain(text: str, names, escapes: bool = False) -> bool:
    if "$" not in text and "`" not in text:
        return False
    if escapes:
        text = re.sub(r"\\.", "", text, flags=re.S)   # an unquoted here-doc body: `\$` is a literal dollar
    for m in _PARAM_REF.finditer(text):
        name = m.group(1) if m.group(1) is not None else m.group(2)
        if name is not None and _PLAIN_NAME.match(name) and names and name in names[0] and name not in names[1]:
            continue
        return True
    return False


def _tok_param_uncertain(t, names) -> bool:
    return _param_uncertain(getattr(t, "raw", None) or t, names)


def _literal_producer(prev, names=None) -> bool:
    """The left side of a pipe whose output the stdin reader decodes: echo / printf, or cat / tee fed by a here-string
    or here-doc of its own (`cat <<< 'x' | bash`; a here-doc body is judged by the heredoc scanner)."""
    heads = _command_heads(prev)
    if not heads or any(x is None for x in heads):
        return False
    live = [x for x in heads if x]
    return bool(live) and all(_producer_decodes(x, names) for x in live)


def _producer_decodes(x, names=None) -> bool:
    """One head of a producer, as the stdin reader reads it: echo / printf whose text the reader can decode, or cat / tee
    fed by a here-string or here-doc of its own. An echo with a `\\0NNN` octal escape (bash -e, zsh) and a printf whose
    format spells text around its conversions (`printf 'send%sl -t' mai`, `%c`) are an UNCERTAIN literal: not decoded here."""
    prog, args = _basename(x[0]), x[1:]
    if prog in ("echo", "printf") and any(_tok_param_uncertain(args[i], names) for i in _word_index(args)):
        return False                       # s5b: a parameter the line does not assign is made at run time: no literal
    if prog == "echo":
        return not any(re.search(r"\\0[0-7]", args[i]) for i in _word_index(args))
    if prog == "printf":
        words = [args[i] for i in _word_index(args) if not re.fullmatch(r"-[neE]+|--", args[i])]
        if words and "%b" in words[0] and any("\\" in a for a in words[1:]):
            return False                   # s5a-r2: %b decodes \0NNN / \xHH in its argument (`printf %b 'send\0155ail -t'`): uncertain
        return not words or re.sub(r"%[sb]|%%|\\.|\s", "", words[0]) == "" or "%" not in words[0]
    return prog in ("cat", "tee") and _literal_stdin_in(args) and not _herestring_nonliteral(args)


def _herestring_nonliteral(words) -> bool:
    """s5a-r2: a here-string whose operand is not a single-quoted (or ANSI-C) literal and holds a `$` or a backtick
    (`bash <<< "$(curl x)"`) is no literal: the text is made at run time. Mirrored in email-send-gate.mjs."""
    for i, t in enumerate(words):
        mt = None if isinstance(t, _QuotedTok) else _HERESTR.match(t)
        if mt and (mt.group(1) or i + 1 < len(words)):
            op = mt.group(1) or words[i + 1]
            if not op.startswith(("'", "$'")) and re.search(r"[$`]", op):
                return True
    return False


def _stdin_is_opaque(h, prev, structural: bool, names=None) -> bool:
    """h reads its program from stdin (_reads_program_from_stdin): is that stdin NOT a literal? structural: the
    segment sits behind a closed group or is the sink of a `>(...)` (see _segments_send).
    s5a-r2: a SHELL head (or `source` / `.`) is default-deny: unless its stdin is a decodable literal -- its own
    here-string / here-doc, or the pipe from a literal producer -- it is opaque, whether or not a stdin is visible
    (`{ bash; } < f`, `<f bash`, `exec 0<f; bash`, `cat f | { :; bash; }`). The one exemption: `--version` / `--help` as
    the single argument, no redirect, no pipe (the shell reads nothing)."""
    rest = h[1:]
    prog = _basename(h[0])
    shellish = bool(_WRAPPER_SHELL.match(prog)) or prog in ("source", ".")
    runner = prog in _USER_RUNNERS and _user_runner_head(prog, rest) is not None   # M4d N2: `su x < FILE` is opaque, a bare `su x` is not
    if _herestring_nonliteral(rest):
        return True
    if _literal_stdin_in(rest):
        return False                       # the here-string / here-doc is its stdin: judged as a body
    if _file_stdin_in(rest):
        # `bash < FILE`, `bash <(...)`, `bash < <(...)`: content unknown. An interpreter keeps its pinned decision
        # (SUBAGENTMAILGATE1016 controls: `python3 - < scripts/report.py`, `python3 <(echo ...)` stay allowed)
        return shellish or runner or _code_string_execs_stdin_head(h)   # SENDGATESTDINEXEC1116: `python3 -c 'exec(input())' < FILE`
    if prev is not None:
        return structural or not _literal_producer(prev, names)
    words = [rest[i] for i in _word_index(rest)]
    if shellish:
        return structural or _STDIN_INHERITED[0] or words not in (["--version"], ["--help"])
    if structural or _STDIN_INHERITED[0]:
        return True                        # `tee >(python3)`, or an interpreter nested in a segment that has a stdin
    return any(_stdin_operand_word(w) for w in words)   # `python3 /dev/stdin`


def _xargs_command_from_stdin(toks) -> bool:
    """`xargs sh -c`, `xargs -I{} sh -c {}`, `xargs -I{} env sh -c {}`: the shell's command string is the data xargs
    reads from stdin. s5a-r2: ONE forward pass over the command-word position (env assignments, wrappers and options
    are stepped over, the first other word stops it), so every xargs of a chain is examined once and
    _shell_command_strings runs at most once per real xargs (the old per-token rescan was quadratic)."""
    n, j = len(toks), 0

    def skippable(x):
        return _ENV_ASSIGN.match(x) or _basename(x) in _WRAPPERS or x.startswith("-") or x.isdigit()

    while j < n:
        if _basename(toks[j]) != "xargs":
            if not skippable(toks[j]):
                return False
            j += 1
            continue
        repl, i = None, j + 1
        while i < n:
            o = toks[i]
            if o == "--":
                i += 1
                break
            if o in ("-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a") and i + 1 < n:
                repl = toks[i + 1] if o == "-I" else repl
                i += 2
            elif o.startswith("-I") and len(o) > 2:
                repl, i = o[2:], i + 1
            elif o == "-i" or o == "--replace":
                repl, i = "{}", i + 1
            elif o.startswith(("-i", "--replace=")) and len(o) > 2:
                repl, i = (o[2:] if o.startswith("-i") else o[10:]), i + 1
            elif o.startswith("-") and len(o) > 1:
                i += 2 if o in ("--max-args", "--max-procs", "--max-lines", "--delimiter", "--arg-file", "--eof", "--max-chars") and i + 1 < n else 1
            else:
                break
        while i < n and _basename(toks[i]) != "xargs" and skippable(toks[i]):
            i += 1                         # s5a-r2: env / sudo / nice ... between xargs and the shell
        if i < n and _basename(toks[i]) == "xargs":
            j = i                          # a chain: the next xargs is examined by the same pass
            continue
        cmd = toks[i:]
        if not cmd or not _WRAPPER_SHELL.match(_basename(cmd[0])):
            return False
        strings = _shell_command_strings(cmd[1:])
        if not strings:
            return any(re.match(r"^-[a-zA-Z]*c", x) for x in cmd[1:] if _plain_tok(x))   # the string is missing: xargs appends its input as the string
        # the replacement string anywhere in the -c string or in a positional after it lands in the command string / "$1"
        return repl is not None and any(repl in x for x in cmd[1:])
    return False


def _stdin_sends(h, prev, depth: int, names=None) -> bool:
    """MEDIUM-1 (card c1585240, review): the text a shell or an interpreter gets on stdin from a here-string
    (`bash <<< 'STR'`) or from a pipe (`echo 'STR' | bash`, `cat <<< 'STR' | bash`; prev = the left side) is its
    program, judged like a heredoc body (_body_sends / _heredoc_body_sends). A shell with a -c string or an
    interpreter with -c / -e takes its program there. Mirrored in email-send-gate.mjs (stdinSends)."""
    prog, rest = _basename(h[0]), h[1:]
    if prog in _USER_RUNNERS:
        ih = _user_runner_head(prog, rest)   # card 4637a9ac (M4d N2): the stdin is the program of the shell su / runuser start
        return ih is not None and _stdin_sends(ih, prev, depth, names)
    shell = _WRAPPER_SHELL.match(prog) is not None
    if prog in ("source", ".") and _reads_program_from_stdin(h):
        shell = True   # HIGH-2: `source /dev/stdin <<< 'STR'` runs STR like a shell reading it
    at = _AT_PROG.match(prog) is not None and _at_reads_stdin(rest)
    if at:
        shell = True   # card 6a527354 (M4b): at / batch run their stdin as shell text
    if shell and _shell_command_strings(rest):
        return False
    if not shell and not ((_PYTHON.match(prog) or _NODEISH.match(prog)) and not {"-c", "-e", "--eval"} & set(rest)):
        return False
    bodies = _herestring_operands(rest)
    for ph in _command_heads(prev) if prev is not None else ():
        if not ph:
            continue
        bodies += _herestring_operands(ph[1:])
        if _basename(ph[0]) in ("echo", "printf"):
            args = [ph[1 + i] for i in _word_index(ph[1:]) if not re.fullmatch(r"-[neE]+", ph[1 + i])]
            bodies += args + [" ".join(args)] + [_ansi_c_decode(a) for a in args]
    bodies = [b for b in dict.fromkeys(bodies) if b.strip()]
    if not bodies:
        return False
    if not shell:
        return any(_heredoc_body_sends(b, _lang_of(prog)) for b in bodies)
    data = False if at else _shell_runs_script_file(" ".join(rest[i] for i in _word_index(rest)))
    return depth >= 3 or any(_body_sends(b, depth, names, data) for b in bodies)


def _head_is_send_inheriting(h, depth: int, names, inherit: bool) -> bool:
    """_head_is_send; a shell's -c string is judged with the segment's stdin handed down (HIGH-2: `bash -c 'bash' <<< x`)."""
    if not inherit or not h or not (_WRAPPER_SHELL.match(_basename(h[0])) or _basename(h[0]) == "eval" or _basename(h[0]) in _C_USER_WRAPPERS):   # M4d N2: `su x -c 'at now' <<< STR`   # s5a-r2: eval WORDS runs a nested command too
        return _head_is_send(h, depth, names)
    saved = _STDIN_INHERITED[0]
    _STDIN_INHERITED[0] = True
    try:
        return _head_is_send(h, depth, names)
    finally:
        _STDIN_INHERITED[0] = saved


def _xargs_curl_sends(h, toks, prev, depth: int, names=None) -> bool:
    """MAILAPICURL-EV XA (card bea25259): a curl behind `xargs` gets the stdin words appended. Literal stdin (echo / printf /
    here-string) is judged with them appended; an opaque stdin (`cat f |`, `< f`, `xargs -a f`, none) is a send when the
    method is not a read. Twin: xargsCurlSends."""
    base = [_basename(t) if _plain_tok(t) else "" for t in toks]
    ix = base.index("xargs") if "xargs" in base else len(toks)
    ic = next((i for i in range(ix + 1, len(toks)) if _CURLISH.match(base[i])), None)
    if ic is None:
        return False
    here = _herestring_operands(toks)
    words = list(here)
    for ph in _command_heads(prev) if prev is not None else ():
        words += _herestring_operands(ph[1:]) if ph else []
        words += [ph[1 + i] for i in _word_index(ph[1:]) if not re.fullmatch(r"-[neE]+", ph[1 + i])] if ph and _basename(ph[0]) in ("echo", "printf") else []
    opaque = (prev is not None and not _literal_producer(prev, names)) or any(_tok_param_uncertain(w, names) for w in here) or not words
    opaque = opaque or any(re.match(r"-[^-]*a|--arg-file", o) for o in toks[ix + 1:ic]) or any(_plain_tok(t) and _STDIN_FILE_REDIRECT.match(t) for t in toks)
    return _curl_resend_verdict(_basename(h[0]), h[1:]) != "read" if opaque else _head_is_send(list(h) + " ".join(words).split(), depth, names)


# card 71750834 (M9, BE-72f599a5 R6): a hidden program and a hidden argument behind an UNKNOWN wrapper (`arch $G $V`,
# `nice $G $V`, `arch $G "${A[@]}"`, `arch $G $@`): the value of the argument may be the whole send path, and the
# program the sender. A segment whose head is NOT a known data program (_VARARGS_DATA_PROGS) and not itself a pure
# expansion, whose first operand after the head's options is a pure expansion, and whose next word (gog plain options
# stepped over) is one too, is a send (fail-closed). The BE measured it on the fleet corpus: 2 of 14 523 ALLOW rows flip.
# A hidden program IN program position (`$G $V`) is read by the HEAD1 rule below (card 71750834). Mirrored in the JS twin.
_VARARGS_PURE = re.compile(r"^(?:\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^}]*\}|\$\(.*\)|`.*`|\$[@*]|\$\{[A-Za-z_]\w*\[[@*]\]\})\Z", re.S)
_VARARGS_DATA_PROGS = frozenset("python python3 node deno bun diff comm cmp cp mv rm ln ls cat head tail wc grep egrep rg sed awk sort uniq cut tr echo printf test [ shasum sha256sum md5 stat file du df find xargs tee jq git diff3 patch tar zip unzip pdftotext pdfinfo tesseract ffmpeg ffprobe magick convert sips open curl wget rsync scp ssh mkdir rmdir touch chmod chown realpath readlink basename dirname do then else done for while if bash sh zsh dash ksh until case select elif time [[".split())


# card 01ec4eb5 (BE2 #1): a word holding one of these is no hidden glob. Only the bash blanks (space, tab, newline: the
# default IFS) count, not the JS `\s` class (_JS_SPACE): bash does not split on NBSP, VT, FF, U+2028 or U+FEFF, so
# `a<U+FEFF>*` stays a glob. Twin: GLOB_KILL.
_GLOB_KILL = re.compile("[ \\t\\n$`]")


def _varargs_hidden_sends(toks) -> bool:
    k = 0
    while k < len(toks) and _ENV_ASSIGN.match(toks[k]):
        k += 1
    if len(toks) - k < 3:
        return False
    head = toks[k]
    hb = _basename(head)
    if head.startswith(("#", "-")) or hb in _VARARGS_DATA_PROGS or _PYTHON3_NAME.match(hb) or _NODEISH.match(hb) or _VARARGS_PURE.match(head):
        return False
    j = k + 1
    while j < len(toks) and toks[j].startswith("-") and len(toks[j]) > 1:
        j += 1
    if j >= len(toks) or not (_VARARGS_PURE.match(toks[j])
                              or (re.search(r"[?*\[{]", toks[j]) and not _GLOB_KILL.search(toks[j]))):   # any hidden, one word
        return False
    q = j + 1
    while True:   # gog plain options, and gog value options with their value (`arch $G -a me $V`), stepped over
        if q < len(toks) and toks[q] in _GOG_PLAIN_OPTS:
            q += 1
        elif q + 1 < len(toks) and toks[q] in _GOG_VALUE_OPTS:
            q += 2
        else:
            break
    return q < len(toks) and bool(_VARARGS_PURE.match(toks[q]))


# card 71750834 (HEAD1): the M9 rule above, applied to every command head and widened (BE-72f599a5 R6, measured on the
# precheck probe set and the 16875-row corpus). A word list (redirections removed) is a send when the hidden program
# (a pure expansion, or an unknown program followed by one operand-position hidden word) is followed, after the gog
# options, by a hidden argument. Differences from M9: (1) every head `_command_heads` walks (for / if / while / { } / ! /
# time / coproc, sudo / nice / timeout / env / exec prefixes, a redirection between `$G` and `$V`) is judged, not only the
# raw segment; (2) every gog option spelling is stepped over (`-ame`, `--account=me`, `--acct me`, `--yes`,
# `--color=never`), but NOT `-c`: a hidden program's -c string stays the MAILGATEVARARGS1020 documented limit
# (`sandbox-exec -p P $PY -c "$T"`); (3) `$1` / `${1}` are hidden words, `$((...))` is not (r3: a number); (4) at most one
# literal operand (and its options) is stepped over before the hidden program (`taskset 1 $G $V`, `chroot /srv $G $V`,
# `op run -- $G $V`); (5) the head itself may be the hidden program (`$G $V`, `"${A[@]}"`, `$@`), unless the line assigns
# that name a literal (R1 decides it). Fail-closed by decision for every `$X $Y` line that sets no literal (`$EDITOR $FILE`).
# A keyword head (`(`, `[[`, `coproc`, `time`) is no program, `{}` `[[` `[` `]]` `]` are literal words, not globs (r2).
# Mirrored in the JS twin (varargsHiddenHead).
_VARARGS_PURE_N = re.compile(r"^(?!\$\(\()(?:\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9]|\$\{[^}]*\}|\$\(.*\)|`.*`|\$[@*]|\$\{[A-Za-z_]\w*\[[@*]\]\})\Z", re.S)
_GOG_VALUE_OPTS_ALL = frozenset(_GOG_VALUE_OPTS | {"--acct"})
_GOG_OPT_WORD = re.compile(r"^(?:--(?:account|client|color|enable-commands|select|acct)=.*|-a.+|-[hjpnyv]{2,})\Z", re.S)


def _words_of(toks):
    return [toks[i] for i in _word_index(toks)]


def _varargs_hidden_glob(w: str) -> bool:
    """A glob (`?`, `*`, `[`) or a real brace expansion (`{a,b}`, `{1..3}`) in one word with no `$`, backtick or blank; `{}`
    (xargs / find placeholder) and the test brackets are literal words."""
    if w in ("{}", "[[", "]]", "[", "]") or _GLOB_KILL.search(w):   # card 01ec4eb5 (BE2 #1): only the bash blanks
        return False
    return bool(re.search(r"[?*\[]", w) or re.search(r"\{[^{}]*(?:,|\.\.)[^{}]*\}", w))


def _varargs_hidden_head(toks, names=None) -> bool:
    k = 0
    while k < len(toks) and _ENV_ASSIGN.match(toks[k]):
        k += 1
    if len(toks) - k < 2:
        return False
    head = toks[k]
    hb = _basename(head)
    if head in _CMD_POSITION_KEYWORDS or head in ("(", "[[", "coproc", "time"):
        return False
    # card 354b8fc7 (S4/S5, E2): a glob word in program position (`g?g $V`, `./run-*.sh $V`) is a pure head, like `$G`: the
    # shell expands it to a program the line does not name. A `#` or `-` word is no program.
    glob_head = (not _VARARGS_PURE_N.match(head) and not head.startswith(("#", "-")) and _varargs_hidden_glob(head))

    def hidden_after(j):   # the gog option walk from index j, then a hidden word (`$V`)
        q = j
        while True:
            if q < len(toks) and toks[q] in _GOG_PLAIN_OPTS:
                q += 1
            elif q + 1 < len(toks) and toks[q] in _GOG_VALUE_OPTS_ALL:
                q += 2
            elif q < len(toks) and (_GOG_OPT_WORD.match(toks[q]) or toks[q] in _GOG_STRICT_PLAIN_OPTS):
                q += 1
            else:
                break
        return q < len(toks) and bool(_VARARGS_PURE_N.match(toks[q]))

    if _VARARGS_PURE_N.match(head) or glob_head:
        if names:   # a name the line assigns a literal is resolved by R1, not guessed here
            mt = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?\Z", head)
            # a literal that is blank, or that the line unsets (B10), names no program: it does not resolve the head
            if (mt and mt.group(1) in names[0] and (_UNSET_MARK + mt.group(1)) not in names[1]
                    and not any(_BLANK_LITERAL.match(v) for v in names[0][mt.group(1)])):
                return False
        if hidden_after(k + 1):
            return True
        # R1-1: a glob head that is no pure hit also takes the wrapper reading below (`./run-*.sh 1 $V $W`)
        if not glob_head:
            return False
    if len(toks) - k < 3:
        return False
    if head.startswith(("#", "-")) or hb in _VARARGS_DATA_PROGS or _PYTHON3_NAME.match(hb) or _NODEISH.match(hb):
        return False
    j = k + 1
    while j < len(toks) and toks[j].startswith("-") and len(toks[j]) > 1:
        j += 1
    if j < len(toks) and not _VARARGS_PURE_N.match(toks[j]) and not re.search(r"[?*\[{$`]", toks[j]):
        j += 1   # one literal operand (`taskset 1`, `chroot /srv`, `op run --`, `strace -o log`) and its options
        while j < len(toks) and toks[j].startswith("-") and len(toks[j]) > 1:
            j += 1
    if j >= len(toks) or not (_VARARGS_PURE_N.match(toks[j]) or _varargs_hidden_glob(toks[j])):
        return False
    return hidden_after(j + 1)


# card 1334a061 (M6): a sender behind a program the head walk does not know as a wrapper (`arch -arm64 sendmail x@y`,
# `taskset 1 msmtp x@y`, `strace -f swaks --to x`, `op run -- mail -s s x@y`) was no send, the twin of the gog rule of
# M5: a sendmail / msmtp / swaks word at any later position of a head is a send, and a mail / mailx / s-nail word when
# the words after it read as a send by _mail_prog_sends. Not when the head program is a known data or lookup program
# (_VARARGS_DATA_PROGS, the PYTHON / NODEISH patterns, which, man, brew ...): `which sendmail`, `man swaks`, `grep mail`
# stay reads. Linear: the _mail_prog_sends answer for every start is one right-to-left pass. Mirrored in the JS twin.
_SENDER_LOOKUP_PROGS = frozenset("which man brew type whereis apropos info tldr port apt apt-get dnf yum pip pip3 npm hash command in eval parallel".split())


# card 6a527354 (M4b): a -c / --command string behind a program that is not a shell is shell text when the program runs
# it through a shell (`su x -c "..."`, `sg staff -c '...'`, `runuser -l x -c '...'`), and an unknown program's -c string
# is read the same way (fail-closed, like M9). Not for a shell (its own reading), emulate, python / node (their -c is
# code, judged by _code_string_sends) and the known data and lookup programs (`git -c k=v`, `grep -c x f`, `wc -c`).
# A -c that takes a number, a file or a pattern there only reads a word that is no send. Mirrors wrapperCStrings in
# email-send-gate.mjs. The strings are deduplicated, so a long run of the same -c string is judged once.
def _c_opt(t):
    """BE-1a9d7c32 (linear, no regex backtracking on `-ccc...c1`): the -c reading of one word. Returns (next, glued):
    next -- a letter cluster with a c in it (`-c`, `-lc`, `-cl`) takes the next word; glued -- the text after the
    first c when only letters stand before it (getopt: `-cSTR`, `-lcSTR`, `su x -c'...'`), else None."""
    if len(t) < 2 or t[0] != "-" or t[1] == "-":
        return False, None
    j = t.find("c", 1)
    if j < 0 or not _ASCII_LETTERS.fullmatch(t[1:j]):
        return False, None
    nxt = bool(_ASCII_LETTERS.fullmatch(t[1:]))
    return nxt, (t[j + 1:] if j + 1 < len(t) else None)


def _long_c_opt(t):
    """--command / --session-command and their unambiguous getopt_long abbreviations (`--comm`, `--se`), with or
    without `=VALUE`. Returns (is_option, value or None)."""
    if not t.startswith("--") or len(t) < 3:
        return False, None
    name, eq, val = t[2:].partition("=")
    if not name or not ("command".startswith(name) or (len(name) >= 2 and "session-command".startswith(name))):
        return False, None
    return True, (val if eq else None)


# card 4637a9ac (M4d N2): a user-switching runner (`su x`, `ksu`, `runuser -u x --`) hands its stdin to the shell it starts, so
# `su x <<< 'STR'`, `echo 'STR' | su x`, `echo 'STR' | sudo su` and `runuser -u x -- sh <<< 'STR'` run STR like a shell reading it.
# _user_runner_head returns the head that takes the stdin as its program: a shell for su / ksu / a bare runuser, the program
# after `--` for runuser, each with the redirections of the runner (its here-string / here-doc). None when the runner has a
# -c string (that string is judged with the stdin inherited, _head_is_send_inheriting: `su x -c 'at now' <<< STR`). sg is left
# out: `sg staff 'cmd'` takes its command as a plain word. Mirrored in email-send-gate.mjs (userRunnerHead).
_USER_RUNNERS = frozenset(("su", "ksu", "runuser"))
_STDIN_RUNNER = re.compile(r"^(?:at|batch|su|ksu|runuser)$")
_HEREDOC_RUNNER_PREFIX = frozenset(("sudo", "doas", "env", "nohup", "time", "exec", "command", "nice", "setsid", "stdbuf", "timeout"))
# card 99a5dd62 (R1): reserved words that open a command; stepped over only at the start of the segment (`{ at now <<EOF`)
_HEREDOC_RUNNER_LEAD = frozenset(("{", "!", "if", "then", "elif", "else", "do", "while", "until"))


def _user_runner_head(prog, rest):
    if prog not in _USER_RUNNERS:
        return None
    wi = _word_index(rest)
    wset = set(wi)
    stop, tail = len(rest), None
    if prog == "runuser":
        for k in wi:
            if rest[k] == "--":
                stop, tail = k, rest[k + 1:]
                break
    for k in wi:
        if k >= stop:
            break
        if any(_c_opt(rest[k])) or _long_c_opt(rest[k])[0]:
            return None
    redirs = [rest[k] for k in range(stop) if k not in wset]
    if tail and _basename(tail[0]) in _USER_RUNNERS:
        # card 6a527354 (M4 R1): a runner nested after `--` (`runuser -u a -- runuser -u b -- sh <<< STR`) is read as one
        # plain shell with every redirection of the chain, in one pass: unwrapping it level by level re-sliced the words and
        # recursed once per level (quadratic, RecursionError at 16 KB). Fail-closed: the stdin is then always shell text.
        return ["sh"] + [rest[k] for k in range(len(rest)) if k not in wset]
    return list(tail) + redirs if tail else ["sh"] + redirs


def _runner_stdin_shell(prog, rest) -> bool:
    """True when prog (at / batch / su / ksu / runuser, with the words rest) reads shell text from stdin: the body of its
    here-doc is then a shell program (card 4637a9ac, M4d N2). Twin: runnerStdinShell."""
    p = prog.lower()
    if _AT_PROG.match(p):
        return _at_reads_stdin(rest)
    ih = _user_runner_head(p, rest)
    return ih is not None and bool(_WRAPPER_SHELL.match(_basename(ih[0]))) and _reads_program_from_stdin(ih)


def _heredoc_runner_words(head: str):
    """The runner a here-doc opener line starts at COMMAND position: the last segment of the line, its env assignments,
    precommand words and options (with the value that follows an option) stepped over. Returns (name, words after it) or None.
    `echo at now <<EOF` and `git commit -m at <<EOF` are no runner. Linear. Twin: heredocRunnerWords."""
    seg = re.split(r"[;&|(]", head)[-1]
    return _runner_from_words([_HEREDOC_UNQUOTE.sub("", w) for w in seg.split()])


def _heredoc_runner_words_esc(head: str):
    """card 99a5dd62 (R3): the words of the last command of a head read escape- and quote-aware: a backslash keeps the next
    character in the word (`A=a\\;#x` and `A=a\\ x` are one word each), a backslash-newline is dropped, quotes are removed, an
    unquoted `#` at a word start ends the line, an unquoted unescaped `; & | ( NL` starts a new command. Judged IN ADDITION
    to _heredoc_runner_words, whose reading stays as it is. Linear. Twin: heredocRunnerWordsEsc."""
    words, w, q, i, n = [], None, "", 0, len(head)
    while i < n:
        c = head[i]
        i += 1
        if q == "'":
            if c == "'":
                q = ""
            else:
                w += c
        elif c == "\\":
            if head[i:i + 1] != "\n":
                w = (w or "") + head[i:i + 1]
            i += 1
        elif q == '"':
            if c == '"':
                q = ""
            else:
                w += c
        elif c in "'\"":
            q = c
            w = w or ""
        elif c == "#" and w is None:
            break
        elif c in ";&|(\n":
            words, w = [], None
        elif c in " \t":
            if w is not None:
                words.append(w)
            w = None
        else:
            w = (w or "") + c
    if w is not None:
        words.append(w)
    return _runner_from_words(words)


def _runner_from_words(words):
    """The runner of a command given as words: reserved words at the start, then env assignments, precommand words and
    options (with the value after an option) stepped over. Shared by both runner-word readings. Twin: runnerFromWords."""
    prev_opt = False
    lead = True
    for k, w in enumerate(words):
        if lead and w in _HEREDOC_RUNNER_LEAD:
            continue
        lead = False
        b = _basename(w)
        if _STDIN_RUNNER.match(b):
            return b, words[k + 1:]
        if w.startswith("-") and len(w) > 1:
            prev_opt = True
        elif prev_opt or w.isdigit() or _ENV_ASSIGN.match(w) or b in _HEREDOC_RUNNER_PREFIX:
            prev_opt = False
        else:
            return None
    return None


def _open_tick_tail(head: str):
    """card 99a5dd62 (R2): the text after the last OPENING backtick of a head (an odd count of unescaped backticks outside
    single quotes) is a command of its own: `echo `at now <<EOF`. A closing backtick does not cut. None when the count is even.
    Judged in addition to the head. Linear. Twin: openTickTail."""
    at, odd, q, i, n = -1, False, "", 0, len(head)
    while i < n:
        c = head[i]
        if q == "'":
            if c == "'":
                q = ""
        elif c == "\\":
            i += 1
        elif c == '"':
            q = "" if q else '"'
        elif c == "'" and not q:
            q = "'"
        elif c == "`":
            odd = not odd
            if odd:
                at = i
        i += 1
    return head[at + 1:] if odd else None


# card 99a5dd62 (BE-A 4a): the head with the reserved words that open its last command cut off (`! sudo -s <<EOF`,
# `then doas -s`): one more head, so every head reading (shell, `sudo -s`, interpreter, runner) sees the command itself.
_LEAD_WORDS = re.compile(r"(?:[ \t]*(?:\{|!|if|then|elif|else|do|while|until)(?=[ \t]))+")


def _lead_tail(head: str):
    """None when the last segment does not start with a reserved opening word. Twin: leadTail."""
    seg = head[max(head.rfind(";"), head.rfind("&"), head.rfind("|"), head.rfind("(")) + 1:]
    mm = _LEAD_WORDS.match(seg)
    return seg[mm.end():] if mm else None


def _lead_tail_esc(head: str):
    """card 83c66886: _lead_tail with the cut at the last command boundary the escape- and quote-aware reading sees
    (`! A="a;b" sudo -s`: a quoted or escaped `;` is no boundary). Judged in addition to _lead_tail. Linear. Twin: leadTailEsc."""
    start, q, i, n = 0, "", 0, len(head)
    while i < n:
        c = head[i]
        if q == "'":
            if c == "'":
                q = ""
        elif c == "\\":
            i += 1
        elif q == '"':
            if c == '"':
                q = ""
        elif c in "'\"":
            q = c
        elif c in ";&|(\n":
            start = i + 1
        i += 1
    seg = head[start:]
    mm = _LEAD_WORDS.match(seg)
    return seg[mm.end():] if mm else None


def _joined_line(cmd: str, at: int) -> str:
    """card 99a5dd62 (R3b): the line that starts at `at`, carried over its backslash-newlines (they stay in the text).
    Linear. Twin: joinedLine."""
    end = cmd.find("\n", at)
    while end >= 0:
        k = end
        while k > at and cmd[k - 1] == "\\":
            k -= 1
        if (end - k) % 2 == 0:
            break
        end = cmd.find("\n", end + 1)
    return cmd[at:len(cmd) if end < 0 else end]


def _runner_body_sends(m, body: str, prog, words, depth: int, names) -> bool:
    """The here-doc body (or the piped body) of an at / batch / su / runuser that reads shell text, judged like a shell body."""
    if not _runner_stdin_shell(prog, words):
        return False
    return _heredoc_body_unsure(m, body, names) or depth >= 3 or _body_sends(body, depth, names, False)


# card 4637a9ac (M4d N2): tmux starts the shell command of new-session / new-window / split-window in a shell: the words
# after the options are that command (`tmux new -d 'STR'`, `tmux neww sendmail x@y`), joined by a space. The value of a value
# option (-c -e -F -n -s -t -x -y -l -p, also at the end of a letter cluster) is stepped over, so a session NAMED sendmail
# is no command. Twin: tmuxCommandStrings.
#
# card 6d637454 (N1, F3b): the table is built from the tmux 3.6a man page (2026-12-06; the older set-window-option /
# show-window-options aliases are not in it). A command word is an exact name, an exact alias, or an UNAMBIGUOUS prefix of a
# name. That tmux accepts such a prefix is NOT verified (the man page does not say it); it is read as a command anyway --
# fail-closed: if tmux refused the short form, nothing would run. Each shell-taking command lists its value options
# (synopsis; new / new-window / split-window keep the older, wider set, read both by getopt and by the old last-letter rule,
# so no earlier deny turns into an allow) and how its shell text is read: tail = the words after the options joined by a space, run = tail, or a tmux command with
# -C, if = the first word (not with -F) is the shell text and the 2nd / 3rd are tmux commands. A tmux command inside a tmux
# command (if-shell's branches, run-shell -C) is read ONE level deep; deeper stays RESIDUAL, as do send-keys, detach-client
# -E, bind-key / set-hook / confirm-before / command-prompt / display-menu and #() formats. Twin: tmuxShellOf.
_TMUX_NAMES = frozenset((
    "attach-session bind-key break-pane capture-pane choose-buffer choose-client choose-tree clear-history "
    "clear-prompt-history clock-mode command-prompt confirm-before copy-mode customize-mode delete-buffer detach-client display-menu "
    "display-message display-panes display-popup find-window has-session if-shell join-pane kill-pane kill-server kill-session "
    "kill-window last-pane last-window link-window list-buffers list-clients list-commands list-keys list-panes list-sessions "
    "list-windows load-buffer lock-client lock-server lock-session move-pane move-window new-session new-window next-layout "
    "next-window paste-buffer pipe-pane previous-layout previous-window refresh-client rename-session rename-window resize-pane "
    "resize-window respawn-pane respawn-window rotate-window run-shell save-buffer select-layout select-pane select-window "
    "send-keys send-prefix server-access set-buffer set-environment set-hook set-option show-buffer "
    "show-environment show-hooks show-messages show-options show-prompt-history source-file split-window "
    "start-server suspend-client swap-pane swap-window switch-client unbind-key unlink-window wait-for").split())
_TMUX_ALIASES = dict(p.split("=") for p in (
    "attach=attach-session bind=bind-key breakp=break-pane capturep=capture-pane clearhist=clear-history "
    "clearphist=clear-prompt-history confirm=confirm-before deleteb=delete-buffer detach=detach-client display=display-message "
    "displayp=display-panes findw=find-window has=has-session if=if-shell joinp=join-pane killp=kill-pane killw=kill-window "
    "last=last-window lastp=last-pane linkw=link-window loadb=load-buffer lock=lock-server lockc=lock-client locks=lock-session "
    "ls=list-sessions lsb=list-buffers lsc=list-clients lscm=list-commands lsk=list-keys lsp=list-panes lsw=list-windows "
    "menu=display-menu movep=move-pane movew=move-window new=new-session neww=new-window next=next-window nextl=next-layout "
    "pasteb=paste-buffer pipep=pipe-pane popup=display-popup prev=previous-window prevl=previous-layout refresh=refresh-client "
    "rename=rename-session renamew=rename-window resizep=resize-pane resizew=resize-window respawnp=respawn-pane "
    "respawnw=respawn-window rotatew=rotate-window run=run-shell saveb=save-buffer selectl=select-layout selectp=select-pane "
    "selectw=select-window send=send-keys set=set-option setb=set-buffer setenv=set-environment "
    "show=show-options showb=show-buffer showenv=show-environment showmsgs=show-messages showphist=show-prompt-history "
    "source=source-file split-pane=split-window splitp=split-window splitw=split-window start=start-server suspendc=suspend-client swapp=swap-pane "
    "swapw=swap-window switchc=switch-client unbind=unbind-key unlinkw=unlink-window wait=wait-for").split())
_TMUX_SHELL_CMDS = {
    "new-session": ("cenFstxylp", "tail"), "new-window": ("cenFstxylp", "tail"), "split-window": ("cenFstxylp", "tail"),
    "respawn-pane": ("cet", "tail"), "respawn-window": ("cet", "tail"), "run-shell": ("cdt", "run"),
    "if-shell": ("t", "if"), "pipe-pane": ("t", "tail"), "display-popup": ("bcdehsStTwxy", "tail"),
}


def _tmux_resolve(w):
    if w in _TMUX_ALIASES:
        return _TMUX_ALIASES[w]
    if w in _TMUX_NAMES:
        return w
    if not re.fullmatch(r"[a-z][a-z-]*", w):
        return None
    hit = None
    for name in _TMUX_NAMES:
        if not name.startswith(w):
            continue
        if hit:
            return None   # ambiguous prefix: tmux refuses it
        hit = name
    return hit


def _tmux_split_commands(s):
    """A tmux command string (an if-shell branch, run-shell -C): words as tmux reads them (quotes, backslash), commands split
    at an unquoted `;` or newline; one linear pass, an unclosed quote runs to the end. Twin: tmuxSplitCommands."""
    cmds, cur, w, has, q, i, n = [], [], [], False, "", 0, len(s)
    while i < n:
        c = s[i]
        i += 1
        if q:
            if c == q:
                q = ""
            elif c == "\\" and q == '"' and i < n:
                w.append(s[i])
                i += 1
            else:
                w.append(c)
            continue
        if c in "'\"":
            q, has = c, True
            continue
        if c == "\\" and i < n:
            w.append(s[i])
            i += 1
            has = True
            continue
        if c == ";" or c in " \t\n\r\f\v":   # explicit blanks, as the twin (isspace / \s differ on Unicode spaces)
            if has:
                cur.append("".join(w))
                w, has = [], False
            if c in ";\n" and cur:   # an unquoted newline ends a command like `;` (tmux man page)
                cmds.append(cur)
                cur = []
            continue
        w.append(c)
        has = True
    if has:
        cur.append("".join(w))
    if cur:
        cmds.append(cur)
    return cmds


def _tmux_shell_of(words, nested):
    """The shell texts of ONE tmux command (words[0] is the command word); nested = it came out of another tmux command's text."""
    spec = _TMUX_SHELL_CMDS.get(_tmux_resolve(words[0]))
    if not spec:
        return []
    value_flags, kind = spec
    n, seen, i = len(words), "", 1
    while i < n:
        w = words[i]
        if w == "--":
            i += 1
            break
        if not (w.startswith("-") and len(w) > 1):
            break
        i += 1
        if not re.fullmatch(r"-[A-Za-z]+", w):
            continue
        # getopt: the first value letter takes the rest of the word, or the next word when it ends the word
        for k in range(1, len(w)):
            seen += w[k]
            if w[k] in value_flags:
                if k == len(w) - 1:
                    i += 1
                break
    tail = words[i:]
    if not tail:
        return []

    def nest(s):
        return [] if nested else [t for c in _tmux_split_commands(s) for t in _tmux_shell_of(c, True)]
    if kind == "tail":
        # the old walk (a cluster takes the next word when its LAST letter is a value option) is read too: a deny of the base stays a deny
        li = 1
        while value_flags == "cenFstxylp" and li < n:   # only new / new-window / split-window had the old walk
            w = words[li]
            if w == "--":
                li += 1
                break
            if not (w.startswith("-") and len(w) > 1):
                break
            li += 2 if re.fullmatch(r"-[A-Za-z]+", w) and w[-1] in value_flags else 1
        extra = [" ".join(words[li:])] if value_flags == "cenFstxylp" and li != i and li < n else []
        return [" ".join(tail)] + extra
    if kind == "run":
        return nest(" ".join(tail)) if "C" in seen else [" ".join(tail)]
    return ([] if "F" in seen else [tail[0]]) + [t for b in tail[1:3] for t in nest(b)]   # if-shell


def _tmux_command_strings(prog, rest):
    if prog != "tmux":
        return []
    words = [rest[k] for k in _word_index(rest)]
    out, i, n, c_seen = [], 0, len(words), False
    while i < n and words[i].startswith("-") and len(words[i]) > 1:
        if words[i] == "-c" and i + 1 < n and not c_seen:   # tmux -c STR: the default shell runs STR; the old reading (-c a flag) stays too
            c_seen = True
            out.append(words[i + 1])
            if not words[i + 1].startswith("-"):
                out.extend(_tmux_shell_of(words[i + 1:], False))
        i += 2 if words[i] in ("-c", "-f", "-L", "-S", "-T") else 1
    # a second tmux command after `\;` stays RESIDUAL: the two segmenters cut that word differently (this one splits the line there)
    if i < n:
        out.extend(_tmux_shell_of(words[i:], False))
    # card 6d637454 (FIX1, B2): the same walk by getopt (2c:CDdf:hlL:NqS:T:uUvV): a grouped flag word (`-vf FILE`, `-2c STR`) takes its value
    # from the rest of the word or the next word; the value of -c is shell text. The old reading above stays (union, nothing turns into an allow).
    g = 0
    while g < n and words[g].startswith("-") and len(words[g]) > 1:
        w = words[g]
        g += 1
        if w == "--":
            break
        for k in range(1, len(w)):
            if w[k] not in "cfLST":
                continue
            val = None
            if k < len(w) - 1:
                val = w[k + 1:]
            elif g < n:
                val = words[g]
                g += 1
            if w[k] == "c" and val is not None:
                out.append(val)
            break
    if g != i and g < n:
        out.extend(_tmux_shell_of(words[g:], False))
    return out


def _wrapper_c_strings(prog, rest):
    if (_WRAPPER_SHELL.match(prog) or prog == "emulate" or prog in _VARARGS_DATA_PROGS or prog in _SENDER_LOOKUP_PROGS
            or prog in _C_DATA_PROGS or _PYTHON3_NAME.match(prog) or _NODEISH.match(prog) or re.search(r"[$`]", prog)):
        return []   # a hidden program word (`$PY -c "$T"`) stays the MAILGATEVARARGS1020 documented limit: the HEAD1 rule (_varargs_hidden_head) reads `$PY $V`, never a -c string
    # BE-1a9d7c32: su / sg / runuser take a user or group name (`su git -c`, `su $USER -c`, `su -s "$SH" x -c`), not a
    # program, so no later word stops the walk there; runuser's program only comes after `--`.
    userw = prog in _C_USER_WRAPPERS
    out = []
    ops = 0
    i = 0
    while i < len(rest):
        t = rest[i]
        nxt, glued = _c_opt(t)
        lopt, lval = _long_c_opt(t)
        if nxt or glued or (lopt and lval is None):
            if glued:
                out.append(glued)
            if nxt or lopt:
                v = _after_redirs(rest, i + 1)
                if v < len(rest) and rest[v]:
                    out.append(rest[v])
                i = max(v, i) + 1
                continue
            i += 1
            continue
        if lopt:
            if lval:
                out.append(lval)
            i += 1
            continue
        if t == "--":
            userw = False
            i += 1
            continue
        rw = _redir_width(rest, i)
        if rw:
            i += rw
            continue
        if prog == "sg" and not t.startswith("-"):
            ops += 1
            if ops == 2:
                out.append(t)   # BE-1a9d7c32: `sg staff 'cmd'`, the command string without -c
        b = _basename(t)
        # a later program word owns the -c after it: an interpreter, a data program or a hidden word
        # (`sandbox-exec -p P $PY -c "$T"`, `arch -arm64 grep -c 'x' f`); a shell's -c is shell text (`runuser -- sh -c`)
        if not userw and (re.search(r"[$`]", t) or _PYTHON3_NAME.match(b) or _NODEISH.match(b)
                          or (b in _VARARGS_DATA_PROGS and not _WRAPPER_SHELL.match(b))):
            break
        i += 1
    return list(dict.fromkeys(out))

# card 6a527354 (M4b): at / batch run the shell text they read on stdin (`at now <<< "..."`), unless -f names a file or
# the form lists, removes or prints jobs (-l, -r, -d, -c) or the version (-V).
_AT_PROG = re.compile(r"^(at|batch)$")
_ASCII_LETTERS = re.compile(r"[A-Za-z]*")
_C_USER_WRAPPERS = frozenset(("su", "sg", "runuser", "ksu"))
# BE-1a9d7c32 nit: more programs whose -c is a count or a process / command-name filter (`pgrep -c sendmail`, `lsof -c msmtp`)
_C_DATA_PROGS = frozenset("pgrep pkill lsof zgrep zegrep zfgrep ggrep ugrep ack ag".split())
_AT_STDIN_FILE = re.compile(r"^(?:-|/dev/stdin|/dev/fd/0|/proc/self/fd/0)$")


def _at_reads_stdin(rest) -> bool:
    # BE-1a9d7c32: only the real words are options (a here-string body `<<< '-d; ...'` is none); -f with the stdin
    # device (`-f /dev/stdin`, `-f -`) still reads stdin
    words = [rest[k] for k in _word_index(rest)]
    i = 0
    while i < len(words):
        t = words[i]
        if t.startswith("-") and not t.startswith("--") and len(t) > 1:
            f = t.find("f", 1)
            if f > 0 and _ASCII_LETTERS.fullmatch(t[1:f]):
                val = t[f + 1:] if f + 1 < len(t) else (words[i + 1] if i + 1 < len(words) else "")
                if not _AT_STDIN_FILE.match(val):
                    return False
                i += 1 if f + 1 < len(t) else 2
                continue
            if any(ch in "lrdcV" for ch in t[1:]):
                return False
        i += 1
    return True


def _sender_any_position_sends(toks, stdin: bool = False) -> bool:
    n = len(toks)
    if n < 2:
        return False
    hb = _basename(toks[0])
    # card c811d144 (M6b): the exec forms `npm exec [--] <sender>` and `npx [--yes] [--] <sender>` fix where the sender
    # stands (other npm / npx lines stay out: `npm install sendmail --save`); a hidden head (`$W`, `"$W"`, `${WRAP}`) is
    # a wrapper like any other
    # M6c: every later word of npx / npm exec / npm x / bun x is scanned (their value options make one fixed position
    # unsafe: `npx -p x sendmail`, `npm exec --yes sendmail`); the first word after the runner's options is the program
    # position, where a sender is a send by itself, as at position 0
    start, prog_at = 1, ()
    hl = hb.lower()
    rstart, rprogs = _runner_progs(toks)
    if rstart is not None:
        # M6c3 (BE-cf1c230e): scan from the earliest possible start; every start adds its program positions
        # M7b1: one pass for all starts, and pnpm's run fallback
        start, prog_at = rstart, rprogs
    elif (toks[0].startswith(("-", "#")) or re.search(r"[<>\\\x00-\x1f]", toks[0]) or hb in _VARARGS_DATA_PROGS or hb in _SENDER_LOOKUP_PROGS
            or _PYTHON3_NAME.match(hb) or _NODEISH.match(hb) or _sender_no_run_line(toks, hl)):
        return False
    skip = _sender_skip_words(toks, hl)
    mp = None
    scan = None
    for g in range(start, n):
        if g in skip:
            continue
        b = _basename(toks[g])
        if _SENDER_PROG.match(b):
            if g in prog_at:
                return True
            # send evidence right after it: an address, an option (-t, --to ...) or a stdin redirection (prose: none)
            nx = toks[g + 1] if g + 1 < n else ""
            if "@" in nx or nx.startswith("-") or re.match(r"[0-9]*<", nx):
                return True
            # M6b: the same read past the redirections (`2>/dev/null t@x`, `>/dev/null -t`), a hidden next word
            # (`$TO`, `"$TO"`), or a stdin redirection anywhere after it (`sendmail gyuri < m.txt`)
            if scan is None:
                scan = _sender_scan(toks, stdin)
            j = scan[0][g + 1]
            w = toks[j] if j < n else ""
            if "@" in w or w.startswith("-") or _GOG_HIDDEN_PATH_WORD.search(w) or scan[1][g + 1]:
                return True
            continue
        if not _MAIL_PROG.match(b):
            continue
        if mp is None:
            if scan is None:
                scan = _sender_scan(toks, stdin)
            mp = [False] * (n + 2)
            for i in range(n - 1, -1, -1):
                t = toks[i]
                w = scan[2][i]
                if "@" in t:
                    mp[i] = True
                elif w:
                    mp[i] = mp[min(i + w, n)]   # M6b: a redirection (and its target) is no word of mail's own
                elif t in ("-f", "-u"):
                    mp[i] = mp[min(i + 2, n)]
                elif t.startswith("-"):
                    mp[i] = bool(_MAIL_SEND_OPT.match(t)) or mp[i + 1]
                elif _GOG_HIDDEN_PATH_WORD.search(t):
                    mp[i] = True   # M6b: a hidden recipient (`mail "$TO"`)
                else:
                    # a plain word is a recipient only with a body on stdin after it (`mail gyuri < b.txt`);
                    # prose `mail kapu` has none
                    mp[i] = scan[1][i + 1]
        if mp[g + 1]:
            return True
    return False


def _sender_scan(toks, stdin: bool = False):
    """card c811d144 (M6b): (NR, STDIN) for _sender_any_position_sends, both linear. NR[i] is the first index >= i that
    is no redirection (a bare operator, and a bare `>&`, skips its target); STDIN[i] is True when a real stdin redirection (`<`, `0<`,
    `<<`, `<<<`, `<>`; a digit-prefixed one counts too, as in the next-word test) stands at i or later.
    Mirrored in email-send-gate.mjs (senderScan)."""
    n = len(toks)
    nr = list(range(n + 2))
    sti = [False] * n + [stdin, stdin]   # M6c: a pipe or an inherited stdin feeds every word (`cat m | arch sendmail gyuri`)
    rw = [0] * (n + 2)
    for x in range(n - 1, -1, -1):
        w = _redir_width(toks, x)
        if w == 1 and x + 1 < n and re.match(r"[0-9]*[<>]&\Z", toks[x]):
            w = 2   # a spaced dup target: `>& log`, `2>& 1` (redirwidth reads `&` as a glued target)
        rw[x] = w
        nr[x] = nr[x + w] if w else x
        sti[x] = bool(w and re.match(r"[0-9]*<", toks[x])) or sti[min(x + (w or 1), n)]
    return nr, sti, rw


# card c811d144 (M6c): words that never run the sender word after them. Exact shapes only; any other form keeps the M6b
# reading (fail-closed). rg is no data program here (`rg --pre CMD` runs CMD). Mirrored in email-send-gate.mjs.
_SENDER_NO_RUN_DATA = frozenset("grep egrep fgrep zgrep ggrep cat head tail wc".split())   # not ugrep: --filter / --pager / --view run a command
_FD_NONLITERAL = re.compile(r"[$`'\"\\;()<>&|]")   # BE-1e568e15: a word the shell may turn into fd's `;` ("$S", ${S}, `...`)
_RUNNER_VALUE_OPTS = frozenset("-p --package -w --workspace -c --call".split())
_RUNNER_FLAG_OPTS = frozenset("-y --yes --no -q --quiet -s --silent --ws --workspaces --include-workspace-root".split())
_NPM_VALUE_OPTS = frozenset("-w --workspace --prefix --registry --cache --userconfig --globalconfig --loglevel".split())
_NPM_LOGLEVEL_FLAGS = frozenset("-q --quiet -s --silent".split())   # loglevel shorthands: no Boolean value after them
_RUNNER_NPX_LIKE = frozenset(("npx", "pnpx", "bunx"))   # M7a: pnpx is pnpm dlx, bunx is bun x
_RUNNER_SUBS = {"npm": ("exec", "x", "exe"), "pnpm": ("exec", "dlx"), "yarn": ("exec", "dlx")}   # M7b1: npm 11 deref: exe is exec's abbreviation
_RUNNER_HEADS = frozenset(_RUNNER_NPX_LIKE | set(_RUNNER_SUBS) | {"bun"})
_PNPM_RECURSIVE = frozenset(("recursive", "multi", "m"))   # M7b1: pnpm 10.34.9 RECURSIVE_CMDS
_PNPM_VALUE_OPTS = frozenset(("--filter",))   # M7b1: the one value option the command-word walk trusts ([String])
_PNPM_CMDS = frozenset("add approve-builds audit bin c cache cat-file cat-index ci clean-install completion config create dedupe deploy dislink dlx doctor env exec fetch find-hash get i ic ignored-builds import init install install-clean install-test it la licenses link list ll ln ls m multi outdated pack patch patch-commit patch-remove prune publish rb rebuild recursive remove restart rm root run run-script self-update server set setup store un uni uninstall unlink up update upgrade why".split())   # M7b1: pnpm 10.34.9 commandNames
_SENDER_PLAIN_WRAPPERS = frozenset("arch nice nohup time caffeinate".split())
_SENDER_STATUS_PROGS = frozenset("systemctl journalctl".split())
_DOCKER_EXEC_NOVALUE = frozenset("-i -t -it -ti -d --interactive --tty --detach --privileged".split())
_SENDER_PLAIN_WORD = re.compile(r"[A-Za-z0-9_./-]+\Z")


def _runner_exec_starts(toks):
    """M6c: the indexes a runner's program words may start at, ascending: after `npx`, after `bun x`, and for npm
    after each `exec` / `x` word that may be its subcommand; [] for any other head.
    M6c3 (BE-cf1c230e): npm's subcommand is the first word that is no option and no value of a known value option
    (`npm -w x install` is no `npm x`). A word right behind an unknown option may be that option's value OR the
    subcommand: both readings count and the walk goes on, so `npm --scope y -s exec`, `npm --scope x exec` and
    `npm --scope y -w x exec` find their exec. It stops at the first word that can only be the subcommand. Linear.
    Mirrored in email-send-gate.mjs (runnerExecStarts)."""
    hl = _basename(toks[0]).lower()
    if hl in _RUNNER_NPX_LIKE:
        return [1]
    if hl == "bun":
        return [2] if len(toks) > 1 and toks[1] == "x" else []
    subs = _RUNNER_SUBS.get(hl)
    if subs is None:
        return []
    npm = hl == "npm"
    n = len(toks)
    out = []
    i, maybe_value = 1, False
    while i < n:
        t = toks[i]
        if t.startswith("-"):
            if npm and t in _NPM_VALUE_OPTS:
                i += 2
                maybe_value = False
                continue
            if npm and t in _RUNNER_FLAG_OPTS and t not in _NPM_LOGLEVEL_FLAGS and i + 1 < n and toks[i + 1] in ("true", "false"):
                i += 2   # M6c4 (BE-53d36a7f): nopt reads `--yes true` / `-y false` as a Boolean option with its value
                maybe_value = False
                continue
            # M7a: pnpm / yarn (`exec`, `dlx`) have option sets of their own (pnpm -w is a flag): any option of theirs
            # may take a value
            maybe_value = (not npm or t not in _RUNNER_FLAG_OPTS) and not (t.startswith("--") and "=" in t)
            i += 1
            continue
        if t in subs:
            out.append(i + 1)
        # M7b1: `pnpm recursive|multi|m exec`, `yarn workspace W exec`, `yarn workspaces foreach ... exec` (yarn: a tip, not
        # checked against an installed yarn) reach their exec; as a possible option value the word is stepped over too
        if hl == "pnpm" and t in _PNPM_RECURSIVE:
            i += 1
            maybe_value = False
            continue
        if hl == "yarn" and t == "workspace":
            # BE-e5ac4b2e: `workspace` may itself be an option value (`yarn --cwd workspace exec ...`): the next word is
            # then read as a possible value (W) AND as a possible subcommand, so both readings keep their starts
            i += 1
            maybe_value = True
            continue
        if hl == "yarn" and t == "workspaces" and i + 1 < n and toks[i + 1] == "foreach":
            i += 2
            maybe_value = False
            continue
        if not maybe_value:
            break
        maybe_value = False
        i += 1
    return out


def _runner_prog_set(toks, starts):
    """M6c: the program positions of a runner, as a set: the first word at or after a start that is no runner option
    (`-p/--package/-w/--workspace/-c/--call V`, known flags, `--k=v`, `-c=STR`, `--`, redirections). An unknown option
    may take a value, so behind one (before the first position) the first TWO such words count (BE-1e568e15:
    `npx --prefix /x sendmail gyuri`).
    M7b1: a word right after an option that may take a value may BE that value, so the walk goes on to the next word
    that can be no value (`npx --scope y --tag z sendmail gyuri`: y, z and sendmail); a superset of the M6c reading.
    One forward pass over (index, state) for all starts together (state: maybe-value, a position read, an unknown
    option seen), so many starts stay linear (M7a's memo is no longer needed). Twin: runnerProgSet."""
    n = len(toks)
    npm = _basename(toks[0]).lower() == "npm"
    reach = [0] * (n + 1)
    for s in starts:
        if s <= n:
            reach[s] |= 1
    out = set()
    for i in range(n):
        m = reach[i]
        if not m:
            continue
        t = toks[i]
        w = _redir_width(toks, i)
        for st in range(8):
            if not (m >> st) & 1:
                continue
            maybe, has, unc = st & 1, st & 2, st & 4
            if w:
                nx, ns = i + w, st
            elif npm and t in _RUNNER_FLAG_OPTS and t not in _NPM_LOGLEVEL_FLAGS and i + 1 < n and toks[i + 1] in ("true", "false"):
                nx, ns = i + 2, has | unc   # M7a (BE-db9d98b9): nopt's Boolean value; npm only, npx-cli runs `true`
            elif not has and t == "--":
                if i + 1 < n:
                    out.add(i + 1)
                continue
            elif not has and t in _RUNNER_VALUE_OPTS:
                nx, ns = i + 2, unc
            elif t.startswith("-"):
                mb = 0 if t in _RUNNER_FLAG_OPTS or (t.startswith("--") and "=" in t) or t.startswith("-c=") else 1
                nx, ns = i + 1, has | unc | mb | (4 if mb and not has else 0)
            else:
                out.add(i)
                if not (maybe or (unc and not has)):
                    continue
                nx, ns = i + 1, 2 | unc
            if nx <= n:
                reach[nx] |= 1 << ns
    return out


def _pnpm_fallback_progs(toks):
    """M7b1: pnpm runs an unknown command word through exec (run's fallback, pnpm 10.34.9): exec gets the words after
    pnpm minus the leading dash words, so its program is the first non-dash word (the word after a leading `--`).
    The command word is read as nopt reads it: --filter takes a value, any other option is Boolean and takes only a
    literal true / false, `recursive|multi|m` is stepped over. When that word is no pnpm command, it and the first
    non-dash word are program positions (fail-closed: `pnpm -r X` runs a script, `pnpm --filter x X` runs x).
    Linear. Twin: pnpmFallbackProgs."""
    if not toks or _basename(toks[0]).lower() != "pnpm":
        return set()
    n = len(toks)
    first = None
    i = 1
    while i < n:
        w = _redir_width(toks, i)
        if w:
            i += w
            continue
        if toks[i] == "--":
            first = i + 1 if i + 1 < n else None
            break
        if not toks[i].startswith("-"):
            first = i
            break
        i += 1
    c = None
    rec = False
    i = 1
    while i < n:
        t = toks[i]
        w = _redir_width(toks, i)
        if w:
            i += w
        elif t == "--":
            c = i + 1 if i + 1 < n else None
            break
        elif t.startswith("-") and len(t) > 1:
            i += 2 if t in _PNPM_VALUE_OPTS or ("=" not in t and i + 1 < n and toks[i + 1] in ("true", "false")) else 1
        elif not rec and t in _PNPM_RECURSIVE:
            rec = True
            i += 1
        else:
            c = i
            break
    if c is None or toks[c] in _PNPM_CMDS:
        return set()
    return {k for k in (first, c) if k is not None}


def _runner_progs(toks):
    """M7b1: (scan start, program positions) of a runner head: its exec starts and pnpm's run fallback; (None, ())
    for any other head."""
    rxs = _runner_exec_starts(toks)
    fb = _pnpm_fallback_progs(toks)
    if not rxs and not fb:
        return None, ()
    start = min(rxs[0] if rxs else 1, min(fb) if fb else len(toks))
    return start, (_runner_prog_set(toks, rxs) if rxs else set()) | fb


def _runner_tail_head(t) -> bool:
    b = _basename(t)
    return b in _WRAPPERS or b in _LAUNCHERS or bool(_WRAPPER_SHELL.match(b)) or b.lower() in _RUNNER_HEADS


def _runner_tail_sends(h, depth, names, prev, structural) -> bool:
    """M7b1: a wrapper, launcher, shell or runner word at a runner's program position runs the words after it
    (`npx -y nice sendmail gyuri`, `npm exec -- env -u X sendmail gyuri`): that tail is judged as a segment at position
    0. Only the first three such positions and the last one are judged (each judging is linear); at the depth bound
    fail-closed. Twin: runnerTailSends."""
    _, progs = _runner_progs(h)
    wp = [q for q in sorted(progs) if q < len(h) and _runner_tail_head(h[q])]
    for q in wp[:3] + wp[3:][-1:]:
        if depth >= 3 or _segment_is_send(list(h[q:]), depth + 1, names, prev, structural):
            return True
    return False


# M7b2 (items 8, 9): docker 29.1.5 / compose v5.0.1 help text (podman, podman-compose: a tip, not installed here).
_DK_GLOBAL = (frozenset(("--config", "-c", "--context", "-H", "--host", "-l", "--log-level", "--tlscacert", "--tlscert",
                         "--tlskey", "--connection", "--url", "--identity")),
              frozenset(("-D", "--debug", "--tls", "--tlsverify", "-v", "--version", "-r", "--remote")), "cHl", "Dvr")
_DK_EXEC = (frozenset(("--detach-keys", "-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir", "--preserve-fds",
                       "--preserve-fd")),
            frozenset(("-d", "--detach", "-i", "--interactive", "--privileged", "-t", "--tty", "-l", "--latest")), "euw", "ditl")
_DC_GLOBAL = (frozenset(("--ansi", "--env-file", "-f", "--file", "--parallel", "--profile", "--progress",
                         "--project-directory", "-p", "--project-name", "-H", "--host", "-c", "--context", "--workdir")),
              frozenset(("--all-resources", "--compatibility", "--dry-run", "--verbose", "--no-ansi", "--tls",
                         "--tlsverify", "-D", "--debug")), "fpHc", "D")
_DC_EXEC = (frozenset(("-e", "--env", "--index", "-u", "--user", "-w", "--workdir")),
            frozenset(("-d", "--detach", "--dry-run", "-T", "--no-tty", "--no-TTY", "--privileged", "-i", "--interactive", "-t", "--tty")),
            "euw", "dTit")


def _opt_steps(t, spec):
    """How far an option word moves the walk: (1,) no value or attached, (2,) a value word follows, (1, 2) unknown:
    both readings (an unknown option may take a value). pflag clusters (`-it`, `-iu root`, `-uroot`)."""
    vals, novals, sv, sn = spec
    if t.startswith("--"):
        if "=" in t:
            return (1,)
        return (2,) if t in vals else (1,) if t in novals else (1, 2)
    for k, ch in enumerate(t[1:]):
        if ch in sv:
            return (1,) if k + 2 < len(t) else (2,)
        if ch not in sn:
            return (1, 2)
    return (1,)


def _container_cmd_starts(h):
    """M7b2 (items 8, 9): the indexes where the COMMAND of `docker|podman [GLOBAL] [container] exec [OPTS] CONTAINER
    COMMAND`, `docker [GLOBAL] compose [OPTS] exec [OPTS] SERVICE COMMAND` and `docker-compose|podman-compose [OPTS]
    exec [OPTS] SERVICE COMMAND` may start. One forward pass over (index, state); an unknown option keeps both
    readings, so `docker --context exec exec c sh` keeps the start after `c`. podman's -l / --latest names no
    container: the word itself may be the command too. Linear. Twin: containerCmdStarts."""
    n = len(h)
    if n < 3:
        return []
    b = _basename(h[0]).lower()
    if b in ("docker", "podman"):
        first = 1          # 0 docker global, 1 after `container`, 2 compose global, 3 docker exec, 4 compose exec
    elif b in ("docker-compose", "podman-compose"):
        first = 4
    else:
        return []
    latest = b == "podman" and any(t in ("-l", "--latest") for t in h)
    specs = {1: _DK_GLOBAL, 4: _DC_GLOBAL, 8: _DK_EXEC, 16: _DC_EXEC}
    reach = [0] * (n + 2)
    reach[1] = first
    out = set()
    for i in range(1, n):
        r = reach[i]
        if not r:
            continue
        t = h[i]
        for s in (1, 2, 4, 8, 16):
            if not r & s:
                continue
            if t.startswith("-") and len(t) > 1 and s != 2:
                for a in (_opt_steps(t, specs[s]) if t != "--" else (1,)):
                    reach[i + a] |= s
            elif s == 1:
                reach[i + 1] |= {"exec": 8, "container": 2, "compose": 4}.get(t, 0) if b == "docker" or t != "compose" else 0
            elif s == 2:
                reach[i + 1] |= 8 if t == "exec" else 0
            elif s == 4:
                reach[i + 1] |= 16 if t == "exec" else 0
            else:
                if i + 1 < n:
                    out.add(i + 1)
                if latest:
                    out.add(i)
    return sorted(out)


def _container_tail_sends(h, toks, depth, names, prev, structural) -> bool:
    """M7b2: the container COMMAND (first three possible starts and the last) judged as a segment at position 0, so a
    decoy-filled wrapper chain (`docker exec c env -u bun -u bun -u bun npx sendmail gyuri`) is read as the shell reads
    it. A shell or interpreter there reads the segment's stdin only when the segment hands it one (a pipe, a here-string,
    a process substitution, a stdin device): the interactive `docker exec -it c sh` stays out. Twin: containerTailSends."""
    cs = _container_cmd_starts(h)
    if not cs:
        return False
    nostdin = prev is None and not structural and not _container_stdin_seen(toks)
    for c in cs[:3] + cs[3:][-1:]:
        if depth >= 3 or _segment_is_send(list(h[c:]), depth + 1, names, prev, structural, _nostdin=nostdin):
            return True
    return False


def _container_runner_heads(h):
    """M7a (BE-db9d98b9): for `docker|podman exec ...`, the sub-heads that start at one of the first three runner words
    after the container position, when that runner form runs a program (`npx`, `npm exec`, `pnpm dlx`). Bounded, so
    linear. Twin: containerRunnerHeads."""
    if len(h) < 4 or _basename(h[0]).lower() not in ("docker", "podman") or h[1] != "exec":
        return []
    out = []
    seen = 0
    for k in range(3, len(h)):
        if _basename(h[k]).lower() in _RUNNER_HEADS:
            seen += 1
            if _runner_exec_starts(h[k:]):
                out.append(h[k:])
            if seen == 3:
                break
    return out


def _container_shell_heads(h):
    """M6c: for `docker|podman exec ...`, the sub-heads that start at one of the first three shell words after the
    container position (an option value may stand before the real one). Bounded, so linear. Twin: containerShellHeads."""
    if len(h) < 4 or _basename(h[0]).lower() not in ("docker", "podman") or h[1] != "exec":
        return []
    out = []
    shells = interps = 0
    for k in range(3, len(h)):
        b = _basename(h[k])
        # M6c3 (BE-cf1c230e): the interpreters _reads_program_from_stdin knows at position 0 too (python3, node)
        # M6c4 (BE-53d36a7f): with their own cap, so `env -u node -u node -u node sh` still reaches the shell
        if _WRAPPER_SHELL.match(b):
            if shells < 3:
                out.append(h[k:])
                shells += 1
        elif _PYTHON.match(b) or b.lower() in ("node", "nodejs"):
            if interps < 3:
                out.append(h[k:])
                interps += 1
        if shells == 3 and interps == 3:
            break
    return out


_STDIN_DEVICE = re.compile(r"/dev/stdin|/dev/fd/[0-9]|/proc/(?:self|thread-self|[0-9]+)/fd/[0-9]")


def _container_stdin_seen(toks) -> bool:
    """M6c3 (BE-cf1c230e): the segment hands a container shell a stdin that is no plain file, read as position 0 reads
    it: a here-string, a process substitution (`< <(...)`, `0< <(...)`, `3< <(...)`, a `<(...)` operand), a stdin
    dup (`<&3`, `0<&3`, `<&0`), a stdin device (`/dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`). `< script.sh` and no
    redirection at all (the interactive `docker exec -it c sh`) stay out. Twin: containerStdinSeen."""
    n = len(toks)
    for i, t in enumerate(toks):
        if "<(" in t or "<<<" in t or _STDIN_DEVICE.search(t) or re.match(r"0?<&", t):
            return True
        if re.fullmatch(r"[0-9]*<", t) and (i + 1 == n or toks[i + 1] in ("<", "$__SUBST__")):
            return True
    return False


def _sender_no_run_line(toks, hl) -> bool:
    """M6c: `systemctl status sendmail $X`, `docker compose logs -f mail $SVC`, `arch grep mail *.log` run no sender."""
    t1 = toks[1] if len(toks) > 1 else ""
    if hl in _SENDER_STATUS_PROGS:
        return True
    if hl in ("docker", "podman") and (t1 == "logs" or (t1 == "compose" and len(toks) > 2 and toks[2] == "logs")):
        return True
    if hl == "docker-compose" and t1 == "logs":
        return True
    return hl in _SENDER_PLAIN_WRAPPERS and bool(_SENDER_PLAIN_WORD.match(t1)) and _basename(t1) in _SENDER_NO_RUN_DATA


def _sender_skip_words(toks, hl):
    """M6c: indexes that are no program: the container of `docker|podman exec` behind only no-value flags
    (`docker exec -i mail sh`), and the words of `fd -x grep ...` up to the next `;`. Linear."""
    n = len(toks)
    out = set()
    if hl in ("docker", "podman") and n > 2 and toks[1] == "exec":
        i = 2
        while i < n and toks[i] in _DOCKER_EXEC_NOVALUE:
            i += 1
        if i < n and not toks[i].startswith("-"):
            out.add(i)
    elif hl in ("fd", "fdfind"):
        i = 1
        while i < n - 1:
            if toks[i] in ("-x", "--exec", "-X", "--exec-batch") and _SENDER_PLAIN_WORD.match(toks[i + 1]) \
                    and _basename(toks[i + 1]) in _SENDER_NO_RUN_DATA:
                j = i + 2
                while j < n and toks[j] not in (";", "\\;") and not _FD_NONLITERAL.search(toks[j]):
                    out.add(j)
                    j += 1
                i = j
            else:
                i += 1
    return out


def _runner_call_strings(prog, rest):
    """M6c: the `-c STR` / `-cSTR` / `--call STR` / `--call=STR` of npx and of npm exec / x: npm runs STR in sh.
    Mirrored in email-send-gate.mjs (runnerCallStrings)."""
    toks = [prog] + list(rest)
    starts = _runner_exec_starts(toks)
    fb = _pnpm_fallback_progs(toks)
    if not starts and not fb:
        return []
    out = []
    if _basename(prog).lower() == "yarn":
        # M7a: yarn exec runs its command word as shell text (berry's portable shell)
        out += [toks[q] for q in sorted(_runner_prog_set(toks, [s for s in starts if toks[s - 1] == "exec"]))]
    if _basename(prog).lower() == "pnpm":
        # M7b1: pnpm's shell mode stands BEFORE exec (`pnpm -c exec '...'`, `pnpm --shell-mode exec echo 'hi; ...'`); exec
        # then hands the command and its arguments joined by spaces to a shell. First three positions and the last.
        lim = min(starts[0] if starts else len(toks), min(fb) if fb else len(toks))
        if any(t in ("-c", "--shell-mode") or t.startswith("--shell-mode=") for t in toks[1:lim]):
            ps = sorted((_runner_prog_set(toks, starts) if starts else set()) | fb)
            out += [" ".join(toks[q:]) for q in ps[:3] + ps[3:][-1:]]
    for i, t in enumerate(rest):
        if t in ("-c", "--call", "--shell-mode"):   # M7a: pnpm exec / dlx --shell-mode runs the command in a shell
            v = _after_redirs(rest, i + 1)
            if v < len(rest):
                out.append(rest[v])
        elif t.startswith("--call="):
            out.append(t[7:])
        elif t.startswith("-c") and len(t) > 2 and not t.startswith("--"):
            out.append(t[3:] if t[2] == "=" else t[2:])   # nopt reads `-c=STR` as -c STR
    return list(dict.fromkeys(out))


# card 09e84166: a word of nothing but expansions (`$e`, `"${e}"`, `$a$b`, `$(x)`, an empty quoted word) may be no word
# at all, and the shell then runs what stands behind it (`$e curl ...`). Such words at a head are dropped and the rest is one
# more reading: it can only add a deny. A name the line assigns a non-blank literal stays (_runtime_word_sends judges it).
# Every `$e nohup $e nohup ...` turn is one call, so past _MAX_EMPTY_DROPS turns the segment is a send (fail-closed).
# Mirrors mayBeNoWord in email-send-gate.mjs. One pass, brackets are counted: linear.
_MAX_EMPTY_DROPS = 4   # a turn may be read twice (the redirections-moved reading): 2^4 calls at most
_PARAM_NAME = re.compile(r"\$(?:[0-9@*]|[A-Za-z_][A-Za-z0-9_]*)")


def _may_be_no_word(w: str) -> bool:
    i, size = 0, len(w)
    while i < size:
        if w[i] == "`":
            end = w.find("`", i + 1)
            if end < 0:
                return False
            i = end + 1
            continue
        if w[i] != "$":
            return False
        c = w[i + 1:i + 2]
        if c == "{" or (c == "(" and w[i + 2:i + 3] != "("):   # `$((...))` is a number, never empty
            close, level = "}" if c == "{" else ")", 0
            i += 1
            while i < size:
                if w[i] == c:
                    level += 1
                elif w[i] == close:
                    level -= 1
                    if level == 0:
                        break
                i += 1
            if level:
                return False
            i += 1
        else:
            mt = _PARAM_NAME.match(w, i)
            if not mt:
                return False
            i = mt.end()
    return True


def _empty_run(h, names) -> int:
    """How many words at the start of the head h may be no word at all."""
    n = 0
    while n < len(h) and _may_be_no_word(h[n]):
        mt = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?\Z", h[n])
        if (names and mt and mt.group(1) in names[0] and (_UNSET_MARK + mt.group(1)) not in names[1]
                and not any(_BLANK_LITERAL.match(v) for v in names[0][mt.group(1)])):
            break
        n += 1
    return n


def _segment_is_send(toks, depth: int, names=None, prev=None, structural: bool = False, _nostdin: bool = False,
                     _drops: int = 0) -> bool:
    cont = isinstance(toks, _Seg)   # CCDA9C57 (N4b, S): a continuation is no command start: R1/R2 skip it
    if any("\0" in t for t in toks):   # the NUL marker kept by _nul_segments: eval / source / . read the text themselves
        return True
    stdin =prev is not None or any("<<<" in t for t in toks)   # a pipe into this segment, or a here-string in it
    has_stdin = stdin or structural or _STDIN_INHERITED[0] or any(_plain_tok(t) and _STDIN_ANY_REDIRECT.match(t) for t in toks)
    if _xargs_command_from_stdin(toks):   # HIGH-2
        return True
    if not cont and _varargs_hidden_sends(toks):   # card 71750834 (M9)
        return True
    if not cont and _varargs_hidden_head(_words_of(toks), names):   # card 71750834 (HEAD1): the raw segment
        return True
    # s5a-r2: a segment whose first word starts with `#` is a comment line (`#!/usr/bin/env bash` in a here-doc body):
    # the env wrapper must not turn its `bash` into a stdin-reading head
    comment = bool(toks) and _plain_tok(toks[0]) and toks[0].startswith("#")
    heads0 = _command_heads(_fold_subst_values(toks))
    # card 71750834 (HEAD1): every head the walk finds, read as written (before the 687fe463 B1 alias)
    if not cont and any(h and _varargs_hidden_head(_words_of(h), names) for h in heads0):
        return True
    # 42d8f042 (N2): a shell variable as the head (`$BASH -c STR`, `$0 <<< STR`) reads as `bash`; card 687fe463 (BE B1): AND as
    # itself, so the variable resolution (`SHELL=sendmail; $SHELL x@y < f`) still sees the original head
    for h in _bash_alias_heads(heads0):
        if _head_is_send_inheriting(h, depth, names, has_stdin):
            return True
        if has_stdin and h and _sender_any_position_sends(h, True):   # card c811d144 (M6c): a pipe-fed later sender
            return True
        # M6c (BE-1e568e15): the shell of `docker|podman exec ... sh` reads the segment's stdin as its program
        # (`docker exec -i c sh <<< STR`, `< <(...)`), judged as the same shell at position 0 would be
        csubs = _container_shell_heads(h) if h and not cont else ()
        for sub in csubs:
            if (not comment and _container_stdin_seen(toks) and _reads_program_from_stdin(sub)
                    and _stdin_is_opaque(sub, prev, structural, names)) \
                    or (stdin and _stdin_sends(sub, prev, depth, names)):
                return True
        # M7a (BE-db9d98b9): a runner inside the container (`docker exec -i c npx sendmail gyuri`) and a shell's -c string
        # behind wrapper words there (`docker exec c env -u node sh -c '...'`) are read as at position 0
        for sub in csubs:
            if _WRAPPER_SHELL.match(_basename(sub[0])) and any(
                    depth >= 3 or is_send_invocation(cs, _depth=depth + 1, _names=names) for cs in _shell_command_strings(sub[1:])):
                return True
        for sub in (_container_runner_heads(h) if h and not cont else ()):
            if _sender_any_position_sends(sub, has_stdin) or any(
                    depth >= 3 or is_send_invocation(cs, _depth=depth + 1, _names=names) for cs in _runner_call_strings(sub[0], sub[1:])) \
                    or _runner_tail_sends(sub, depth, names, prev, structural):
                return True
        # M7b1: a wrapper / launcher / shell / runner at a runner's program position (`npx -y nice sendmail gyuri`)
        if h and not cont and _runner_tail_sends(h, depth, names, prev, structural):
            return True
        # M7b2 (items 8, 9): the exact container command, read as at position 0
        if h and not cont and _container_tail_sends(h, toks, depth, names, prev, structural):
            return True
        if h and _CURLISH.match(_basename(h[0])) and _xargs_curl_sends(h, toks, prev, depth, names):
            return True
        if h and not comment and not _nostdin and _reads_program_from_stdin(h) and _stdin_is_opaque(h, prev, structural, names):   # HIGH-2
            return True
        if stdin and h and _stdin_sends(h, prev, depth, names):
            return True
        if h and not cont and (_runtime_word_sends(h, depth, names, prev, structural) or _opaque_var_head(h, names, prev, structural)):
            return True
        n = _empty_run(h, names) if h else 0   # card 09e84166
        # a sender or `mail` right behind them stays with _sender_any_position_sends, which reads it behind a hidden head
        # (`$W sendmail kapu` is prose)
        if n and n < len(h) and not _SENDER_PROG.match(_basename(h[n])) and not _MAIL_PROG.match(_basename(h[n])):
            if _drops >= _MAX_EMPTY_DROPS:
                return True
            rest = toks.__class__(h[n:])
            if hasattr(toks, "grp"):
                rest.grp = toks.grp
            if _segment_is_send(rest, depth, names, prev, structural, _nostdin, _drops + 1):
                return True
    if stdin and not cont and not comment:
        # 42d8f042 (N1): the consumer of a pipe behind a wrapper the head walk does not step over (`| arch -arm64 bash`),
        # a shell variable (`| $BASH`) or `sudo -s` / `su`: its stdin is judged like a shell's or an interpreter's.
        # N2: the same consumer with a here-string (`sudo -s <<< STR`), read up to the first redirection, judged as the
        # same shell at position 0 would be (the opaque stdin too)
        words = []
        for t in toks:
            if _plain_tok(t) and _CONSUMER_REDIR.match(t):
                break
            words.append(str(t))
        ck = _consumer_walk(words)
        if ck:
            alias = [ck[0]] + list(toks[ck[1]:])
            if prev is None and not _nostdin and _reads_program_from_stdin(alias) and _stdin_is_opaque(alias, prev, structural, names):
                return True
            if _stdin_sends(alias, prev, depth, names):
                return True
    # 9593e4c5 (T4): `<<< STR python3`, `0<<< STR python3 -W x`: the head walk steps over the leading redirections, so the
    # head has no here-string. One more reading with those redirections moved behind the words. The moved list has no
    # leading redirection, so the second call cannot recurse again.
    front, redirs, k = [], [], 0
    while k < len(toks):
        w = _marked_width(toks, k)
        if w:
            redirs += toks[k:k + w]
        elif _ENV_ASSIGN.match(toks[k]) or toks[k] in _CMD_POSITION_KEYWORDS:
            front.append(toks[k])
            w = 1
        else:
            break
        k += w
    if not redirs or k >= len(toks):
        return False
    moved = toks.__class__([*front, *toks[k:], *redirs])
    if hasattr(toks, "grp"):
        moved.grp = toks.grp
    return _segment_is_send(moved, depth, names, prev, structural, _nostdin, _drops)


# Literal values are seen in the ORDER of the line (the shell expands `$s a@b.hu; s=sendmail` before
# the assignment: a near miss, pinned by an older golden row), unless the line can run a segment again
# or later than its place: a loop, a function body, a trap. There every literal is visible everywhere.
# The runtime-valued names (T) are always whole-line.
_REEXEC = re.compile(r"(?:^|[ \t\n\r\f\v;&|(){}])(?:for|while|until|select|function|trap)(?![A-Za-z0-9_])|\)[ \t\n\r\f\v]*\{")


def _segments_send(segments, depth: int, names=None, base=None) -> bool:
    prevs = [segments[k - 1] if k and isinstance(toks, _PipeSeg) else None for k, toks in enumerate(segments)]
    # HIGH-2: a segment whose stdin the list cannot name: behind a closed group `( ... ) | bash`, or the body of a `>(...)`
    # (the segment before it ends in the lone `>` the mask leaves: `tee >(bash)`)
    structs = [bool(getattr(toks, "grp", False)) or (k > 0 and not isinstance(toks, _PipeSeg) and bool(segments[k - 1]) and segments[k - 1][-1] == ">")
               for k, toks in enumerate(segments)]
    if base is None:
        return any(_segment_is_send(toks, depth, names, prev, st) for toks, prev, st in zip(segments, prevs, structs))
    view = ({k: list(v) for k, v in base[0].items()}, names[1])
    for toks, prev, st in zip(segments, prevs, structs):
        _collect_names([toks], (view[0], set()))   # this segment's own assignments count (`s=x $s y`), runtime ones are already in names
        if _segment_is_send(toks, depth, view, prev, st):
            return True
    return False


# Bence 69517: GNU env reads a long option by any unique prefix (getopt_long): `--c=DIR` is --chdir, `--spl=` is
# --split-string. Its long options, as of coreutils 9.x.
_ENV_LONG_OPTIONS = ("argv0", "block-signal", "chdir", "debug", "default-signal", "ignore-environment", "ignore-signal",
                     "list-signal-handling", "null", "split-string", "unset", "help", "version")


def _env_long_name(t):
    """The env long option a `--word[=value]` names, by exact name or unique prefix; else None."""
    if not t.startswith("--") or t == "--":
        return None
    word = t[2:].split("=", 1)[0]
    if word in _ENV_LONG_OPTIONS:
        return word
    hits = [o for o in _ENV_LONG_OPTIONS if word and o.startswith(word)]
    return hits[0] if len(hits) == 1 else None


def _env_split_value(t, words, j):
    """(value, index after it) when the env word `t` at `j` is -S / --split-string (also a prefix or a cluster)."""
    if t.startswith("--"):
        if _env_long_name(t) != "split-string":
            return None
        if "=" in t:
            return t.split("=", 1)[1], j + 1
        return (words[j + 1] if j + 1 < len(words) else ""), j + 2
    if t.startswith("-"):
        k = next((x for x, ch in enumerate(t[1:], 1) if ch in _ENV_SHORT_VALUE), -1)
        if k > 0 and t[k] == "S":
            if k < len(t) - 1:
                return t[k + 1:], j + 1
            return (words[j + 1] if j + 1 < len(words) else ""), j + 2
    return None


# JSCDSEND1104: sudo -D/--chdir DIR runs the command in DIR, like env -C (Bence 69517; sudo needs runcwd in sudoers
# to allow it, so it is rare, but the class is the same). sudo's long options, read by unique prefix as getopt_long.
# card 354b8fc7 (S1): derived from _SUDO_OPT_TABLE (one table for every reader of the long names)
_SUDO_LONG_OPTIONS = tuple(sorted(_SUDO_OPT_TABLE["sudo"]["long_val"] + _SUDO_OPT_TABLE["sudo"]["long_flags"]
                                  + _SUDO_OPT_TABLE["sudo"]["long_eq_val"]))
_SUDO_LONG_VALUES = _SUDO_OPT_TABLE["sudo"]["long_val"]


def _long_name(t, names):
    if not t.startswith("--") or t == "--":
        return None
    word = t[2:].split("=", 1)[0]
    if word in names:
        return word
    hits = [o for o in names if word and o.startswith(word)]
    return hits[0] if len(hits) == 1 else None


# program -> (short options that take a value, the short chdir letter, long option names, long ones with a value).
# env's entry is added below _ENV_SHORT_VALUE / _ENV_LONG_VALUE, so both readers share one list.
_CHDIR_SPECS = {
    "sudo": (_SUDO_SHORT_VALUED, "D", _SUDO_LONG_OPTIONS, _SUDO_LONG_VALUES),
}


_ENV_ON_LINE = re.compile(r"(?:^|[\s;&|(])(?:g?env)\s")


def _env_chdir_on_line(cmd) -> bool:
    """PERFMEMO502: re.search(r"(?:^|[\\s;&|(])(?:g?env)\\s[^\n]*(?:-C|--chdir)", cmd), linearly (the regex re-read the
    rest of the line for every `env `). Every start is tried; for one line end, the first env reads the most."""
    checked_end = -1
    pos = 0
    while True:
        m = _ENV_ON_LINE.search(cmd, pos)
        if not m:
            return False
        start = m.end()
        nl = cmd.find("\n", start)
        e = len(cmd) if nl == -1 else nl
        if e != checked_end:
            seg = cmd[start:e]
            if "-C" in seg or "--chdir" in seg:
                return True
            checked_end = e
        pos = m.start() + 1


def _env_chdir_dirs(words, _d=0, _heads=None):
    """ENVOPTHEAD1104 (Bence 69475) / JSCDSEND1104: the directories `env -C DIR` (`--chdir DIR`, `--chdir=DIR`,
    `-CDIR`, a cluster, a unique prefix, and inside an -S value, Bence 69552) and `sudo -D DIR` (the same forms) run
    their command in. A relative script there is resolved under DIR, not the cwd: they are handed to the cd logic as
    `cd DIR` words, which also makes an undecidable DIR a send."""
    # PERFMEMO502 (card 502aae6b, the JS twin's envChdirDirs): _heads = how many leading words may be a head here. The
    # re-read of an -S value looks only at the env itself and its value's words; the heads after it are the caller's
    # words too and the caller's loop reads them. Before, every -S re-read them all: exponential in the number of
    # `env -S` heads. The directories found are the same, in the same order; only the repeats are gone.
    out = []
    heads = len(words) if _heads is None else _heads
    for i, w in enumerate(words):
        if i >= heads:
            break
        spec = _CHDIR_SPECS.get(_basename(w))
        if spec is None:
            continue
        short_val, chdir_ch, long_names, long_vals = spec
        j = i + 1
        while j < len(words):
            t = words[j]
            if t == "--" or not (t.startswith("-") or _ENV_ASSIGN.match(t)):
                break
            if _basename(w) in ("env", "genv"):
                split = _env_split_value(t, words, j)
                if split is not None:
                    # Bence 69552: env parses the options at the start of the -S value (and the words after it) again
                    value, after = split
                    try:
                        split_words = [x for seg in _segments_tokens(value) for x in seg]
                    except ValueError:
                        split_words = []  # an unsplittable value is already a send by _env_split_heads
                    # PERFMEMO502: only the run of options, option values and assignments after the value (and the
                    # first word that is none of these) can be read by the re-read: only that run is copied
                    # (over-approximated: any word after a `-` word counts as a possible value).
                    def _before(k):
                        if k > after:
                            return words[k - 1]
                        return split_words[-1] if split_words else "env"
                    end = after
                    while end < len(words) and (words[end].startswith("-") or _ENV_ASSIGN.match(words[end])
                                                or _before(end).startswith("-")):
                        end += 1
                    tail = list(words[after:min(len(words), end + 1)])
                    if _d < _HEAD_DEPTH:
                        out += _env_chdir_dirs(["env"] + split_words + tail, _d + 1, 1 + len(split_words))
                    break
            long = _long_name(t, long_names) if t.startswith("--") else None
            if t == "-" + chdir_ch or (long == "chdir" and "=" not in t):
                if j + 1 < len(words):
                    out.append(words[j + 1])
                j += 2
                continue
            if long == "chdir":
                out.append(t.split("=", 1)[1])
            elif long in long_vals and "=" not in t:
                j += 1  # its value
            elif t.startswith("-") and not t.startswith("--"):
                k = next((x for x, ch in enumerate(t[1:], 1) if ch in short_val), -1)
                if k > 0 and t[k] == chdir_ch:
                    if k < len(t) - 1:
                        out.append(t[k + 1:])
                    elif j + 1 < len(words):
                        out.append(words[j + 1])
                        j += 1
                elif k == len(t) - 1:
                    j += 1  # the value of another value option
            j += 1
    return out


def _with_env_chdir(cmd_words):
    words = list(cmd_words)
    for d in _env_chdir_dirs(cmd_words):
        words += ["cd", d]
    return words


# Samu 69521: env's options are read STRUCTURALLY, not by a list of the dangerous ones. The GNU coreutils and the
# BSD/macOS env man pages: these take no value (and the three signal options only an attached `=SIG`) ...
_ENV_SHORT_NOVALUE = "i0v"
_ENV_LONG_NOVALUE = ("ignore-environment", "null", "debug", "list-signal-handling", "help", "version", "block-signal",
                     "default-signal", "ignore-signal")
# ... and these take one (-L/-U: macOS env's login class / user). Any other option, a future env version's new one
# included, cannot be stepped over safely: the command behind it is undecidable, which counts as a send.
_ENV_SHORT_VALUE = "uCSPaLU"
_ENV_LONG_VALUE = ("unset", "chdir", "split-string", "argv0")
_CHDIR_SPECS["env"] = _CHDIR_SPECS["genv"] = (_ENV_SHORT_VALUE, "C", _ENV_LONG_OPTIONS, _ENV_LONG_VALUE)


def _env_heads(toks, _d):
    i = 1
    while i < len(toks):
        t = toks[i]
        if _ENV_ASSIGN.match(t):
            # NAME=VALUE ends the options (GNU env stops at the first non-option): the rest is more of them, then the command
            while i < len(toks) and _ENV_ASSIGN.match(toks[i]):
                i += 1
            break
        if t == "--":
            i += 1
            break
        if t == "-":  # the old spelling of -i
            i += 1
            continue
        if t.startswith("--"):
            name = _env_long_name(t)
            if name == "split-string":
                value, after = (t.split("=", 1)[1], i + 1) if "=" in t else ((toks[i + 1] if i + 1 < len(toks) else ""), i + 2)
                return _env_split_heads(value, toks[after:], _d)
            if name in _ENV_LONG_VALUE:
                i += 1 if "=" in t else 2
                continue
            if name in _ENV_LONG_NOVALUE:
                i += 1
                continue
            return [None]
        if t.startswith("-"):
            step = 1
            for x in range(1, len(t)):
                ch = t[x]
                if ch in _ENV_SHORT_NOVALUE:
                    continue
                if ch in _ENV_SHORT_VALUE:
                    joined = x < len(t) - 1
                    if ch == "S":
                        value, after = (t[x + 1:], i + 1) if joined else ((toks[i + 1] if i + 1 < len(toks) else ""), i + 2)
                        return _env_split_heads(value, toks[after:], _d)
                    step = 1 if joined else 2
                    break
                return [None]
            i += step
            continue
        break
    return _command_heads(toks[i:], _d + 1)


def _env_split_heads(value, rest, _d):
    """ENVOPTHEAD1104: `env -S STRING` splits STRING into words and runs them (the words after it appended), so the
    real command is inside the value. It was skipped as an option value, and `env -S "python3 send.py --to a@x"`
    was no send. The value is split by this module's own tokenizer; one that does not split counts as a send."""
    try:
        segs = _segments_tokens(value)
    except ValueError:
        return [None]
    if not segs:
        segs = [[]]
    segs[-1] = list(segs[-1]) + list(rest)
    # Bence 69552: GNU env parses the options at the START of the split words too (`env -S "-C DIR python3 send.py"`
    # runs python3 in DIR, measured with genv 9.10), so the first segment goes back through env's own option parser,
    # as if it were `env <words> <rest>`, not with its first word taken as the program.
    heads = []
    for k, s in enumerate(segs):
        heads += _command_heads((["env"] + list(s)) if k == 0 else s, _d + 1)
    # The fork's readings (card c1585240, MEDIUM-3): env makes its words itself, no shell, so a `>` in them is never
    # a redirection; macOS splits on space / tab only, GNU env also on LF VT FF CR. Their heads count as well.
    readings = [_split_words(value)]
    if any(ch in value for ch in _GNU_ENV_BLANKS):
        readings.append(_split_words(value, True))
    for words in readings:
        heads += _command_heads(["env"] + [_QuotedTok(x) for x in words] + list(rest), _d + 1)
    return heads


# SUBAGENTMAILGATE1016: the sender was recognised only with the script as the
# FIRST interpreter argument and the exact --to flag. The boundary and the
# measured bypasses are written out at pythonHeadSends in email-send-gate.mjs
# (the JS twin); send-invocation-cases.json binds the two. MAILGATEVARARGS1020
# narrowed the undecidable-path branch to the recipient flag (same place).
_PY_OPT_WITH_ARG = {"-X", "-W", "--check-hash-based-pycs"}
_RECIPIENT_FLAG = re.compile(r"^--to?(=|$)")
_UNDECIDABLE_PATH = re.compile(r"[*?[{$]")


# FLEETTOFLAG1025 v4 (Merlin 34827, after three RO rounds of tokenizer patches): no tokenizer reading of the recipient value any
# more. On an UNDECIDABLE program or script the recipient flag is a send, EXCEPT when every --to / --to= value is a KNOWN agent name
# (the install's agents/ directories and its MAIN_AGENT_ID) AND the WHOLE command line has no `@`, no `~` word other than a `~/` path
# and no --cc / --bcc. Every other shape is a send (fail-closed): a continuation, a redirection or a future form next to the value
# simply is not a known agent name, and an address anywhere in the line blocks the exception.
_FLEET_EXEMPT_BLOCK = re.compile(r"@|(?:^|[\s='\"(])~(?!/)|--b?cc\b")
_FLEET_TOKEN_BLOCK = re.compile(r"--(?:cc?|bc{0,2})(?:=|\Z)|~(?!/)")   # on the DEQUOTED words: `--c""c`, `--\cc` are `--cc` to the program;
# (v4.1, Merlin 34962) an argparse abbreviation (--c, --b, --bc) is --cc / --bcc to a default-argparse script: a send
_AGENT_NAME = re.compile(r"[a-z0-9][a-z0-9_-]*\Z")
KNOWN_AGENTS_OVERRIDE = None   # the shared conformance list sets it (send-invocation-cases.json known_agents); None = the install
_LINE_EXEMPT_OK = [False]      # set per top-level is_send_invocation call from the WHOLE command line


def _tok(t: str) -> str:
    """a token as the program sees it after a backslash-newline: the glued leading / trailing newlines cut"""
    return t.strip("\n")


def _recipient_flag(t: str) -> bool:
    """the --to / --t flag on the cut token (RO #56 minor 1: the python `$` also matched before a trailing newline, the JS one not)"""
    return _RECIPIENT_FLAG.match(_tok(t)) is not None


def _known_agents() -> set:
    """the agent names of THIS install: <root>/agents/* directories and MAIN_AGENT_ID in <root>/.env (root = two levels above
    this file). Any read error = an empty set, i.e. no exception (fail-closed)."""
    if KNOWN_AGENTS_OVERRIDE is not None:
        return set(KNOWN_AGENTS_OVERRIDE)
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    names = set()
    try:
        d = os.path.join(root, "agents")
        names |= {n for n in os.listdir(d) if _AGENT_NAME.match(n) and os.path.isdir(os.path.join(d, n))}
    except OSError:
        pass   # no agents/ directory: only the main agent can be known
    try:
        with open(os.path.join(root, ".env"), encoding="utf-8") as f:
            for line in f:
                m = re.match(r"\s*MAIN_AGENT_ID\s*=\s*['\"]?([^'\"\s#]+)", line)
                if m and _AGENT_NAME.match(m.group(1)):
                    names.add(m.group(1))
    except OSError:
        pass   # no .env: the main agent is not known (fail-closed)
    return names


def _line_clean(cmd: str) -> bool:
    """FLEETTOFLAG1025 v4 (Codex 0dd77c650df7): no address marker in the line -- neither in the raw text (`@`, `~`-word, --cc/--bcc)
    nor in any DEQUOTED word of any segment, the substitution-flattened form included (`--c""c "$E"` is `--cc` to the program).
    An unparseable line is not clean (fail-closed)."""
    if _FLEET_EXEMPT_BLOCK.search(cmd):
        return False
    try:
        words = [t for c in (cmd, flatten_substitutions(cmd)) for seg in _segments_tokens(c) for t in seg]
    except ValueError:
        return False
    return not any("@" in w or _FLEET_TOKEN_BLOCK.match(_tok(w)) for w in words)


def _short_t_addr(toks, k, nr_at) -> bool:
    """card c811d144 (M6b): toks[k] is a short `-t` whose value -- the next word, or the next word that is no
    redirection -- or a glued `-tV` whose V holds a literal address (`@`, `%40`). Hidden values do not count here
    (`$SSH -t host`, `tmux ... -t $S` stay as they were). Mirrored in email-send-gate.mjs (shortTAddr)."""
    t = _tok(toks[k])
    n = len(toks)
    if t == "-t":
        vs = [_tok(toks[k + 1])] if k + 1 < n else []
        j = nr_at(k + 1)
        if j < n:
            vs.append(_tok(toks[j]))
    elif t.startswith("-t") and not t.startswith("--"):
        vs = [t[2:]]
    else:
        return False
    return any("@" in v or "%40" in v.lower() for v in vs)


def _fleet_to_exempt(rest) -> bool:
    """FLEETTOFLAG1025 v4: True (not a letter) only if the whole line passed the address check and every --to / --t value -- the
    very next token, or the part after `=` -- is a known agent name. A missing or empty value is not a name."""
    if not _LINE_EXEMPT_OK[0]:
        return False
    vals = []
    for i, t in enumerate(rest):
        tt = _tok(t)
        # card c811d144 M11b: the exception reads only the lowercase --to / --t value, so any other recipient-shaped flag
        # (--To, --TO=, --to-addr, --to_addr, --recipient, --Reply-All, --reply-all) leaves the line a send
        if _GOG_REC_FLAG.match(tt) and not _RECIPIENT_FLAG.match(tt):
            return False
        if tt.startswith("-t") and not tt.startswith("--"):   # card c811d144 (M6b): `-t t%40x.hu` beside --to merlin
            v = tt[2:] or (_tok(rest[i + 1]) if i + 1 < len(rest) else "")
            if "@" in v or "%40" in v.lower():
                return False
        if tt in ("--to", "--t"):
            vals.append(_tok(rest[i + 1]) if i + 1 < len(rest) else "")
        elif tt.startswith(("--to=", "--t=")):
            vals.append(tt.split("=", 1)[1])
    if not vals:
        return False
    known = _known_agents()
    return all(v in known for v in vals)


def _undecidable_recipient_sends(rest) -> bool:
    """an undecidable program / script with a recipient flag is a send unless the fleet-agent exception holds"""
    return any(_recipient_flag(t) for t in rest) and not _fleet_to_exempt(rest)


# EMAILGATEOPT1207: python's own options, read letter by letter as the interpreter reads them (the JS twin's pythonArgs).
# A value letter (W, X) takes the rest of its word or the next word, also at the end of a cluster (`-bW ignore`); -c and
# -m end the options the same way (`-Ic CODE`, `-um MOD`). An option this table does not know hides where the script
# is: undecidable (a send on both gates).
_PY_NOVALUE_LETTERS = set("bBdEhiIOPqRsSuvVx?")
_PY_VALUE_LETTERS = {"W", "X"}
_PY_LONG_NOVALUE = {"--help", "--version", "--help-env", "--help-xoptions", "--help-all"}
_PY_LONG_VALUE = {"--check-hash-based-pycs"}


def _py_option_imports(letter, val):
    """A module python imports before the script: a -W warning category (`-W error::mod.Warn`), -X presite=mod."""
    if letter == "W":
        parts = val.split(":")
        category = parts[2] if len(parts) > 2 else ""
        dot = category.rfind(".")
        return [category[:dot]] if dot > 0 else []
    m = re.match(r"^presite=(.+)$", val, re.S)
    return [m.group(1)] if m else []


def _python_args(rest):
    out = {"script": None, "stdin": False, "stdin_redirect": False, "code": None, "module": None, "imports": [],
           "undecidable": False}
    i = 0
    while i < len(rest):
        t = rest[i]
        if t.startswith("<"):
            out["stdin_redirect"] = True
            i += 2 if t == "<" else 1
            continue
        if re.match(r"^[0-9]*>", t):   # ASCII digits only, as the JS twin (and bash: a file descriptor is ASCII)
            i += 2 if re.match(r"^[0-9]*>>?$", t) else 1
            continue
        if t == "--":
            out["script"] = rest[i + 1] if i + 1 < len(rest) else None
            return out
        if t == "-":
            out["stdin"] = True
            return out
        if t.startswith("--"):
            eq = t.find("=")
            name = t[:eq] if eq > 0 else t
            if name in _PY_LONG_NOVALUE and eq < 0:
                i += 1
                continue
            if name in _PY_LONG_VALUE:
                i += 1 if eq > 0 else 2
                continue
            out["undecidable"] = True
            return out
        if t.startswith("-") and len(t) > 1:
            nxt = i + 1
            for x in range(1, len(t)):
                ch = t[x]
                if ch in _PY_NOVALUE_LETTERS:
                    continue
                if ch in ("c", "m") or ch in _PY_VALUE_LETTERS:
                    if x < len(t) - 1:
                        val = t[x + 1:]
                    else:
                        val = rest[i + 1] if i + 1 < len(rest) else None
                        nxt = i + 2
                    if ch == "c":
                        out["code"] = val
                        return out
                    if ch == "m":
                        out["module"] = val
                        return out
                    if val is not None:
                        out["imports"] += _py_option_imports(ch, val)
                    break
                out["undecidable"] = True
                return out
            i = nxt
            continue
        out["script"] = t
        return out
    return out


def _python_script_operand(rest):
    """(script, stdin, stdin_redirect) for an interpreter's argument list."""
    a = _python_args(rest)
    return a["script"], a["stdin"], a["stdin_redirect"]


def _python_script_operand_legacy(rest):
    """The pre-v1.56.0 reading (card ff8723f2 A5d): any other `-x` word is skipped as one flag, `-c...` / `-m...` end the
    search. _python_args reads the options letter by letter and can name a different script (or none, as for
    `-uc send.py`, where send.py is the code string); a caller that forbids on the script takes the union of both
    readings, so the new reader never allows what the old one forbade."""
    stdin_redirect = False
    i = 0
    while i < len(rest):
        t = rest[i]
        if t == "--":
            return (rest[i + 1] if i + 1 < len(rest) else None), False, stdin_redirect
        if t == "-":
            return None, True, stdin_redirect
        if re.match(r"^-[cm]", t):
            return None, False, stdin_redirect
        if t in _PY_OPT_WITH_ARG:
            i += 2
            continue
        if t.startswith("<"):
            stdin_redirect = True
            i += 2 if t == "<" else 1
            continue
        if re.match(r"^[0-9]*>", t):
            i += 2 if re.match(r"^[0-9]*>>?$", t) else 1
            continue
        if t.startswith("-") and len(t) > 1:
            i += 1
            continue
        return t, False, stdin_redirect
    return None, False, stdin_redirect


def _python_script_operands(rest):
    """The script words of both readings (new first, then the legacy one when it differs), None left out."""
    out = []
    for s in (_python_script_operand(rest)[0], _python_script_operand_legacy(rest)[0]):
        if s is not None and s not in out:
            out.append(s)
    return out



_FLAT_BREAK = " \t\n\r;&|(){}<>"


def flatten_substitutions(cmd: str) -> str:
    """Every unquoted command or process substitution as one undecidable word;
    see flattenSubstitutions in email-send-gate.mjs (the JS twin)."""
    out = []
    q = None
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if q:
            if ch == "\\" and q == '"' and i + 1 < n:
                out.append(ch + cmd[i + 1])
                i += 2
                continue
            if q == '"' and (ch == "`" or (ch == "$" and cmd.startswith("$(", i))):
                span = _dq_subst_span(cmd, i)   # CCDA9C57 (N4b, N): quotes nested in a double-quoted substitution
                if span is not None:
                    out.append(span[1])
                    i = span[0]
                    continue
            if ch == q:
                q = None
            out.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            q = ch
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(ch + cmd[i + 1])
            i += 2
            continue
        opens = ch in ("$", "<", ">") and i + 1 < n and cmd[i + 1] == "("
        if opens or ch == "`":
            depth = 1
            j = i + (2 if opens else 1)
            iq = None
            while j < n and depth > 0:
                c = cmd[j]
                j += 1
                if iq:
                    if c == iq:
                        iq = None
                    continue
                if c in ("'", '"'):
                    iq = c
                    continue
                if ch == "`":
                    if c == "`":
                        depth = 0
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
            # CCDA9C57 (N4b, root cause F): the placeholder is padded with a space only on a side that
            # already had a word break; glued to a word (`NAME=pre-$(x)`, `a$(x)b`) it stays one word.
            glued_before = bool(out) and out[-1][-1:] not in _FLAT_BREAK
            glued_after = j < n and cmd[j] not in _FLAT_BREAK
            inner = cmd[i + (2 if opens else 1):j - 1]
            fleet = (ch not in "<>" and inner in _FLEET_LOOKUPS and not glued_before and not glued_after
                     and cmd[j - 1] == (")" if opens else "`"))
            out.append(("" if glued_before else " ") + (_SUBST_FLEET if fleet else "$__SUBST__") + ("" if glued_after else " "))
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _python_head_sends(rest) -> bool:
    recipient = any(_recipient_flag(t) for t in rest)
    script, stdin, stdin_redirect = _python_script_operand(rest)
    # card ff8723f2 A5d: the union of the new and the legacy script reading (see _python_script_operand_legacy)
    scripts = _python_script_operands(rest)
    if any(_SENDPY.match(_basename(s)) for s in scripts):
        return recipient
    if any(_UNDECIDABLE_PATH.search(s) for s in scripts):
        return _undecidable_recipient_sends(rest)  # MAILGATEVARARGS1020, FLEETTOFLAG1025 v4
    if stdin or (script is None and stdin_redirect):
        return recipient
    return False


_SHELL_VALUE_FLAGS = frozenset(("--command", "--rcfile", "--init-file", "--init-command"))


def _shell_command_strings(rest):
    """The command strings a shell is given. Kept from the old rule: every `-c` followed by a
    word. Added: the first non-option word after an option run holding a short cluster with
    `c` (`-ec`, `-xc`, `-euc`), where `--` ends the options and the value of `-o x` / `+O x` /
    `--rcfile F` is skipped; fish's `--command[=]STR`. Deduplicated (dict keeps the order)."""
    out = {}
    # GLUEDREDIR1108: a value is the next word that is no redirection (`-c>x 'STR'`), see _after_redirs
    for i, t in enumerate(rest):
        if t == "-c":
            v = _after_redirs(rest, i + 1)
            if v < len(rest):
                out[rest[v]] = None
    c_seen, i, n = False, 0, len(rest)
    while i < n:
        t = rest[i]
        if _redir_width(rest, i):
            i += _redir_width(rest, i)
            continue
        if t == "--":
            i += 1
            break
        # the value index only for a word that takes a value (not per word: a long run of redirections stays linear)
        v = _after_redirs(rest, i + 1) if t in _SHELL_VALUE_FLAGS or t[-1:] in ("o", "O") else i + 1
        if t == "--command" and v < n:
            out[rest[v]] = None
            break
        if t.startswith("--command="):
            out[t[10:]] = None
            break
        if t.startswith("--"):
            i = v + 1 if t in ("--rcfile", "--init-file", "--init-command") else i + 1
            continue
        if len(t) > 1 and t[0] in "-+":
            if t[0] == "-" and "c" in t[1:]:
                c_seen = True
                # card 4637a9ac (M4d N2): a quote glued to the option (`bash -c'STR'`, `sh -lc'STR'`) reaches here as
                # `-cSTR`: the text after the first c is a command string too (an all-letter cluster adds a harmless word)
                glued = _c_opt(t)[1]
                if glued:
                    out[glued] = None
            i = v + 1 if t[-1] in "oO" else i + 1
            continue
        break
    i = _after_redirs(rest, i)
    if c_seen and i < n:
        out[rest[i]] = None
    return list(out)


# CURLRCDEFAULT1116 (card c1a86f44): curl reads a DEFAULT config file when its first option is not -q / --disable
# ($CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc, $HOME/.curlrc, else the passwd home; man curl, -K). Its options
# (url, request, data, upload-file, mail-rcpt ...) apply on top of the command line, so `curl -s http://127.0.0.1:9/`
# can still send. The rc is read here and its options are classified like command-line options (prepended, so the
# command line wins). The governing variables are collected from the command TEXT (every CURL_HOME= /
# XDG_CONFIG_HOME= / HOME= anywhere in the line, any nesting) next to the hook's own environment, and every
# candidate file is read (a superset of what curl reads: never weaker). A variable assigned from something
# unresolvable ($X, $(...), a glob), a relative one under an unknowable `cd`, an rc that cannot be read or is too
# large, one with a `config` / -K line, or a line this reader does not understand: a send (fail-closed).
# Mirrored in email-send-gate.mjs (curlrcTokens).
_CURLRC_VARS = ("CURL_HOME", "XDG_CONFIG_HOME", "HOME")
_CURLRC_ASSIGN = re.compile(r"(?<![A-Za-z0-9_])(CURL_HOME|XDG_CONFIG_HOME|HOME)=(\"[^\"]*\"|'[^']*'|[^\s;&|()<>]*)")
_CURLRC_CD = re.compile(
    r"(?:^|[;&|(\n])[ \t]*cd(?:[ \t]+(?:-[PLe@][ \t]+)*(?:--[ \t]+)?(\"[^\"]*\"|'[^']*'|[^\s;&|)]+))?(?=[\s;&|)]|$)")
_CURLRC_UNRESOLVED = re.compile(r"[$`*?\[{\\\"']")
_CURLRC_LINE = re.compile(r"^(-{0,2}[A-Za-z0-9][A-Za-z0-9-]*|-#)(?:[ \t]*[=:][ \t]*|[ \t]+|$)(.*)$")  # -#: BE-B4
_CURLRC_READ_LIMIT = 64 * 1024
_curlrc_ctx = [None]   # (assigned values per variable, cd words) of the line under judgement; a nested line inherits it


def _curlrc_unquote(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    return raw


def _curlrc_collect(cmd: str, prev):
    assigned = {k: list(prev[0][k]) if prev else [] for k in _CURLRC_VARS}
    cds = list(prev[1]) if prev else []
    for m in _CURLRC_ASSIGN.finditer(cmd):
        assigned[m.group(1)].append(_curlrc_unquote(m.group(2)))
    for m in _CURLRC_CD.finditer(cmd):
        cds.append(None if m.group(1) is None else _curlrc_unquote(m.group(1)))
    return assigned, cds


def _curlrc_bases(cwd, cds):
    """(bases, undecidable): where a relative directory may point -- cwd, and every literal `cd` target (cumulative)."""
    cur = cwd
    bases = [cwd] if cwd else []
    bad = False
    for d in cds:
        tilde = d is not None and (d == "~" or d.startswith("~/"))
        if not d or d == "-" or (d.startswith("~") and not tilde) or _CURLRC_UNRESOLVED.search(d):
            bad, cur = True, None
            continue
        if tilde:
            new = os.path.expanduser(d)
        elif os.path.isabs(d):
            new = d
        elif cur is not None:
            new = os.path.join(cur, d)
        else:
            bad, cur = True, None
            continue
        bases.append(new)
        if cwd and not tilde and not os.path.isabs(d):
            bases.append(os.path.join(cwd, d))
        cur = new
    return [os.path.normpath(b) for b in dict.fromkeys(bases)], bad


def _curlrc_paths(ctx):
    """The rc files curl may read (a superset), or None when a governing variable cannot be resolved."""
    assigned, cds = ctx
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    bases, bad_cd = _curlrc_bases(cwd, cds)
    paths = []
    for var in _CURLRC_VARS:
        dirs = []
        for v in [x for x in assigned[var] if x]:
            if _CURLRC_UNRESOLVED.search(v) or (v.startswith("~") and not (v == "~" or v.startswith("~/"))):
                return None
            dirs.append(os.path.expanduser(v) if v.startswith("~") else v)
        if os.environ.get(var):
            dirs.append(os.environ[var])
        if var == "HOME" and not dirs:
            try:
                import pwd
                dirs.append(pwd.getpwuid(os.getuid()).pw_dir)
            except (ImportError, KeyError, OSError):
                pass
        for d in dict.fromkeys(dirs):
            if os.path.isabs(d):
                roots = [d]
            elif bad_cd or not bases:
                return None
            else:
                roots = [os.path.join(b, d) for b in bases]
            for r in roots:
                if var == "CURL_HOME":
                    paths.append(os.path.join(r, ".curlrc"))
                elif var == "XDG_CONFIG_HOME":
                    paths.append(os.path.join(r, "curlrc"))
                else:
                    paths += [os.path.join(r, ".curlrc"), os.path.join(r, ".config", "curlrc")]
    return list(dict.fromkeys(paths))


def _curlrc_parse(text: str):
    """The rc text as command-line style tokens (`url = X` -> --url X), or None when it cannot be read as options."""
    out = []
    for line in re.split(r"\r\n|\r|\n", text):
        s = line.strip(" \t")
        if not s or s[0] == "#":
            continue
        m = _CURLRC_LINE.match(s)
        if not m:
            return None
        name, val = m.group(1), m.group(2).strip(" \t")
        if val[:1] == '"':
            buf, i = [], 1
            while i < len(val) and val[i] != '"':
                if val[i] == "\\" and i + 1 < len(val):
                    buf.append({"t": "\t", "n": "\n", "r": "\r", "v": "\v"}.get(val[i + 1], val[i + 1]))
                    i += 2
                else:
                    buf.append(val[i])
                    i += 1
            val = "".join(buf)
        else:
            val = re.match(r"[^ \t]*", val).group(0)
        if not name.startswith("-"):
            name = ("-" if len(name) == 1 else "--") + name
        # CURLRCEXPLICIT1116 r2 (BE-B2/B4): the same config-option predicate as on the command line (-K, a cluster
        # holding K such as -sK, --config and its unique prefixes, any case: conf = x, CONFIG = x): an rc that
        # includes another config file is not followed here, it is a send (fail-closed), for the default rc too
        if _curlcfg_option(name)[0]:
            return None
        out.append(name)
        if val:
            out.append(val)
    return out


_CURLRC_MISSING = object()   # _curlrc_read: no such file (for a default rc also a directory)
# r3 (BE-B3): case-insensitive, because the macOS root volume is: /DEV/fd/3 opens the same fd as /dev/fd/3
_CURLRC_FD_ALIAS = re.compile(r"^/(?:dev(?:/|$)|proc/[^/]+/fd(?:/|$))", re.I)


def _curlrc_fd_alias(p) -> bool:
    """True when the path is (or resolves to) something under /dev/ or /proc/<n>/fd/ (CURLRCEXPLICIT1116 r2)."""
    try:
        forms = [os.path.normpath(os.path.abspath(p)), os.path.realpath(p)]
    except (OSError, ValueError):
        return True
    return any(_CURLRC_FD_ALIAS.match(f) for f in forms)


def _curlrc_read(p, explicit=False):
    """The tokens of one rc file, _CURLRC_MISSING when it is absent, or None (unreadable / unparsable: a send)."""
    # CURLRCDEFAULT1116 r2 (BE-B1): open non-blocking and read only a regular file. A FIFO (or a symlink to one,
    # a device such as /dev/zero) would block a plain open()/read and hang the hook: anything but a regular
    # file is a send (fail-closed); a directory is skipped like a missing file (CURLRCEXPLICIT1116: unless the
    # file was named with -K / --config, then it is a send).
    # CURLRCEXPLICIT1116 r2 (BE-B3): a path under /dev/ or /proc/<n>/fd/ (also through a symlink) names one of the
    # gate's OWN file descriptors (/dev/stdin, /dev/fd/3), not the command's: a send, checked before and after
    # the symlinks are resolved.
    if _curlrc_fd_alias(p):
        return None
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return _CURLRC_MISSING
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            return None if explicit else _CURLRC_MISSING
        if not stat.S_ISREG(st.st_mode):
            return None
        chunks, size = [], 0
        while size <= _CURLRC_READ_LIMIT:
            part = os.read(fd, _CURLRC_READ_LIMIT + 1 - size)
            if not part:
                break
            chunks.append(part)
            size += len(part)
        raw = b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(raw) > _CURLRC_READ_LIMIT:
        return None
    return _curlrc_parse(raw.decode("utf-8", errors="replace"))


def _curlrc_tokens():
    """The options of curl's default rc file(s) as tokens ([] when none exists), or None (unresolved: a send)."""
    ctx = _curlrc_ctx[0] or ({k: [] for k in _CURLRC_VARS}, [])
    paths = _curlrc_paths(ctx)
    if paths is None:
        return None
    out = []
    for p in paths:
        toks = _curlrc_read(p)
        if toks is _CURLRC_MISSING:
            continue
        if toks is None:
            return None
        out += toks
    return out


def _curlcfg_option(t):
    """(is a config option, glued path or None) for one curl argv token: -K, --config[=P] (also curl's unique
    long-option prefixes, any case), a short cluster holding K (a superset: a false hit only costs a false send)."""
    if t == "-K":
        return True, None
    if t.startswith("--"):
        name, eq, val = t[2:].partition("=")
        if len(name) >= 4 and "config".startswith(name.lower()):
            return True, (val if eq else None)
        return False, None
    if t.startswith("-") and len(t) > 1 and "K" in t[1:]:
        return True, (t[t.index("K") + 1:] or None)
    return False, None


def _curlcfg_candidates(path, ctx):
    """The files an explicit -K path may name (a superset), or None when it cannot be pinned down (a send)."""
    if path == "-" or _CURLRC_UNRESOLVED.search(path):
        return None
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    bases, bad_cd = _curlrc_bases(cwd, ctx[1])
    if path == "~" or path.startswith("~/"):
        dirs = []
        for v in ctx[0]["HOME"]:
            if not v or _CURLRC_UNRESOLVED.search(v) or (v.startswith("~") and not (v == "~" or v.startswith("~/"))):
                return None
            dirs.append(os.path.expanduser(v) if v.startswith("~") else v)
        if os.environ.get("HOME"):
            dirs.append(os.environ["HOME"])
        if not dirs:
            try:
                import pwd
                dirs.append(pwd.getpwuid(os.getuid()).pw_dir)
            except (ImportError, KeyError, OSError):
                return None
        tail = path[2:]
    elif path.startswith("~"):
        return None   # ~user (and ~+ / ~-): not resolved here
    elif os.path.isabs(path):
        return [path]
    else:
        dirs, tail = [""], path
    out = []
    for d in dict.fromkeys(dirs):
        if d and os.path.isabs(d):
            roots = [d]
        elif bad_cd or not bases:
            return None
        else:
            roots = [os.path.join(b, d) for b in bases]
        out += [os.path.join(r, tail) for r in roots]
    return list(dict.fromkeys(out))


def _curlcfg_expand(rest):
    """CURLRCEXPLICIT1116 (card a284da49): `rest` with every explicit config option (-K P, --config P, --config=P,
    -KP, a cluster such as -sK P) and its path replaced IN PLACE by the file's tokens, or None (a send). The files
    are read like the default rc (_curlrc_read); a path that cannot be pinned down, `-` (stdin), a missing or
    non-regular or oversized or unparsable file, or one with a config line of its own is a send.
    r2 (BE-B1): the superset match also hits a K inside an option VALUE (-H -K smtp://...), so the option and the
    word taken as its path are KEPT and the file's tokens come right after them: more tokens can only tighten."""
    ctx = _curlrc_ctx[0] or ({k: [] for k in _CURLRC_VARS}, [])
    out = []
    i, n = 0, len(rest)
    while i < n:
        t = rest[i]
        is_cfg, path = _curlcfg_option(t)
        i += 1
        out.append(t)
        if not is_cfg:
            continue
        if path is None:
            if i >= n:
                return None   # no path after the option
            path = rest[i]
            out.append(path)
            i += 1
        cands = _curlcfg_candidates(path, ctx)
        if cands is None:
            return None
        found = False
        for p in cands:
            toks = _curlrc_read(p, explicit=True)
            if toks is _CURLRC_MISSING:
                continue
            if toks is None:
                return None
            found = True
            out += toks
        if not found:
            return None   # curl fails on a missing -K file; treated as a send by decision
    return out


def _head_is_send(toks, depth: int, names=None) -> bool:
    if toks is None:  # the depth bound was hit on a wrapper: audit it
        return True
    if not toks:
        return False
    prog = _basename(toks[0])
    rest = toks[1:]
    if _SENDER_PROG.match(prog):
        return True
    if _MAIL_PROG.match(prog) and _mail_prog_sends(rest):
        return True
    if _mua_head_sends(prog, rest):   # KNOWNLIMITS1127
        return True
    if _GOG_PROG.match(prog) and _gog_sends(rest):   # card f2d5627b (N1)
        _GOG_SEEN[0] = True   # N2: the record gog_send_invocation reads
        return True
    if _sender_any_position_sends(toks):   # card 1334a061 (M6): sendmail / msmtp / swaks / mail at a later word
        return True
    if _gog_any_position_sends(toks):   # card daaae666 (M5): a gog send at any later word of the head
        _GOG_SEEN[0] = True
        return True
    # CURLRCDEFAULT1116 (card c1a86f44): curl's default rc file applies unless -q / --disable is the first option
    crest = rest
    if prog.lower() == "curl":
        rc = []
        if not (rest and rest[0] in ("-q", "--disable")):
            rc = _curlrc_tokens()
            if rc is None:
                return True
        # CURLRCEXPLICIT1116 (card a284da49): an explicit -K / --config file is read the same way, in place; -q /
        # --disable never turns it off
        ex = _curlcfg_expand(rest)
        if ex is None:
            return True
        crest = rc + ex
    # MAILGATEAPIB1027: curl speaks SMTP too (an smtp:// or smtps:// URL, --mail-rcpt, --mail-from)
    if _CURLISH.match(prog) and any(_CURL_SMTP.match(t) for t in crest):
        return True
    # burkolo hejj: a -c string-argumentum maga is parancs -- rekurzio
    # (card 11f53410: option clusters with c, `--`, option values; at the string-depth bound
    # a command string is out of sight, so it counts as a send, like the head-depth bound)
    if _WRAPPER_SHELL.match(prog):
        for cs in _shell_command_strings(rest):
            if depth >= 3 or is_send_invocation(cs, _depth=depth + 1, _names=names):
                return True
    # eval joins its words with spaces and runs the result as a command string
    if prog == "eval" and rest:
        if depth >= 3 or is_send_invocation(" ".join(rest), _depth=depth + 1, _names=names):
            return True
        # EVALXARGSMAIL1126: `eval -- STR` ends the options; the string is what follows
        if rest[0] == "--" and len(rest) > 1 and is_send_invocation(" ".join(rest[1:]), _depth=depth + 1, _names=names):
            return True
        # KNOWNLIMITS1127 (Marveen 5924): an eval whose words hold an expansion runs text made at run time, which cannot be
        # read here; it is a send when the words also carry a send mark (the quote / backslash characters taken out too)
        ej = " ".join(rest)
        if ("$" in ej or "`" in ej) and (_send_mark_text(ej) or _send_mark_text(_ANSI_C_STRIP.sub("", ej))):
            return True
    # MEDIUM-2: zsh's `emulate [-LR] SHELL -c STR` evaluates STR like eval does
    if prog == "emulate" and rest:
        for cs in _shell_command_strings(rest):
            if depth >= 3 or is_send_invocation(cs, _depth=depth + 1, _names=names):
                return True
    # card 6a527354 (M4b): the -c string of a non-shell wrapper (`su x -c "..."`) is a command string too
    for cs in _wrapper_c_strings(prog, rest) + _runner_call_strings(prog, rest) + _tmux_command_strings(prog, rest):   # M6c: npx / npm exec -c STR; M4d N2: tmux new
        if depth >= 3 or is_send_invocation(cs, _depth=depth + 1, _names=names):
            return True
    # interpreter kod-string: python -c / node -e / --eval, ami kuldest hiv
    if _PYTHON.match(prog) or _NODEISH.match(prog):
        for i, t in enumerate(rest):
            if t in ("-c", "-e", "--eval"):
                v = _after_redirs(rest, i + 1)
                if v < len(rest) and _code_string_sends(rest[v], _lang_of(prog)):
                    return True
        # EMAILGATEOPT1207: the code string as the interpreter reads it (`-Ic CODE`, `--eval=CODE`, `-p CODE`, `-pe CODE`)
        if _PYTHON.match(prog):
            code = _python_args(rest)["code"]
            if code and _code_string_sends(code, "py"):
                return True
        else:
            a = _runtime_args(prog, rest)
            codes = list(a["code"]) + (_runtime_args(a["inner"][0], a["inner"][1], 1)["code"] if a["inner"] else [])
            if any(_code_string_sends(c, "js") for c in codes):
                return True
    if _PKG_RUNNER.match(prog):
        p = _pkg_runner_args(prog, rest)
        if p["inner"]:
            a = _runtime_args(p["inner"][0], p["inner"][1], 1)
            codes = list(a["code"]) + (_runtime_args(a["inner"][0], a["inner"][1], 2)["code"] if a["inner"] else [])
            if any(_code_string_sends(c, "js") for c in codes):
                return True
    # send.py futtatasa (kozvetlenul, vagy python/runner utan) --to cimzettel
    candidates = [prog] + (
        [_basename(rest[0])] if rest and (_PYTHON.match(prog) or _NODEISH.match(prog)) else []
    )
    # Issue #1853: `python3 -m send` (or -m pkg.send) is the same sender run by module
    # name; it gets the same --to rule as the file-name form.
    if _PYTHON.match(prog):
        for i, t in enumerate(rest):
            if t == "-m" and i + 1 < len(rest) and rest[i + 1].rsplit(".", 1)[-1] == "send":
                candidates.append("send.py")
    if any(_SENDPY.match(c) for c in candidates) and any(_recipient_flag(t) for t in rest):
        return True
    if _PYTHON.match(prog) and _python_head_sends(rest):
        return True
    # an interpreter or program that cannot be resolved statically ($PY, a glob,
    # a substitution) with a recipient flag: what runs is undecidable here
    # FLEETTOFLAG1025: the address rule -- but a send.py run by it (`$PY scripts/support-mail/send.py --to x`) keeps the bare flag rule
    scripts = _python_script_operands(rest)   # the script position (interpreter options, redirections skipped), not a data argument; both readings (card ff8723f2 A5d)
    if _UNDECIDABLE_PATH.search(toks[0]) and (_undecidable_recipient_sends(rest) or (
            any(_SENDPY.match(_basename(s)) for s in scripts) and any(_recipient_flag(t) for t in rest))):
        return True
    # an install's own mail script with the `send` subcommand (REPOMAILSEND930)
    if any(_REPO_MAILPY.match(c) for c in candidates):
        positional = [t for t in rest if not t.startswith("-")]
        # After a runner the first positional is the script itself, not the subcommand.
        if positional and _REPO_MAILPY.match(_basename(positional[0])):
            positional = positional[1:]
        if positional and positional[0].lower() == "send":
            return True
    # graph-mail kimeno alparanccsal (tsx/node runner utan is)
    if any(_GRAPHMAIL.match(_basename(t)) for t in toks) and "send" in rest:
        return True
    # graph-forward: the CLI run as a program -- every subcommand but the three
    # reads is a send, a missing one too (see _GRAPHMAIL_READS).
    if _GRAPHMAIL.match(prog) or _GRAPHMAIL_RUNNER.match(prog):
        for k, t in enumerate(toks):
            if _GRAPHMAIL.match(_basename(t)) and (k + 1 >= len(toks) or toks[k + 1] not in _GRAPHMAIL_READS):
                return True
    # curl/wget: a cel-token akkor is muvelet, ha idezojelben allt -- a
    # horgonyzott minta valasztja el a payload-belseji emlitestol.
    # RESENDGATE826: csak a TENYLEGES kuldes (POST/PUT/... vagy torzs) akad
    # fenn; a read-only GET/HEAD lekerdezes atmegy; a nem-donthato metodus
    # tovabbra is fail-closed.
    # MAILAPICURL1116: the real mail-API hosts join the Resend target; the same verdict decides
    # MAILAPICURL-EV B3 (card bea25259, py only: the js tokenizer already unescapes): the dq-unescaped reading of a token
    # holding a backslash (`"https://G/v1.0/\$batch"`) is a second target candidate; B1: an undecidable glob authority
    tgt = crest + [re.sub(r'\\([$`"\\\n])', r"\1", t) for t in crest if "\\" in t]
    if _CURLISH.match(prog) and (any(_RESEND_TARGET.match(t) for t in tgt) or _curl_mail_api_target(tgt)
                                 or _curl_glob_undecidable(crest) or _curl_reroute_target(tgt)):
        if _curl_resend_verdict(prog, crest) != "read":
            return True
    # CURLMAILAPI1118: a read above falls through to the operand reading (a mail-only host with a send path, a glob, a variable)
    return bool(_CURLISH.match(prog)) and _mail_api_url_sends(prog, crest)


def _both_readings(cmd: str):
    """The segments of the comment reading AND the no-comment reading together
    (QUOTEPARITY1018); a reading that does not parse contributes nothing."""
    segs = []
    for comments in (True, False):
        try:
            segs += _segments_tokens(cmd, comments)
        except ValueError:
            pass
    return segs


def wrapper_depth_hit(cmd: str) -> bool:
    """True when some segment is still a wrapper at the depth bound, so it was
    counted as a send without the real command being seen (HEADDEPTH924). The
    gate uses it to say WHY it blocks: "I could not audit the letter" is the
    wrong reason for `nohup x9 git status` (Marveen, #1522 review)."""
    # Only when the depth bound is the WHOLE reason: if a visible segment is a
    # send on its own (`sendmail x; sudo x9 true`), that send is the reason,
    # and the ordinary wording must stay (Samu, #1523 review).
    heads = [h for toks in _both_readings(cmd) for h in _command_heads(toks)]
    return any(h is None for h in heads) and not any(
        h is not None and _head_is_send(h, 0) for h in heads)


# Issue #1853, the heredoc form: the segmenter drops every heredoc BODY (it is data
# to the shell), but when the command that opens it is an interpreter
# (`python3 - <<'PY'`, `node <<EOF`) the body IS the program, and a send in it went
# unseen. The opening line is read up to its `<<`; when its last command word there
# is python/node-ish, the body is judged with the -c / -e code rule. A heuristic
# of the same naive class as the -c rule (see the boundary note above).
# NARROWED (Geri's #1855 review, a 14-day replay: 1 real catch, 17 false): inside a heredoc
# body the program is mostly PROSE that a script writes (an hourly report whose text held a
# card id with SENDMAIL in it, next to `subprocess`). So the exec + sender-literal half of the
# code rule takes the literal here only as a lowercase, QUOTED command word: a string that
# starts with sendmail/msmtp/swaks or ends a path in send.py, as an argv item or an os.system
# command is written. The real catch (`['python3', '.../send.py', '--to', ...]`) keeps it.
# Development heredocs that patch or test the gates, and mention `import send` in a string,
# still hit the module rule: that is the price of a naive rule, accepted.
# NOT COVERED, named so nobody counts them as covered: a program the classifier never reads --
# `python3 /tmp/x.py`, `python3 < /tmp/x.py`, `cat /tmp/x.py | python3 -`, and
# `python3 -c "exec(open('/tmp/x.py').read())"`; also a here-string fed to an interpreter
# (`python3 <<<'import send'`) and a CommonJS destructuring rename of the Graph sender
# (`const { sendMail: s } = require(...)`, the same for forwardMail).
# A heredoc fed to a SHELL (`bash <<EOF`, `sh -s <<EOF`) is a shell program: its body is
# judged with this classifier itself, one level deeper (Geri/Samu, #1855).
# WRITTEN, THEN RUN IN THE SAME COMMAND (Samu/Geri, #1855: two of the three real gate-passing
# sends in the sample had this shape): `cat > $S/x.py <<'EOF' ... EOF; python3 $S/x.py`. When a
# heredoc writes a file (`cat > P <<TAG` or `cat <<TAG > P`) and the same command runs an
# interpreter or a shell on the same path token P, the body is judged as if it had been fed to
# that program directly. The match is by the exact token: `./x.py` and `x.py` are different. A
# file written by one Bash call and run by ANOTHER stays out of reach (named above).
# PIPED (Samu/Geri, #1855): `cat <<'EOF' | bash` or `| python3 -` hands the body to the
# program through the pipe on the heredoc's opening line, and it is judged the same way.
_HEREDOC_SENDER_ARGV = re.compile(r"""['"](?:[^'"\s]*/)?(?:sendmail|msmtp|swaks|send\.py)(?=['"\s])""")
# card 6d637454 (N1, F1j): in a JS / node body a backtick opens the literal too -- a template string (Bun.$`sendmail x`,
# zx $`...`, execa(`...`)). Only there: in a Python body a backticked word is prose (a comment, a docstring). FIX1 (BN1 / E1): the
# backtick form is read on the body with its comments blanked (a backticked word in a // or /* */ comment is prose); a regex literal holding
# a quote can shift that scan (stated limit of the lexer).
_HEREDOC_SENDER_ARGV_JS = re.compile(r"""['"`](?:[^'"`\s]*/)?(?:sendmail|msmtp|swaks|send\.py)(?=['"`\s])""")


def _heredoc_body_sends(body: str, lang=None) -> bool:
    if _heredoc_body_sends_raw(body, lang):   # NFKCPYIDENT1116 (card 9b8e0141)
        return True
    b = _bom_variant(body)   # card 1db8bc72 (M3)
    if b is not None and _heredoc_body_sends_raw(b, lang):
        return True
    n = _nfkc_variant(body, lang)
    return n is not None and _heredoc_body_sends_raw(n, lang)


def _heredoc_body_sends_raw(body: str, lang=None) -> bool:
    masked = _mask_prose_literals(body, lang)
    if _CODE_EXECISH.search(masked) and _code_gog_sends(body):
        _GOG_SEEN[0] = True   # card f2d5627b (N2): recorded before the early return below; the verdict is unchanged
    if _CODE_SEND.search(masked) or _CODE_SEND_MODULE.search(masked) or _string_code_sends(masked, body):
        return True
    return bool(_CODE_EXECISH.search(masked) and (_HEREDOC_SENDER_ARGV.search(body) or (lang == "js" and _HEREDOC_SENDER_ARGV_JS.search(_mask_prose_literals(body, "js", True))) or _code_gog_sends(body)))


def _lang_of(prog: str):
    """The masking language of an interpreter (MAILGATEHEREDOCFP1027): python, a JS runtime, else none."""
    prog = _basename(prog)
    if _PYTHON.match(prog):
        return "py"
    return "js" if _NODEISH.match(prog) else None


# CCDA9C57 (N4b, root cause H1): the shell is a WHOLE word -- `\b` took a path component such as
# `scripts/hooks/bash-egress-parser.mjs` on the opener line for a shell and judged a JS body as a script.
#
# CCDA9C57-R1 (A1, B2): the head may hold other redirects (`bash 2</dev/null <<"EOF"`), a redirect or a quote
# glued to the shell word (`bash>log <<EOF`, `bash"" <<EOF`): only a word CONTINUATION ends the word
# (`bash-egress-parser.mjs`, `bash.sh`, `bash2`). `source F` / `. F` read a heredoc the same way when F is stdin.
_HEREDOC_SHELL = re.compile(r"(?:^|[\s;&|(])['\"]*(?:\S*/)?(?:bash|sh|zsh|dash|ksh|mksh|csh|tcsh|fish)(?![\w.+-])[^\n]*$", re.I)
_HEREDOC_SOURCE = re.compile(r"(?:^|[;&|(])[ \t]*(?:source|\.)[ \t]+[^\n]*$")
_HEREDOC_INTERP = re.compile(
    r"(?:^|[\s;&|(])(?:\S*/)?(python3?(?:\.\d+)?|node(?:js)?|tsx|ts-node|deno|bun|zx)\b[^\n<]*$", re.I
)
# 9593e4c5 (T6, BE-1 B1): python2 / pypy are a SECOND reading, never a name in the two patterns that pick the body's language: there
# `python2 a.py; tsx - <<EOF` read the JS body as Python and lost the base's deny. _HEREDOC_INTERP_PY2 / _HEREDOC_PIPE_PY2 only add a send.
_HEREDOC_INTERP_PY2 = re.compile(r"(?:^|[\s;&|(])(?:\S*/)?(?:python2(?:\.[0-9]+)?|pypy[23]?(?:\.[0-9]+)?)\b[^\n<]*$", re.I)


# s6 (s4a review F4/F5), s7 (s6 review N1-N4): the consumer after the pipe may sit in a group or subshell opened on the
# same line (`| ( bash )`, `| { bash; }`) and behind exec / command / env / sudo / doas / nice / nohup / time / timeout /
# stdbuf with their options, an assignment prefix (`x=1 bash`), or be quoted or escaped (`"bash"`, `b\ash`); `$SHELL` /
# `${SHELL}` is a shell too. Matched on the line with its quotes and backslashes removed (_heredoc_pipe). The classes are
# explicit and identical in both twins (no \w, \d, \b or bare \s: those differ between Python and JS), and no prefix item
# crosses a `|`, so a run of pipes is not rescanned from every pipe. s7-r1: the consumer's path prefix stops only at a
# bash blank (space, tab, newline) or a `|`, because bash keeps U+FEFF, \x1c-\x1f, \x85 and the other Unicode spaces
# inside a word (`| /x<U+FEFF>/bash` runs a shell); its first character is no separator, which keeps it linear.
# More than 16 prefix items is read as a shell (fail-closed: past the bound the consumer is out of sight). Built from one source string; mirrored in email-send-gate.mjs.
_HEREDOC_PIPE = re.compile(r"\|&?[\s\x1c-\x1f\x85\ufeff]*(?:[({][\s\x1c-\x1f\x85\ufeff]*|(?:exec|command|env|sudo|doas|nice|nohup|time|stdbuf|timeout(?:[\s\x1c-\x1f\x85\ufeff]+-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+[^\s\x1c-\x1f\x85\ufeff|0-9-][^\s\x1c-\x1f\x85\ufeff|]*)?){0,4}(?:[\s\x1c-\x1f\x85\ufeff]+[0-9][^\s\x1c-\x1f\x85\ufeff|]*){1,2}|[^\s\x1c-\x1f\x85\ufeff|=;&()<>]+=[^\s\x1c-\x1f\x85\ufeff|]*|-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+(?!-)[^\s\x1c-\x1f\x85\ufeff|;&()<>]+)?)[\s\x1c-\x1f\x85\ufeff]+){0,16}(?:(?:[^\s\x1c-\x1f\x85\ufeff|][^ \t\n|]*)?/)?(python3?(?:\.[0-9]+)?|node(?:js)?|tsx|ts-node|deno|bun|zx|bash|sh|zsh|dash|ksh|mksh|csh|tcsh|fish|at|batch|su|ksu|runuser)(?![A-Za-z0-9_])", re.I)
_HEREDOC_PIPE_PY2 = re.compile(r"\|&?[\s\x1c-\x1f\x85\ufeff]*(?:[({][\s\x1c-\x1f\x85\ufeff]*|(?:exec|command|env|sudo|doas|nice|nohup|time|stdbuf|timeout(?:[\s\x1c-\x1f\x85\ufeff]+-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+[^\s\x1c-\x1f\x85\ufeff|0-9-][^\s\x1c-\x1f\x85\ufeff|]*)?){0,4}(?:[\s\x1c-\x1f\x85\ufeff]+[0-9][^\s\x1c-\x1f\x85\ufeff|]*){1,2}|[^\s\x1c-\x1f\x85\ufeff|=;&()<>]+=[^\s\x1c-\x1f\x85\ufeff|]*|-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+(?!-)[^\s\x1c-\x1f\x85\ufeff|;&()<>]+)?)[\s\x1c-\x1f\x85\ufeff]+){0,16}(?:(?:[^\s\x1c-\x1f\x85\ufeff|][^ \t\n|]*)?/)?(python2(?:\.[0-9]+)?|pypy[23]?(?:\.[0-9]+)?)(?![A-Za-z0-9_])", re.I)
_HEREDOC_PIPE_VAR = re.compile(r"\|&?[\s\x1c-\x1f\x85\ufeff]*(?:[({][\s\x1c-\x1f\x85\ufeff]*|(?:exec|command|env|sudo|doas|nice|nohup|time|stdbuf|timeout(?:[\s\x1c-\x1f\x85\ufeff]+-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+[^\s\x1c-\x1f\x85\ufeff|0-9-][^\s\x1c-\x1f\x85\ufeff|]*)?){0,4}(?:[\s\x1c-\x1f\x85\ufeff]+[0-9][^\s\x1c-\x1f\x85\ufeff|]*){1,2}|[^\s\x1c-\x1f\x85\ufeff|=;&()<>]+=[^\s\x1c-\x1f\x85\ufeff|]*|-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+(?!-)[^\s\x1c-\x1f\x85\ufeff|;&()<>]+)?)[\s\x1c-\x1f\x85\ufeff]+){0,16}\$(?:SHELL(?![A-Za-z0-9_])|\{SHELL\})")
_HEREDOC_PIPE_OVER = re.compile(r"\|&?[\s\x1c-\x1f\x85\ufeff]*(?:[({][\s\x1c-\x1f\x85\ufeff]*|(?:exec|command|env|sudo|doas|nice|nohup|time|stdbuf|timeout(?:[\s\x1c-\x1f\x85\ufeff]+-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+[^\s\x1c-\x1f\x85\ufeff|0-9-][^\s\x1c-\x1f\x85\ufeff|]*)?){0,4}(?:[\s\x1c-\x1f\x85\ufeff]+[0-9][^\s\x1c-\x1f\x85\ufeff|]*){1,2}|[^\s\x1c-\x1f\x85\ufeff|=;&()<>]+=[^\s\x1c-\x1f\x85\ufeff|]*|-[^\s\x1c-\x1f\x85\ufeff|]+(?:[\s\x1c-\x1f\x85\ufeff]+(?!-)[^\s\x1c-\x1f\x85\ufeff|;&()<>]+)?)[\s\x1c-\x1f\x85\ufeff]+){17}", re.I)
_HEREDOC_UNQUOTE = re.compile(r"[\"'\\]")


def _heredoc_pipe(src: str):
    """s6/s7: the shell or interpreter a here-doc is piped into, read with quotes and backslashes removed; returns the
    match and the line it indexes. `$SHELL` reads as bash with its arguments; past the prefix bound as a bare bash (its
    words are not trusted to name a script file). Mirrored in email-send-gate.mjs (heredocPipe)."""
    s = _HEREDOC_UNQUOTE.sub("", src)
    m = _HEREDOC_PIPE.search(s)
    if m:
        return m, s
    v = _HEREDOC_PIPE_VAR.search(s)
    if v:
        s = "| bash" + s[v.end():]
        return _HEREDOC_PIPE.search(s), s
    if _HEREDOC_PIPE_OVER.search(s):
        return _HEREDOC_PIPE.search("| bash"), "| bash"
    wm, wt = _heredoc_pipe_walk(src)   # BE B4: the walk reads the quotes itself (`flock "/tmp/a b" bash`)
    return (wm, wt) if wm else (None, s)


# 42d8f042 (N1): the consumer of a heredoc or a pipe behind a wrapper the _HEREDOC_PIPE prefix does not name
# (`| caffeinate bash`, `| flock -w 5 /tmp/l bash`, `| arch -arm64 bash`), and a shell variable / `sudo -s` / `su` as the
# consumer. ONE linear word walk per pipe segment, run after the three regexes; it only reads A as D. The steps are the
# _WRAPPERS rows (not widened: the head walk is global) plus the table below, which only this walk reads. xargs and
# watch do not hand their stdin to the command, so `| xargs bash` stays no shell. Lookups (`command -v`, `xcrun --find`,
# `sudo -l`) run nothing. Table: name -> (option words that take a value, positional words before the command).
# Mirrored in email-send-gate.mjs (CONSUMER_WRAPPERS_EXTRA / consumerWalk / heredocPipeWalk).
_CONSUMER_WRAPPERS_EXTRA = {
    "arch": (("-arch", "-d", "-e"), 0),
    "taskset": ((), 1),
    "chroot": (("-u", "-g", "-G", "--userspec", "--groups"), 1),
    "xcrun": (("-sdk", "--sdk", "-toolchain", "--toolchain"), 0),
    "sandbox-exec": (("-f", "-n", "-p", "-D"), 0),
    "taskpolicy": (("-d", "-g", "-c", "-t", "-l", "-p"), 0),
}
_CONSUMER_LOOKUP = ("--find", "-f", "--help", "-h", "--version", "--kill-cache")
_CONSUMER_NO_STDIN = ("xargs", "watch")
_CONSUMER_STEPS = 16
_SHELL_VAR_WORD = re.compile(r"\$(?:(?:BASH|0|SHELL|ZSH_NAME|ZSH_ARGZERO)|\{(?:BASH|0|SHELL|ZSH_NAME|ZSH_ARGZERO)(?::?[-=?+][^}]*)?\})")
_CONSUMER_WORD = re.compile(r"[^\s\x1c-\x1f\x85\ufeff]+")
_CONSUMER_SEG_END = re.compile(r"[|;&<>]")
_FD_WORD = re.compile(r"(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})\Z")   # ASCII only, as the JS \w (BE B6)
_CONSUMER_REDIR = re.compile(r"(?:[0-9]+|\{[A-Za-z_]\w*\})?[<>]|&>")


def _shell_var_word(w: str) -> bool:
    return _SHELL_VAR_WORD.fullmatch(w) is not None


def _bash_alias_heads(heads):
    for h0 in heads:
        yield h0
        if h0 and _shell_var_word(h0[0]):
            yield ["bash"] + list(h0[1:])


# card 687fe463 (BE B4): the words of s[start:end] as the shell reads them: quotes and backslashes resolved, a quoted blank stays
# inside its word. One linear pass; [(index of the first char, text)]. The blank set is the union of the JS and the python
# whitespace classes (mirrors consumerWords).
_CONSUMER_BLANK = re.compile("[\\s\\x1c-\\x1f\\x85\\ufeff]")
# the whitespace class of the JS `\s`, for the glued-fd test (BE B6): not python's str.isspace
_JS_SPACE = re.compile("[\\t\\n\\v\\f\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff]")


def _consumer_words(s, start=0, end=None):
    """Card 354b8fc7 S2/S3 (B9): inside double quotes a backslash escapes only `"`, `\\`, `$`, backtick and a newline (the
    others keep it), so `"a\\" b"` is ONE word; a backslash-newline (a line continuation) outside single quotes is no text."""
    end = len(s) if end is None else end
    out, i = [], start

    def cont(k):   # a line continuation at k
        return s[k] == "\\" and k + 1 < end and s[k + 1] == "\n"

    while i < end:
        while i < end and (_CONSUMER_BLANK.match(s[i]) or cont(i)):
            i += 1 if _CONSUMER_BLANK.match(s[i]) else 2
        if i >= end:
            break
        first, text = i, []
        while i < end and not _CONSUMER_BLANK.match(s[i]):
            c = s[i]
            if c == "'":
                e = s.find(c, i + 1, end)
                stop = end if e < 0 else e
                text.append(s[i + 1:stop])
                i = stop + 1
            elif c == '"':
                k = i + 1
                while k < end and s[k] != '"':
                    if s[k] == "\\" and k + 1 < end:
                        d = s[k + 1]
                        if d == "\n":
                            k += 2
                            continue
                        if d in '"\\$`':
                            text.append(d)
                            k += 2
                            continue
                    text.append(s[k])
                    k += 1
                i = k + 1
            elif cont(i):
                i += 2
            elif c == "\\" and i + 1 < end:
                text.append(s[i + 1])
                i += 2
            else:
                text.append(c)
                i += 1
        out.append((first, "".join(text)))
    return out


def _consumer_seg_end(s, start, aware, ops="|;&<>"):
    """The index of the first `[|;&<>]` (_heredoc_rest_consumer: also `(`) at or after `start` that no quote or backslash
    hides, else len(s). Read IN ADDITION to the plain reading by the callers (the union only turns A into D); an
    unterminated quote hides the rest. Mirrors consumerSegEnd."""
    n, i = len(s), start
    while i < n:
        c = s[i]
        if aware and c == "\\":
            i += 2
            continue
        if aware and c == "'":
            e = s.find("'", i + 1)
            if e < 0:
                return n
            i = e + 1
            continue
        if aware and c == '"':
            k = i + 1
            while k < n and s[k] != '"':
                k += 2 if s[k] == "\\" else 1
            if k >= n:
                return n
            i = k + 1
            continue
        if c in ops:
            return i
        i += 1
    return n


def _logical_head(cmd, at, ops_restart=True, keep_esc=True, tick_restart=False, tick_swallow=False):
    """The logical line before index `at`: the physical lines joined across the backslash-newline continuations bash removes
    before it reads words (kept inside single quotes), so `sudo -s \\<nl><<'EOF'` has its head on one line. Mirrors logicalHead."""
    ls = cmd.rfind("\n", 0, at) + 1
    while ls >= 2:
        b = ls - 2
        while b >= 0 and cmd[b] == "\\":
            b -= 1
        if (ls - 2 - b) % 2 == 0:   # an even run of backslashes before the newline escapes itself
            break
        ls = cmd.rfind("\n", 0, ls - 2) + 1
    s = cmd[ls:at]
    out, q, i = [], "", 0
    esc = False   # the last char kept was the target of a backslash (`a\\ #b` is one word)
    ticks, tick_at = 0, -1   # card ae8e5d42: unquoted, unescaped backticks kept so far; len(out) right after the last one
    while i < len(s):
        c = s[i]
        was_esc, esc = esc, False
        if q == "'":
            out.append(c)
            if c == "'":
                q = ""
        elif c == "\\":
            if s[i + 1:i + 2] == "\n":
                i += 2
                esc = keep_esc and was_esc   # card 1698c329 (BE5): the join keeps `a\ ` + `#x` one word; keep_esc False = base (BE6)
                continue
            out.append(s[i:i + 2])
            esc = True
            i += 2
            continue
        elif q == '"':
            out.append(c)
            if c == '"':
                q = ""
        else:
            # Card 354b8fc7 (B12): a `#` at a word start outside quotes opens a comment that a backslash-newline does NOT
            # continue: the line it ends is the end of the comment, so the head restarts after that newline (only when one follows).
            # Card 1698c329 (B15): an unquoted operator ends a word too, so a `#` glued to `;`, `&`, `|`, `(`, `)`, `<` or `>`
            # (`echo a;# x \`) is a word start as well (only with ops_restart; the caller judges both readings). Twin: logicalHead.
            # Card ae8e5d42: with tick_restart, a `#` right after an OPENING backtick is a word start too (a closing one is
            # not); a head of its own, the caller judges it in addition. Twin: logicalHead.
            if c == "#" and not was_esc and (not out or out[-1][-1:] in (" \t;&|()<>" if ops_restart else " \t")
                                             or (tick_restart and ticks % 2 == 1 and len(out) == tick_at)):
                # card 5765f191 (V10): inside an opened backtick bash removes the backslash-newline before it reads the comment,
                # so the comment runs on to the heredoc opener and swallows it: tick_swallow reports that reading as None.
                if tick_swallow and ticks % 2 == 1:
                    return None
                k = s.find("\n", i)
                if k >= 0:
                    out, q, i = [], "", k + 1
                    ticks, tick_at = 0, -1
                    continue
            if c in "'\"":
                q = c
            out.append(c)
            if c == "`":
                ticks += 1
                tick_at = len(out)
        i += 1
    return "".join(out)


def _physical_head(cmd, at):
    """The physical line before index `at` (what the head was before the continuation join). Judged IN ADDITION to
    _logical_head (card 354b8fc7 B12): the union only turns an A into a D. Mirrors physicalHead."""
    return cmd[cmd.rfind("\n", 0, at) + 1:at]


_REDIR_OP_ONLY = re.compile(r"(?:[0-9]+|\{[A-Za-z_]\w*\}|&)?(?:>>?[&|]?|<<<|<<-?|<[&>]?)")


def _command_words(seg):
    """Card 354b8fc7 (B13): the words of a command segment without its redirections (`>f`, `2>/dev/null`, `<f`, `2>&1`, `&>f`,
    `> f`, `<<EOF`): a word that starts with an unquoted redirection operator is dropped, and when it is only the operator the
    next word (its target) too. Mirrors commandWords."""
    ws = _consumer_words(seg)
    out, k = [], 0
    while k < len(ws):
        idx, text = ws[k]
        if seg[idx:idx + 1] not in ("'", '"', "\\") and _CONSUMER_REDIR.match(text):
            if _REDIR_OP_ONLY.fullmatch(text):
                k += 1
            k += 1
            continue
        out.append(text)
        k += 1
    return out


def _fd_glued(ws, seg):
    '''The last word of a segment is the fd of a redirection glued to its operator (`2>&1`, `0<<EOF`, `{fd}>f`).'''
    return bool(ws) and not _JS_SPACE.fullmatch(seg[-1:]) and _FD_WORD.match(ws[-1]) is not None


def _heredoc_rest_consumer(head, opener, delim):
    '''BE B2: a shell the heredoc feeds when the heredoc stands BEFORE the command word (`<<'EOF' su u`, `0<<'EOF' sudo -s 2>f`):
    the words after the delimiter, up to the first redirection, read by _consumer_walk. Card 354b8fc7 S2/S3 (B7): the heredoc
    is a redirection, not a word, so the words in front of it and behind it are ONE command (`sudo <<'EOF' -s`,
    `A=1 <<'EOF' sudo -s`); a plain command word in front (`cat <<EOF -n`) still ends the walk as no shell. Read with the
    quote-aware segment end and, in addition, the plain one. Mirrors heredocRestConsumer.'''
    # find, not index: the shell reading's delimiter has its quotes removed (`<<'E'X` -> EX) and may not be in the opener
    rest = opener[opener.find(delim) + len(delim):]
    if rest[:1] in ("'", '"'):
        rest = rest[1:]
    for aware, redir in ((True, False), (True, True), (False, False), (False, True)):
        # Card 354b8fc7 (B13): the second reading keeps the redirections in front of the heredoc in the command
        # (`>f <<'EOF' sudo -s`) and drops their words, so they do not cut the command in two; the `&` of `2>&1` / `&>f` is no separator there.
        ops = "|;&(" if redir else "|;&<>("

        def seg_end(txt, frm):
            e = _consumer_seg_end(txt, frm, aware, ops)
            while redir and e < len(txt) and txt[e] == "&" and (txt[e - 1:e] in (">", "<") or txt[e + 1:e + 2] == ">"):
                e = _consumer_seg_end(txt, e + 1, aware, ops)
            return e
        at = 0
        e = seg_end(head, 0)
        while e < len(head):
            at = e + 1
            e = seg_end(head, at)
        last = head[at:]
        hw = _command_words(last) if redir else [w for _, w in _consumer_words(last)]
        if _fd_glued(hw, last):
            hw.pop()
        # Card 354b8fc7 (B14): the second reading drops the redirections behind the heredoc too (`<<'EOF' >f sudo -s`,
        # `<<'EOF' sudo >f -s`, `<<'EOF' 2>/dev/null sudo -s`): the segment is not cut at them, their words are skipped.
        cut = seg_end(rest, 0) if redir else _consumer_seg_end(rest, 0, aware)
        seg = rest[:cut]
        ws = _command_words(seg) if redir else [w for _, w in _consumer_words(seg)]
        if not redir and cut < len(rest) and rest[cut] in ("<", ">") and _fd_glued(ws, seg):
            ws.pop()
        allw = hw + ws
        found = _consumer_walk(allw) if allw else None
        if found and _WRAPPER_SHELL.match(found[0]):
            return " ".join(allw[found[1]:])
    return None


def _consumer_direct(words, k):
    """The consumer at words[k] itself (no wrapper step): (program, index after it) or None."""
    if k >= len(words):
        return None
    base = _basename(words[k])
    if _WRAPPER_SHELL.match(base):
        return base, k + 1
    if _shell_var_word(words[k]):
        return "bash", k + 1
    return (base, k + 1) if _lang_of(base) else None


def _consumer_walk(words):
    """(program, index of the first argument word) of the shell or interpreter that reads a stdin through the wrappers
    at the start of `words` (a segment's words), or None. A shell variable reads as bash; `sudo -s` and `su` as a bash
    with no arguments (the index is len(words)). Past _CONSUMER_STEPS wrappers the consumer is out of sight: a shell."""
    n, i, steps, first = len(words), 0, 0, True
    while i < n and not words[i].lstrip("({"):
        i += 1
    while i < n:
        w = words[i].lstrip("({") if first else words[i]
        first = False
        if _ENV_ASSIGN.match(w):
            i += 1
            continue
        d = _consumer_direct([w], 0)
        if d:
            return d[0], i + 1
        base = _basename(w)
        spec, ex = _WRAPPERS.get(base), _CONSUMER_WRAPPERS_EXTRA.get(base)
        if base in _CONSUMER_NO_STDIN or (spec is None and ex is None and base != "su"):
            return None
        steps += 1
        if steps > _CONSUMER_STEPS:
            return "bash", n
        j = i + 1
        if base == "su":
            for t in words[j:]:
                if t in ("--help", "--version") or t.startswith("--command") or (
                        t.startswith("-") and not t.startswith("--") and any(c in t for c in "cVh")):
                    return None
            k = j   # N2: the operands after the user are the script of the shell (`su user script.sh`)
            while k < n and words[k].startswith("-"):
                k += 2 if words[k] in ("-s", "-g", "-G", "--shell", "--group", "--supp-group") else 1
            return "bash", min(k + 1, n)
        if base in ("sudo", "doas"):   # card 687fe463 (U1): doas -s / -i reads the heredoc like sudo -s
            shell = False
            while j < n:
                t = words[j]
                if t == "--":
                    j += 1
                    break
                if not (t.startswith("-") and len(t) > 1):
                    break
                if t.startswith("--"):
                    nm = _sudo_long_resolve(t[2:].split("=", 1)[0], base == "sudo")
                    if nm in ("list", "version", "help", "validate"):
                        return None
                    shell = shell or nm in ("shell", "login")
                    j += 2 if "=" not in t and nm is not None and nm in _SUDO_OPT_TABLE["sudo"]["long_val"] else 1
                    continue
                flags, value_next = _sudo_short_cluster(t, base == "sudo")   # the same cluster reader as _sudo_shell_head
                lf = _SUDO_OPT_TABLE["sudo" if base == "sudo" else "doas"]["list_forms"]
                if any(ch in lf for ch in flags):
                    return None
                shell = shell or any(ch in "si" for ch in flags)
                j += 2 if value_next else 1
            if shell:
                return ("bash", n) if j >= n else None
            i = j
            continue
        if spec is not None:
            short_val, long_val, pos = spec
            while j < n:
                t = words[j]
                if t == "--":
                    j += 1
                    break
                if t.startswith("--"):
                    if "=" in t:
                        j += 1
                    elif t[2:] in long_val:
                        j += 2
                    else:
                        for k in (j + 1, j + 2):   # an unknown long flag may or may not take a value: either reading
                            d = _consumer_direct(words, k)
                            if d:
                                return d
                        j += 1
                    continue
                if t.startswith("-") and len(t) > 1:
                    if base == "command" and ("v" in t or "V" in t):
                        return None
                    k = next((x for x, ch in enumerate(t[1:], 1) if ch in short_val), -1)
                    j += 2 if k == len(t) - 1 else 1
                    continue
                break
            i = j + pos
        else:
            valued, pos = ex
            while j < n:
                t = words[j]
                if t == "--":
                    j += 1
                    break
                if not (t.startswith("-") and len(t) > 1):
                    break
                if base == "xcrun" and (t in _CONSUMER_LOOKUP or t.startswith("--show-")):
                    return None
                j += 2 if t in valued else 1
            i = j + pos
    return None


def _heredoc_head_consumer(head: str):
    """42d8f042 (N2): the arguments of the shell that a heredoc opened on this line feeds (`$BASH <<EOF`, `sudo -s <<EOF`,
    `su - user <<EOF`), or None. One linear pass over the segments of the text before the heredoc, read by _consumer_walk."""
    for aware in (True, False):   # S2/S3 (B9): the quote-aware segment end first, the plain one in addition
        at = 0
        while True:
            e = _consumer_seg_end(head, at, aware)
            seg = head[at:e]
            sep = head[e] if e < len(head) else ""
            ws = [w for _, w in _consumer_words(seg)]
            if sep in ("<", ">", "") and _fd_glued(ws, seg):
                ws.pop()   # E1: the fd of a redirection glued to its operator (`2>&1`, `{fd}>f`) is no argument of the program
            found = _consumer_walk(ws) if ws else None
            if found and _WRAPPER_SHELL.match(found[0]):
                return " ".join(ws[found[1]:])
            if e >= len(head):
                break
            at = e + 1
    return None


def _heredoc_pipe_walk(s: str, name=_HEREDOC_PIPE):
    """The match and the line of the first pipe segment of `s` whose consumer _consumer_walk finds, as the text
    `| PROGRAM ARGS...` the callers read (the arguments are the line after the consumer, as in the $SHELL branch)."""
    pos = s.find("|")
    while pos >= 0:
        start = pos + 2 if s.startswith("&", pos + 1) else pos + 1
        # S2/S3 (B7a3): the quote-aware segment end (`flock "/tmp/a;b" bash`) first, the plain one in addition (it is never later)
        plain_end = _consumer_seg_end(s, start, False)
        for end in dict.fromkeys((_consumer_seg_end(s, start, True), plain_end)):
            ws = _consumer_words(s, start, end)
            texts = [w for _, w in ws]
            if end < len(s) and s[end] in "<>" and _fd_glued(texts, s[start:end]):
                texts.pop()   # BE B2: `| sudo -s 2>/dev/null`
            found = _consumer_walk(texts)
            if found and name.search("| " + found[0]):   # a program the pattern does not name (npx) must not rescan the line
                prog, k = found
                t = "| " + prog + " " + _HEREDOC_UNQUOTE.sub("", s[ws[k][0] if k < len(texts) else end:])
                m = name.search(t)
                if m:
                    return m, t
        pos = s.find("|", plain_end if plain_end > pos else pos + 1)
    return None, s


def _heredoc_pipe_py2(src: str) -> bool:
    """9593e4c5 (BE-1 B1): the body is piped into python2 / pypy (`cat <<EOF | pypy3 -`), judged in addition to _heredoc_pipe."""
    return bool(_HEREDOC_PIPE_PY2.search(_HEREDOC_UNQUOTE.sub("", src)) or _heredoc_pipe_walk(src, _HEREDOC_PIPE_PY2)[0])


# M-1 (b): an opening line that ends in a pipe (a trailing comment allowed), and what may sit between the closing
# marker and the consumer (blank lines, comment lines, a group opener, a backslash-newline)
_HEREDOC_PIPE_EOL = re.compile(r"(?<![|>])\|&?(?:[ \t]*#[^\n]*)?[ \t]*\Z")
_HEREDOC_AFTER = re.compile(r"(?:[ \t\n;(){}]|\\\n|#[^\n]*)*")
_HEREDOC_REDIRECT = re.compile(r"(?:^|[\s;&|(])(?:cat|tee)\b[^\n]*?(?:>>?|\btee(?:\s+-a)?)\s*(['\"]?)([^\s'\"<>;&|]+)\1")


def _written_then_run(cmd: str, written: dict, depth: int, names=None) -> bool:
    """A heredoc body written to a file that the same command then runs (see the note above)."""
    if not written:
        return False
    for toks in _both_readings(cmd):
        for head in _command_heads(toks):
            if not head:
                continue
            prog = _basename(head[0])
            args = [t for t in head[1:] if not t.startswith("-")]
            if prog.lower() == "npx" and args:
                args = args[1:]  # npx <runner> <file>
            if not args or args[0] not in written:
                continue
            body = written[args[0]]
            if (_PYTHON.match(prog) or _NODEISH.match(prog)) and _heredoc_body_sends(body, _lang_of(prog)):
                return True
            # CCDA9C57-R1 (A5): at the depth bound the written script is out of sight: a send (fail-closed)
            if _WRAPPER_SHELL.match(prog) and (depth >= 3 or is_send_invocation(body, _depth=depth + 1, _names=names)):
                return True
    return False


def _body_substitutions(body: str) -> list:
    """CCDA9C57 (D3): the inner command strings of the `$(...)` and backtick substitutions the
    shell RUNS in an unquoted heredoc body. A backslash escapes the next character (so `\\$(x)`
    is text); inside a `$(` the quotes are a new context and the parentheses are counted; an
    unterminated one runs to the end of the body (an unreadable one counts, never skipped).
    Nested substitutions stay inside their outer one: the recursion reads them. One pass over
    the body. Mirrored in email-send-gate.mjs (bodySubstitutions)."""
    out, i, n = [], 0, len(body)
    while i < n:
        ch = body[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "$" and body.startswith("$((", i) and _arith_expansion(body, i) is not None:
            # CCDA9C57-R1 (replay): arithmetic, not a command: read only what is nested in it
            end, inner = _arith_expansion(body, i)
            out.extend(_body_substitutions(inner))
            i = end
            continue
        if ch == "$" and i + 1 < n and body[i + 1] == "(":
            depth, j, iq = 1, i + 2, None
            while j < n and depth > 0:
                c = body[j]
                j += 1
                if iq:
                    if c == iq:
                        iq = None
                    continue
                if c in ("'", '"'):
                    iq = c
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
            inner = body[i + 2:j - 1] if depth == 0 else body[i + 2:j]
            if depth == 0 and _SUBST_UNSURE.search(inner):
                # CCDA9C57-R1 (A2): a case pattern `)` or a comment may have closed it early: judge to the end
                inner, j = body[i + 2:], n
            out.append(inner)
            i = j
            continue
        if ch == "`":
            j = i + 1
            while j < n and body[j] != "`":
                j += 2 if body[j] == "\\" else 1
            out.append(body[i + 1:min(j, n)])
            i = j + 1
            continue
        i += 1
    return out


# CCDA9C57 (N4b, root cause H2): `bash FILE args <<EOF` and `... <<EOF | bash FILE args` run FILE; the heredoc
# is that script's stdin DATA, not the program. A shell reads the program from stdin only without a script
# operand (bare `bash`, `bash -s`, `bash -`); `-c STR` is left as before (judged as a shell body).
_SHELL_OPT_WITH_ARG = frozenset(("-o", "+o", "-O", "+O", "--rcfile", "--init-file"))


def _after_first_word(text: str) -> str:
    """text without its first word and the separator characters before it."""
    parts = text.lstrip(" \t;&|(").split(None, 1)
    return parts[1] if len(parts) > 1 else ""


_STDIN_OPERAND = re.compile(r"/dev/stdin|/dev/fd/0+|/proc/(?:self|\d+|\$\$)/fd/0+")


def _stdin_operand_word(w: str) -> bool:
    """s5a-r2: is the word the stdin device? Quotes cut, `/./` and `//` folded, then the path normalised (`..` resolved:
    `/dev/fd/../fd/0`, `/dev/../dev/stdin`). Mirrored in email-send-gate.mjs (stdinOperandWord)."""
    w = re.sub(r"/+", "/", w.replace("/./", "/").strip("'\""))
    return _STDIN_OPERAND.fullmatch(os.path.normpath(w) if w.startswith("/") else w) is not None


_REDIRECT_WORD = re.compile(r"(?:\d*|&)(?:<<?<?|>>?!?|>&|<&|<>|>\|)(.*)\Z", re.S)   # ZSHCLOBBER1116 (card 36478d30): `>!` / `>>!`


def _shell_runs_script_file(rest: str) -> bool:
    """True when the arguments of a shell (the text after the shell word) name a script file.
    CCDA9C57-R1: a redirection (`2</dev/null`, `>log`, `2> log`) is no operand, and the stdin device
    (`/dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`) as operand is the heredoc itself: the program."""
    cut = re.search(r"[;&|)]", rest)
    words = (rest[:cut.start()] if cut else rest).split()
    return _shell_runs_script_words(words, 0)


def _shell_runs_script_words(words, i: int) -> bool:
    while i < len(words):
        w = words[i]
        rd = _REDIRECT_WORD.match(w)
        if rd:
            if not rd.group(1) and re.fullmatch(r"(?:\d*|&)>>?!", w):
                # ZSHCLOBBER1116 r2 (BE-B1): bare >! read both ways (zsh 2 words, bash 1 word)
                return _shell_runs_script_words(words, i + 2) or _shell_runs_script_words(words, i + 1)
            i += 1 if rd.group(1) else 2   # a bare operator takes the next word as its target
            continue
        if w in ("-", "-s"):
            return False
        if w == "--":
            return i + 1 < len(words)
        if w in _SHELL_OPT_WITH_ARG:
            i += 2
            continue
        if w[:1] in ("-", "+") and len(w) > 1:
            if w[0] == "-" and not w.startswith("--") and ("s" in w[1:] or "c" in w[1:]):
                return False
            i += 1
            continue
        return not _stdin_operand_word(w)
    return False


_WORD_RULES = [True]   # False while the stdin DATA of a script file is judged: R1 (a literal name) reads it, the strict R2 does not


def _body_sends(body: str, depth: int, names, is_data: bool) -> bool:
    """A heredoc body handed to a shell: judged as a shell program, one level deeper. When the shell runs a
    script FILE the body is that script's stdin DATA (H2): the older rules and R1 (a name assigned a literal)
    still read it, as before this node, but the strict R2 (N3) does not -- prose with a variable that is
    runtime-valued, or with a braced expression, is no program word."""
    if not is_data:
        return is_send_invocation(body, _depth=depth + 1, _names=names)
    prev = _WORD_RULES[0]
    _WORD_RULES[0] = False
    try:
        return is_send_invocation(body, _depth=depth + 1, _names=names)
    finally:
        _WORD_RULES[0] = prev


def _heredoc_body_unsure(m, body: str, names) -> bool:
    """s5b: the body of an UNQUOTED here-doc that a shell reads as its program expands its parameters first: one the line does
    not assign (`bash <<EOF\\n$1\\nEOF`) is a text made at run time, no literal (_param_uncertain). A quoted marker is literal."""
    return not _HEREDOC_QUOTED.match(m.group(1)) and _param_uncertain(body, names, True)


def _heredoc_program_sends(cmd: str, depth: int = 0, names=None) -> bool:
    written = {}
    # CCDA9C57 (D3): the shell runs the substitutions of an UNQUOTED heredoc body, so each is
    # a command one level deeper; a quoted marker's body is data. All of the command's bodies go
    # in ONE nested call (no per-heredoc rescans). At the depth bound they are out of sight, so
    # they count as a send, like a shell body there (addition B, fail-closed).
    subs = []
    for m in _heredoc_quoted_matches(cmd):
        if not _HEREDOC_QUOTED.match(m.group(1)):
            subs += _body_substitutions(cmd[m.end(1) + 1:m.end() - len(m.group(2))])
    if subs and (depth >= 3 or is_send_invocation("\n".join(subs), _depth=depth + 1, _names=names)):
        return True
    for m in _heredoc_quoted_matches(cmd):
        opener = cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start()] + m.group(1)
        w = _HEREDOC_REDIRECT.search(opener)
        if w:
            written[w.group(2)] = cmd[m.end(1) + 1:m.end() - len(m.group(2))]
        src = m.group(1)
        piped, psrc = _heredoc_pipe(src)
        if not piped and _HEREDOC_PIPE_EOL.search(src):
            # M-1 (b): the pipe ends the opening line, so the command after the body is its consumer
            # (`cat <<EOF |<nl>BODY<nl>EOF<nl>bash`, also as `( bash )` / `{ bash; }`): the body is its stdin
            at = _HEREDOC_AFTER.match(cmd, m.end()).end()
            eol = cmd.find("\n", at)
            src = "| " + cmd[at:len(cmd) if eol < 0 else eol]
            piped, psrc = _heredoc_pipe(src)
        if piped:
            pbody = cmd[m.end(1) + 1:m.end() - len(m.group(2))]
            # card 4637a9ac (M4d N2): `cat <<EOF | at now`, `| su x`: the body is the shell text the runner reads (additive)
            if _STDIN_RUNNER.match(piped.group(1).lower()) and _runner_body_sends(
                    m, pbody, piped.group(1), re.split(r"[;&|)]", psrc[piped.end(1):])[0].split(), depth, names):
                return True
            if _WRAPPER_SHELL.match(piped.group(1)):
                # CCDA9C57-R1 (A5): at the depth bound the body is out of sight: a send (fail-closed)
                data = _shell_runs_script_file(psrc[piped.end(1):])
                if not data and _heredoc_body_unsure(m, pbody, names):
                    return True   # s5b
                if depth >= 3 or _body_sends(pbody, depth, names, data):
                    return True
            elif _heredoc_body_sends(pbody, _lang_of(piped.group(1))):
                return True
        # 9593e4c5 (BE-1 B1): the same line, or the line after the body when the pipe ends the opener, read for python2 / pypy
        py2 = _heredoc_pipe_py2(m.group(1))
        if not py2 and _HEREDOC_PIPE_EOL.search(m.group(1)):
            at = _HEREDOC_AFTER.match(cmd, m.end()).end()
            eol = cmd.find("\n", at)
            py2 = _heredoc_pipe_py2("| " + cmd[at:len(cmd) if eol < 0 else eol])
        if py2 and _heredoc_body_sends(cmd[m.end(1) + 1:m.end() - len(m.group(2))], "py"):
            return True
        if _HEREDOC_PIPE_EOL.search(m.group(1)):
            # card 99a5dd62 (R3b): the consumer after the body read over its backslash-newlines with the escape-aware runner
            # words (`EOF` NL `A=a\ \` NL `#x \` NL `at \` NL `now`), in addition to the one-line reading above
            rc = _heredoc_runner_words_esc(_joined_line(cmd, _HEREDOC_AFTER.match(cmd, m.end()).end()))
            if rc is not None and _runner_body_sends(m, cmd[m.end(1) + 1:m.end() - len(m.group(2))], rc[0], rc[1], depth, names):
                return True
        body = cmd[m.end(1) + 1:m.end() - len(m.group(2))]
        # S2/S3 (B7 g5): the continuation lines in front of the opener belong to its head. Card 354b8fc7 (B12): the physical line is
        # judged IN ADDITION (the union only turns an A into a D), so a line the join cannot read right is still read as on the base.
        # Card 1698c329 (B15, BE4 F1): the operator-glued comment restart is judged IN ADDITION to the old logical head too: the
        # scanner cannot tell a comment from a `#` bash reads as a pattern (`[[ a =~ (x|#y) ]]`, `@(a|#b)`), so neither reading wins.
        # BE6: the base escape reading (flag dropped at a joined newline) is a 4th head, so `A=a\ \` NL `#x \` NL `at \` keeps `at`.
        heads = dict.fromkeys((_logical_head(cmd, m.start(), False, False), _logical_head(cmd, m.start(), False), _logical_head(cmd, m.start()),
                               _physical_head(cmd, m.start())))
        # card ae8e5d42: the reading where a `#` glued to an opening backtick opens a comment is one more head, in addition
        heads.setdefault(_logical_head(cmd, m.start(), True, True, True))
        # card 5765f191 (V10): a comment inside an opened backtick swallows the opener (`echo `#x \` NL `cat <<'EOF'`), so the
        # body lines run as commands: judged as a shell body, in addition
        if _logical_head(cmd, m.start(), True, True, True, True) is None:
            data = _shell_runs_script_file("")
            if (not data and _heredoc_body_unsure(m, body, names)) or depth >= 3 or _body_sends(body, depth, names, data):
                return True
        # card 99a5dd62 (R2): the command after an opening backtick is one more head (`echo `at now <<EOF`), in addition
        for h in list(heads):
            t = _open_tick_tail(h)
            if t is not None:
                heads.setdefault(t)
        # card 99a5dd62 (BE-A 4a): the command after its opening reserved words is one more head (`! sudo -s <<EOF`), in addition
        for h in list(heads):
            t = _lead_tail(h)
            if t is not None:
                heads.setdefault(t)
        # card 83c66886: the same cut at the escape- and quote-aware command boundary, in addition (`! A="a;b" sudo -s`)
        for h in list(heads):
            t = _lead_tail_esc(h)
            if t is not None:
                heads.setdefault(t)
        for head in heads:
            interp = _HEREDOC_INTERP.search(head)
            if interp and _heredoc_body_sends(body, _lang_of(interp.group(1))):
                return True
            if _HEREDOC_INTERP_PY2.search(head) and _heredoc_body_sends(body, "py"):   # 9593e4c5 (BE-1 B1)
                return True
            # CCDA9C57-R1 (A1, A5): a shell, `source` or `.` reads the body as a program (unless it runs a script
            # file); at the depth bound the body is out of sight: a send (fail-closed). Judged IN ADDITION to the
            # interpreter reading: an interpreter word anywhere earlier on the line (`echo python3; bash <<EOF`)
            # used to pick the interpreter branch alone and hide the shell body (present on the base too).
            sh = _HEREDOC_SHELL.search(head) or _HEREDOC_SOURCE.search(head)
            args = _after_first_word(sh.group(0)) if sh else _heredoc_head_consumer(head)
            if args is None and not sh:
                args = _heredoc_rest_consumer(head, m.group(1), m.group(2))
            if args is not None:
                data = _shell_runs_script_file(args)
                if (not data and _heredoc_body_unsure(m, body, names)) or depth >= 3 or _body_sends(body, depth, names, data):   # s5b
                    return True
            # card 4637a9ac (M4d N2): `at now <<EOF`, `batch <<EOF`, `su x <<EOF` at command position: the body is shell text
            rn = _heredoc_runner_words(head)
            if rn is not None and _runner_body_sends(m, body, rn[0], rn[1], depth, names):
                return True
            # card 99a5dd62 (R3): the escape-aware word reading, in addition (judged only when it reads another runner)
            rw = _heredoc_runner_words_esc(head)
            if rw is not None and rw != rn and _runner_body_sends(m, body, rw[0], rw[1], depth, names):
                return True
    return _written_then_run(cmd, written, depth, names)


_HEREDOC_OPEN = re.compile(r"""<<-?\s*['"\\]?\w+""")


def _quoted_subs_scan(cmd: str, comments: bool) -> list:
    """The inner command strings of the OUTERMOST `$(...)` and backtick substitutions that sit inside
    double quotes (one reading of the comments). Iterative, one pass: a stack of 'D' (inside double
    quotes) and 'P' (inside a `$(` or a `(`). Single quotes and a backslash-escaped `$(` / backtick are
    data; heredoc bodies inside a `$(` are stepped over (an apostrophe in prose must not shift the
    extent), a heredoc opener with no closing line is remembered so it is not rescanned; an
    unterminated substitution runs to the end (an unreadable one counts, never skipped)."""
    out, stack, jumps, failed = [], [], {}, set()
    n, i, nparen, start = len(cmd), 0, 0, 0
    hctx = {}
    while i < n:
        j = jumps.get(i)
        if j is not None:
            i = j
            continue
        ch = cmd[i]
        top = stack[-1] if stack else ""
        if top == "D":
            if ch == "\\":
                i += 2
            elif ch == '"':
                stack.pop()
                i += 1
            elif ch == "$" and nparen == 0 and cmd.startswith("$((", i) and _arith_expansion(cmd, i) is not None:
                # CCDA9C57-R1 (replay): `"$(( $2+1 ))"` is arithmetic, not a command: read only what is nested in it
                end, inner = _arith_expansion(cmd, i)
                out.extend(_quoted_subs_scan('"' + inner + '"', comments))
                i = end
            elif ch == "$" and cmd.startswith("$(", i):
                if nparen == 0:
                    start = i + 2
                stack.append("P")
                nparen += 1
                i += 2
            elif ch == "`":
                k = i + 1
                while k < n and cmd[k] != "`":
                    k += 2 if cmd[k] == "\\" else 1
                if nparen == 0:
                    out.append(cmd[i + 1:min(k, n)])
                i = k + 1
            else:
                i += 1
            continue
        # unquoted top level (transparent: an unquoted substitution is read by the segmenter) or inside a `$(`
        if ch == "\\":
            i += 2
        elif ch == "'":
            k = cmd.find("'", i + 1)
            i = n if k < 0 else k + 1
        elif ch == '"':
            stack.append("D")
            i += 1
        elif ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            k = _ansi_c_end(cmd, i)
            i = k + 1 if k != -1 else i + 1
        elif top == "P" and ch == "$" and cmd.startswith("$(", i):
            stack.append("P")
            nparen += 1
            i += 2
        elif top == "P" and ch == "(":
            stack.append("P")
            nparen += 1
            i += 1
        elif top == "P" and ch == ")":
            stack.pop()
            nparen -= 1
            if nparen == 0:
                if _SUBST_UNSURE.search(cmd[start:i]):
                    # CCDA9C57-R1 (A2): a case pattern `)` or a comment may have closed it early: judge to the end
                    out.append(cmd[start:])
                    return out
                out.append(cmd[start:i])
            i += 1
        elif top == "P" and ch == "`":
            k = i + 1
            while k < n and cmd[k] != "`":
                k += 2 if cmd[k] == "\\" else 1
            i = k + 1
        elif comments and ch == "#" and (i == 0 or cmd[i - 1] in _WORD_BREAK):
            k = cmd.find("\n", i)
            i = n if k == -1 else k
        elif ch == "<" and cmd.startswith("<<", i):
            if cmd.startswith("<<<", i):
                while i < n and cmd[i] == "<":
                    i += 1
            else:
                mk = _HEREDOC_OPEN.match(cmd, i)
                key = cmd[i:mk.end() + 1] if mk is not None else None   # opener text + the char after it (a quote pair is checked there)
                if mk is not None and key not in failed:
                    m = _heredoc_at(cmd, i, hctx)
                    if m is not None:
                        jumps[m.end(1)] = m.end()
                    else:
                        failed.add(key)
                i += 2
        else:
            i += 1
    if nparen > 0:
        out.append(cmd[start:])
    return out


def _quoted_substitutions(cmd: str) -> list:
    """CCDA9C57 (addition A): inside DOUBLE quotes the shell still runs `$(...)` and backticks, but
    the segmenter keeps a quoted word whole, so `echo "$(sendmail ...)"` was not judged. The inner
    command strings of such substitutions, read with and without shell comments (the union).
    Mirrored in email-send-gate.mjs (quotedSubstitutions)."""
    if "$(" not in cmd and "`" not in cmd:
        return []
    found = {}
    for comments in (True, False):
        for s in _quoted_subs_scan(cmd, comments):
            found.setdefault(s, None)
    return list(found)


def is_send_invocation(cmd: str, _depth: int = 0, _names=None, cwd=None) -> bool:
    """card 9c19cb70 (A4-fix3): read both ways (_read_both_ways): a send if either reading sees one.
    card ff8723f2 (A5c): `cwd` is the directory the run happens in (the upstream's EMAILGATEOPT1207 callers pass it); this
    gate judges the command text only, so it is accepted and not read (it can only keep the verdict, never lift it)."""
    return _read_both_ways(lambda: _is_send_invocation_impl(cmd, _depth, _names))


def _is_send_invocation_impl(cmd: str, _depth: int = 0, _names=None) -> bool:
    # CURLRCDEFAULT1116 (card c1a86f44): the variables / cds of the whole line (and of the lines around a nested string)
    prev = _curlrc_ctx[0]
    _curlrc_ctx[0] = _curlrc_collect(cmd, prev)
    mua_mark = len(_MUA_CTX[0])   # a nested level's texts leave the line context when it exits
    try:
        if _depth == 0 and _ansi_c_send_mark(cmd):
            return True
        if _is_send_invocation_line(cmd, _depth, _names):
            return True
        # KNOWNLIMITS1127 (K03, backfill card 31fbe508): the same line with its simple brace words expanded is one more reading
        # (`--t{o,}` is --to); a send in it counts. Judged one level down, so the line-level state only tightens.
        if _depth == 0 and "{" in cmd:
            exp, capped = _brace_expand(cmd)
            if capped:   # the expansion hit its bound: a brace word that cannot be read in full is a deny, not a pass
                return True
            if exp != cmd:
                return is_send_invocation(exp, _depth=1, _names=_names)
        return False
    finally:
        _curlrc_ctx[0] = prev
        if _depth:
            del _MUA_CTX[0][mua_mark:]
            _MUA_HOST[0] = min(_MUA_HOST[0], mua_mark)  # review E5: a sibling text appended later is scanned again


# ANSICQUOTE1127 (card 41df3b8a, backfill card 31fbe508): where a bash $'...' string ends can be read wrong in more than one
# way at once (a quote in a comment or heredoc body, a backslash-escaped quote, a continuation between `$` and `'`), and
# then every reading misses the send behind it. So a line with a $' in it (once its backslash-newlines are removed) is a
# send when it also carries a send mark anywhere: an address flag (--to / --cc / --bcc or an argparse prefix) or an `@domain.tld`
# (a sender literal alone is no mark: `echo $'sendmail'` stays a read). Looked for in the text as written, with the quote / backslash / # characters taken out,
# and with each $'...' decoded on its own. Only ever adds sends. Regexes: every one is anchored on a literal (`--`, `@`),
# the host / literal ones are the existing patterns.
_ANSI_C_ADDRESS_FLAG = re.compile(r"--(?:to?|cc?|b(?:cc?)?)(?![\w-])", re.A)
_ANSI_C_DOMAIN = re.compile(r"@[\w-]+(?:\.[\w-]+)+", re.A)
_ANSI_C_STRIP = re.compile(r"[\"'\\#]")


def _ansi_c_views(flat: str):
    """the bare texts the mark is looked for in: as written, quote / backslash / # characters taken out, each $'...'
    decoded on its own (up to its own closing quote) with the pieces joined, and the line with them decoded in place."""
    each, inplace = [], []
    cur, i = 0, flat.find("$'")
    starts = 0
    while i >= 0 and starts < 128:
        starts += 1
        e = _ansi_c_end(flat, i)
        body = _ansi_c_decode(flat[i + 2:e if e >= 0 else len(flat)])
        each.append(body)
        if i >= cur:
            inplace.append(flat[cur:i])
            inplace.append(body)
            cur = e + 1 if e >= 0 else len(flat)
        i = flat.find("$'", i + 2)
    inplace.append(flat[cur:])
    return (flat, _ANSI_C_STRIP.sub("", flat), _ANSI_C_STRIP.sub("", " ".join(each)), _ANSI_C_STRIP.sub("", "".join(inplace)))


def _ansi_c_send_mark(cmd: str) -> bool:
    if "$" not in cmd:
        return False
    flat = cmd.replace("\\\n", "")
    if "$'" not in flat:
        return False
    return any(_ANSI_C_ADDRESS_FLAG.search(t) or _ANSI_C_DOMAIN.search(t) for t in _ansi_c_views(flat))


def _send_mark_text(t: str) -> bool:
    return bool(_ANSI_C_ADDRESS_FLAG.search(t) or _ANSI_C_DOMAIN.search(t) or _FALLBACK_LITERALS.search(t)
                or _CURL_ANY_HOST.search(t))


_BRACE_CLOSE = re.compile(r"\{([^\s'\"{}]*)\}")
_BRACE_STOP = " \t\n\r'\""


def _brace_expand_once(cmd: str, budget):
    """Every `{a,b}` word (no blank, quote or brace inside, at least one comma) expanded as bash does, prefix and suffix
    kept (`x{a,b}y` -> `xay xby`). Linear: a match starts at a `{` and reads one brace-free class; the prefix walks back no
    further than the cursor, the suffix forward to a blank or quote and the cursor jumps over it. budget = [bytes left,
    words left] for the whole expansion, checked before a group is joined; a group over it stays as written (the readings
    so far are kept) and the second value is True."""
    out, cur, n = [], 0, len(cmd)
    for m in _BRACE_CLOSE.finditer(cmd):
        if m.start() < cur or "," not in m.group(1):
            continue
        a = m.start()
        while a > cur and cmd[a - 1] not in _BRACE_STOP and cmd[a - 1] not in "{}":
            a -= 1
        b = m.end()
        while b < n and cmd[b] not in _BRACE_STOP:
            b += 1
        k = m.group(1).count(",") + 1
        grew = len(m.group(1)) + k * (m.start() - a + b - m.end()) - (b - a)
        if k > budget[1] or grew > budget[0]:
            out.append(cmd[cur:])
            return "".join(out), True
        budget[0] -= grew
        budget[1] -= k
        out.append(cmd[cur:a])
        pre, suf = cmd[a:m.start()], cmd[m.end():b]
        out.append(" ".join(pre + alt + suf for alt in m.group(1).split(",")))
        cur = b
    out.append(cmd[cur:])
    return "".join(out), False


def _brace_expand(cmd: str):
    """(the text with its brace words expanded, whether the bound was hit)"""
    budget = [4 * len(cmd) + 4096, 4096]   # bytes the text may grow by, words that may be produced
    for _ in range(4):   # nested or chained words: a few rounds
        new, capped = _brace_expand_once(cmd, budget)
        if capped:
            return new, True
        if new == cmd:
            break
        cmd = new
    return cmd, False


def _is_send_invocation_line(cmd: str, _depth: int = 0, _names=None) -> bool:
    # FLEETTOFLAG1025 v4: the fleet-agent exception is decided on the WHOLE line; a wrapper body (depth > 0) can only tighten it.
    # A module-level flag is enough: the hook is one process per tool call, and the evaluation is single-threaded.
    _LINE_EXEMPT_OK[0] = (_depth == 0 or _LINE_EXEMPT_OK[0]) and _line_clean(cmd)
    if _depth == 0:
        _MUA_CTX[0] = []   # KNOWNLIMITS1127: the texts of the whole line, nested strings included
        _MUA_SCAN.clear()
        _MUA_HOST[0], _MUA_HOST[1] = 0, False   # CURLMAILAPI1118: and what is read of them so far
    _MUA_CTX[0].append(cmd)
    # CCDA9C57 (N3): the name environment of the WHOLE line (a copy of the one around a nested string),
    # built before any segment is judged -- see the block at _ASSIGN_PREFIX.
    readings = []
    for comments in (True, False):
        try:
            readings.append(_segments_tokens(cmd, comments))
        except ValueError:
            readings.append(None)
    bare = flat = None
    if "$" in cmd or "`" in cmd:   # no `$` or backtick: no program word names a variable, nothing to collect
        names = _new_names(_names)
        names[1].update(_ALWAYS_RUNTIME)   # CCDA9C57-R1 (A3)
        if _POSITIONAL_SET.search(cmd):
            names[1].update(_POSITIONALS)
        for segs in readings:
            if segs is not None:
                _collect_names(segs, names)
        # CCDA9C57 (N4b): the flat reading too -- `x=a$(date)b` is a literal `x=a` to the segmenter, but the
        # name holds a runtime value (`x=a$__SUBST__b` there).
        bare = _strip_heredoc_bodies(cmd)
        flat = flatten_substitutions(bare)
        if flat != bare:
            for comments in (True, False):
                try:
                    _collect_names(_segments_tokens(flat, comments), names)
                except ValueError:
                    pass
        for pm in _PARAM_ASSIGN.finditer(cmd):
            names[1].add(pm.group(1))
        if "IFS" in names[1]:
            names[1].add(_IFS_SET)
        _finalize_names(names)
        base = None if _REEXEC.search(cmd) else _new_names(_names)   # the literals the caller already holds: the order-reading starts there
    else:
        names, base = _names, None
    if _heredoc_program_sends(cmd, _depth, names):
        return True
    # CCDA9C57 (addition A, B): the substitutions the shell runs inside double quotes are commands one
    # level deeper; at the depth bound they are out of sight, so they count as a send (fail-closed).
    qsubs = _quoted_substitutions(cmd)
    if qsubs and (_depth >= 3 or is_send_invocation("\n".join(qsubs), _depth=_depth + 1, _names=names)):
        return True
    # QUOTEPARITY1018: read twice, with and without shell comments, and a send in
    # EITHER reading counts. Comments on is what bash and a non-interactive zsh do
    # (`# Andi's note<LF>send...<LF># that's it`: the two apostrophes are comment
    # text, and read as quotes they hide the send between them); comments off is
    # what a shell without them runs (`echo hi # ; sendmail x`). The union can only
    # add audits, never drop one that either reading alone would have made.
    for segments in readings:
        if segments is None:
            # Parse-hiba (pl. lezaratlan idezojel): nem tudunk poziciot mondani.
            # Konzervativ visszaeses: csak akkor auditalunk, ha eros kuldes-literal
            # all a szovegben -- igy egy fura, de valodi kuldes nem csuszik at
            # neman, a tipikus belso parancsok viszont nem kapnak hamis pozitivot.
            # MAILAPICURL1116: a real mail-API send url in the text counts too (the code-string rules)
            if _FALLBACK_LITERALS.search(cmd) or _web_mail_sends(cmd):
                return True
            continue
        if _segments_send(segments, _depth, names, base):
            return True
    # the same command with every substitution as one undecidable word
    # (flatten_substitutions): the outer command keeps the word it would run.
    # Read with and without comments too: a send in either reading counts.
    # CCDA9C57 (N4b, root cause Q): a heredoc body is data to this reading (the segmenter cuts it too),
    # so the substitutions and backticks INSIDE a body must not be flattened -- a quoted body full of
    # backticks or `$(` ate the lines after it.
    if flat is None:
        bare = _strip_heredoc_bodies(cmd)
        flat = flatten_substitutions(bare)
    if flat == bare:
        return False
    for comments in (True, False):
        try:
            if _segments_send(_segments_tokens(flat, comments), _depth, names, base):
                return True
        except ValueError:
            if _FALLBACK_LITERALS.search(cmd) or _web_mail_sends(cmd):
                return True
    return False

# MAILGATESCRIPT1027: a mail send done by a SCRIPT FILE. is_send_invocation sees the command text only,
# so `node send-it.mjs` or `python3 notify.py` ran a mail past the main agent's approval gate. This is the
# port of scriptRunSends in email-send-gate.mjs (the sub-agent gate; see SCRIPTSENDGATE1020 there for the
# rationale and the stated limits): the script an interpreter runs is read, and it is a send when it imports
# an SMTP library or nodemailer, or names a Microsoft Graph send endpoint, itself or in one level of local
# helpers. Unlike the JS twin it is FAIL-CLOSED, because here a "send" only asks for the level check: a script
# that cannot be found or read, or is too large, or whose path is a variable, counts as a send. Deliberately
# NOT part of is_send_invocation (the shared contract of send-invocation-cases.json); email-approval-gate.py
# calls it next to it.
_PY_MAIL_MODULE = r"(?:(?:aio)?smtplib|yagmail)"
_PY_MAIL_IMPORT = re.compile(
    r"^[ \t]*(?:import[ \t]+[^\n#]*\b" + _PY_MAIL_MODULE + r"\b|from[ \t]+" + _PY_MAIL_MODULE + r"\b[^\n]*\bimport\b)"
    r"|\bimport_module\(\s*['\"]" + _PY_MAIL_MODULE + r"['\"]",
    re.M,
)
_NODE_MAIL_MODULE = r"['\"]nodemailer['\"]"
_NODE_MAIL_IMPORT = re.compile(
    r"\brequire\s*\(\s*" + _NODE_MAIL_MODULE + r"\s*\)|^[ \t]*import\b[^\n]*" + _NODE_MAIL_MODULE
    + r"|\bimport\s*\(\s*" + _NODE_MAIL_MODULE + r"\s*\)",
    re.M,
)
# MAILGATESCRIPT1027 R2: groups: 1 = X and 2 = NAMES of `from X import NAMES`, 3 = NAMES of `import NAMES`
_PY_LOCAL_IMPORT = re.compile(
    r"^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import\b(?:[ \t]*\(?[ \t]*([\w., \t]+))?|import[ \t]+([\w., \t]+))", re.M)
_NODE_LOCAL_IMPORT = re.compile(
    # MAILGATESCRIPT1027 R1: `export ... from './x'` (an ESM re-export) loads the helper too
    # MAILGATESCRIPT1027 R2: a type-only import or export loads nothing
    r"(?:^[ \t]*export(?![ \t]+type[ \t]*(?:\{|\*|[A-Za-z_$][\w$]*[ \t]+from\b))\b[^\n]*?\bfrom\s*|\brequire\s*\(\s*|^[ \t]*import(?![ \t]+type[ \t]*(?:\{|\*|[A-Za-z_$][\w$]*[ \t]+from\b))\b[^\n]*?\bfrom\s*|^[ \t]*import\s*|\bimport\s*\(\s*)['\"](\.{1,2}/[^'\"\n]+)['\"]",
    re.M,
)
_NODE_EXTS = ("", ".js", ".mjs", ".cjs", ".ts", "/index.js", "/index.mjs", "/index.ts")
_HELPER_LIMIT = 40
_ADDRESS_FLAG = re.compile(r"^--(?:to|cc|bcc)(?:=(.*))?$", re.S)
# COPYSUBST1116: argparse takes any unambiguous prefix of a long option, so `--bc x@y` is --bcc to the program
_ADDRESS_FLAG_ABBREV = re.compile(r"^--(to?|cc?|b(?:cc?)?)(?:=(.*))?$", re.S)
_FLAT_SUBST_WORD = "$__SUBST__"  # the word flatten_substitutions puts in place of a substitution
_SCRIPT_FILE = re.compile(r"\.(?:py|mjs|cjs|js|ts)$", re.I)
_SHELL_C_FLAG = re.compile(r"^-[a-zA-Z]*c[a-zA-Z]*$")
_SCRIPT_READ_LIMIT = 1024 * 1024
_SHEBANG_READ_LIMIT = 512
_SHELL_C_DEPTH = 3


def _read_script_head(path: str, limit: int = _SCRIPT_READ_LIMIT):
    """The first `limit` bytes of the file as text, or None when it cannot be read."""
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None


_CD_OPTIONS = ("-P", "-L", "-e", "-@")


_CD_BASES_LAST: list = [None]  # card 1db8bc72 (2ad06215 BE 3): (cwd, cmd_words object, its length, result)


def _cd_bases(cwd, cmd_words):
    """MAILGATESCRIPT1027 R1: (bases, undecidable): the directories a relative script may be under -- cwd, and
    every literal `cd DIR` target of the command (cumulative over chained cds, and DIR alone under cwd).
    undecidable: some `cd` names a directory that cannot be known here (a variable, `-`, `~user`, none).
    card 1db8bc72 (2ad06215 BE 3): the word list is the whole command's, the same for every segment, so the answer
    for the last (cwd, list object, length) is kept: once per command, not once per segment (quadratic on many
    `deno eval x;` segments). The caller gets a fresh list each time. INVARIANT (32c01e2d BE 3): cmd_words must not be
    mutated after the first call for it; the key is the list object and its length, so an in-place change at equal
    length would return a stale answer (no caller does this today: the list is fully built before the first call)."""
    last = _CD_BASES_LAST[0]
    if last is not None and last[1] is cmd_words and last[0] == cwd and last[2] == len(cmd_words):
        return list(last[3][0]), last[3][1]
    res = _cd_bases_uncached(cwd, cmd_words)
    _CD_BASES_LAST[0] = (cwd, cmd_words, len(cmd_words), res)
    return list(res[0]), res[1]


def _cd_bases_uncached(cwd, cmd_words):
    cwd_abs = isinstance(cwd, str) and os.path.isabs(cwd)
    cur = cwd if cwd_abs else None
    bases = [cwd] if cwd_abs else []
    undecidable = False
    i = 0
    while i < len(cmd_words):
        word = cmd_words[i]
        if word not in ("cd", "pushd"):
            i += 1
            continue
        i += 1
        # Samu 69538: pushd DIR changes the directory like cd (its -n is stepped over: a DIR read as a target only adds a
        # candidate); pushd +N / -N rotates the stack, which cannot be known here
        while i < len(cmd_words) and (cmd_words[i] in _CD_OPTIONS or (word == "pushd" and cmd_words[i] == "-n")):
            i += 1
        if i < len(cmd_words) and cmd_words[i] == "--":
            i += 1  # MAILGATESCRIPT1027 R2: `--` ends the options, the next word is DIR even when it starts with `-`
        d = cmd_words[i] if i < len(cmd_words) else None
        tilde = d is not None and (d == "~" or d.startswith("~/"))
        if (not d or d == "-" or (d.startswith("~") and not tilde) or _UNDECIDABLE_PATH.search(d)
                or (word == "pushd" and re.match(r"^[+-]\d+$", d))):
            undecidable = True
            cur = None
            continue
        if tilde:
            new = os.path.expanduser(d)
        elif os.path.isabs(d):
            new = d
        elif cur is not None:
            new = os.path.join(cur, d)
        else:
            # after an undecidable cd: where DIR is cannot be known, but DIR under the cwd is still one candidate
            if cwd_abs:
                bases.append(os.path.join(cwd, d))
            undecidable = True
            cur = None
            continue
        bases.append(new)
        if not tilde and not os.path.isabs(d) and cwd_abs:
            bases.append(os.path.join(cwd, d))
        cur = new
    return list(dict.fromkeys(os.path.normpath(b) for b in bases)), undecidable


def _relative_under_undecidable_cd(script, cwd, cmd_words) -> bool:
    """MAILGATESCRIPT1027 R1: a relative script-shaped operand and a cd that cannot be resolved."""
    if not script or os.path.isabs(script) or script == "~" or script.startswith("~/"):
        return False
    if not (_SCRIPT_FILE.search(script) or "/" in script):
        return False
    return _cd_bases(cwd, cmd_words)[1]


def _resolve_script_paths(script, cwd, cmd_words):
    """Every absolute path the script operand can name: itself when absolute, `~` expanded, a relative
    one under cwd and under every literal `cd DIR` target of the command. May be empty."""
    if not script or _UNDECIDABLE_PATH.search(script):
        return []
    p = script
    if p == "~" or p.startswith("~/"):
        p = os.path.expanduser(p)
    if os.path.isabs(p):
        return [p]
    bases = _cd_bases(cwd, cmd_words)[0]
    out = []
    for b in bases:
        c = os.path.normpath(os.path.join(b, p))
        if c not in out:
            out.append(c)
    return out


# EMAILGATEOPT1207: a JS runtime's own options, read per runtime, so the script (and every file or code string the
# runtime loads BEFORE it) is found past them; the JS twin (runtimeArgs in email-send-gate.mjs) holds the same tables,
# pinned equal by src/__tests__/email-gate-runtime-options-twin.test.ts. Before, the first word that started with `-`
# ended the search, and a script after any option ran unread. Kinds: no value (b), a value in the same word or the next
# (v), an optional value after `=` (o), a V8 value that must follow `=` (eq), code (code), -p's first operand as code
# (print, printcode), a module loaded first (pre), an env file whose NODE_OPTIONS loads more (env), a package script
# (run), a shell command (sh), a file this gate does not read that loads code (deny, denyb), the script is only parsed
# (check), every operand is a file (multi). An option outside the table cannot be read: undecidable (a send here).
def _opt_table(rows):
    m = {}
    for kind, names in rows:
        for n in names.split():
            m[n] = kind
    return m


_NODE_OPTS = _opt_table([
    ("b", """--abort-on-uncaught-exception --allow-addons --allow-child-process --allow-wasi --allow-worker
        --build-snapshot --completion-bash --cpu-prof --disable-sigusr1 --disable-wasm-trap-handler
        --disallow-code-generation-from-strings --enable-etw-stack-walking --enable-fips
        --enable-network-family-autoselection --enable-source-maps --entry-url
        --experimental-addon-modules --experimental-async-context-frame --experimental-eventsource
        --experimental-import-meta-resolve --experimental-inspector-network-resource
        --experimental-network-inspection --experimental-permission --experimental-print-required-tla
        --experimental-require-module --experimental-test-coverage --experimental-test-module-mocks
        --experimental-transform-types --experimental-vm-modules --experimental-webstorage
        --experimental-worker-inspection --expose-gc --force-context-aware --force-fips
        --force-node-api-uncaught-exceptions-policy --frozen-intrinsics --heap-prof --help
        --huge-max-old-generation-size --insecure-http-parser --interactive
        --interpreted-frames-native-stack --jitless --no-addons --no-deprecation
        --no-experimental-detect-module --no-experimental-fetch --no-experimental-global-customevent
        --no-experimental-global-navigator --no-experimental-global-webcrypto
        --no-experimental-repl-await --no-experimental-require-module --no-experimental-sqlite
        --no-experimental-strip-types --no-experimental-websocket --no-extra-info-on-fatal-exception
        --no-force-async-hooks-checks --no-global-search-paths --no-network-family-autoselection
        --no-warnings --node-memory-debug --openssl-legacy-provider --openssl-shared-config
        --pending-deprecation --permission --preserve-symlinks --preserve-symlinks-main --prof
        --prof-process --report-compact --report-exclude-env --report-exclude-network
        --report-on-fatalerror --report-on-signal --report-uncaught-exception --test-force-exit
        --test-only --test-update-snapshots --throw-deprecation --tls-max-v1.2 --tls-max-v1.3
        --tls-min-v1.0 --tls-min-v1.1 --tls-min-v1.2 --tls-min-v1.3 --trace-atomics-wait
        --trace-deprecation --trace-env --trace-env-js-stack --trace-env-native-stack --trace-exit
        --trace-promises --trace-sigint --trace-sync-io --trace-tls --trace-uncaught --trace-warnings
        --track-heap-objects --use-bundled-ca --use-env-proxy --use-openssl-ca --use-system-ca
        --v8-options --version --watch --watch-preserve-output --zero-fill-buffers
        --experimental-strip-types --experimental-detect-module --experimental-sqlite
        --experimental-websocket --experimental-fetch --experimental-repl-await --expose-internals
        --allow-natives-syntax --harmony --no-opt --trace-gc -h -i -v"""),
    ("check", "-c --check"),
    ("v", """--allow-fs-read --allow-fs-write --conditions --cpu-prof-dir --cpu-prof-interval --cpu-prof-name
        --diagnostic-dir --disable-proto --disable-warning --dns-result-order --experimental-default-type
        --experimental-sea-config --experimental-test-isolation --heap-prof-dir --heap-prof-interval
        --heap-prof-name --heapsnapshot-near-heap-limit --heapsnapshot-signal --icu-data-dir --input-type
        --inspect-port --debug-port --inspect-publish-uid --localstorage-file --max-http-header-size
        --max-old-space-size-percentage --network-family-autoselection-attempt-timeout
        --redirect-warnings --report-dir --report-directory --report-filename --report-signal
        --secure-heap --secure-heap-min --test-concurrency --test-coverage-branches
        --test-coverage-exclude --test-coverage-functions --test-coverage-include --test-coverage-lines
        --test-name-pattern --test-reporter-destination --test-shard --test-skip-pattern --test-timeout
        --title --tls-cipher-list --tls-keylog --trace-event-categories --trace-event-file-pattern
        --trace-require-module --unhandled-rejections --use-largepages --v8-pool-size --watch-kill-signal
        --watch-path -C"""),
    ("o", "--inspect --inspect-brk --inspect-wait"),
    ("eq", "--max-old-space-size --max-semi-space-size --stack-size --stack-trace-limit"),
    ("code", "-e --eval"),
    ("print", "-p --print"),
    ("printcode", "-pe"),
    ("pre", "-r --require --import --loader --experimental-loader --test-reporter"),
    ("env", "--env-file --env-file-if-exists"),
    ("run", "--run"),
    ("deny", "--experimental-config-file --snapshot-blob --build-snapshot-config --openssl-config"),
    ("denyb", "--experimental-default-config-file"),
    ("multi", "--test"),
])
_TSX_OPTS = _opt_table([
    ("b", """--abort-on-uncaught-exception --allow-addons --allow-child-process --allow-wasi --allow-worker
        --build-snapshot --completion-bash --cpu-prof --disable-sigusr1 --disable-wasm-trap-handler
        --disallow-code-generation-from-strings --enable-etw-stack-walking --enable-fips
        --enable-network-family-autoselection --enable-source-maps --entry-url
        --experimental-addon-modules --experimental-async-context-frame --experimental-eventsource
        --experimental-import-meta-resolve --experimental-inspector-network-resource
        --experimental-network-inspection --experimental-permission --experimental-print-required-tla
        --experimental-require-module --experimental-test-coverage --experimental-test-module-mocks
        --experimental-transform-types --experimental-vm-modules --experimental-webstorage
        --experimental-worker-inspection --expose-gc --force-context-aware --force-fips
        --force-node-api-uncaught-exceptions-policy --frozen-intrinsics --heap-prof --help
        --huge-max-old-generation-size --insecure-http-parser --interactive
        --interpreted-frames-native-stack --jitless --no-addons --no-deprecation
        --no-experimental-detect-module --no-experimental-fetch --no-experimental-global-customevent
        --no-experimental-global-navigator --no-experimental-global-webcrypto
        --no-experimental-repl-await --no-experimental-require-module --no-experimental-sqlite
        --no-experimental-strip-types --no-experimental-websocket --no-extra-info-on-fatal-exception
        --no-force-async-hooks-checks --no-global-search-paths --no-network-family-autoselection
        --no-warnings --node-memory-debug --openssl-legacy-provider --openssl-shared-config
        --pending-deprecation --permission --preserve-symlinks --preserve-symlinks-main --prof
        --prof-process --report-compact --report-exclude-env --report-exclude-network
        --report-on-fatalerror --report-on-signal --report-uncaught-exception --test-force-exit
        --test-only --test-update-snapshots --throw-deprecation --tls-max-v1.2 --tls-max-v1.3
        --tls-min-v1.0 --tls-min-v1.1 --tls-min-v1.2 --tls-min-v1.3 --trace-atomics-wait
        --trace-deprecation --trace-env --trace-env-js-stack --trace-env-native-stack --trace-exit
        --trace-promises --trace-sigint --trace-sync-io --trace-tls --trace-uncaught --trace-warnings
        --track-heap-objects --use-bundled-ca --use-env-proxy --use-openssl-ca --use-system-ca
        --v8-options --version --watch --watch-preserve-output --zero-fill-buffers
        --experimental-strip-types --experimental-detect-module --experimental-sqlite
        --experimental-websocket --experimental-fetch --experimental-repl-await --expose-internals
        --allow-natives-syntax --harmony --no-opt --trace-gc -h -i -v --no-cache --no-clear-screen"""),
    ("check", "-c --check"),
    ("v", """--allow-fs-read --allow-fs-write --conditions --cpu-prof-dir --cpu-prof-interval --cpu-prof-name
        --diagnostic-dir --disable-proto --disable-warning --dns-result-order --experimental-default-type
        --experimental-sea-config --experimental-test-isolation --heap-prof-dir --heap-prof-interval
        --heap-prof-name --heapsnapshot-near-heap-limit --heapsnapshot-signal --icu-data-dir --input-type
        --inspect-port --debug-port --inspect-publish-uid --localstorage-file --max-http-header-size
        --max-old-space-size-percentage --network-family-autoselection-attempt-timeout
        --redirect-warnings --report-dir --report-directory --report-filename --report-signal
        --secure-heap --secure-heap-min --test-concurrency --test-coverage-branches
        --test-coverage-exclude --test-coverage-functions --test-coverage-include --test-coverage-lines
        --test-name-pattern --test-reporter-destination --test-shard --test-skip-pattern --test-timeout
        --title --tls-cipher-list --tls-keylog --trace-event-categories --trace-event-file-pattern
        --trace-require-module --unhandled-rejections --use-largepages --v8-pool-size --watch-kill-signal
        --watch-path -C --tsconfig --include --exclude --ignore"""),
    ("o", "--inspect --inspect-brk --inspect-wait --clear-screen"),
    ("eq", "--max-old-space-size --max-semi-space-size --stack-size --stack-trace-limit"),
    ("code", "-e --eval"),
    ("print", "-p --print"),
    ("printcode", "-pe"),
    ("pre", "-r --require --import --loader --experimental-loader --test-reporter"),
    ("env", "--env-file --env-file-if-exists"),
    ("run", "--run"),
    ("deny", "--experimental-config-file --snapshot-blob --build-snapshot-config --openssl-config"),
    ("denyb", "--experimental-default-config-file"),
    ("multi", "--test"),
])
_TS_NODE_OPTS = _opt_table([
    ("b", """-h --help -v --version -i --interactive -T --transpile-only -H --compiler-host --files --pretty
        --skip-project --skip-ignore --prefer-ts-exts --log-error --esm --swc --show-config --emit
        --cwd-mode --script-mode --type-check --scope --no-experimental-repl-await -p --print"""),
    ("v", """-I --ignore -P --project -C --compiler -D --ignore-diagnostics -O --compiler-options --cwd --dir
        --scope-dir --transpiler --experimental-specifier-resolution"""),
    ("code", "-e --eval"),
    ("pre", "-r --require"),
])
_DENO_OPTS = _opt_table([
    ("b", """-A --allow-all -q --quiet --unstable --cached-only --no-remote --no-npm --no-config --no-lock
        --no-prompt --no-clear-screen --no-code-cache --use-env-proxy --cpu-prof --cpu-prof-flamegraph
        --cpu-prof-md -V --version --hide-stacktraces --parallel --clean --coverage-raw-data-only --doc
        --no-run --permit-no-files --sanitize-ops --sanitize-resources --trace-leaks -u
        --update-snapshots -p --print --hmr --open"""),
    ("o", """-h --help --check --no-check --reload -r --watch --watch-hmr --watch-exclude --node-modules-dir
        --vendor --frozen --inspect --inspect-brk --inspect-wait --env-file --allow-scripts
        --permission-set -P --coverage --fail-fast --shuffle --changed --v8-flags --ignore-env
        --ignore-read -R -W -I -N -E -S --unsafely-ignore-certificate-errors"""),
    ("v", """-c --config --import-map --cert --location --seed --ext --log-level -L --conditions --ignore
        --filter --reporter --junit-path --repeats --retry --shard --related --coverage-threshold
        --minimum-dependency-age --node-modules-linker --cpu-prof-dir --cpu-prof-interval --cpu-prof-name
        --port --host"""),
    ("ov", "--lock"),
    ("denyb", "--tunnel -t"),
    ("pre", "--preload --require --eval-file"),
    ("code", "--eval -e"),
])
_BUN_OPTS = _opt_table([
    ("b", """--silent --workspaces --parallel --sequential --no-exit-on-error --watch --hot --no-clear-screen
        --smol -b --bun --cpu-prof --cpu-prof-md --heap-prof --heap-prof-md --if-present --no-install
        --prefer-offline --prefer-latest --expose-gc --no-deprecation --throw-deprecation
        --zero-fill-buffers --use-system-ca --use-openssl-ca --use-bundled-ca --redis-preconnect
        --sql-preconnect --no-addons --preserve-symlinks --preserve-symlinks-main --no-macros
        --jsx-side-effects --ignore-dce-annotations --no-env-file -h --help -v --version --revision -i -u
        --update-snapshots --todo --only --pass-with-no-tests --concurrent --randomize --coverage --dots
        --only-failures"""),
    ("o", "--inspect --inspect-wait --inspect-brk --bail"),
    ("v", """--elide-lines -F --filter --shell --cpu-prof-name --cpu-prof-dir --cpu-prof-interval
        --heap-prof-name --heap-prof-dir --install --port --conditions --fetch-preconnect
        --max-http-header-size --dns-result-order --title --unhandled-rejections --console-depth
        --user-agent --cron-title --cron-period --main-fields --extension-order --tsconfig-override -d
        --define --drop --feature -l --loader --jsx-factory --jsx-fragment --jsx-import-source
        --jsx-runtime --env-file --timeout --rerun-each --retry --seed --coverage-reporter --coverage-dir
        -t --test-name-pattern --reporter --reporter-outfile --max-concurrency --path-ignore-patterns"""),
    ("pre", "-r --preload --require --import"),
    ("code", "-e --eval -p --print"),
    ("cfg", "-c --config"),
    ("cwd", "--cwd"),
])
_NPX_OPTS = _opt_table([
    ("b", """-y --yes --no --no-install --ignore-existing -q --quiet --silent --offline --prefer-offline
        --prefer-online --workspaces --include-workspace-root --legacy-peer-deps --no-audit --no-fund -v
        --version -h --help"""),
    ("v", "-p --package --prefix --registry --cache --userconfig --loglevel -w --workspace"),
    ("sh", "-c --call"),
    ("deny", "--node-options"),
])
# measured (bun 1.3.11): a test option's value is read only by `bun test`, a run option's only outside it
_BUN_TEST_ONLY = {"--timeout", "--rerun-each", "--retry", "--seed", "--coverage-reporter", "--coverage-dir", "-t",
                  "--test-name-pattern", "--reporter", "--reporter-outfile", "--max-concurrency", "--path-ignore-patterns"}
_BUN_RUN_ONLY = {"--elide-lines", "-F", "--filter", "--shell"}
_RUNTIME_OPTS = {"node": _NODE_OPTS, "nodejs": _NODE_OPTS, "tsx": _TSX_OPTS, "ts-node": _TS_NODE_OPTS,
                 "deno": _DENO_OPTS, "bun": _BUN_OPTS, "npx": _NPX_OPTS}
_DENO_SCRIPT_SUBS = {"run", "serve"}
_DENO_FILES_SUBS = {"test", "bench"}
_DENO_QUIET_SUBS = {"compile", "check", "fmt", "lint", "info", "doc", "install", "uninstall", "upgrade", "cache",
                    "completions", "types", "coverage", "init", "jupyter", "publish", "add", "remove", "outdated",
                    "clean", "help"}
_BUN_QUIET_SUBS = {"install", "i", "add", "a", "remove", "rm", "update", "pm", "build", "init", "create", "upgrade",
                   "link", "unlink", "outdated", "publish", "patch", "patch-commit", "info", "why", "audit",
                   "completions", "repl"}
_NPX_RUNNERS = {"tsx", "ts-node", "node"}
# -i / --interactive makes these run the first script word instead of the -e / -p code (node 22.22.2, ts-node 10.9.2)
_INTERACTIVE_RUNNERS = {"node", "nodejs", "tsx", "ts-node"}
_REDIR_OP = re.compile(r"^(?:\d*|&)(?:>>?|<|>&|<&|>\||&>>?)$")
_REDIR_ATTACHED = re.compile(r"^(?:\d*|&)(?:>>?|<|>&|<&|>\||&>>?)\S")


def _without_redirections(words):
    """The words of a command with its redirections taken out (`> out.log`, `2>&1`): they are no operand."""
    out = []
    i = 0
    while i < len(words):
        if _REDIR_OP.match(words[i]):
            i += 2
            continue
        if not _REDIR_ATTACHED.match(words[i]):
            out.append(words[i])
        i += 1
    return out


def _script_name_word(w) -> bool:
    """A package script name, not a path: `bun run dev`, `bun dev`."""
    return "/" not in w and not _SCRIPT_FILE.search(w) and not re.search(r"\.[cm]?[jt]sx?$", w, re.I) and w != "."


def _npx_bin(word) -> str:
    return re.sub(r"^(@?[^@]+)@.*$", r"\1", word)


def _runtime_args(prog_in, rest_in, nested=0):
    """What a JS runtime command line loads and runs (the JS twin's runtimeArgs, key for key)."""
    # node and nodejs drop the value of --print=<value> and read the option as a bare --print (measured on node
    # 22.22.2): the next word is then its code unless it is an option, and the options after that word are read too.
    # The older reading (the value is the code, the next word ends the options) is judged as well, so no verdict gets
    # laxer: the result is the union of both, and a disagreement on test mode (it changes how scripts are judged) is
    # undecidable.
    a = _runtime_args_reading(prog_in, rest_in, nested, True)
    if _basename(prog_in) not in ("node", "nodejs") or not any(w.startswith("--print=") for w in rest_in):
        return a
    b = _runtime_args_reading(prog_in, rest_in, nested, False)
    for k in ("scripts", "code", "shell", "preloads", "env_files", "run_names", "configs"):
        a[k] += b[k]
    if b["undecidable"] and not a["undecidable"]:
        a["undecidable"] = True
        a["why"] = b["why"]
    if a["multi"] != b["multi"] and not a["undecidable"]:
        a["undecidable"] = True
        a["why"] = "the readings of --print=<value> disagree on --test"
    return a


def _runtime_args_reading(prog_in, rest_in, nested, value_as_code):
    prog = _basename(prog_in)
    rest = _without_redirections(rest_in)
    out = {"scripts": [], "multi": False, "code": [], "shell": [], "preloads": [], "env_files": [], "run_names": [],
           "configs": [], "cwd_opt": None, "inner": None, "undecidable": False, "why": ""}
    table = _RUNTIME_OPTS.get(prog)
    if table is None:
        return out

    def stop(why):
        out["undecidable"] = True
        out["why"] = why
        return out

    sub = None
    eval_given = print_mode = check_only = interactive = print_code = False
    i = 0
    positionals = []
    while i < len(rest):
        t = rest[i]
        if t == "--":
            positionals += rest[i + 1:]
            break
        if t == "-" or not t.startswith("-"):
            if sub is None and not positionals:
                # a subcommand word, read before the script; its own options follow it
                if prog == "tsx" and t == "watch":
                    sub = t
                    i += 1
                    continue
                if prog == "deno" and (t in _DENO_SCRIPT_SUBS or t in _DENO_FILES_SUBS or t in ("eval", "repl", "task", "x")):
                    sub = t
                    i += 1
                    continue
                if prog == "deno" and t in _DENO_QUIET_SUBS:
                    return out
                if prog == "bun" and t in ("run", "test", "x", "exec"):
                    sub = t
                    i += 1
                    continue
                if prog == "bun" and t in _BUN_QUIET_SUBS:
                    return out
            # node stops reading options at its first operand; the words after it are the script's own
            positionals += rest[i:]
            break
        eq = t.find("=") if t.startswith("--") else -1
        name = t[:eq] if eq > 0 else t
        if prog in ("node", "nodejs", "tsx") and name.startswith("--"):
            name = "--" + name[2:].replace("_", "-")
        kind = table.get(name)
        if kind is None and name.startswith("--no-") and table.get("--" + name[5:]) == "b":
            kind = "b"
        if kind is None and prog == "deno" and re.match(r"^--unstable-[\w-]+$", name, re.A):
            kind = "b"
        if kind is None and prog == "deno" and re.match(r"^--(?:allow|deny)-[\w-]+$", name, re.A):
            kind = "o"
        if (kind is None and prog in ("node", "nodejs", "tsx") and re.match(r"^--no-[\w-]+$", name, re.A)
                and table.get("--" + name[5:]) is not None):
            kind = "b"
        if kind is None:
            return stop("unknown option " + name)
        if name in ("-i", "--interactive") and prog in _INTERACTIVE_RUNNERS:
            interactive = True
        # a V8 flag reads its value only after `=`; without one node stops before anything runs, so nothing is lost
        if kind == "eq":
            if eq < 0:
                return stop(name + " without =")
            i += 1
            continue
        # measured (bun 1.3.11): outside its own subcommand the option takes no word, so the script cannot be known
        if prog == "bun" and name in (_BUN_RUN_ONLY if sub == "test" else _BUN_TEST_ONLY):
            return stop(name + " outside its bun subcommand")
        if kind == "ov":  # measured (deno 2.9.5, --lock): the next word is its value unless it is an option
            i += 2 if eq < 0 and i + 1 < len(rest) and not rest[i + 1].startswith("-") else 1
            continue
        if kind == "cfg" and eq < 0:  # measured (bun 1.3.11): -c / --config take a value only after `=`
            i += 1
            continue
        if kind in ("b", "o", "multi", "print", "denyb", "check"):
            if kind == "multi":
                out["multi"] = True
            if kind == "check":
                check_only = True
            if kind == "print":
                print_mode = True
                # measured (tsx 4.21.0): tsx takes the value of --print=<value> as its code (the only reading
                # _runtime_args asks of it); node and nodejs drop it and read a bare --print (see _runtime_args). The
                # value is judged as code in both readings.
                if eq > 0:
                    out["code"].append(t[eq + 1:])
                if eq > 0 and value_as_code:
                    eval_given = True
                # measured (node 22.22.2): -p / --print takes the next word as its code unless that word is an option
                elif i + 1 < len(rest) and not rest[i + 1].startswith("-"):
                    out["code"].append(rest[i + 1])
                    print_code = True
                    i += 1
            if kind == "denyb":
                return stop(name + " loads a file this gate does not read")
            i += 1
            continue
        if eq > 0:
            val = t[eq + 1:]
            i += 1
        else:
            val = rest[i + 1] if i + 1 < len(rest) else None
            i += 2
        if val is None:
            break
        if kind in ("code", "printcode"):
            out["code"].append(val)
            eval_given = True
            if kind == "printcode":
                print_mode = True
        elif kind == "pre":
            out["preloads"] += val.split(",") if name == "--eval-file" else [val]
        elif kind == "env":
            out["env_files"].append(val)
        elif kind == "run":
            out["run_names"].append(val)
        elif kind == "sh":
            out["shell"].append(val)
        elif kind == "cfg":
            out["configs"].append(val)
        elif kind == "cwd":
            out["cwd_opt"] = val
        elif kind == "deny":
            return stop(name + " loads a file this gate does not read")
    if prog == "npx":
        if not positionals:
            return out
        b = _npx_bin(positionals[0])
        if b in _NPX_RUNNERS and nested < 2:
            out["inner"] = (b, positionals[1:])
        return out
    if prog == "deno" and sub == "eval":
        if positionals:
            out["code"].append(positionals[0])
        return out
    if prog == "deno" and sub in ("task", "x"):
        if sub == "task" and positionals:
            out["run_names"].append(positionals[0])
        return out
    if prog == "deno" and sub == "repl":
        return out
    if prog == "bun" and sub == "exec":
        if positionals:
            out["shell"].append(positionals[0])
        return out
    if prog == "bun" and sub == "x":
        b = _npx_bin(positionals[0] if positionals else "")
        if b in _NPX_RUNNERS and nested < 2:
            out["inner"] = (b, positionals[1:])
        return out
    # -e / --eval and -p <code>: the words after them are the code's arguments, nothing more runs
    # with -i / --interactive the first script word runs instead of the code (measured on node 22.22.2, ts-node 10.9.2)
    if check_only or (eval_given and not interactive):
        return out
    # a bare -p / --print (an option or `--` follows it) has no code: node, nodejs and tsx run the first script word
    # as a script, as without it (measured on node 22.22.2), so only -p <code> stops here; the word is still judged as
    # code too, as before, so no verdict gets laxer
    if print_mode and print_code and not interactive:
        return out
    if print_mode and not interactive and positionals:
        out["code"].append(positionals[0])
    if out["multi"] or (prog == "deno" and sub in _DENO_FILES_SUBS) or (prog == "bun" and sub == "test"):
        out["multi"] = True
        out["scripts"] += [w for w in positionals if w != "-" and not w.startswith("-")]
        return out
    if not positionals or positionals[0] == "-":
        return out
    if prog == "bun" and _script_name_word(positionals[0]):
        out["run_names"].append(positionals[0])
        return out
    out["scripts"].append(positionals[0])
    return out


def _node_script_operand(prog, rest):
    """The first script a JS runtime runs, or None (kept for the uv reader)."""
    a = _runtime_args(prog, rest)
    if a["inner"]:
        a = _runtime_args(a["inner"][0], a["inner"][1], 1)
    return None if a["undecidable"] or not a["scripts"] else a["scripts"][0]


def _data_url_code(spec):
    m = re.match(r"^data:([^,]*),(.*)$", spec, re.I | re.S)
    if not m:
        return None
    try:
        if re.search(r";base64$", m.group(1), re.I):
            import base64
            return base64.b64decode(m.group(2), validate=False).decode("utf-8")
        if re.search(r"%(?![0-9A-Fa-f]{2})", m.group(2)):
            return None
        from urllib.parse import unquote
        return unquote(m.group(2), errors="strict")
    except (ValueError, UnicodeDecodeError):
        return None


def _preload_sends(spec, prog, cwd, read_script, cmd_words, addressed) -> bool:
    """A module a runtime loads first: a path is judged like the script; a package name is an installed module, not
    read here (as `python -m`); a data: URL is code; a variable is undecidable (a send)."""
    if re.match(r"^data:", spec, re.I):
        code = _data_url_code(spec)
        return code is None or _code_string_sends(code, "js")
    p = spec
    if re.match(r"^file:", p, re.I):
        from urllib.parse import unquote, urlparse
        u = urlparse(p)
        if u.netloc not in ("", "localhost"):
            return True
        p = unquote(u.path)
    elif not (p in (".", "..", "~") or p.startswith(("./", "../", "~/")) or os.path.isabs(p)
              or _UNDECIDABLE_PATH.search(p)):
        return False
    return _script_operand_sends(p, prog, "node", cwd, read_script, cmd_words, addressed)


_ENV_NODE_OPTIONS = re.compile(r"^[ \t]*(?:export[ \t]+)?NODE_OPTIONS[ \t]*=[ \t]*(.*)$", re.M)


def _unquote_env_value(v):
    s = v.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    return re.sub(r"[ \t]+#.*$", "", s)


def _node_options_sends(value, cwd, read_script, depth, cmd_words, addressed) -> bool:
    words = value.split()
    if not words:
        return False
    a = _runtime_args("node", words)
    # NODE_OPTIONS holds options only: an operand in it cannot be read as one
    if a["undecidable"] or a["scripts"] or a["run_names"]:
        return True
    return _option_loads_send(a, "node", cwd, read_script, depth, cmd_words, addressed)


def _env_file_sends(f, cwd, read_script, depth, cmd_words, addressed) -> bool:
    if _UNDECIDABLE_PATH.search(f):
        return True
    for path in _resolve_script_paths(f, cwd, cmd_words):
        text = read_script(path)
        if text is None:
            continue
        for m in _ENV_NODE_OPTIONS.finditer(text):
            if depth >= _SHELL_C_DEPTH or _node_options_sends(_unquote_env_value(m.group(1)), cwd, read_script,
                                                                depth + 1, cmd_words, addressed):
                return True
    return False


def _package_script_sends(name, cwd, read_script, depth, cmd_words) -> bool:
    """--run / bun run NAME / deno task NAME: the package script's command line is judged like a typed one."""
    if _UNDECIDABLE_PATH.search(name):
        return True
    for base in _cd_bases(cwd, cmd_words)[0]:
        for fname, field in (("package.json", "scripts"), ("deno.json", "tasks")):
            text = read_script(os.path.join(base, fname))
            if text is None:
                continue
            try:
                section = json.loads(text).get(field) or {}
                v = section.get(name) if isinstance(section, dict) else None
            except (ValueError, AttributeError):
                return True  # a manifest that cannot be read names a script that cannot be known
            line = v if isinstance(v, str) else v.get("command") if isinstance(v, dict) and isinstance(v.get("command"), str) else None
            if line is None:
                continue
            if depth >= _SHELL_C_DEPTH:
                return True
            if is_send_invocation(line, _depth=depth + 1, cwd=base) or script_run_sends(line, base, read_script, depth + 1):
                return True
    return False


def _option_loads_send(a, prog, cwd, read_script, depth, cmd_words, addressed) -> bool:
    """Everything a runtime loads besides its script: code strings, shell commands, preloads, env files, scripts."""
    if any(_code_string_sends(c, "js") for c in a["code"]):
        return True
    for s in a["shell"]:
        if depth >= _SHELL_C_DEPTH:
            return True
        if is_send_invocation(s, _depth=depth + 1, cwd=cwd) or script_run_sends(s, cwd, read_script, depth + 1, cmd_words):
            return True
    if any(_preload_sends(p, prog, cwd, read_script, cmd_words, addressed) for p in a["preloads"]):
        return True
    if any(_env_file_sends(f, cwd, read_script, depth, cmd_words, addressed) for f in a["env_files"]):
        return True
    return any(_package_script_sends(n, cwd, read_script, depth, cmd_words) for n in a["run_names"])


_NODE_OPTIONS_WORD = re.compile(r"^NODE_OPTIONS=(.*)$", re.S)
_BUN_OPTIONS_WORD = re.compile(r"^BUN_OPTIONS=(.*)$", re.S)


def _env_options_send(cwd, read_script, depth, cmd_words) -> bool:
    """EMAILGATEOPT1207 (Dani 91432 F1): NODE_OPTIONS set on this command line (VAR=.. cmd, env VAR=.., export VAR=..)
    is read by every node process the command starts, also one a package manager, npx or a tool starts (measured: npx
    runs the preload in its own process and in the child). Its modules are judged whatever program heads the command."""
    addressed = (not _FAIL_CLOSED_NEEDS_ADDRESS) or _SUBST_MARK in cmd_words or _run_is_addressed([], cmd_words)
    for w in cmd_words:
        m = _NODE_OPTIONS_WORD.match(w)
        if m and _node_options_sends(m.group(1), cwd, read_script, depth, cmd_words, addressed):
            return True
    return False


# EMAILGATEOPT1207 (Dani 91432 F2): bun's own preloads besides -r / --preload: BUN_OPTIONS on the command line (read like
# bun's options), and the `preload` list of a bunfig.toml (--config FILE, else ./bunfig.toml where bun runs, and the
# user's $XDG_CONFIG_HOME/.bunfig.toml / ~/.bunfig.toml). Measured on bun 1.3.11: both run before the script.
# The one shape read (Dani 38742), the JS twin's BUNFIG_PRELOAD: a `preload` word left outside it is a send.
# Round 4 (Samu 91612, Dani 91614), as in the JS twin: a backslash outside a whole-line comment is a send too (a
# quoted key with a \ escape ran the preload in bun 1.3.11, inline tables and the key-newline-= shape included).
_BUNFIG_PRELOAD = re.compile(r"^[ \t]*preload[ \t]*=[ \t]*(\"[^\"\\\]\n]*\"|\[(?:[ \t\r\n,]|\"[^\"\\\]\n]*\")*\])", re.M)


def _bunfig_sends(path, cwd, read_script, cmd_words, addressed) -> bool:
    text = read_script(path)
    if text is None:
        return False
    # Round 5 (Dani), as in the JS twin: a triple quote anywhere is a send.
    if '"""' in text or "'''" in text:
        return True
    if not re.search(r"\bpreload\b|\\", text):
        return False
    rest = text
    for m in _BUNFIG_PRELOAD.finditer(text):
        rest = rest[:m.start()] + " " * (m.end() - m.start()) + rest[m.end():]
        for q in re.finditer(r"\"([^\"\n]*)\"", m.group(1)):
            p = os.path.join(os.path.dirname(path), q.group(1)) if q.group(1).startswith(("./", "../")) else q.group(1)
            if _preload_sends(p, "bun", cwd, read_script, cmd_words, addressed):
                return True
    return bool(re.search(r"\bpreload\b|\\", re.sub(r"(?m)^[ \t]*#.*$", "", rest)))


def _bun_loads_send(a, cwd, read_script, depth, cmd_words, addressed) -> bool:
    configs = list(a["configs"])
    for w in cmd_words:
        m = _BUN_OPTIONS_WORD.match(w)
        if not m:
            continue
        o = _runtime_args("bun", m.group(1).split())
        # BUN_OPTIONS holds options only: an operand in it cannot be read as one
        if o["undecidable"] or o["scripts"] or o["run_names"]:
            return True
        if _option_loads_send(o, "bun", cwd, read_script, depth, cmd_words, addressed):
            return True
        configs += o["configs"]
    if configs:
        return any(_UNDECIDABLE_PATH.search(c)
                   or any(_bunfig_sends(p, cwd, read_script, cmd_words, addressed)
                          for p in _resolve_script_paths(c, cwd, cmd_words)) for c in configs)
    bases = _cd_bases(cwd, cmd_words)[0]
    home = [os.path.join(d, ".bunfig.toml") for d in (os.environ.get("XDG_CONFIG_HOME"), os.path.expanduser("~")) if d]
    return any(_bunfig_sends(p, cwd, read_script, cmd_words, addressed)
               for p in [os.path.join(b, "bunfig.toml") for b in bases] + home)


# EMAILGATEOPT1207 (Dani 91432 F3): package-manager runners. bunx is `bun x`; npm exec / npm x read npx's options;
# pnpm exec / dlx read pnpm's own (pnpm help exec / dlx, pnpm 10.32.1), -c (shell mode) runs the words as a shell line;
# yarn is not installed here, so it has no option table: any yarn option with exec / dlx is undecidable. An option a table does not know hides
# which program runs: undecidable (a send). The JS twin's pkgRunnerArgs, key for key.
_PKG_RUNNER = re.compile(r"^(bunx|pnpm|yarn|npm)$", re.I)
_PNPM_OPTS = _opt_table([
    ("b", """--color --no-color --aggregate-output -h --help --no-reporter-hide-prefix --parallel -r --recursive
        --report-summary -c --shell-mode --stream --use-stderr -w --workspace-root --fail-if-no-match -s --silent
        -v --version"""),
    ("v", """-C --dir --loglevel --resume-from -F --filter --filter-prod --changed-files-ignore-pattern --test-pattern
        --allow-build --package --reporter --workspace-concurrency"""),
])


def _pkg_runner_args(prog_in, rest):
    prog = _basename(prog_in).lower()
    out = {"inner": None, "shell": [], "undecidable": False, "why": ""}

    def stop(why):
        out["undecidable"] = True
        out["why"] = why
        return out

    if prog == "bunx":
        a = _runtime_args("bun", ["x"] + list(rest))
        return {"inner": a["inner"], "shell": [], "undecidable": a["undecidable"], "why": a["why"]}
    words = _without_redirections(rest)
    runs = any(w in ("exec", "dlx", "x") for w in words)
    table = _NPX_OPTS if prog == "npm" else _PNPM_OPTS if prog == "pnpm" else {}
    opts, positionals = [], []
    shell_mode = False
    i = 0
    while i < len(words):
        t = words[i]
        if t == "--":
            positionals += words[i + 1:]
            break
        if not t.startswith("-") or t == "-":
            positionals.append(t)
            # past the command and the program word, the rest belongs to the program
            if len(positionals) >= 2 and positionals[0] in ("exec", "dlx", "x"):
                positionals += words[i + 1:]
                break
            i += 1
            continue
        eq = t.find("=") if t.startswith("--") else -1
        name = t[:eq] if eq > 0 else t
        kind = table.get(name)
        if kind is None:
            return stop("unknown %s option %s" % (prog, name)) if runs else out
        if prog == "pnpm" and name in ("-c", "--shell-mode"):
            shell_mode = True
        if kind == "v" and eq < 0:
            opts += [t, words[i + 1] if i + 1 < len(words) else None]
            i += 2
            continue
        if kind == "sh":
            if eq > 0:
                out["shell"].append(t[eq + 1:])
                i += 1
            else:
                out["shell"].append(words[i + 1] if i + 1 < len(words) else "")
                i += 2
            continue
        if kind == "deny":
            return stop(name + " loads code this gate does not read")
        opts.append(t)
        i += 1
    sub = positionals[0] if positionals else None
    run_words = positionals[1:]
    if prog == "npm":
        if sub not in ("exec", "x"):
            return out
        a = _runtime_args("npx", [o for o in opts if o is not None] + (["--"] + run_words if run_words else []))
        return {"inner": a["inner"], "shell": out["shell"] + a["shell"], "undecidable": a["undecidable"], "why": a["why"]}
    if prog == "pnpm" and sub not in ("exec", "dlx"):
        return out
    if prog == "yarn":
        if sub not in ("exec", "dlx"):
            return out
        if sub == "exec":
            out["shell"].append(" ".join(run_words))
            return out
    if shell_mode:
        out["shell"].append(" ".join(run_words))
        return out
    b = _npx_bin(run_words[0] if run_words else "")
    if b in _NPX_RUNNERS:
        out["inner"] = (b, run_words[1:])
    return out


def _pkg_run_sends(prog, rest, cwd, read_script, depth, cmd_words, addressed) -> bool:
    p = _pkg_runner_args(prog, rest)
    if p["undecidable"]:
        return True
    if _option_loads_send({"code": [], "shell": p["shell"], "preloads": [], "env_files": [], "run_names": []}, "node",
                          cwd, read_script, depth, cmd_words, addressed):
        return True
    if not p["inner"]:
        return False
    if _address_flag_given(rest):
        return True
    return _runtime_run_sends(p["inner"][0], p["inner"][1], cwd, read_script, depth, cmd_words, addressed, 1)


def _runtime_run_sends(prog, rest, cwd, read_script, depth, cmd_words, addressed, nested=0) -> bool:
    """The JS-runtime branch of _head_runs_sender_script (the JS twin's runtimeRunSends)."""
    a = _runtime_args(prog, rest, nested)
    if a["undecidable"]:
        return True
    # NODE_OPTIONS on the command line is judged in script_run_sends, for every program (Dani 91432 F1)
    if a["cwd_opt"] is not None:
        cmd_words = list(cmd_words) + ["cd", a["cwd_opt"]]  # bun --cwd DIR: the script and bunfig.toml are read there
    if _option_loads_send(a, prog, cwd, read_script, depth, cmd_words, addressed):
        return True
    # a bun command that runs code (a script, a package script, code, tests, a runner) loads bun's preloads first
    bun_runs = (a["scripts"] or a["run_names"] or a["code"] or a["shell"] or a["preloads"] or a["multi"] or a["inner"])
    if prog == "bun" and bun_runs and _bun_loads_send(a, cwd, read_script, depth, cmd_words, addressed):
        return True
    if a["inner"]:
        if _address_flag_given(rest):
            return True
        return _runtime_run_sends(a["inner"][0], a["inner"][1], cwd, read_script, depth, cmd_words, addressed, nested + 1)
    # MAILGATESCRIPT1027 R1: npx with another package than the tsx / ts-node / node runner form is no script run
    if prog == "npx":
        return False
    if _address_flag_given(rest):
        return True
    for s in a["scripts"]:
        if a["multi"] and _UNDECIDABLE_PATH.search(s) and "$" not in s:
            if addressed:  # a test-file pattern the runner expands itself: as a missing script
                return True
            continue
        if _script_operand_sends(s, prog, "node", cwd, read_script, cmd_words, addressed):
            return True
    return False


def _nonliteral_value(val: str) -> bool:
    """COPYSUBST1116 (Marveen 4114): a recipient value the gate cannot read as text -- a command or process substitution
    (also the flattened $__SUBST__ word), a variable, an ANSI-C $'..' string, a backtick -- may be any address."""
    return "$" in val or "`" in val


def _address_flag_given(rest) -> bool:
    """an address on a recipient flag. COPYSUBST1116: also an argparse prefix of --to / --cc / --bcc (--t, --c, --bc,
    ...) with an address, and a NON-LITERAL value (_nonliteral_value) on any of them but the one-letter prefixes
    (`--c "$CFG"` is too often no recipient): fail-closed, the address cannot be proven not to be one."""
    for i, t in enumerate(rest):
        m = _ADDRESS_FLAG_ABBREV.match(t)
        if not m:
            continue
        nxt = rest[i + 1] if i + 1 < len(rest) else ""
        val = m.group(2) if m.group(2) is not None else nxt
        if m.group(2) == "" and nxt == _FLAT_SUBST_WORD:
            val = nxt  # `--to=$(..)` flattened: the substitution word is set apart from its `--to=` by a space
        if "@" in val or (len(m.group(1)) > 1 and _nonliteral_value(val)):
            return True
    return False


def _shebang_env_program(words):
    """The program an `env` #! line runs. ENVOPTHEAD1104 (Bence 69552): the line's words go through the same env
    option parser as a command line's (a value option, a long prefix, -S with options at its start), so
    `#!/usr/bin/env -S -a x python3` and `-S --c /tmp python3` are python3. An undecidable line names no program."""
    progs = [_basename(h[0]) for h in _command_heads(["env"] + list(words)) if h]
    return next((p for p in progs if _PYTHON.match(p) or (_NODEISH.match(p) and p != "npx")), progs[0] if progs else "")


def _shebang_kind(text):
    """'py' | 'node' | None from a #! line (`#!/usr/bin/python3`, `#!/usr/bin/env -S node`)."""
    m = re.match(r"#!\s*(\S+)([^\n]*)", text or "")
    if not m:
        return None
    prog = _basename(m.group(1))
    if prog in ("env", "genv"):
        prog = _basename(_shebang_env_program(m.group(2).split()))
    if _PYTHON.match(prog):
        return "py"
    if _NODEISH.match(prog) and prog != "npx":
        return "node"
    return None


def _local_helper_paths(path, text, kind):
    """One level of local helpers: modules the script imports, resolved next to it."""
    # MAILGATESCRIPT1027 R1: next to the script and, for a symlinked entry, next to its real path
    dirs = [os.path.dirname(path)]
    try:
        real = os.path.dirname(os.path.realpath(path))
        if real not in dirs:
            dirs.append(real)
    except (OSError, ValueError):
        pass  # the lexical directory only
    # MAILGATESCRIPT1027 R2: the limit applies per directory, so a symlinked entry's real-path helpers are looked at
    lists = []
    for d in dirs:
        out = []
        if kind == "py":
            for m in _PY_LOCAL_IMPORT.finditer(text):
                if m.group(1) and m.group(1).startswith("."):
                    x = m.group(1)
                    rest = x.lstrip(".")
                    base = d
                    for _ in range(len(x) - len(rest) - 1):
                        base = os.path.dirname(base)
                    if rest:
                        rels = [rest.replace(".", "/")]
                    else:
                        rels = [(n.split() or [""])[0] for n in (m.group(2) or "").split(",")]
                    for rel in rels:
                        if rel:
                            out += [os.path.normpath(os.path.join(base, rel + ".py")),
                                    os.path.normpath(os.path.join(base, rel, "__init__.py"))]
                    continue
                names = [m.group(1)] if m.group(1) else [(n.split() or [""])[0] for n in (m.group(3) or "").split(",")]
                for name in names:
                    if not name or name.startswith("."):
                        continue
                    rel = name.replace(".", "/")
                    out += [os.path.normpath(os.path.join(d, rel + ".py")),
                            os.path.normpath(os.path.join(d, rel, "__init__.py"))]
        else:
            for m in _NODE_LOCAL_IMPORT.finditer(text):
                out += [os.path.normpath(os.path.join(d, m.group(1) + ext)) for ext in _NODE_EXTS]
        lists.append([p for p in dict.fromkeys(out) if p != path][:_HELPER_LIMIT])
    return list(dict.fromkeys(p for lst in lists for p in lst))


# MAILGATEAPIB1027 (Samu 50983): a subprocess that runs a mail program, written into a FILE, went through, while
# the same code as a -c string did not. The file path takes a CALL shape: a process-starting call whose first
# argument (a string, or the first item of a list) starts with sendmail, msmtp or swaks. Read on the raw text, since
# a shell string ('sendmail -t < m.eml') holds whitespace and the masker blanks it. Not the code-string rule as it
# is: measured over the repo, its loose form (exec word anywhere, the sender word anywhere, plus sendMail( / mail.send
# / SMTP( anywhere) made 21 of the gates' own sources and tests a "sender" for the sub-agents' hard gate, which
# would refuse running them. Not send.py either: the support-mail test harnesses run it under stubs.
# Samu 50995 N1: the call is found on the MASKED text (its name and the opening parenthesis are code there; a call
# shape quoted inside a prose literal is blanked), and its first argument is read from the RAW text at the same
# position (the masker keeps the length in code points), since a shell string holds whitespace.
_FILE_EXEC_CALL = re.compile(
    r"(?:\bsubprocess\.(?:run|call|check_call|check_output|Popen)|\bos\.(?:system|popen)|\bexec(?:File)?(?:Sync)?|\bspawn(?:Sync)?)\s*\(")
_FILE_EXEC_ARG = re.compile(r"""\s*\[?\s*['"`](?:[^'"`\s]*/)?(?:sendmail|msmtp|swaks)(?=['"`\s])""")


def _file_exec_sends(raw: str, masked: str) -> bool:
    if len(raw) != len(masked):  # not expected; the raw text is then judged alone, which errs toward a send
        masked = raw
    return any(_FILE_EXEC_ARG.match(raw, m.end()) for m in _FILE_EXEC_CALL.finditer(masked))


def _text_sends(raw: str, masked: str, imports) -> bool:
    """A script file's (or helper's) text: the mail imports, the web mail APIs, and a call that runs a mail program."""
    return bool(imports.search(masked) or _web_mail_sends(masked) or _file_exec_sends(raw, masked))


def _file_text_sends(text: str, lang, imports) -> bool:
    """NFKCPYIDENT1116 (card 9b8e0141): a python file is judged raw and NFKC-normalized."""
    if _text_sends(text, _mask_prose_literals(text, lang), imports):
        return True
    n = _nfkc_variant(text, lang)
    return n is not None and _text_sends(n, _mask_prose_literals(n, lang), imports)


def _file_sends(path, text, kind, read_script) -> bool:
    imports = _PY_MAIL_IMPORT if kind == "py" else _NODE_MAIL_IMPORT
    lang = "py" if kind == "py" else "js"
    if _file_text_sends(text, lang, imports):
        return True
    # The helpers are found on the raw text: a helper named only in a docstring is read too, which errs toward a send.
    for h in _local_helper_paths(path, text, kind):
        t = read_script(h, _SCRIPT_READ_LIMIT)
        if t is not None and _file_text_sends(t, lang, imports):
            return True
    return False


# COPYGATEDRAFTFP1104 (Samu 69301, Bence 69319): a python script given a --to/--cc/--bcc address used to be a send
# before it was read (MAILGATESCRIPT1027), so an IMAP draft writer (`python3 draft.py --to a@x`, imaplib APPEND) needed
# approval like a sender. The address rule now yields to the script judge ONLY when the script, and every local helper
# it imports (read in turn), uses nothing but a short ALLOWLIST of modules a draft writer needs, in plain forms the walk
# can follow. Everything else keeps the old rule (a send): any other module, standard library included (a stdlib module
# can send or run code on its own: logging.handlers.SMTPHandler, timeit, pdb, cProfile ... -- Bence 69319), an
# installed package, an import that cannot be parsed, code the judge cannot follow (dynamic import, exec/eval/compile,
# getattr and friends, a dunder or private attribute, a module reached through another module's attribute:
# `imaplib.socket`, `pathlib.os`), os and sys beyond a few plain attributes, the depth or file budget running out.
# Exactly the imports of the draft writers (Samu 69321, Bence 69319); widening it is a gate decision, not a fix.
_PY_DRAFT_MODULES = frozenset((
    "imaplib", "email", "argparse", "json", "re", "datetime", "time", "base64", "pathlib", "textwrap", "html",
    "mimetypes", "uuid", "hashlib", "getpass", "string", "os", "sys",
))
# os and sys only through these attributes (a bare `os`, passed on or aliased, is not followed)
_PY_OS_ATTRS = frozenset(("path", "environ", "getenv", "getcwd"))
_PY_SYS_ATTRS = frozenset(("argv", "exit", "stdin"))
# Builtins that run code (or a pager, help()), and the reflective reaches, as bare names (`re.compile` is not `compile`)
_PY_UNFOLLOWED_CODE = re.compile(
    r"(?<![\w.])(?:__import__|exec|eval|compile|execfile|__builtins__|getattr|setattr|delattr|globals|locals|vars"
    r"|__loader__|__spec__|breakpoint|help|get_type_hints)\b")
# An attribute that reaches a module or a raw channel through another object: `imaplib.socket`, `pathlib.os`,
# `argparse._os`, an IMAP object's own socket and raw writer (`.sock`, `.send`: SMTP spoken over a re-opened IMAP
# connection), the stream class that runs a command (`IMAP4_stream`), and every private or dunder attribute except
# on self / cls (`uuid._get_command_stdout`, `os.__dict__`, `type(x).__subclasses__`).
_PY_REACH_ATTRS = ("os", "sys", "socket", "subprocess", "ssl", "posix", "nt", "builtins", "importlib", "smtplib",
                   "logging", "shutil", "pty", "ctypes", "signal", "multiprocessing", "asyncio", "threading", "select",
                   "selectors", "http", "urllib", "operator", "IMAP4_stream", "sock", "send", "sendall", "file",
                   "readline", "shutdown", "sslobj", "get_type_hints")
_PY_REACH = re.compile(r"\.\s*(?:" + "|".join(_PY_REACH_ATTRS) + r")\b|(?<!self)(?<!cls)\.\s*_[A-Za-z_]")
# a class built on an imaplib class can override what the constructor checks (and reach the socket)
_PY_IMAP_SUBCLASS = re.compile(r"\bclass\b[^\n:]*\([^)]*\bIMAP4")
_PY_FROM_IMPORT = re.compile(r"\bfrom[ \t]+(\.*[\w.]*)[ \t]+import\b[ \t]*(\([^)]*\)|[\w.,* \t]*)")
_PY_PLAIN_IMPORT = re.compile(r"\bimport[ \t]+([\w., \t]+)")
_PY_WALK_FILES = 24
_PY_WALK_DEPTH = 4


def _py_module_files(dirs, dotted):
    """The local files `import a.b` loads from one of dirs: each package __init__.py on the way and the module."""
    out = []
    parts = dotted.split(".")
    for d in dirs:
        for i in range(1, len(parts) + 1):
            base = os.path.join(d, *parts[:i])
            if i < len(parts):
                out.append(os.path.join(base, "__init__.py"))
            else:
                out += [base + ".py", os.path.join(base, "__init__.py")]
    return list(dict.fromkeys(os.path.normpath(p) for p in out))


def _py_script_dirs(path):
    dirs = [os.path.dirname(path)]
    try:
        real = os.path.dirname(os.path.realpath(path))
        if real not in dirs:
            dirs.append(real)
    except (OSError, ValueError):
        pass
    return dirs


def _py_imports(masked):
    """(modules, froms, spans, ok). modules: (name, required) for each module a masked text imports, a relative one
    with its leading dots; a `from M import x` also lists M.x as not required (x may be a submodule, or only a name).
    froms: (M, [names]) per from-import. plains: (name, alias) per `import name [as alias]`. spans: the statements'
    text ranges. ok=False when an `import` word is not one of the two plain forms (a continuation line, `import(`)."""
    mods, froms, plains, spans = [], [], [], []
    for m in _PY_FROM_IMPORT.finditer(masked):
        spans.append((m.start(), m.end()))
        mod = m.group(1)
        if not mod:
            return [], [], [], [], False
        mods.append((mod, True))
        names = []
        for n in (m.group(2) or "").strip().strip("()").replace("\n", ",").split(","):
            name = (n.split() or [""])[0]
            if name:
                names.append(name)
                if name != "*":
                    mods.append((mod + ("" if mod.endswith(".") else ".") + name, False))
        froms.append((mod, names))
    for m in _PY_PLAIN_IMPORT.finditer(masked):
        if any(a <= m.start() < b for a, b in spans):
            continue
        spans.append((m.start(), m.end()))
        for n in m.group(1).split(","):
            words = n.split()
            if not words:
                return [], [], [], [], False
            mods.append((words[0], True))
            plains.append((words[0], words[2] if len(words) >= 3 and words[1] == "as" else None))
    # every `import` keyword must sit inside one of the parsed statements (a `\` continuation, `import(` ... do not)
    for m in re.finditer(r"\bimport\b", masked):
        if not any(a <= m.start() < b for a, b in spans):
            return [], [], [], [], False
    if "\\\n" in masked:
        return [], [], [], [], False
    return mods, froms, plains, spans, True


def _py_code_unfollowed(masked, froms, plains, spans) -> bool:
    """The allowlist's code rules over one masked file (see the block above)."""
    for mod, alias in plains:
        if alias and mod.split(".")[0] in ("os", "sys"):
            return True
    for mod, names in froms:
        if mod.startswith("."):
            continue
        top = mod.split(".")[0]
        for name in names:
            if name == "*" or name.startswith("_") or name in _PY_REACH_ATTRS:
                return True
            if mod == "os" and name not in _PY_OS_ATTRS:
                return True
            if mod == "sys" and name not in _PY_SYS_ATTRS:
                return True
        if top not in ("os", "sys") and "*" in names:
            return True
    # the code outside the import statements
    code = list(masked)
    for a, b in spans:
        code[a:b] = " " * (b - a)
    code = "".join(code)
    if _PY_UNFOLLOWED_CODE.search(code) or _PY_REACH.search(code) or _PY_IMAP_SUBCLASS.search(code):
        return True
    for m in re.finditer(r"(?<![\w.])(os|sys)\b", code):
        attr = re.match(r"\s*\.\s*(\w+)", code[m.end():])
        allowed = _PY_OS_ATTRS if m.group(1) == "os" else _PY_SYS_ATTRS
        if not attr or attr.group(1) not in allowed:
            return True
    return False


def _py_walk_verdict(path, text, read_script):
    """'send' | 'unfollowed' | 'clean' for a readable python script and everything it imports (see the block above)."""
    seen = {os.path.normpath(path)}
    queue = [(os.path.normpath(path), text, 0)]
    while queue:
        cur, body, depth = queue.pop(0)
        if len(body.encode("utf-8")) > _SCRIPT_READ_LIMIT or _ZIP_MAGIC in body:
            return "send"
        masked = _mask_prose_literals(body, "py")
        # no separate mail-text check here: smtplib, the network clients and the process modules are all off the
        # allowlist, so a file that sends is already "unfollowed" (the judge's own text check runs before the walk)
        mods, froms, plains, spans, ok = _py_imports(masked)
        if not ok or _py_code_unfollowed(masked, froms, plains, spans):
            return "unfollowed"
        dirs = _py_script_dirs(cur)
        for mod, required in mods:
            if mod.startswith("."):
                rest = mod.lstrip(".")
                base = os.path.dirname(cur)
                for _ in range(len(mod) - len(rest) - 1):
                    base = os.path.dirname(base)
                files = _py_module_files([base], rest) if rest else [os.path.join(base, "__init__.py")]
                local = [f for f in files if read_script(f, 1) is not None]
                if not local and required and rest:
                    return "unfollowed"
            else:
                top = mod.split(".")[0]
                # a local file of the same name shadows the standard library: it is what runs, so it is read
                local = [f for f in _py_module_files(dirs, mod) if read_script(f, 1) is not None]
                if not local:
                    if not required:
                        continue
                    if top not in _PY_DRAFT_MODULES or (top == "os" and mod not in ("os", "os.path")):
                        return "unfollowed"
                    continue
            for f in local:
                if f in seen:
                    continue
                if depth + 1 > _PY_WALK_DEPTH or len(seen) >= _PY_WALK_FILES:
                    return "unfollowed"
                t = read_script(f, _SCRIPT_READ_LIMIT + 1)
                if t is None:
                    return "unfollowed"
                seen.add(f)
                queue.append((f, t, depth + 1))
    return "clean"


def _cwd_candidate(script, cwd):
    """CDCAND502: the candidate a relative script has under the cwd itself (None for an absolute one)."""
    if not isinstance(script, str) or not isinstance(cwd, str) or os.path.isabs(script):
        return None
    return os.path.normpath(os.path.join(cwd, script))


def _py_address_run_sends(paths, read_script, cwd_candidate=None) -> bool:
    """A python script run with an address flag: a send unless EVERY candidate is readable and walks 'clean'
    (COPYGATEDRAFTFP1104). CDCAND502 (card 502aae6b, Brainy 11916): the candidates over-approximate where the script
    is (the cwd stays one after `cd DIR`, and a bare `cd;` read the next command's first word as DIR), so a candidate
    that cannot be read may be the one that runs: `cd ~; python3 -I -S plain.py --to a@b.hu` judged ./plain.py
    while ~/plain.py runs. An unreadable candidate keeps the address rule, except the cwd one next to another
    candidate (after `cd /abs/dir && python3 -I -S draft.py` only dir/draft.py can run, and it must walk clean)."""
    found = False
    for path in paths:
        text = read_script(path, _SCRIPT_READ_LIMIT + 1)
        if text is None:
            path = os.path.join(path, "__main__.py")
            text = read_script(path, _SCRIPT_READ_LIMIT + 1)
        if text is None:
            if cwd_candidate is not None and len(paths) > 1 and os.path.normpath(os.path.dirname(path) if path.endswith("__main__.py") else path) == cwd_candidate:
                continue
            return True
        found = True
        if _py_walk_verdict(path, text, read_script) != "clean":
            return True
    return not found


# MAILGATEDIRZIP1027: python runs a directory's __main__.py, and a zip app's __main__.py from inside the
# archive. The archive is not unpacked here, so a zip run by python is a send.
_ZIP_MAGIC = "PK\x03\x04"


def _judge_candidates(paths, kind, read_script):
    """(readable, verdict): a send when ANY readable candidate sends -- the candidates are where the script
    may be (cwd, each `cd` target), and which one runs is not known here; a file over the read limit is a send."""
    readable = False
    for path in paths:
        text = read_script(path, _SCRIPT_READ_LIMIT + 1)
        if text is None and kind == "py":
            path = os.path.join(path, "__main__.py")
            text = read_script(path, _SCRIPT_READ_LIMIT + 1)
        if text is None and kind == "node":
            # node runs DIR/package.json "main", else DIR/index.js; a main that cannot be read as named is a send
            pkg = read_script(os.path.join(path, "package.json"), _SCRIPT_READ_LIMIT + 1)
            main = None
            if pkg is not None:
                try:
                    data = json.loads(pkg)
                except ValueError:
                    return True, True
                main = data.get("main") if isinstance(data, dict) else None
            declared = isinstance(main, str) and main != ""
            path = os.path.normpath(os.path.join(path, main)) if declared else os.path.join(path, "index.js")
            text = read_script(path, _SCRIPT_READ_LIMIT + 1)
            if text is None and declared:
                return True, True
        if text is None:
            continue
        readable = True
        if kind == "py" and _ZIP_MAGIC in text:
            return True, True
        if len(text.encode("utf-8")) > _SCRIPT_READ_LIMIT or _file_sends(path, text, kind, read_script):
            return True, True
    return readable, False


def _python_module(rest):
    """MAILGATESCRIPT1027 R1: MOD of `-m MOD` / `-mMOD` / `-um MOD` among the interpreter options, else None
    (EMAILGATEOPT1207: read by _python_args, past every option python knows)."""
    return _python_args(rest)["module"]



# JSCDSEND1104 (Samu 69538 / 69623): a run is ADDRESSED when the command names a recipient: --to / --cc / --bcc (any
# value) or an e-mail address anywhere in it. The two gates differ HERE, and only here:
#   - the sub-agent gate (email-send-gate.mjs, a hard deny) calls the fail-closed branches (a missing or unreadable
#     script) a send only on an addressed run; an undecidable SCRIPT PATH (ISSUE2582, Samu 72403) and an undecidable
#     cd before a relative script or -m (MAILGATEBASHC1209) are a send there on every run too;
#   - this gate (the main agent's approval gate) keeps them fail-closed on every run: it guards the owner's real mail,
#     a script can carry the address inside, and the cost of a false positive is an approval request, not a denial.
# A READABLE sender is a send on both. script-run-cases.json holds both expected verdicts per row (main / sub).
_FAIL_CLOSED_NEEDS_ADDRESS = False
_EMAIL_IN_WORD = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def _run_is_addressed(rest, cmd_words) -> bool:
    return any(_ADDRESS_FLAG.match(w) or _EMAIL_IN_WORD.search(w) for w in list(rest) + list(cmd_words))


def _python_module_sends(module, cwd, cmd_words, read_script, addressed=False) -> bool:
    """MAILGATESCRIPT1027 R1: `python -m MOD` runs MOD.py or MOD/__main__.py under cwd or a cd target. An
    installed module cannot be read here, so with no readable candidate it is not a send."""
    if not re.match(r"^[\w.]+$", module):
        return False
    rel = module.replace(".", "/")
    bases, undecidable = _cd_bases(cwd, cmd_words)
    if undecidable and addressed:
        return True  # MAILGATESCRIPT1027 R2: a cd that cannot be resolved: fail-closed when addressed (JSCDSEND1104)
    paths = []
    for base in bases:
        paths += [os.path.normpath(os.path.join(base, rel + ".py")),
                  os.path.normpath(os.path.join(base, rel, "__main__.py"))]
    return _judge_candidates(paths, "py", read_script)[1]


def _head_runs_sender_script(toks, cwd, read_script, depth, cmd_words) -> bool:
    if not toks:
        return False
    prog = _basename(toks[0])
    rest = toks[1:]
    # M7b2 (BE-4cce85f5 F1): a here-string between an interpreter option and its value moves the script position
    # (`python3 -W <<< x -W "$S"` runs `$S`): the argv without the here-string is judged as well as the word reading
    if (_PYTHON.match(prog) or _NODEISH.match(prog)) and any(_HERESTR_OP.match(t) for t in rest) \
            and _head_runs_sender_script([toks[0]] + _drop_herestrings(list(rest)), cwd, read_script, depth, cmd_words):
        return True
    # 9593e4c5 (T2, T3): and the argv without any redirection (`python3 -W </dev/null -W x.py`); it has none left: one level
    bare = _bare_argv(rest) if _PYTHON.match(prog) or _NODEISH.match(prog) else rest
    if len(bare) < len(rest) and _head_runs_sender_script([toks[0]] + bare, cwd, read_script, depth, cmd_words):
        return True
    if _WRAPPER_SHELL.match(prog):
        if depth >= _SHELL_C_DEPTH:
            return False
        for i in range(len(rest) - 1):
            if not _SHELL_C_FLAG.match(rest[i]):
                continue
            v = _after_redirs(rest, i + 1)
            if v >= len(rest):
                continue
            # COPYSUBST1116 (Revizor 4111 L2): the tokenizer keeps `\$` inside double quotes, the shell does not, so
            # the body is judged as written AND with the double-quote escapes undone (this only adds a verdict)
            body = rest[v]
            if any(script_run_sends(b, cwd, read_script, depth + 1, cmd_words)
                   for b in dict.fromkeys((body, _undo_dquote_escapes(body)))):
                return True
        return False
    if prog in ("builtin", "command"):
        # Revizor 4123 L2, 4138 L8: `builtin eval ...`, `builtin command eval ...`, `command -p eval ...`
        k = 0
        while k < len(rest) and (rest[k] in ("builtin", "command", "--") or (re.match(r"^-[pvV]+$", rest[k]))):
            k += 1
        if k < len(rest) and _basename(rest[k]) == "eval":
            prog, rest = "eval", rest[k + 1:]
    if prog == "eval":
        # COPYSUBST1116: eval runs its joined words as a command line
        if rest and rest[0] == "--":
            rest = rest[1:]   # Revizor 4123 L2: `eval -- ...`
        if depth >= _SHELL_C_DEPTH or not rest:
            return False
        line = " ".join(rest)
        return any(script_run_sends(b, cwd, read_script, depth + 1, cmd_words)
                   for b in dict.fromkeys((line, _undo_dquote_escapes(line))))
    # the fail-closed branches below fire when `addressed`: on this gate always (see _FAIL_CLOSED_NEEDS_ADDRESS)
    # Samu 69648 (3a): after a command-substitution cd, what runs is out of sight even without an address
    addressed = (not _FAIL_CLOSED_NEEDS_ADDRESS) or _SUBST_MARK in cmd_words or _run_is_addressed(rest, cmd_words)
    if _PYTHON.match(prog):
        pa = _python_args(rest)
        if pa["undecidable"]:
            return True  # EMAILGATEOPT1207: an option this gate cannot read hides where the script is
        module = pa["module"]
        script = None if module else pa["script"]
        # card ff8723f2 A5d: `-uc WORD` / `-Ic WORD` -- the legacy reading takes WORD for the script, the new one for the
        # code string. Both are judged (the union): WORD is run as a file by the old reading, so it is also judged as one.
        legacy = _python_script_operand_legacy(rest)[0]
        if pa["code"] is not None and legacy is not None and legacy != script and legacy in rest:
            if _head_runs_sender_script([toks[0], legacy] + list(rest[rest.index(legacy) + 1:]), cwd, read_script, depth, cmd_words):
                return True
        if _address_flag_given(rest):
            # COPYGATEDRAFTFP1104: an address is a send (also under -m / -c, where no file is named), unless the script
            # file and everything it imports is visible here and the walk finds no send (_py_walk_verdict). A PYTHON*
            # setting in the command can change what an import loads, so it keeps the old rule. Bence 69343 / Samu
            # 69345: code the interpreter runs at START-UP, before the script (a .pth line, sitecustomize,
            # usercustomize in a writable site-packages), is not visible to the walk; only -I with -S (or -E -s -S)
            # turns it off, so without them the old rule holds (the approval gate names the fix: draft_isolation_hint).
            # DRAFTWALK502 (card 502aae6b, Gyuri tg 7485 via Brainy 11927): option A, the db495a22 rule stays. A python
            # run with an address is a send, the walk does not lift it: an allowlisted imaplib draft writer still picks
            # the IMAP host and the APPEND folder, so a "draft" can leave the house. The walk code stays for a later
            # gate decision; nothing calls it on this path.
            return True
        # EMAILGATEOPT1207: -W category / -X presite modules: python imports them from the script's folder (or the cwd)
        # before the script
        script_dirs = [os.path.dirname(p) for p in _resolve_script_paths(script, cwd, cmd_words)] if script is not None else []
        import_words = list(cmd_words) + [w for d in script_dirs for w in ("cd", d)]
        if any(_python_module_sends(m, cwd, import_words, read_script, addressed) for m in pa["imports"]):
            return True
        if module:
            return _python_module_sends(module, cwd, cmd_words, read_script, addressed)
        kind = "py"
    elif _NODEISH.match(prog):
        # EMAILGATEOPT1207: the runtime's own options are read, so the script is found past them
        return _runtime_run_sends(prog, rest, cwd, read_script, depth, cmd_words, addressed)
    elif _PKG_RUNNER.match(prog):
        # EMAILGATEOPT1207 (Dani 91432 F3): bunx / pnpm exec|dlx / yarn dlx|exec / npm exec|x run a runner like npx
        return _pkg_run_sends(prog, rest, cwd, read_script, depth, cmd_words, addressed)
    # SUBSTART502 (card 502aae6b, Brainy 11949): the v1.50.0 `_subst_artefact` pass (a head that starts with
    # whitespace or has more `)` than `(` is no file run) is not taken: it also passed a quoted word whose text
    # stands unquoted in the outer shell (corpus 20746, 26072), and db495a22 judges such a head as a file run.
    elif _SCRIPT_FILE.search(toks[0]) or "/" in toks[0]:
        # a directly executed file: its #! line picks the interpreter, else its extension
        # MAILGATESCRIPT1027 R1: every candidate is judged on its own, with its own kind
        paths = _resolve_script_paths(toks[0], cwd, cmd_words)
        ext_kind = "py" if re.search(r"\.py$", toks[0], re.I) else "node" if _SCRIPT_FILE.search(toks[0]) else None
        if addressed and _relative_under_undecidable_cd(toks[0], cwd, cmd_words):
            return True
        addr = _address_flag_given(rest)
        readable = False
        for p in paths:
            head = read_script(p, _SHEBANG_READ_LIMIT)
            if head is None:
                continue
            kind = _shebang_kind(head) or ext_kind
            if not kind:
                continue
            if addr:
                return True
            readable = True
            if _judge_candidates([p], kind, read_script)[1]:
                return True
        if readable:
            return False
        if not ext_kind:
            # no candidate with a kind is readable: a #! line cannot be known, the extension gives none
            return False
        # MISSINGSEND502 (Brainy 11918): the kind is known and no candidate is readable: fail-closed, addressed or not
        # (db495a22; v1.50.0 asked for an address first)
        return True
    else:
        return False
    if script is None:
        return False
    return _script_operand_sends(script, prog, kind, cwd, read_script, cmd_words, addressed)


def _script_operand_sends(script, prog, kind, cwd, read_script, cmd_words, addressed) -> bool:
    """The script operand of an interpreter run (also a module a JS runtime preloads by path, EMAILGATEOPT1207)."""
    if _UNDECIDABLE_PATH.search(script):
        return True  # what runs is undecidable here: a send, addressed or not (ISSUE2582: the JS twin agrees now)
    if _relative_under_undecidable_cd(script, cwd, cmd_words):  # MISSINGSEND502: addressed or not (db495a22)
        return True  # MAILGATESCRIPT1027 R1: a relative script after a cd that cannot be resolved: fail-closed
    paths = _resolve_script_paths(script, cwd, cmd_words)
    if prog.lower() in ("node", "nodejs") and not re.search(r"\.[^/]*$", _basename(script)):   # M7a: nodejs is node
        # Samu 69538: node loads an extensionless script as X, X.js or X.json; a native X.node addon cannot be read here
        if addressed and any(read_script(p + ".node", _SHEBANG_READ_LIMIT) is not None for p in paths):
            return True
        # MISSINGSEND502 (Brainy 11920): db495a22 called `node X` with no file X a send; that rule stays even where
        # node would load X.js (`node scripts/build` with scripts/build.js only)
        if not any(read_script(p, _SHEBANG_READ_LIMIT) is not None or os.path.isdir(p) for p in paths):  # a dir: MAILGATEDIRZIP1027
            return True
        paths = [c for p in paths for c in (p, p + ".js", p + ".json")]
    readable, verdict = _judge_candidates(paths, kind, read_script)
    if readable:
        return verdict
    # MISSINGSEND502: a missing script is a send, addressed or not (db495a22); `bun test` is not
    return bool(_SCRIPT_FILE.search(script) or "/" in script)


# Samu 69538: the tokenizer cuts a command substitution out of its word, so `cd $(git rev-parse --show-toplevel)` and a
# backtick cd reach _cd_bases as a bare `cd`. Read on the raw command: such a cd or pushd is an undecidable cd.
_SUBST_CD = re.compile(r"""(?:^|[\s;&|(!{])(?:cd|pushd)(?:\s+-\S*)*\s+["']?[^\s;&|"']*(?:\$\(|`)""")
_SUBST_MARK = "$CMD_SUBST_CD"  # the undecidable cd word handed on for it


def _subst_artefact(t) -> bool:
    """Samu 69682 (1): a head that starts with whitespace, or has more `)` than `(`, is a piece of a command
    substitution the tokenizer cut (`H="$(cd "$(...)" && pwd)/x"`), not a file run by path. The JS twin agrees."""
    return bool(re.match(r"\s", t)) or t.count(")") > t.count("(")


# Samu 69682 (2): $(dirname P) / $(basename P) / $(realpath P) with a literal P are resolved on the raw command before
# tokenizing (nested too); with a variable argument the substitution becomes an outside variable. See the JS twin.
_DET_SUBST = re.compile(r"""\$\(\s*(dirname|basename|realpath)\s+(?:"([^"$`\\]*)"|'([^']*)'|([^\s$`'"()|;&<>*?\[\]{}\\]+)|("?)(\$(?:\{[A-Za-z_]\w*\}|[A-Za-z_]\w*|[0-9]))\5)\s*\)""")
_OUTSIDE_PATH_VAR = "$GATE_OUTSIDE_PATH"
_SAFE_LITERAL = re.compile(r"""^[^\s$`'"()|;&<>*?\[\]{}\\]+$""")


def _det_subst_value(fn, p, cwd):
    if fn == "dirname":
        s = p.rstrip("/") or "/"
        if s == "/":
            return "/"
        i = s.rfind("/")
        if i < 0:
            return "."
        return s[:i].rstrip("/") or "/"
    if fn == "basename":
        s = p.rstrip("/")
        return "/" if s == "" else s.split("/")[-1]
    if os.path.isabs(p):
        ab = p
    elif isinstance(cwd, str) and os.path.isabs(cwd):
        ab = os.path.join(cwd, p)
    else:
        return None
    return os.path.realpath(ab) if os.path.exists(ab) else os.path.normpath(ab)


def _resolve_deterministic_subst(cmd, cwd):
    s = cmd
    for _ in range(16):
        m = _DET_SUBST.search(s)
        if not m:
            break
        if m.group(6) is not None:
            v = _OUTSIDE_PATH_VAR
        else:
            p = next(g for g in (m.group(2), m.group(3), m.group(4)) if g is not None)
            v = _OUTSIDE_PATH_VAR if p == _OUTSIDE_PATH_VAR else _det_subst_value(m.group(1), p, cwd)
            if v is None or not (v == _OUTSIDE_PATH_VAR or _SAFE_LITERAL.match(v)):
                break
        s = s[:m.start()] + v + s[m.end():]
    return s


_VAR_REF = re.compile(r"^\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))$")


def _assigned_cd_dirs(segments):
    """Samu 69648 (3a): `D=dir; cd $D` (also `export D=dir`): the literal dirs the command itself assigns to a cd's
    variable, handed on as more cd words. The `cd $D` stays undecidable too; a VAR set only outside is not resolved."""
    vars_, out = {}, []
    for toks in segments:
        assigns = toks[1:] if toks and toks[0] == "export" else toks
        if assigns and all(_ENV_ASSIGN.match(t) for t in assigns):
            for t in assigns:
                name, v = t.split("=", 1)
                if v == "" or _UNDECIDABLE_PATH.search(v):
                    vars_.pop(name, None)
                else:
                    vars_[name] = v
            continue
        for i in range(1, len(toks)):
            prev = toks[i - 1]
            if prev not in ("cd", "pushd") and not (prev == "--" and i >= 2 and toks[i - 2] in ("cd", "pushd")):
                continue
            m = _VAR_REF.match(toks[i])
            v = vars_.get(m.group(1) or m.group(2)) if m else None
            if v is not None:
                out.append(v)
    return out


def _py_isolated(rest) -> bool:
    """The interpreter options before the script turn off every start-up code path: -I with -S (`-I -S`, `-IS`,
    `-SI`), or -E with -s and -S. A joined -X / -W value and anything after a -c / -m letter is not an option letter."""
    letters = set()
    i = 0
    while i < len(rest):
        t = rest[i]
        if t in _PY_OPT_WITH_ARG:
            i += 2
            continue
        if t == "-" or t == "--" or not t.startswith("-") or t.startswith("--"):
            if t.startswith("--") and t != "--":
                i += 1
                continue
            break
        for ch in t[1:]:
            if ch in "cmXW":
                break
            letters.add(ch)
        if re.search(r"[cm]", t[1:]):
            break
        i += 1
    return ("I" in letters and "S" in letters) or {"E", "s", "S"} <= letters


# Bence 69412 / Samu 69415: the walk is only meaningful for the real interpreter. A program merely NAMED python3 (an
# absolute or relative path, a PATH change in the command, a shell function, alias or hash entry of that name) is
# whatever it is, so the address rule holds for it. Accepted: a bare python/python3[.x] with no such change, or an
# absolute path in a system bin directory. Stated limit: a PATH or alias set in a shell profile, and a same-named
# program put into a writable system bin directory, are not visible in the command.
_PY_BARE_INTERPRETER = re.compile(r"^python(?:3(?:\.\d+)?)?$")
_PY_SYSTEM_INTERPRETER = re.compile(r"^/(?:usr/bin|usr/local/bin|opt/homebrew/bin)/python(?:3(?:\.\d+)?)?$")
_PY_NAME_REBOUND = re.compile(r"\bpython[\w.]*\s*\(\s*\)|\bfunction\s+python|\balias\b|\bhash\b|\benable\b")
# The tokenizer splits `python3() { ...; }` at the parentheses, so a function definition is found on the raw
# command and handed on as this marker word.
_PY_FUNC_DEF_RAW = re.compile(r"\bpython[\w.]*\s*\(\s*\)|\bfunction\s+python")
_PY_REBOUND_MARK = "__python_name_rebound__"


def _py_interpreter_is_real(prog_word, cmd_words) -> bool:
    # a PATH change anywhere in the command (a prefix, export, env PATH=, PATH+=), or env -P (macOS: another search path)
    if any(re.match(r"^PATH\+?=", w) for w in cmd_words):
        return False
    if "env" in cmd_words and any(w.startswith("-P") for w in cmd_words):
        return False
    if _PY_REBOUND_MARK in cmd_words or _PY_NAME_REBOUND.search(" ".join(cmd_words)):
        return False
    return bool(_PY_BARE_INTERPRETER.match(prog_word) or _PY_SYSTEM_INTERPRETER.match(prog_word))


def _address_run_judgeable(rest, module, script, cwd, cmd_words, prog_word="python3") -> bool:
    """A python run with an address may be judged by its script's content (the walk) only in these shapes."""
    return not (module or script is None or _UNDECIDABLE_PATH.search(script)
                or _relative_under_undecidable_cd(script, cwd, cmd_words)
                or any(re.match(r"^PYTHON\w*=", w) for w in cmd_words)
                or not _py_isolated(rest)
                or not _py_interpreter_is_real(prog_word, cmd_words))


def draft_isolation_hint(cmd: str, cwd, read_script=None) -> bool:
    """True when a python run with an address is a send only because the interpreter was not isolated: run with -I -S
    it would be judged by its content, and its script walks clean (the approval gate names the fix then).
    DRAFTWALK502: with option A no isolation lifts the address rule, so there is no fix to name: never a hint."""
    return False
    if read_script is None:  # noqa -- kept unreachable with the walk (DRAFTWALK502)
        read_script = _read_script_head
    try:
        segments = _segments_tokens(cmd)
    except ValueError:
        return False
    cmd_words = [w for toks in segments for w in toks] + ([_PY_REBOUND_MARK] if _PY_FUNC_DEF_RAW.search(cmd) else [])
    for toks in segments:
        for h in _command_heads(toks):
            if not h or not _PYTHON.match(_basename(h[0])):
                continue
            rest = h[1:]
            if not _address_flag_given(rest) or _py_isolated(rest):
                continue
            module = _python_module(rest)
            # card ff8723f2 A5d: judged for the script of each reading (new, legacy); a verdict on either one stands
            for script in ([None] if module else (_python_script_operands(rest) or [None])):
                if not _address_run_judgeable(["-I", "-S"] + list(rest), module, script, cwd, cmd_words, h[0]):
                    continue
                if not _py_address_run_sends(_resolve_script_paths(script, cwd, cmd_words), read_script, _cwd_candidate(script, cwd)):
                    return True
    return False


# ISSUE2582 (A): `D=/x; python3 $D/a.py` -- a variable the command itself sets to a literal. The script path was
# undecidable, so on this gate every such run asked for an approval (10 harmless calls a day in the reporter's fleet).
# _bind_literal_vars puts the value in place of `$D` / `${D}` on the RAW command, before anything else reads it, and
# ONLY where the value at run time is certain. Anything it cannot prove keeps the variable, i.e. today's fail-closed
# verdict. The proof, all of it required:
#   - the assignment is a segment of its own (`D=v`, `export D=v`), at depth 0, run unconditionally (at the start or
#     after `;` / a newline) or in a pure `&&` chain that reaches the use; its own end is `;`, a newline, `&&`, `||` or
#     the end (a `|` or `&` puts it in a subshell, and a subshell's assignment is lost);
#   - the value is a plain literal (no `$`, backtick, quote, glob or white space);
#   - Dani (review of #2586): the NAME appears NOWHERE in the command (outside the heredoc bodies, quoted text included)
#     but in that one assignment and in plain `$D` / `${D}` uses. Every other way to set it names it: a second or a
#     prefix assignment, `D+=`, `D[i]=`, `for D`, `read D`, `printf -v D` (also after `builtin`), zsh `print -v D`,
#     `exec {D}>`, `${D::=x}` / `${D:=x}`, `unset D`, `typeset D`, a function body, a trap string;
#   - the assignment stands outside every block (if / while / until / for / select / case / `{`: a block may not run);
#   - no eval, source / `.`, alias, autoload or trap in command position (also after command / builtin / exec /
#     noglob / nocorrect / `-`): those run code the command does not show; and no IFS anywhere (no binding at all);
#   - the use comes AFTER the assignment and is a plain `$D` / `${D}`, unquoted or double-quoted, and is not followed
#     by `:`, `[` or `(` (zsh reads `$D:h` as a modifier and `$D[1]` as a subscript); `'$D'` and `\$D` are the
#     literal text, `${D%x}` and the like are not filled in;
#   - a `cd $D` / `pushd $D` word is left alone (_assigned_cd_dirs has its own, older rule for it).
# Heredoc bodies are not touched (B below judges a body only when the shell does not expand it). The JS twin
# (email-send-gate.mjs :: bindLiteralVars) does the same; script-run-cases.json binds the two.
# Samu 72415 (measured on 7 days of the fleet's sub-agent calls): a `for` anywhere switched the binding off, and
# `S=/x; for id in ...; do python3 $S/close.py $id; done` was 509 of the 635 calls the tightening would newly deny.
# A block keyword now only opens / closes a block (an assignment inside one does not bind).
_BIND_GLOBAL_BLOCK = frozenset(("eval", "source", ".", "alias", "autoload", "trap"))
_BIND_PRECMD = frozenset(("command", "builtin", "exec", "noglob", "nocorrect", "-", "nohup", "nice", "time"))
_BIND_OPEN = frozenset(("if", "while", "until", "case", "{", "for", "select"))
_BIND_CLOSE = frozenset(("fi", "done", "esac", "}"))
_BIND_LEAD = frozenset(("then", "do", "else", "elif", "!", "time"))
_BIND_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
_BIND_LITERAL = re.compile(r"""^[^\s$`'"()|;&<>*?\[\]{}\\!~#]+$""")
_BIND_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z_0-9]*)(\[[^\]]*\])?(\+?)=")


def _heredoc_body_spans(cmd: str):
    """The (start, end) of every heredoc body in `cmd` (the text between the opener line and the closing tag)."""
    return [(m.end(1) + 1, m.end() - len(m.group(2))) for m in _heredoc_raw_matches(cmd)]


def _bind_scan(cmd: str):
    """Segments of the raw command: a list of dicts {words, sep_before, sep_after, depth}. A word is a dict
    {text (unquoted), quoted, escaped, refs [(name, start, end)], start}; a ref is an unquoted or double-quoted
    `$NAME` / `${NAME}`. Returns None when the command cannot be read."""
    spans = _heredoc_body_spans(cmd)
    # SPANMAP502: the first non-empty span at each start, looked up per character in O(1) (a scan of every span per
    # character made 200 KB of heredoc lines quadratic); the same span the in-order search below used to pick.
    span_at = {}
    for _s, _e in spans:
        if _e > _s:
            span_at.setdefault(_s, _e)
    segs = []
    cur = {"words": [], "sep_before": None, "depth": 0}
    word = None
    depth = 0
    stack = []  # "s" for $( , "p" for ( , "b" for a backtick
    q = None
    i, n = 0, len(cmd)

    def new_word(pos):
        return {"text": "", "quoted": False, "escaped": False, "refs": [], "start": pos}

    def end_word():
        nonlocal word
        if word is not None:
            cur["words"].append(word)
            word = None

    def end_seg(sep):
        nonlocal cur
        end_word()
        cur["sep_after"] = sep
        if cur["words"]:
            segs.append(cur)
        elif segs and sep is not None:
            pass
        cur = {"words": [], "sep_before": sep, "depth": depth}

    while i < n:
        # EMPTYBODY502 (card 502aae6b): an empty body (`<<EOF\nEOF`, which _HEREDOC also matches) has the span (s, s);
        # jumping to s again never moved on. An empty body holds nothing to skip.
        skip = span_at.get(i)
        if skip is not None:
            i = skip  # a heredoc body: data, not shell
            continue
        ch = cmd[i]
        if q == "'":
            if ch == "'":
                q = None
            else:
                word["text"] += ch  # a single-quoted `$D` is the literal text: no ref is recorded, nothing is filled in
            i += 1
            continue
        if ch == "\\" and i + 1 < n:  # an escaped `\$D` is literal text too: no ref
            if word is None:
                word = new_word(i)
            word["escaped"] = True  # inside "..." a backslash may stay: the value is not certain, never bound
            word["text"] += cmd[i + 1]
            i += 2
            continue
        if ch == "$" and (i + 1 < n) and (cmd[i + 1] == "{" or _BIND_NAME.match(cmd, i + 1)):
            if word is None:
                word = new_word(i)
            if cmd[i + 1] == "{":
                m = _BIND_NAME.match(cmd, i + 2)
                if m and m.end() < n and cmd[m.end()] == "}":
                    if not (m.end() + 1 < n and cmd[m.end() + 1] in ":[("):  # zsh modifier / subscript: not plain
                        word["refs"].append((m.group(0), i, m.end() + 1))
                    word["text"] += cmd[i:m.end() + 1]
                    i = m.end() + 1
                    continue
                word["text"] += ch  # ${D%x}, ${D:-x}, ...: not filled in (and ${D=x} cannot change a D set before)
                i += 1
                continue
            m = _BIND_NAME.match(cmd, i + 1)
            if not (m.end() < n and cmd[m.end()] in ":[("):  # zsh `$D:h` modifier, `$D[1]` subscript: not plain
                word["refs"].append((m.group(0), i, m.end()))
            word["text"] += cmd[i:m.end()]
            i = m.end()
            continue
        if q == '"':
            if ch == '"':
                q = None
            elif ch == "`" or (ch == "$" and cmd.startswith("$(", i)):
                end = _subst_end(cmd, i)
                if end < 0:
                    return None  # an unclosed substitution: not read here
                # a quoted "$(...)" runs in a subshell: nothing in it is filled in (a name in it is one more
                # occurrence, so that name is never bound)
                word["text"] += cmd[i:end]
                i = end
                continue
            else:
                word["text"] += ch
            i += 1
            continue
        if ch in "'\"":
            if word is None:
                word = new_word(i)
            word["quoted"] = True
            q = ch
            i += 1
            continue
        if ch == "#" and word is None:
            while i < n and cmd[i] != "\n":
                i += 1
            continue
        if ch in " \t":
            end_word()
            i += 1
            continue
        if ch == "\n" or ch == ";":
            end_seg(";")
            i += 1
            continue
        if ch == "`":
            if stack and stack[-1] == "b":
                stack.pop()
            else:
                stack.append("b")
            depth = len(stack)
            end_seg("(")
            i += 1
            continue
        if cmd.startswith("$(", i):
            stack.append("s")
            depth = len(stack)
            end_seg("(")
            i += 2
            continue
        if ch == "(":
            stack.append("p")
            depth = len(stack)
            end_seg("(")
            i += 1
            continue
        if ch == ")":
            if stack:
                stack.pop()
            depth = len(stack)
            end_seg(")")
            i += 1
            continue
        if ch in "&|":
            prev = cmd[i - 1] if i else ""
            nxt = cmd[i + 1] if i + 1 < n else ""
            if ch == "&" and (prev in "<>" or nxt == ">"):
                if word is None:
                    word = new_word(i)
                word["text"] += ch  # a redirect (2>&1, &>), not a background run
                i += 1
                continue
            if ch == "|" and prev == ">":
                word["text"] += ch  # >| is a redirect
                i += 1
                continue
            if cmd.startswith("&&", i) or cmd.startswith("||", i):
                end_seg(cmd[i:i + 2])
                i += 2
                continue
            end_seg("|&" if cmd.startswith("|&", i) else ch)
            i += 2 if cmd.startswith("|&", i) else 1
            continue
        if word is None:
            word = new_word(i)
        word["text"] += ch
        i += 1
    if q:
        return None
    end_seg(None)
    return segs


def _subst_end(cmd: str, i: int) -> int:
    """The index just past the `$(...)` or backtick substitution that starts at i (inside double quotes), else -1."""
    if cmd[i] == "`":
        j = i + 1
        while j < len(cmd):
            if cmd[j] == "\\":
                j += 2
                continue
            if cmd[j] == "`":
                return j + 1
            j += 1
        return -1
    depth, j, q = 0, i + 1, None
    while j < len(cmd):
        c = cmd[j]
        if q:
            if c == "\\" and q == '"':
                j += 2
                continue
            if c == q:
                q = None
        elif c == "\\":
            j += 2
            continue
        elif c in "'\"":
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return -1


def _bind_literal_vars(cmd: str) -> str:
    """ISSUE2582 (A): see the note above. Returns `cmd` with the provable uses of literal variables filled in."""
    if "$" not in cmd or "=" not in cmd:
        return cmd
    scanned = _bind_scan(cmd)
    if scanned is None:
        return cmd
    segs = scanned
    # BINDBODY502 (card 502aae6b U1c, BE-A1): the spans the scan skips come from the quote-blind heredoc regex, so a
    # quoted / commented / escaped `<<EOF` makes a REAL line look like body text (`echo "<<EOF"` + `X=send.py` + `EOF`
    # + `python3 $X` bound X to the first, harmless value). So the names are counted in the WHOLE command, bodies
    # included: a name written anywhere else, even in a real body, is not bound (prod db495a22 bound nothing).
    outside = cmd
    if re.search(r"(?<![A-Za-z0-9_])IFS(?![A-Za-z0-9_])", outside):
        return cmd
    block = 0  # how many blocks are open at the segment
    for seg in segs:
        words = seg["words"]
        k = 0
        while k < len(words) and not words[k]["quoted"]:
            t = words[k]["text"]
            if t in _BIND_OPEN:
                block += 1
                if t in ("for", "select", "case"):
                    k = len(words)  # the rest is the word list / the case word, not a command
                    break
                k += 1
                continue
            if t in _BIND_CLOSE:
                block = max(0, block - 1)
                k += 1
                continue
            if t in _BIND_LEAD:
                k += 1
                continue
            break
        seg["block"] = block  # eval / source / `.` ... in command position: _bound_is_plain, quoted or not
    ref_count = {}
    for seg in segs:
        for w in seg["words"]:
            for name, _s, _e in w["refs"]:
                ref_count[name] = ref_count.get(name, 0) + 1
    binds = {}  # name -> (segment index, value, conditional)
    for idx, seg in enumerate(segs):
        words = seg["words"]
        assigns = words[1:] if words and words[0]["text"] == "export" and not words[0]["quoted"] else words
        if not assigns or not all(_BIND_ASSIGN.match(w["text"]) for w in assigns):
            continue
        if seg["depth"] != 0 or seg["block"] != 0 or seg["sep_after"] not in (None, ";", "&&", "||"):
            continue
        if seg["sep_before"] in (None, ";"):
            conditional = False
        elif seg["sep_before"] == "&&":
            conditional = True
        else:
            continue
        for w in assigns:
            name, value = w["text"].split("=", 1)
            if w["escaped"] or not _BIND_LITERAL.match(value) or name == "IFS":
                continue
            occurrences = len(re.findall(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", outside))
            if occurrences != 1 + ref_count.get(name, 0):
                continue  # the name is named somewhere else: it may be set another way
            binds[name] = (idx, value, conditional)
    if not binds:
        return cmd
    edits = []
    for idx, seg in enumerate(segs):
        words = seg["words"]
        for k, w in enumerate(words):
            prev = words[k - 1]["text"] if k else None
            prev2 = words[k - 2]["text"] if k > 1 else None
            if prev in ("cd", "pushd") or (prev == "--" and prev2 in ("cd", "pushd")):
                continue
            for name, start, end in w["refs"]:
                b = binds.get(name)
                if b is None or idx <= b[0]:
                    continue
                if b[2] and any(segs[j]["sep_after"] != "&&" for j in range(b[0], idx)):
                    continue
                edits.append((start, end, b[1], name))
    bound = cmd
    for start, end, value, _name in sorted(edits, reverse=True):
        bound = bound[:start] + value + bound[end:]
    # in the bound command each bound name stands once (its assignment) plus its uses left as they were: a filled-in
    # value that spells a bound name (`export "$A$B"=x` -> `export "SD"=x`) is one more assignment
    expected = {n: 1 + ref_count.get(n, 0) - sum(1 for e in edits if e[3] == n) for n in binds}
    return bound if _bound_is_plain(bound, expected) else cmd


# Dani (review of #2586, the computed name): the name rule only sees a name WRITTEN in the command; a setter can build it
# (`A=S; B=D; printf -v "$A$B" ...`, `unset "$A$B"`, `$((A$B=1))`, `${(P)X::=...}`, `x[$A$B=1]`, `[[ 1 -eq $A$B=1 ]]`), or
# hide behind a dynamic or quoted command name (`C=printf; $C -v ...`, `"printf" -v ...`). So the BOUND command (every
# provable use filled in) is read once more, and any of these anywhere keeps today's verdict for the whole command:
#   - a variable-setting builtin as a word anywhere (quoted or not): read, declare, typeset, local, readonly, mapfile,
#     readarray, getopts, let, unset, vared, zparseopts, zstyle, integer, float, and export unless its segment is the
#     plain `export NAME=literal` form; printf / print with a -v word in the same segment; set -A / +A;
#   - eval / source / `.` / alias / autoload / trap as a command, quoted or not, also behind command / builtin / exec;
#   - a command word (after keywords, assignments and command / builtin / exec ...) that still holds a `$` or backtick;
#   - `((`, `$[`, a `${` with `=` inside, a `$NAME[` / `${NAME[` subscript, or `[[` with an arithmetic comparison.
_BIND_SETTERS = frozenset(("read", "declare", "typeset", "local", "readonly", "mapfile", "readarray", "getopts", "let",
                           "unset", "vared", "zparseopts", "zstyle", "integer", "float"))
_BIND_DYNAMIC_TEXT = re.compile(r"\(\(|\$\[|\$\{[^}]*=|\$\{?[A-Za-z_][A-Za-z_0-9]*\[")
_BIND_ARITH_TEST = re.compile(r"-(?:eq|ne|lt|le|gt|ge)\b")


def _bound_is_plain(bound: str, expected=None) -> bool:
    outside = _outside_bodies(bound, 0, len(bound))
    for name, count in (expected or {}).items():
        if len(re.findall(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", outside)) != count:
            return False
    if _BIND_DYNAMIC_TEXT.search(outside):
        return False
    if "[[" in outside and _BIND_ARITH_TEST.search(outside):
        return False
    segs = _bind_scan(bound)
    if segs is None:
        return False
    for seg in segs:
        words = seg["words"]
        texts = [w["text"] for w in words]
        for i, t in enumerate(texts):
            if t in _BIND_SETTERS:
                return False
            if t == "export" and not all(_BIND_ASSIGN.match(x) for x in texts[i + 1:]):
                return False
            if t in ("printf", "print") and any(x.startswith("-v") for x in texts[i + 1:]):
                return False
            if t == "set" and any(x.startswith(("-A", "+A")) for x in texts[i + 1:]):
                return False
        k = 0
        while k < len(words) and (words[k]["text"] in _BIND_OPEN or words[k]["text"] in _BIND_CLOSE
                                  or words[k]["text"] in _BIND_LEAD):
            if words[k]["text"] in ("for", "select", "case"):
                k = len(words)
                break
            k += 1
        while k < len(words) and _BIND_ASSIGN.match(words[k]["text"]):
            k += 1
        while k < len(words) and words[k]["text"] in _BIND_PRECMD:
            k += 1
        if k < len(words):
            head = words[k]
            if head["text"] in _BIND_GLOBAL_BLOCK or head["refs"] or "$" in head["text"] or "`" in head["text"]:
                return False
    return True


# ISSUE2582 (B): `cat > /x/new.py <<'EOF' ... EOF` and then `python3 /x/new.py` in the same command. The file does not
# exist yet when the gate runs, and a missing script is a send on this gate (JSCDSEND1104). The script that runs is the
# heredoc body, so the body is what is judged -- with the same reader as a file on disk, local imports included. Only
# when the body is certainly what the file holds at run time:
#   - the opener is exactly `cat > P <<TAG`, `cat <<TAG > P` or `tee P <<TAG` (optionally `> /dev/null` after tee),
#     at the start of its line or after a quote-free `...;` (the `;` makes the write unconditional), nothing after it:
#     a `>>` / `tee -a` appends, so the old content would run too;
#   - the tag is quoted (`<<'EOF'`) or the body has no `$` and no backtick (an unquoted body is expanded by the shell);
#   - P is absolute after (A), or relative in a command with no cd / pushd / env -C;
#   - Dani (review of #2586): the write must HAPPEN. Before it only commands that cannot create P without naming it
#     (mkdir, echo, printf, true, :, test, [, sleep, date, pwd, ls, cd, pushd, rm, cat, tee, export, set, and
#     assignments): an unzip, git, cp -r or any program could leave P there, read-only, and the write would fail; a
#     control word before it (if, while, do, `{`, ...) is no such command either, so a conditional write is out. And P
#     must not exist when the gate runs: if it does, the body AND the file on disk are judged, and either one sending is
#     a send. That also covers noclobber (set -C, setopt noclobber): it only stops the write over an EXISTING P;
#   - P is named exactly twice in the command: the write and one run. Another write, a cp, mv or sed -i on it, or a
#     second run would change what runs, so they keep today's verdict.
# Every other case reads the disk as before (and a missing file stays fail-closed).
_WRITTEN_OPENER = re.compile(
    r"""^(?P<pre>[^\n'"`\\]*;[ \t]*)?[ \t]*(?:cat[ \t]+>[ \t]*(?P<p1>[^\s'"<>;&|$`]+)[ \t]+<<-?[ \t]*(?P<q1>'?)(?P<t1>\w+)(?P=q1)"""
    r"""|cat[ \t]+<<-?[ \t]*(?P<q2>'?)(?P<t2>\w+)(?P=q2)[ \t]+>[ \t]*(?P<p2>[^\s'"<>;&|$`]+)"""
    r"""|tee[ \t]+(?P<p3>[^\s'"<>;&|$`-][^\s'"<>;&|$`]*)(?:[ \t]+>[ \t]*/dev/null)?[ \t]+<<-?[ \t]*(?P<q3>'?)(?P<t3>\w+)(?P=q3)"""
    r""")[ \t]*$""")


_WRITTEN_SAFE_BEFORE = frozenset(("mkdir", "echo", "printf", "true", ":", "test", "[", "sleep", "date", "pwd", "ls", "cd",
                                  "pushd", "rm", "cat", "tee", "export", "set"))


def _written_safe_before(text: str) -> bool:
    """Every command in `text` (what runs before the write) is one that cannot create a file without naming it."""
    try:
        segments = _segments_tokens(text)
    except ValueError:
        return False
    for toks in segments:
        head = next((t for t in toks if not _ENV_ASSIGN.match(t)), None)
        if head is not None and head not in _WRITTEN_SAFE_BEFORE:
            return False
    return True




def _written_scripts(cmd: str, cwd):
    """ISSUE2582 (B): {absolute path: heredoc body} for the scripts this command writes and then runs (see above)."""
    out = {}
    has_cd = bool(re.search(r"(?:^|[\s;&|(])(?:cd|pushd)(?:\s|$)", cmd)) or _env_chdir_on_line(cmd)
    for m in _heredoc_raw_matches(cmd):
        line_start = cmd.rfind("\n", 0, m.start()) + 1
        opener = cmd[line_start:m.end(1)]
        w = _WRITTEN_OPENER.match(opener)
        if not w:
            continue
        path = w.group("p1") or w.group("p2") or w.group("p3")
        quoted = bool(w.group("q1") or w.group("q2") or w.group("q3"))
        body = cmd[m.end(1) + 1:m.end() - len(m.group(2))]
        if not quoted and ("$" in body or "`" in body):
            continue
        if os.path.isabs(path):
            ab = os.path.normpath(path)
        elif not has_cd and isinstance(cwd, str) and os.path.isabs(cwd):
            ab = os.path.normpath(os.path.join(cwd, path))
        else:
            continue
        # the write runs unconditionally: the line before does not continue into it (&&, ||, |, a backslash)
        if re.search(r"(?:&&|\|\||\||\\)\s*$", cmd[:line_start]):
            continue
        # nothing before the write can have left P there unnamed (so the write does not fail on it)
        if not _written_safe_before(_outside_bodies(cmd, 0, line_start) + (w.group("pre") or "")):
            continue
        # counted by the FILE NAME, so `./x.py`, `$D/x.py` and `/abs/x.py` are all mentions of x.py
        mention = re.compile(r"(?<![\w.-])" + re.escape(os.path.basename(path)) + r"(?![\w.-])")
        before = _outside_bodies(cmd, 0, line_start)
        after = _outside_bodies(cmd, m.end() - len(m.group(2)), len(cmd))
        if (mention.search(before) or len(mention.findall(opener)) != 1 or len(mention.findall(after)) != 1
                or ab in out):
            out.pop(ab, None)
            continue
        out[ab] = body
    return out


def _outside_bodies(cmd: str, lo: int, hi: int) -> str:
    """cmd[lo:hi] with every heredoc body cut out (a body is data: a path named there is no shell word)."""
    out, pos = [], lo
    for s, e in _heredoc_body_spans(cmd):
        if e <= lo or s >= hi:
            continue
        out.append(cmd[pos:max(s, lo)])
        pos = min(e, hi)
    out.append(cmd[pos:hi])
    return "".join(out)


# WORKCAP502 (card 502aae6b, Brainy 11914): every reading of every (nested) run charges the length of the word list it
# scans; past SRS_WORK_LIMIT the whole call answers "sends", in a bounded time and the same way on every machine
# (v1.50.0 rescans the outer command's words for each nested `bash -c`: 200 KB ran past the hook's 8 s alarm).
SRS_WORK_LIMIT = 2_000_000
_SRS = {"work": 0, "active": 0, "last": 0}


class _SrsBudget(Exception):
    pass


def _charge_work(n: int) -> None:
    _SRS["work"] += n
    if _SRS["work"] > SRS_WORK_LIMIT:
        raise _SrsBudget()


def last_script_run_work() -> int:
    return _SRS["last"]


def script_run_sends(cmd: str, cwd, read_script=None, depth: int = 0, _cd_words=()) -> bool:
    """card 9c19cb70 (A4-fix3): read both ways (_read_both_ways); _SRS["last"] reports the larger of the two."""
    if _READING:
        return _script_run_sends_impl(cmd, cwd, read_script, depth, _cd_words)
    work = [0]

    def run():
        r = _script_run_sends_impl(cmd, cwd, read_script, depth, _cd_words)
        work[0] = max(work[0], _SRS["last"])
        return r

    try:
        return _read_both_ways(run)
    finally:
        if _SRS["active"] == 0:
            _SRS["last"] = max(work[0], _SRS["last"])


def _script_run_sends_impl(cmd: str, cwd, read_script=None, depth: int = 0, _cd_words=()) -> bool:
    if _SRS["active"] == 0:
        _SRS["work"] = 0
    _SRS["active"] += 1
    try:
        return _script_run_sends_once(cmd, cwd, read_script, depth, _cd_words)
    except _SrsBudget:
        if _SRS["active"] == 1:
            return True  # over the work cap: fail closed
        raise
    finally:
        _SRS["active"] -= 1
        if _SRS["active"] == 0:
            _SRS["last"] = _SRS["work"]


# WRITTENRISK502 (card 502aae6b, Brainy 11916 + 11918): v1.50.0 judges a script written by the same command (heredoc)
# by its body, like a file on disk; db495a22 called the run of such a not-yet-existing script a send, and that rule
# stays: the file judge does not follow a process or network call to a sender (`subprocess.run([... 'send.py' ...])`,
# `import { sendMail } from './src/graph-mail.ts'`), and an imaplib body that appends to any folder on any host walks
# "clean". A written path that already exists is still judged next to the file on disk (the loop above).
class _WrittenRiskRun(Exception):
    pass


def _script_run_sends_once(cmd: str, cwd, read_script=None, depth: int = 0, _cd_words=()) -> bool:
    try:
        return _script_run_sends_body(cmd, cwd, read_script, depth, _cd_words)
    except _WrittenRiskRun:
        return True


def _script_run_sends_body(cmd: str, cwd, read_script=None, depth: int = 0, _cd_words=()) -> bool:
    if read_script is None:
        read_script = _read_script_head
    cmd = _decode_ansi_c(cmd)   # Revizor 4123 L1, L3: `$'--to'`, `bash -c $'...'` read as the shell reads them
    cmd = _bind_literal_vars(cmd)
    written = _written_scripts(cmd, cwd)
    # Dani (review of #2586): a P that exists now may survive the write (read-only, noclobber set elsewhere): its body
    # is judged NEXT TO the file on disk (which the normal reading below judges), and a sending body is a send
    for path, body in [(p, b) for p, b in written.items() if os.path.lexists(p)]:
        kind = _shebang_kind(body[:_SHEBANG_READ_LIMIT]) or (
            "py" if path.endswith(".py") else "node" if _SCRIPT_FILE.search(path) else None)
        if kind and _judge_candidates(
                [path], kind, lambda q, lim, _p=path, _b=body: _b[:lim] if os.path.normpath(q) == _p
                else read_script(q, lim))[1]:
            return True
    written = {p: b for p, b in written.items() if not os.path.lexists(p)}
    if written:
        disk_read = read_script

        def read_script(path, limit=_SCRIPT_READ_LIMIT):  # noqa: F811 -- ISSUE2582 (B): the written body wins
            body = written.get(os.path.normpath(path)) if isinstance(path, str) else None
            if body is not None:
                raise _WrittenRiskRun()  # WRITTENRISK502: the db495a22 rule (see _WrittenRiskRun)
            return body[:limit] if body is not None else disk_read(path, limit)
    raw_cmd = cmd
    cmd = _resolve_deterministic_subst(cmd, cwd)
    try:
        segments = _segments_tokens(cmd)
    except ValueError:
        return False  # unparseable: is_send_invocation's legacy fallback already judged it
    _charge_work(len(_cd_words) + sum(len(toks) for toks in segments) + 1)
    cmd_words = _with_env_chdir(list(_cd_words) + [w for toks in segments for w in toks])
    for d in _assigned_cd_dirs(segments):
        cmd_words += ["cd", d]
    if _SUBST_CD.search(cmd) or _SUBST_CD.search(raw_cmd):  # SUBSTCD502: db495a22 read the unresolved text
        cmd_words += ["cd", _SUBST_MARK]
    if _PY_FUNC_DEF_RAW.search(cmd):
        cmd_words.append(_PY_REBOUND_MARK)
    if any(_head_runs_sender_script(h, cwd, read_script, depth, cmd_words)
           for toks in segments for h in _command_heads(toks)):
        return True
    if _env_options_send(cwd, read_script, depth, cmd_words):
        return True
    return _flat_addressed_run_sends(cmd, cwd, read_script, depth, cmd_words)


_ANSI_C_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
                  "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _ansi_c_body(body: str) -> str:
    """the text of a bash $'...' string: its backslash escapes decoded (an unknown one keeps its backslash, as bash)"""
    out = []
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch); i += 1; continue
        e = body[i + 1]
        if e in _ANSI_C_SIMPLE:
            out.append(_ANSI_C_SIMPLE[e]); i += 2; continue
        m = (re.match(r"[0-7]{1,3}", body[i + 1:]) or (re.match(r"x([0-9A-Fa-f]{1,2})", body[i + 1:]))
             or re.match(r"u([0-9A-Fa-f]{1,4})", body[i + 1:]) or re.match(r"U([0-9A-Fa-f]{1,8})", body[i + 1:]))
        if m:
            digits = m.group(1) if m.groups() else m.group(0)
            code = int(digits, 8 if not m.groups() else 16)
            try:
                out.append(chr(code))
            except (ValueError, OverflowError):
                out.append("�")
            i += 1 + len(m.group(0)); continue
        if e == "c" and i + 2 < n:
            out.append(chr(ord(body[i + 2]) & 0x1f)); i += 3; continue
        out.append(ch + e); i += 2
    return "".join(out)


def _decode_ansi_c(cmd: str) -> str:
    """COPYSUBST1116 (Revizor 4123 L1, L3): every unquoted bash $'...' word as the single-quoted text it stands for, so a
    flag name, an address or a -c / eval body written that way is read as the shell reads it. Twin: decodeAnsiC."""
    if "$'" not in cmd and '$"' not in cmd:
        return cmd
    out = []
    q = None
    i, n = 0, len(cmd)
    while i < n:
        ch = cmd[i]
        if q:
            if ch == "\\" and q == '"' and i + 1 < n:
                out.append(cmd[i:i + 2]); i += 2; continue
            if ch == q:
                q = None
            out.append(ch); i += 1; continue
        if ch == "\\" and i + 1 < n:
            out.append(cmd[i:i + 2]); i += 2; continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            j = i + 2
            while j < n and cmd[j] != "'":
                j += 2 if cmd[j] == "\\" else 1
            text = _ansi_c_body(cmd[i + 2:min(j, n)])
            out.append("'" + text.replace("'", "'\\''") + "'")
            i = j + 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == '"':
            i += 1   # Revizor 4138 L7: a locale $"..." string is the "..." string (with no catalogue, as here)
            continue
        if ch in "'\"":
            q = ch
        out.append(ch); i += 1
    return "".join(out)


def _undo_dquote_escapes(s: str) -> str:
    """the shell's double-quote escapes undone: \\$ \\` \\" \\\\ -> the character, backslash-newline -> nothing"""
    return re.sub(r'\\([$`"\\\n])', lambda m: "" if m.group(1) == "\n" else m.group(1), s)


def _strip_shell_comments(cmd: str) -> str:
    """an unquoted comment dropped up to (not with) its newline: the twin of stripShellComments in email-send-gate.mjs,
    with the same word-start rule as _mask_subshell_markers"""
    out = []
    q = None
    i, n = 0, len(cmd)
    parens = []
    subst_close_at = -1
    while i < n:
        ch = cmd[i]
        if q:
            if ch == "\\" and q == '"' and i + 1 < n:
                out.append(cmd[i:i + 2]); i += 2; continue
            if ch == q:
                q = None
            out.append(ch); i += 1; continue
        if ch == "\\" and i + 1 < n:
            out.append(cmd[i:i + 2]); i += 2; continue
        if ch in "'\"":
            q = ch; out.append(ch); i += 1; continue
        if ch == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|(" or (cmd[i - 1] == ")" and subst_close_at != i - 1)):
            while i < n and cmd[i] != "\n":
                i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            parens.append("s"); out.append("$("); i += 2; continue
        if ch == "(":
            parens.append("p")
        elif ch == ")" and parens and parens.pop() == "s":
            subst_close_at = i
        out.append(ch); i += 1
    return "".join(out)


def _flat_addressed_run_sends(cmd: str, cwd, read_script, depth, cmd_words) -> bool:
    """COPYSUBST1116: the tokenizer cuts an unquoted $(...), backtick or <(...) out of its word and splits the command
    there, so a --to / --cc / --bcc AFTER it fell into a segment of its own and no run was addressed. The command is
    judged once more with every substitution as one undecidable word -- on the same base the segmenter reads, without
    heredoc bodies and comments (Revizor 4111 L1: an apostrophe in a comment or a heredoc body flipped the flattener
    into quote mode) -- but ONLY the runs that carry an address: an unaddressed `python3 $(...)/x.py` keeps its verdict."""
    base = _strip_shell_comments(_heredoc_intros(cmd))
    flat = flatten_substitutions(base)
    if flat == base:
        return False
    try:
        segments = _segments_tokens(flat)
    except ValueError:
        return False
    return any(_address_flag_given(h[1:]) and _head_runs_sender_script(h, cwd, read_script, depth, cmd_words)
               for toks in segments for h in _command_heads(toks) if h)


# --- Hungarian detection (accent-insensitive markers) -----------------------
# These fire on both the correct and the stripped spelling, so a transliterated
# mail is still recognised as Hungarian -- that is the whole point.
HU_MARKERS = [
    "hogy", "nem", "vagy", "amit", "ami", "mert", "ezt", "ez a", "van", "lesz",
    "kell", "tehat", "tehát", "koszonom", "köszönöm", "szia", "sziasztok",
    "kerlek", "kérlek", "csatolva", "udvozlettel", "üdvözlettel", "levelet",
    "kuldom", "küldöm", "jelezz", "irj", "írj", "mar", "már", "csak",
]
# A puszta "level" 2026-08-26-an kikerult a markerek kozul. Magyar markerkent
# gyenge (a gyakori alak a "levelet", az mar bent van), viszont az ANGOL "level"
# minden elofordulasa magyar-pontot adott egy angol szovegnek, es igy indithatta
# el az ekezet-vizsgalatot olyan uzeneten, ami nem is magyar.

# Accentless spellings of frequent Hungarian words -> the correct form. Every
# entry is a word that CANNOT be spelled without its accent, so a hit inside
# Hungarian text is an error, not a style choice.
ACCENTLESS = {
    "es": "és", "tehat": "tehát", "koszonom": "köszönöm", "koszi": "köszi",
    "koszonjuk": "köszönjük", "kerlek": "kérlek", "kerem": "kérem",
    "kerjuk": "kérjük", "kerdes": "kérdés", "kerdesem": "kérdésem",
    "valasz": "válasz", "valaszt": "választ", "valaszol": "válaszol",
    # "levelet" NEM tartozik ide (2026-08-11, hamis pozitiv eles levelen):
    # a szotar invarianca az, hogy minden bejegyzes olyan szo, amit ekezet
    # NELKUL nem lehet leirni. A "levelet" (levél -> levelet) pont ilyen helyes
    # alak, ezert onmagara mutato bejegyzeskent allt itt, es minden korrekt
    # magyar levelet megblokkolt "levelet -> levelet" javaslattal. A "levelét"
    # (birtokos) ekezetlen alakja EGYBEESIK vele, tehat szabalykent nem is
    # eldontheto -- ezt a kapu nem tudja megfogni, es nem is szabad neki.
    "level": "levél", "levelre": "levélre",
    "elore": "előre", "elott": "előtt", "utan": "után", "kozott": "között",
    "kesz": "kész", "keszult": "készült", "keszen": "készen",
    "ervenyes": "érvényes", "ervenytelen": "érvénytelen",
    "telepito": "telepítő", "telepites": "telepítés", "telepiteni": "telepíteni",
    "ujra": "újra", "uj": "új", "ujat": "újat", "igy": "így", "ugy": "úgy",
    "tobb": "több", "tobbi": "többi", "kulon": "külön", "kuldom": "küldöm",
    "kuldtem": "küldtem", "kuldes": "küldés", "kuldunk": "küldünk",
    "fajl": "fájl", "fajlt": "fájlt", "fajlok": "fájlok",
    "hatarido": "határidő", "hataridot": "határidőt",
    "lehetoseg": "lehetőség", "lehetoseget": "lehetőséget",
    "szukseges": "szükséges", "szuksege": "szüksége",
    "mukodik": "működik", "mukodes": "működés", "muszaki": "műszaki",
    "beallitas": "beállítás", "beallitani": "beállítani",
    "elofizetes": "előfizetés", "elofizetest": "előfizetést",
    "szamla": "számla", "szamlat": "számlát", "szamlazas": "számlázás",
    "arajanlat": "árajánlat", "ar": "ár", "arak": "árak",
    "ora": "óra", "orakor": "órakor", "ev": "év", "evi": "évi",
    "honap": "hónap", "het": "hét", "hetfo": "hétfő", "csutortok": "csütörtök",
    "pentek": "péntek", "januar": "január", "februar": "február",
    "marcius": "március", "aprilis": "április", "majus": "május",
    "junius": "június", "julius": "július", "oktober": "október",
    "ket": "két", "harom": "három", "negy": "négy", "ot": "öt",
    "szivesen": "szívesen", "erteket": "értéket", "ertem": "értem",
    "jol": "jól", "rovid": "rövid", "hosszu": "hosszú", "biztonsagos": "biztonságos",
    # "megnyitni" ugyanaz a hibaosztaly, mint a fenti "levelet": onmagara mutato
    # bejegyzes egy olyan szonal, ami ekezet nelkul is helyes. Kiveve 2026-08-11,
    # MIELOTT eles levelen elsult volna.
    "eleresi": "elérési", "elerheto": "elérhető",
    "sajat": "saját", "tovabbi": "további", "tovabb": "tovább",
    "figyelmeztetes": "figyelmeztetés", "ellenorizd": "ellenőrizd",
    "ellenorzes": "ellenőrzés", "reszletek": "részletek", "resz": "rész",
    "vegen": "végén", "vegre": "végre", "elinditja": "elindítja",
    "inditas": "indítás", "masold": "másold", "masolat": "másolat",
    "gepre": "gépre", "gep": "gép", "gepen": "gépen",
    "ervenyesites": "érvényesítés", "aktivalas": "aktiválás",
    "hozzajarulas": "hozzájárulás", "elofordul": "előfordul",
    # +48 bejegyzes 2026-08-13 (EKEZETLISTA812, Szabi GO: "Vedd"). A jeloltek a
    # sajat magyar szovegeinkbol jottek (69 fajl, 60 gyakori ekezetes szo, amit a
    # lista addig nem fogott); a szures KET lepcsos volt: lokalis modell (Muse
    # Glimmer 30B) itelete + sajat felulvizsgalat. SZANDEKOSAN KIMARADT, mert az
    # ekezetlen alak onmagaban is letezo magyar szo: mar (marni), meg (igekoto),
    # kor (eletkor/korszak), fonok (fonni), var (a seb varja), kod (kod ES kod),
    # hozza, meres, lepes, szamlazz, jon, tovabbra. Az "all" -> "áll" TUDATOS
    # kivetel: nem magyar szo, de gyakori ANGOL szo; a kapu csak magyarnak mert
    # szovegen fut, ezert Szabi vallalta a kockazatot.
    "elso": "első", "ezert": "ezért", "valodi": "valódi",
    "nelkul": "nélkül", "miert": "miért", "utana": "utána",
    "kovetkezo": "következő", "szekcio": "szekció", "tenyleg": "tényleg",
    "videot": "videót", "video": "videó", "azert": "azért",
    "hivas": "hívás", "szam": "szám", "szoveg": "szöveg",
    "mas": "más", "kulso": "külső", "dontes": "döntés",
    "letezik": "létezik", "kozvetlenul": "közvetlenül", "felhasznalo": "felhasználó",
    "nema": "néma", "verzio": "verzió", "erdemes": "érdemes",
    "irja": "írja", "mostantol": "mostantól", "latszik": "látszik",
    "szoval": "szóval", "kozos": "közös", "netto": "nettó",
    "cim": "cím", "futo": "futó", "javitas": "javítás",
    "kockazat": "kockázat", "ebbol": "ebből", "mindket": "mindkét",
    "eleg": "elég", "regi": "régi", "kulonbozo": "különböző",
    "kezzel": "kézzel", "peldaul": "például", "izolalt": "izolált",
    "kozben": "közben", "udvozlettel": "üdvözlettel", "oket": "őket",
    "afa": "áfa", "allapot": "állapot", "all": "áll",
    # EKEZET1018 (2026-10-18): +476 entries. The candidates are accented word forms collected from a live
    # install's own correctly accented Hungarian customer-facing copy (web pages, ad and post texts), after
    # stripping code, paths and hyphenated identifiers. The trigger: short accentless messages ('unnepek', 'lakas',
    # 'haloszoba', 'padlofutes', 'kulcsszef') went through the gate. Each key went through the filters below and a
    # manual review (three review rounds). LEFT OUT, with the reason:
    #   automatically: accentless forms of <= 3 letters (meg, kor, kod, var, fel, jo, mar, ...: too many homonyms),
    #   forms that are also words in correctly accented Hungarian prose (helyen), English words (panorama), and
    #   everything that was already in the dictionary;
    #   by manual judgement, because the accentless form is ANOTHER real Hungarian word: mert, mertek, mertem,
    #   merve, merne, merni, meri (merni = 'dare'), akar, kapna, kapcsolhatok, agyak, aggyal, varja, fele, teli,
    #   termek, hajra, deli, tora, futott (fut), mentes ('free of'), tartalmat (accusative of tartalom, the same
    #   class as 'levelet'), tartsatok (imperative), tarolunk (tarol is a verb), and instrumental -nal/-nel forms
    #   of place names; frequent English / international forms: dont, fore, datum, foto, hatter; proper names and
    #   place names in general (this dictionary holds no proper names).
    # Where the accentless form can stand for two correct forms, both are suggested (kornyeken, szoveget, ertek,
    # meglevo, szallashelyen, ...), and where the spelling rules require two words, that form is named first
    # (ujepitesu -> 'új építésű', nyitvatartast -> 'nyitva tartást'; AkH12).
    "ablakaba": "ablakába", "adataibol": "adataiból", "adatfeldolgozokent": "adatfeldolgozóként",
    "adatkezelesi": "adatkezelési", "adatkezelo": "adatkezelő", "adatkezeloje": "adatkezelője",
    "adatvedelmi": "adatvédelmi", "adozasi": "adózási", "ajanlat": "ajánlat",
    "ajanlatot": "ajánlatot", "alakjaban": "alakjában", "alapjan": "alapján", "alapveto": "alapvető",
    "allitas": "állítás", "allitashoz": "állításhoz", "allithatjatok": "állíthatjátok", "allithato": "állítható",
    "alvohely": "alvóhely", "alvohelyet": "alvóhelyet / alvóhelyét", "apartmantol": "apartmantól", "atjon": "átjön",
    "atment": "átment", "atnezve": "átnézve", "atutalas": "átutalás", "autoval": "autóval", "bajtokra": "bájtokra",
    "bajtra": "bájtra", "bankkartya": "bankkártya",
    "bankkartyas": "bankkártyás", "barki": "bárki", "barmikor": "bármikor", "beallitasok": "beállítások",
    "beallitasokban": "beállításokban", "bejutas": "bejutás", "belul": "belül", "berelt": "bérelt", "betu": "betű",
    "beture": "betűre", "bongeszod": "böngésződ", "bonthato": "bontható", "borvidek": "borvidék",
    "bringaut": "bringaút", "bringaval": "bringával", "cellaba": "cellába", "cimben": "címben",
    "csaladoknak": "családoknak", "csuszda": "csúszda", "datuma": "dátuma", "datumkorlat": "dátumkorlát",
    "datumok": "dátumok", "datumos": "dátumos", "datumot": "dátumot", "datumsor": "dátumsor",
    "dobozaban": "dobozában", "dohanyzas": "dohányzás", "dontese": "döntése", "dontesi": "döntési", "donto": "döntő",
    "edeny": "edény", "egesz": "egész", "egeszeben": "egészében", "egyeb": "egyéb", "egyesevel": "egyesével",
    "egyezest": "egyezést", "egymas": "egymás", "ejes": "éjes", "ejjel": "éjjel", "ejre": "éjre",
    "ejszaka": "éjszaka", "ejszam": "éjszám", "ejszamot": "éjszámot", "ekezet": "ékezet", "ekezetet": "ékezetet / ékezetét",
    "ekezettel": "ékezettel", "elemzese": "elemzése", "elemzesehez": "elemzéséhez", "elerhetoseg": "elérhetőség",
    "elerhetosegek": "elérhetőségek", "elirtuk": "elírtuk", "elkepzelheto": "elképzelhető",
    "ellenorizheted": "ellenőrizheted", "ellenorizve": "ellenőrizve", "ellenorzesek": "ellenőrzések",
    "elmeny": "élmény", "elobb": "előbb", "eloirasoknak": "előírásoknak", "elotte": "előtte", "elotti": "előtti",
    "elsodleges": "elsődleges", "elteres": "eltérés", "elutasitana": "elutasítana", "elutasitasi": "elutasítási",
    "epitesu": "építésű", "erdekeben": "érdekében", "erheto": "érhető", "erhetok": "érhetők", "erkezes": "érkezés",
    "erkezessel": "érkezéssel", "erkezik": "érkezik", "ertek": "érték / értek", "ertekeles": "értékelés",
    "ertekelesek": "értékelések", "eszkozt": "eszközt", "eszkozzel": "eszközzel", "etterem": "étterem",
    "ettol": "ettől", "evszakban": "évszakban", "felbontason": "felbontáson", "felhasznaloi": "felhasználói",
    "felnott": "felnőtt", "feltetelek": "feltételek", "felugyeletevel": "felügyeletével", "felul": "felül",
    "fizetes": "fizetés", "foglalas": "foglalás", "foglalasi": "foglalási", "foglalaskezeles": "foglaláskezelés",
    "foglalasnal": "foglalásnál", "foglalasra": "foglalásra", "foglalast": "foglalást", "foglalhato": "foglalható",
    "foglalo": "foglaló", "foglaloig": "foglalóig", "foldszint": "földszint", "foldszinti": "földszinti",
    "fooldal": "főoldal", "fooldalon": "főoldalon", "fooldalra": "főoldalra", "formatumban": "formátumban",
    "forras": "forrás", "forrashoz": "forráshoz", "forrasukhoz": "forrásukhoz", "foszezonban": "főszezonban",
    "fozolap": "főzőlap", "furdoszoba": "fürdőszoba", "futheto": "fűthető", "fuves": "füves", "graphbol": "graphból",
    "grillezo": "grillező", "grillezohely": "grillezőhely", "gyujtott": "gyűjtött / gyújtott", "hajszarito": "hajszárító",
    "haloban": "hálóban", "haloszoba": "hálószoba", "haloszobaban": "hálószobában", "haloszobaszam": "hálószobaszám",
    "haloszobaval": "hálószobával", "halozat": "hálózat", "hany": "hány", "harmas": "hármas", "hasznal": "használ",
    "hasznalhatjatok": "használhatjátok", "hasznalhatnak": "használhatnak", "hasznalhattok": "használhattok",
    "hasznaljak": "használják / használjak", "hasznaljuk": "használjuk", "hasznalt": "használt",
    "hasznalunk": "használunk", "hatalyos": "hatályos", "hatosag": "hatóság", "hazadat": "házadat / hazádat",
    "helyiseget": "helyiséget / helyiségét", "hetvege": "hétvége", "hetvegek": "hétvégék", "hetvegen": "hétvégén",
    "hetvegere": "hétvégére", "hirdetesbol": "hirdetésből", "hirdetesek": "hirdetések", "hirdetesen": "hirdetésen / hirdetésén",
    "hirdetesszovege": "hirdetésszövege", "hofok": "hőfok", "hofokot": "hőfokot", "homerseklet": "hőmérséklet",
    "homokozo": "homokozó", "honapig": "hónapig", "hoszivattyus": "hőszivattyús", "hoterkepek": "hőtérképek",
    "hozzajarul": "hozzájárul", "hozzajarulasat": "hozzájárulását", "hutes": "hűtés", "hutest": "hűtést",
    "hutheto": "hűthető", "idejeig": "idejéig", "idopontot": "időpontot", "iger": "ígér", "inditasa": "indítása",
    "indulas": "indulás", "informaciok": "információk", "informacioszabadsag": "információszabadság",
    "irhato": "írható", "irjon": "írjon", "irjuk": "írjuk", "jatszoter": "játszótér", "jatszoteret": "játszóteret / játszóterét",
    "jogszabalyi": "jogszabályi", "jogszabalyoknak": "jogszabályoknak", "jonnel": "jönnél",
    "jovahagyas": "jóváhagyás", "jovahagyott": "jóváhagyott", "jutast": "jutást", "kanape": "kanapé",
    "kanapeagy": "kanapéágy", "karacsony": "karácsony", "kartya": "kártya", "kattintassal": "kattintással",
    "kauciot": "kauciót", "kavefozo": "kávéfőző", "kedvezmeny": "kedvezmény", "kenyelmes": "kényelmes",
    "kepek": "képek", "kepen": "képen / képén", "kepernyo": "képernyő", "kepernyoje": "képernyője", "kepre": "képre",
    "kerdesekkel": "kérdésekkel", "kerekparokat": "kerékpárokat", "kerekpartarolo": "kerékpártároló",
    "kerekpartaroloban": "kerékpártárolóban", "keri": "kéri", "kertjeben": "kertjében", "kertjet": "kertjét",
    "kerul": "kerül", "kerunk": "kérünk", "kezeleseben": "kezelésében", "kezeljuk": "kezeljük",
    "kihuzhato": "kihúzható", "kikotoi": "kikötői", "kilato": "kilátó", "kitetel": "kitétel", "kivul": "kívül",
    "kockazatos": "kockázatos", "koddal": "kóddal", "kodjai": "kódjai", "kodot": "kódot / ködöt", "koncepcio": "koncepció",
    "konyhakep": "konyhakép", "konyhas": "konyhás", "konyhaval": "konyhával", "korbekeritve": "körbekerítve",
    "korben": "körben", "korbol": "körből / korból", "korfajl": "körfájl", "korfajlba": "körfájlba",
    "kornyeken": "környéken / környékén", "kornyezetben": "környezetben", "korul": "körül",
    "kotelezettseg": "kötelezettség", "kotelezo": "kötelező", "kotheto": "köthető", "kovess": "kövess",
    "kozel": "közel", "kozelben": "közelben", "kozelgo": "közelgő", "kozeli": "közeli",
    "kozremukodik": "közreműködik", "koztarsasag": "köztársaság", "kozti": "közti", "kozvetlen": "közvetlen",
    "kreativok": "kreatívok", "kulcsszeffel": "kulcsszéffel", "kulonallo": "különálló", "kulonben": "különben",
    "lakas": "lakás", "lakasban": "lakásban", "lakashoz": "lakáshoz", "lakassal": "lakással", "lakasunk": "lakásunk",
    "lakhatasi": "lakhatási", "lassuk": "lássuk", "latjuk": "látjuk", "latogato": "látogató",
    "latogatok": "látogatók / látogatok", "latogatottsag": "látogatottság", "latogatottsagot": "látogatottságot",
    "legkondicionalt": "légkondicionált", "legrovidebb": "legrövidebb", "leiras": "leírás", "leirast": "leírást",
    "lejar": "lejár", "lemondas": "lemondás", "lemondasi": "lemondási",
    "letszam": "létszám", "levo": "lévő / levő", "listaja": "listája", "listajahoz": "listájához", "majustol": "májustól",
    "masodik": "második", "masodperces": "másodperces", "medencek": "medencék", "medencet": "medencét",
    "megallitja": "megállítja", "megerkezhettek": "megérkezhettek", "megfelelo": "megfelelő",
    "megfeleloen": "megfelelően", "megfigyeles": "megfigyelés", "megis": "mégis",
    "megjelenitesehez": "megjelenítéséhez", "megkeresheto": "megkereshető", "megkulonbozteto": "megkülönböztető",
    "meglevo": "meglévő / meglevő", "megnezve": "megnézve", "megnyitasa": "megnyitása", "megtalalhato": "megtalálható",
    "megtekinteseig": "megtekintéséig", "mentese": "mentése", "meretu": "méretű", "merhetoseg": "mérhetőség",
    "merjuk": "mérjük / merjük", "mezoje": "mezője", "mikrohullamu": "mikrohullámú", "mindharom": "mindhárom",
    "mindkettoben": "mindkettőben", "molo": "móló", "mosogatogep": "mosogatógép", "mosogep": "mosógép",
    "mosogeppel": "mosógéppel", "mukodesehez": "működéséhez", "munkaterulet": "munkaterület", "mutans": "mutáns",
    "mutanson": "mutánson", "nalunk": "nálunk", "napfeny": "napfény", "napjan": "napján", "napozashoz": "napozáshoz",
    "nappalibol": "nappaliból", "naptar": "naptár", "naptarban": "naptárban", "naptarig": "naptárig",
    "nehany": "néhány", "nekunk": "nekünk", "nelkuli": "nélküli", "nezd": "nézd", "neztem": "néztem",
    "nezzetek": "nézzetek / nézzétek", "nyar": "nyár", "nyilik": "nyílik",
    "nyitvatartast": "nyitva tartást / nyitvatartást", "onallo": "önálló",
    "orszagbol": "országból", "orzesi": "őrzési", "orzi": "őrzi", "osszel": "ősszel", "oszi": "őszi",
    "padlofutes": "padlófűtés", "padlofutessel": "padlófűtéssel", "parkolas": "parkolás", "parkolo": "parkoló",
    "parkoloval": "parkolóval", "paroknak": "pároknak", "partisztasag": "pártisztaság",
    "partisztasaga": "pártisztasága", "partjan": "partján", "pezsgo": "pezsgő", "pihenes": "pihenés",
    "piheneshez": "pihenéshez", "pihenesre": "pihenésre", "privat": "privát", "proban": "próbán",
    "ralatas": "rálátás", "redony": "redőny", "regisztracio": "regisztráció",
    "rendezvenyek": "rendezvények", "resze": "része", "reszleteket": "részleteket", "rogzitett": "rögzített",
    "rogzitunk": "rögzítünk", "segitheti": "segítheti", "seta": "séta", "setany": "sétány", "soran": "során",
    "sotet": "sötét", "sotetitett": "sötétített", "strandfurdo": "strandfürdő", "surgos": "sürgős", "suti": "süti",
    "sutijei": "sütijei", "sutik": "sütik", "sutiket": "sütiket", "sutikhez": "sütikhez", "sutit": "sütit",
    "suto": "sütő", "szabaly": "szabály", "szabalyok": "szabályok", "szabalyon": "szabályon", "szallas": "szállás",
    "szallasdijbol": "szállásdíjból", "szallashelyen": "szálláshelyen / szálláshelyén", "szamjegy": "számjegy",
    "szamodra": "számodra", "szamozott": "számozott", "szandekosan": "szándékosan", "szazalek": "százalék",
    "szemelyes": "személyes", "szemelyre": "személyre", "szemenek": "szemének", "szol": "szól",
    "szolgaltatasa": "szolgáltatása", "szolgaltatast": "szolgáltatást", "szolgaltatunk": "szolgáltatunk",
    "szoljon": "szóljon", "szomszedban": "szomszédban", "szovegbe": "szövegbe", "szovegben": "szövegben",
    "szovege": "szövege", "szovegeben": "szövegében", "szovegek": "szövegek", "szoveget": "szöveget / szövegét",
    "szoveggel": "szöveggel", "szovegmezok": "szövegmezők", "szukseg": "szükség", "szuksegesek": "szükségesek",
    "tagas": "tágas", "talalhato": "található", "talalsz": "találsz", "tamogatja": "támogatja",
    "tarolhatjatok": "tárolhatjátok", "tartozkodas": "tartózkodás",
    "taviranyitos": "távirányítós", "taviranyitoval": "távirányítóval", "tavolsagok": "távolságok",
    "telefonszam": "telefonszám", "telen": "télen / telén", "terkep": "térkép", "terulet": "terület",
    "tetel": "tétel", "tietek": "tiétek", "toltodik": "töltődik", "torli": "törli",
    "torlodnek": "törlődnek", "tortenik": "történik", "tudnivalo": "tudnivaló", "tuzijatek": "tűzijáték",
    "udvarbol": "udvarból", "ugras": "ugrás", "ugyanigy": "ugyanígy", "ujepitesu": "új építésű / újépítésű",
    "ujrarender": "újrarender", "unnep": "ünnep", "unnepek": "ünnepek", "unnepi": "ünnepi", "urlapok": "űrlapok",
    "utja": "útja", "utoirat": "utóirat", "uzemelnek": "üzemelnek", "uzemelteto": "üzemeltető", "valaszd": "válaszd",
    "valaszolunk": "válaszolunk", "valo": "való", "valtozat": "változat", "valtozatlanul": "változatlanul",
    "valtozo": "változó", "varnotok": "várnotok", "vasalo": "vasaló", "vegeig": "végéig", "vegleges": "végleges",
    "velemenyek": "vélemények", "vendegek": "vendégek", "vendegeket": "vendégeket",
    "vendegertekelesek": "vendégértékelések", "vendeglo": "vendéglő", "veszit": "veszít",
    "vezerelheto": "vezérelhető", "vezerlopaneleken": "vezérlőpaneleken", "videolejatszast": "videolejátszást",
    "visszaellenorizhesse": "visszaellenőrizhesse", "visszaigazolas": "visszaigazolás",
    "visszaolvasasa": "visszaolvasása", "vitorlas": "vitorlás", "vizpartig": "vízpartig", "zaro": "záró",
    "zart": "zárt", "zuhanyzoval": "zuhanyzóval",
    # adatvedelem and kornyek are also typical page paths ('az /adatvedelem/ lap'). They stay in the dictionary:
    # the EKEZETMASZK1018 path mask covers a /path after a space, and in running prose they are still errors.
    "adatvedelem": "adatvédelem", "kornyek": "környék",
    # Not from the collected copy, but forms that went through the gate in the measurement above: 'kulcsszef' (the
    # copy only has 'kulcsszéffel') and 'olcso'. Neither is a real word without its accents.
    "kulcsszef": "kulcsszéf", "olcso": "olcsó",
}

# GATEHOMOGLIF816 (2026-08-16, Marveen merese): 33 cirill homoglifa ult a
# memoria-sorokban es kartya-cimekben -- olvasva lathatatlan, de a grep/FTS
# nema nulla-talalatot ad, ami hianyzo emleknek latszik, nem serult adatnak.
# A szabaly a VEGYES SZORA vonatkozik (egy szon belul latin ES nem-latin betu),
# nem a cirill puszta jelenletere -- egy szandekosan idegen nyelvu idezet
# tiszta nem-latin szavai atmennek. Unicode-tudatos tokenizalas kell: a WORD
# regex latin-only, egy homoglifas szot darabokra vagna.
# THE RULE ITSELF LIVES IN scripts/lib/mixed_script.py, and is imported, not
# copied. Measured 2026-09-24 (review of #1541): the inter-agent send gate had
# re-implemented it as "any Cyrillic or Greek letter" and refused a plain
# Russian quote and a standalone Greek symbol, both of which THIS path passes.
# Two gates disagreeing about what is legitimate teach the sender that the rule
# depends on which script they called. One source, so they cannot drift.
#
# AND THE #1548 EXCEPTION MOVED WITH IT. SCRIPT_NEUTRAL (HOMOGLYPHMICRO924:
# the micro sign, superscripts and subscripts, so "40 µs", "100 m²" and
# "H₂O" are not mixed-script words) lived in THIS file until the extraction.
# It now lives in the shared module, so both paths get it -- before, only
# this one did. It is imported here too, so an importer of this module keeps
# seeing the name. This is the exception a rebase silently drops if only the
# hook-side conflict is resolved, which is why the test suite measures
# "40 µs" and "H₂O" on BOTH paths rather than trusting a green rebase.
#
# GUARDED, for the same reason as the email_extract import below, and measured
# the same way: a bare ImportError fires during MODULE LOAD, escapes the
# __main__ net and exits 1 -- and PreToolUse reads 1 as NON-blocking, so the
# send would run UNCHECKED. That is the one outcome a gate must never have.
# scripts/__tests__/email-extract-parity.test.py copies this file to a
# directory where neither module resolves and requires exit 2; before this
# guard the extraction turned that case from BLOCKED into a crash.
#
# The stub does NOT invent a fallback rule. A gate that cannot load its rule
# has no verdict, and "no verdict" here means BLOCK, not pass: the call sites
# turn MixedScriptUnavailable into a refusal that says the rule could not be
# loaded, instead of a homoglyph finding that was never measured.
class MixedScriptUnavailable(RuntimeError):
    """The shared mixed-script rule could not be imported."""


try:
    sys.path.insert(0, os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
    from mixed_script import (  # noqa: E402
        UWORD, SCRIPT_NEUTRAL, char_script, mixed_script_words,
    )
except Exception as _mixed_exc:  # noqa: BLE001 -- deliberate fail-closed stub
    _MIXED_ERR = repr(_mixed_exc)
    UWORD = re.compile(r"[^\W\d_]+", re.UNICODE)
    SCRIPT_NEUTRAL = frozenset()

    def char_script(ch: str) -> str:
        return "UNKNOWN"

    def mixed_script_words(text: str):
        raise MixedScriptUnavailable(_MIXED_ERR)

_char_script = char_script   # the name this file used before the extraction


EM_DASH = "—"
# ENDASHGATE1030: an en dash after a word with horizontal white space before it (NBSP and tabs included, line breaks
# not) and either horizontal white space and a word after it, or the end of the line (a dash where the line was
# broken), i.e. a dash in prose; an unspaced range ("10–12") and a list marker at the start of a line do not match.
# Group 1 is the character before the white space, for the range exception below.
SPACED_EN_DASH = re.compile(r"(\S)[^\S\r\n]+\u2013(?:[^\S\r\n]+(?=\S)|[^\S\r\n]*(?=\r?\n|$))")
# A time span or a date range is a range, not a dash ("10:00 – 12:00", "október 30. – november 2.", "2026 – 2027"):
# a digit, or a period right after a digit ("30."), before the white space, and a digit or a month name (lower case,
# inflected too: "novemberig") after the dash. Any other period or colon before it is prose ("kész. – 3 dolog").
_DIGITS = "0123456789"
_RANGE_AFTER = re.compile(r"\d|(?:január|február|március|április|május|június|július|augusztus|szeptember|október"
                          r"|november|december)")


def spaced_en_dashes(prose: str) -> int:
    """How many spaced en dashes in `prose` are dashes (ENDASHGATE1030); a time span or date range is not one."""
    n = 0
    for m in SPACED_EN_DASH.finditer(prose):
        before = m.group(1)
        number_before = before in _DIGITS or (before == "." and m.start() > 0 and prose[m.start() - 1] in _DIGITS)
        if number_before and _RANGE_AFTER.match(prose, m.end()):
            continue
        n += 1
    return n

# GATEPERSIST816: owner-specific NAME rules load from an UNTRACKED local file,
# not from this (public-repo) script. The generic checks (accents, em dash,
# double hyphen, mixed-script) are universal Hungarian-copy QA and ship in the
# repo; a personal-name rule names a private third party, and that must not be
# published as a side effect of persisting the gate. A missing rules file is
# NOT silent: every run appends a loud line to the gate log, because a
# protection whose absence is invisible only protects until someone touches
# the tree. File shape: {"bad_name_patterns": ["<python-regex>", ...]}
# Always the install's own file (ENVRELAXGATE1104): the hook runs in the checked
# agent's environment, so no environment variable may hand it other rules. A test
# runs the hook from a tmp install (<tmp>/scripts linked to the repo's; abspath,
# not realpath, keeps <tmp> as the root).
_LOCAL_RULES = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                            "store", "outgoing-copy-gate-rules.json")

_GATE_LOG = os.path.join(os.path.dirname(_LOCAL_RULES), "outgoing-copy-gate.log")


def pass_with_warning(msg: str) -> str:
    """A non-blocking warning, for BOTH readers. `systemMessage` is shown on
    the host's terminal only and never enters the model's request; the agent
    that just made the call learns of it only through
    `hookSpecificOutput.additionalContext` (measured 2026-11-08 on our own
    transcripts: systemMessage 0/6, PreToolUse additionalContext 7/7)."""
    return json.dumps({
        "systemMessage": msg,
        "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": msg},
    })


def _gate_log(message: str) -> None:
    """Append one TIMESTAMPED line to the gate log.

    The log used to carry bare text. Measured 2026-09-05: 8005 lines, four
    distinct messages, and one of them recorded a FAIL-OPEN pass-through on the
    Telegram branch -- a message that went out unaudited -- with no way to tell
    which day it happened on, let alone which message it was. A gate log whose
    entries cannot be placed in time cannot be used to check anything. Local
    time with the offset, never UTC.
    """
    try:
        from datetime import datetime
        stamp = datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")
        with open(_GATE_LOG, "a", encoding="utf-8") as fh:
            fh.write(f"{stamp} {message.rstrip()}\n")
    except OSError:
        pass


# CLCOPYGATEHIANY902 (owner decision, TG 14442) MERGED WITH GATEPERSIST816/3
# (PDB install, 2026-08-19). Two independent fixes to the same question, from
# opposite directions, so the merged policy has FIVE states:
#
#   "ok"         -> patterns loaded, the name check enforces as before.
#   "sanctioned" -> the file EXISTS and explicitly says "no_name_rule": true.
#                   Reported by the PDB install, 2026-08-19: their rules file
#                   was lost with no backup, and the owner decided not to
#                   reconstruct it. That is a taken decision, not a loss, and
#                   an install that has made it should not be nagged about it
#                   on every send. So this state is silent
#                   EVERYWHERE: no log line, no systemMessage, no block. Note
#                   the early return BELOW, which deliberately skips the
#                   logging tail. An ordinary empty list WITHOUT the flag does
#                   NOT reach this state, so a file emptied by accident can
#                   never masquerade as the sanctioned one.
#   "empty"      -> no patterns and no flag: the check is OFF.
#   "missing"    -> file absent, which is EVERY fresh customer install, since
#                   the file names a private person and is deliberately not
#                   shipped. Both of these fail-OPEN with a LOUD, user-visible
#                   warning on every send: the old fail-closed email path left
#                   a paying customer unable to send mail at all (Nova,
#                   2026-09-02).
#   "invalid"    -> the file EXISTS but cannot be used (bad JSON, wrong schema,
#                   uncompilable regex). Somebody TRIED to configure it and got
#                   it wrong: the email path stays fail-CLOSED until repaired.
#
# WHY THE MERGE IS NOT A CHOICE BETWEEN THE TWO: without the sanctioned state,
# a live rules file carrying the flag with an empty pattern list reads as
# "empty", and a loud warning gets stamped on EVERY outgoing letter, customer
# mail included. Without the missing/empty/invalid split, a fresh install with
# no file at all cannot send mail at all. Each half is wrong exactly where the
# other one is right, which is why both are here.
RULES_OK = "ok"
RULES_SANCTIONED = "sanctioned"
RULES_EMPTY = "empty"
RULES_MISSING = "missing"
RULES_INVALID = "invalid"

# The states where the name check does not run AND that is not a taken
# decision: the ones that must stay loud.
RULES_LOUD = (RULES_MISSING, RULES_EMPTY, RULES_INVALID)


def load_bad_name():
    """Return (compiled_regex_or_None, state) -- see the RULES_* names above."""
    try:
        with open(_LOCAL_RULES, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            state = RULES_INVALID
        else:
            pats = data.get("bad_name_patterns") or []
            if not isinstance(pats, list) or not all(isinstance(x, str) for x in pats):
                state = RULES_INVALID
            elif pats:
                return (re.compile("|".join(pats)), RULES_OK)
            elif data.get("no_name_rule") is True or data.get("name_check_disabled") is True:
                # Returns HERE, before the logging tail, on purpose: a taken
                # decision must not write a "the protection is gone" line into
                # the ledger on every single run. An alarm that can never be
                # answered is the one people learn to ignore -- it was drowning
                # the real signals in the same log (571 lines here by
                # 2026-09-04, CLCOPYGATEDONTES904).
                # TWO spellings of the SAME decision are accepted, because two
                # installs each documented one before the branches met:
                #   {"no_name_rule": true, "no_name_rule_reason": "why"}
                #     (GATEPERSIST816/3, the PDB install)
                #   {"bad_name_patterns": [], "name_check_disabled": true,
                #    "decided_at": "2026-09-04", "note": "why"}
                #     (CLCOPYGATEDONTES904)
                # Dropping either spelling would silently turn that install's
                # recorded decision back into a loud "empty".
                return (None, RULES_SANCTIONED)
            else:
                state = RULES_EMPTY
    except FileNotFoundError:
        state = RULES_MISSING
    except Exception:
        # Present but unusable: unreadable (permissions), unparseable JSON,
        # or an uncompilable pattern. All of these mean someone TRIED to
        # configure the rule and failed -- that must stay loud AND closed.
        state = RULES_INVALID
    # ONE logging tail for EVERY loud state (Marveen review on #1156: the
    # first cut logged only the exception branches, so empty/schema-invalid
    # left no log line while missing did -- same event class, inconsistent
    # ledger).
    _gate_log(f"outgoing-copy-gate: NEV-SZABALY {state.upper()} ({_LOCAL_RULES}) -- "
              "a nev-ellenorzes NEM fut.")
    return (None, state)


def _name_correction() -> str:
    try:
        with open(_LOCAL_RULES, encoding="utf-8") as fh:
            corr = json.load(fh).get("correction") or ""
        return (" " + corr) if corr else ""
    except Exception:
        return ""


BAD_NAME, RULES_STATE = load_bad_name()
ACCENTED = set("áéíóöőúüűÁÉÍÓÖŐÚÜŰ")
TAG = re.compile(r"<[^>]+>")

# GATEKOTOJEL817 + GATEHYPH816 (2026-08-19 este, ket hamis pozitiv elo
# gazda-beszelgetesben, ot perc alatt): a kapu nem tett kulonbseget PROZA es
# AZONOSITO kozott. (1) `Drive-ot` -- az idegen tulajdonnevhez a magyar
# toldalek kotojellel kapcsolodik (ez a HELYES iras), de a betu-only WORD
# tokenizalo a kotojelnel vagott, es a maradek `ot` darabot onallo magyar
# szonak nezte (ot -> öt). (2) `Video atalakitas` -- egy Drive-mappa NEVE a
# szovegben: mondatkozi nagybetus szo, azonosito, nem proza. A javitas a
# TOKENIZALAS, nem a szotar (szo-kivetel a valodi hibakat is atengedne):
#   - kotojeles alaknal a TELJES szoalak vizsgalando (a `drive-ot` egeszkent
#     nincs a szotarban -> atmegy; az onallo `ot` prozaban tovabbra is bukik);
#   - a MONDATKOZI nagybetus szo azonosito/tulajdonnev -> kimarad; mondat
#     elejen (. ! ? : ujsor vagy lista-jel utan) a nagybetu normal proza,
#     ott tovabbra is vizsgaljuk.
HYPHEN_WORD = re.compile(r"[a-záéíóöőúüűA-ZÁÉÍÓÖŐÚÜŰ]+(?:-[a-záéíóöőúüűA-ZÁÉÍÓÖŐÚÜŰ]+)*")


def _at_sentence_start(text: str, idx: int) -> bool:
    i = idx - 1
    while i >= 0 and text[i] in " \t\"'([{":
        i -= 1
    if i < 0:
        return True
    ch = text[i]
    if ch in ".!?:\n":
        return True
    if ch in "-*•":
        j = i - 1
        while j >= 0 and text[j] in " \t":
            j -= 1
        return j < 0 or text[j] == "\n"
    return False


def accent_check_tokens(prose: str):
    """(lowercase alak, kezdo-pozicio) parok az ekezet-vizsgalathoz."""
    out = []
    for m in HYPHEN_WORD.finditer(prose):
        tok = m.group(0)
        # DIGIT-HYPHEN SUFFIX (429-es, 403-as, 2026-os, 3420-as). HYPHEN_WORD only
        # admits LETTERS around the hyphen, so a Hungarian suffix attached to a
        # NUMBER is seen as a standalone word -- and "es" is then read as the
        # accent-stripped "és". These are not prose words; they carry no accent.
        # (2026-08-21: the gate blocked a correct message reading "429-es vagy
        # 403-as". GATEKOTOJEL817 covered letter-hyphen-letter forms, not this one.)
        if m.start() >= 2 and prose[m.start() - 1] == "-" and prose[m.start() - 2].isdigit():
            continue
        if "-" not in tok and tok[0].isupper() and not _at_sentence_start(prose, m.start()):
            continue
        out.append((tok.lower(), m.start()))
    return out


def _hit_context(prose: str, pos: int, length: int) -> str:
    """A talalat elotti/utani 3-3 szo + karakter-pozicio (GATEHYPH816 (B):
    elo beszelgetes kozben ne kelljen greppelni, melyik szorol van szo)."""
    before = prose[:pos].split()[-3:]
    token = prose[pos:pos + length]
    after = prose[pos + length:].split()[:3]
    frag = " ".join(before + [token] + after)
    return f'"...{frag}..." @{pos}'


# Technikai tokenek maszkolasa AZ EKEZET-ELLENORZES ELOTT. Merve 2026-08-13, a
# +48-as bovites negativ kontrolljan: egy HIBATLANUL ekezetezett eles level
# fennakadt a `video_view` esemenynevben levo "video"-n. A szobonto az aláhúzást
# hataroljelnek veszi, tehat minden snake_case azonosito, fajlnev, URL-slug es
# domain beszallit egy "magyar szot", ami ott ekezet nelkul HELYES. Ugyanaz az
# osztaly, mint a 2026-08-11-i `level` fajlnev-talalat. Ugyanide tartozik a
# 2026-08-25-i talalat ugyanebbol az osztalybol: a TULAJDONNEV + kotojeles toldalek
# ("Chrome-ot", "Drive-ra") is puszta "ot"/"ra" tokenre esik szet, es az "ot" benne
# van a szotarban (-> "ot"). Ezert a maszk a nagybetuvel kezdodo tovet is elfogadja,
# de CSAK ha a kotojel utan legfeljebb negy kisbetu all: egy valodi magyar osszetett
# szo masodik tagja ("Telegram-hidam") tipikusan hosszabb, tehat az tovabbra is fennakad.
# 2026-08-26-i talalat, HARMADIK a sorozatban, de mas alosztaly: nem toldalek volt,
# hanem egy ANGOL SZO, ami veletlenul egy ekezetes magyar szo ekezetlen alakja.
# A "level 1" (autonomia-szint) alak a szotarban "level -> level" javaslatot valtott ki,
# es ketszer blokkolta a reggeli uzenetet. A szotarbol NEM vettem ki a bejegyzest, mert
# a magyar "level" tenyleg hibas alak; a maszk csak a SZAM ELOTTI angol hasznalatot vagja ki.
# Ami igy is fennakad: az idezojelbe tett, magarol beszelo "level" szo. Arra a kod-span
# (backtick) a kijarat, az ugyanis maszkolva van.
# 2026-08-27, NEGYEDIK a sorozatban: a KOTOJELES KISBETUS AZONOSITO. Az utemezett
# feladatok es skillek nevei (folyamatos-ellenorzes, mentes-lemaradas-ellenorzes,
# kontextus-atadas-visszaallitas) ekezet nelkuli magyar szavakbol allnak, mert fajl- es
# mappanevek. A szotar ezeket valodi talalatnak latja, pedig AZONOSITOK, nem proza --
# a gazdanak pont igy, betuhiven kell leirni oket, kulonben nem talalja meg a gepen.
# A maszk ezert kivagja a legalabb ket tagu, csupa kisbetus, kotojellel osszekotott
# alakokat. Egy valodi magyar mondat nem all ilyen alakbol, es a NAGYBETUS kezdetu
# osszetetelekre (Chrome-ot) mar van kulon, szigorubb szabaly folotte.
# 2026-08-24-i talalat: a szambol es kotojeles magyar toldalekbol allo alak
# ("8:09-es", "2-es", "17:06-kor") a szobontonal puszta "es"/"kor" tokenne esik
# szet, amit a szotar hibanak lat -- pedig ott toldalek, nem szo. A javitas nem a szotarbol
# vesz ki (az elrontana a valodi talalatokat is), hanem a technikai regiokat
# vagja ki a vizsgalt szovegbol. A gondolatjel-ellenorzes NEM ezen fut (az a nyers
# szovegen mer), a nev-ellenorzes pedig a SAJAT, szukebb maszkjan -- lasd NAME_MASK.
#
# GATENEVSTRIP921 (kulso bejelentes 2026-09-21, sajat visszameres 2026-09-22):
# KET SZABALY, AMI UGYANARRA A SZOVEGRE NEZ, NEM UGYANAZT A MASZKOT AKARJA.
# A bejelentes az volt, hogy a nev-szabaly a NYERS szovegen fut, ezert URL-ben,
# kod-spanban vagy utvonalban allo nevalak is megallitja a teljes uzenetet
# (harom ilyen hamis pozitiv reprodukalva). A kezenfekvo javitas -- a nev-szabaly
# athelyezese a strip_technical UTANRA -- viszont LYUKAT NYIT, mert az alabbi ket
# alternativa a NEVET magat vagja ki a szovegbol a toldalekaval egyutt:
#   "Nev-val" / "Nev-nak" / "Nev-fele"  ->  a tulajdonnev+toldalek ag eszi meg
# Merve a sajat mintankon (kartya-komment 17237): harom prozai alakbol harom tunt
# el a strip utan, vagyis csendben ATMENTEK volna. Ezert a nev-szabaly a kozos,
# egyertelmuen technikai regiokat kapja meg maszknak (_TECH_COMMON), a toldalek-
# es azonosito-agakat NEM. Ezek az agak a token- es ekezet-vizsgalatnak kellenek,
# ahol epp az a dolguk, hogy a toldalek-toredeket ne nezzek onallo szonak.
#
# A KET MASZK EGY FORRASBOL EPUL, hogy ne drifteljenek szet: ha valaki uj
# technikai regiot vesz fel, a _TECH_COMMON-ba irva MINDKET ellenorzes latja.
_TECH_COMMON = r"""
        https?://\S+                # URL
      | [\w.+-]+@[\w-]+\.[\w.]+     # email
      | `[^`]*`                     # kod-span
      | \b\w+(?:_\w+)+\b            # snake_case azonosito
      | \b\w+\.[A-Za-z]{2,10}(?:-[a-záéíóöőúüű]{1,4})?\b   # fajlnev / domain, magyar toldalekkal (video.mp4, marveen.io, Mail.app-ot)
      | \b[\w-]*/[\w/-]+            # utvonal / slug
"""
# CSAK a token-/ekezet-vizsgalat vaghatja ki ezeket: mindharom ag kepes egy
# tulajdonnevet a toldalekaval egyutt elnyelni, ezert a nev-szabaly nem kapja meg.
_TECH_SUFFIXED = r"""
        \d+(?:[.:,]\d+)*-[a-záéíóöőúüű]+(?![^\W\d_])   # szam + magyar toldalek (8:09-es, 2-es, 17:06-kor), csak magyar latin betu
      | \d+(?:[.:,]\d+)*[\ \u00a0\u202f]?[%‰°$€£]-[a-záéíóöőúüű]+(?![^\W\d_])   # szam + mertekegyseg-jel + toldalek (30%-ot, 2‰-es, 90°-os, 5€-t)
      | \b[A-ZÁÉÍÓÖŐÚÜŰ][^\W\d_]*-[a-záéíóöőúüű]{1,4}\b   # tulajdonnev + toldalek (Chrome-ot, Drive-ra)
      | \blevel\s+\d+\b            # angol "level 1" (autonomia-szint, log-szint)
      | (?:(?<![\w-])--)?\b[a-z]+(?:-[a-z]+){1,4}\b    # kotojeles kisbetus azonosito (feladat- es skill-nevek), --flag alakban is
"""
# COPYGATEHOMONUM1105 (2026-11-06): the plain number branch (the first line above) took ANY Unicode letter as its suffix
# ([^\W\d_]+), so a Cyrillic or Greek letter in such a suffix was masked away before the homoglyph rule ran. It now
# takes Hungarian Latin letters only, with the end of the suffix pinned, the same rule as its unit-sign sibling below.
# ISSUE1838COPYGATE (#2543, 2026-11-05): the number branch wanted a DIGIT right before the hyphen, so a suffix after a
# unit sign ('30%-ot', '2‰-es', '90°-os', '5€-es') was cut at the hyphen and its fragment checked as a standalone word:
# 'ot' -> 'öt', 'es' -> 'és'. Suffixes that are not dictionary words ('20%-kal', '15%-át') passed by luck. The second
# branch takes number + sign + suffix whole, with an optional (also non-breaking) space before the sign ('30 %-ot').
# Its suffix is Hungarian Latin letters ONLY, unlike the branch above: TECHNICAL also feeds the homoglyph rule
# (mixed_script_words runs on the stripped prose), and a Cyrillic letter in such a suffix must still reach it.
# The lookahead pins the END of the suffix (Dani, #2545 review): without it a suffix that starts Latin and ends
# Cyrillic or Greek had its Latin part eaten, the rest was a single-script fragment, and no mixed word was seen.
# FLAGDASH1030 (2026-10-30): the hyphenated-identifier branch above used to eat only the word part of a
# '--select-release-current' flag, so strip_technical() left the leading '--' between two spaces, and the double-hyphen
# rule counted it as a dash in prose: 'plesk installer --select-release-current --upgrade-installed-components' was
# BLOCKED twice. The optional '--' prefix takes the flag whole. A real ' -- ' in prose is still counted: the prefix
# needs a letter right after the two hyphens, and a prose dash has a space there.
TECHNICAL = re.compile(_TECH_COMMON + "|" + _TECH_SUFFIXED, re.X)
NAME_MASK = re.compile(_TECH_COMMON, re.X)

# EKEZETMASZK1018 (2026-10-18): all three review rounds of the EKEZET1018 dictionary extension found the same class:
# a dictionary word matched in a place that is not Hungarian prose. TECHNICAL does not cover an #anchor, a --flag or a
# /path that starts after a space (it does cover 'word/word': \b[\w-]*/[\w/-]+ needs a word boundary before the
# opening '/'). These three branches are a SEPARATE mask that only the accent check uses (hits, ratio, context),
# applied after TECHNICAL. TECHNICAL is also used by the homoglyph rule (mixed_script_words) and the double-hyphen
# count, and there the mask would hide a Cyrillic homoglyph inside '#fоglalas' or '--jоvahagyott'. The name-rule
# mask (NAME_MASK) does not get them either.
# The path branch does NOT swallow a sentence-final period ('/kapcsolat.'): otherwise the next sentence's capitalised
# first word would look like a mid-sentence capital, and the accent check would skip it.
# COPYMASK1019 (2026-10-20, measured on the #2065 corpus check): two more shapes that only carry identifiers, also
# accent-only for the same reason: a directory with its trailing slash ('kepek/', 'fizetes/*'; a word/word path is
# already in TECHNICAL) and a key=value pair ('funkcio=ertekeles'). NOT masked, deliberately:
#   - a QUOTED word or phrase. A quoted single token looked like a literal value ('lakas'), but it is also exactly how
#     a button label or a value to type is written for a customer ('kattints a "reszletek" gombra'), so a mask would
#     let accentless customer copy through (Samu, #2085 review). A quoted identifier goes in backticks;
#   - a bare table or page name in a sentence ('a velemenyek táblán'), which has no shape that tells it from prose:
#     backticks again.
_ACCENT_ONLY = r"""
        (?<![\w&])\#[\w-]+                   # anchor / hashtag (#reszletek): an identifier, not prose
      | (?<![\w-])--[A-Za-z][\w-]*            # command-line flag (--jovahagyott)
      | (?<![\w/])/[\w-]+(?:[./][\w-]+)*/?    # a path that starts with / after a space (az /adatvedelem/ lap), no final period
      | (?<![\w/.-])[\w.-]+/\**(?=[\s,;:.!?)\]'"]|$)   # a directory written with its trailing slash (kepek/, fizetes/*)
      | (?<![\w.-])[A-Za-z_][\w.-]*=[^\s,;)\]'"]+   # key=value (funkcio=ertekeles), a parameter, not prose
"""
ACCENT_MASK = re.compile(_ACCENT_ONLY, re.X)


def strip_technical(text: str) -> str:
    return TECHNICAL.sub(" ", text)


# STRIPDASH1109 (2026-11-09, kanban 1e9b49f5): the ' -- ' count ran on strip_technical() output, and that cut puts a
# SPACE where a technical region was, so the cut itself could build the pattern: '--accept_routes=true' (snake_case
# branch) became ' -- =true' and was BLOCKED as a prose dash, although the raw text has no ' -- ' anywhere. The count
# now runs on a copy where each region is a placeholder with no space and no hyphen in it, so a cut can only remove a
# dash, never create one. A real ' -- ' next to a region ('ez -- `kod`') still has its own spaces and is still counted.
TECH_PLACEHOLDER = "_"


def strip_technical_closed(text: str) -> str:
    return TECHNICAL.sub(TECH_PLACEHOLDER, text)


def strip_for_accent(prose: str) -> str:
    """The accent check's own ADDITIONAL mask, applied to the strip_technical output (EKEZETMASZK1018)."""
    return ACCENT_MASK.sub(" ", prose)


def strip_for_name(text: str) -> str:
    """A nev-ellenorzes maszkja: csak az egyertelmuen technikai regiok esnek ki."""
    return NAME_MASK.sub(" ", text)


def is_hungarian(text: str) -> bool:
    low = text.lower()
    return sum(1 for m in HU_MARKERS if m in low) >= 3


# GATETG816 (2026-08-16, Marveen merese): az is_hungarian() funkcionalis szavakra
# szur, ezert a TOMOR, tenykozol, felsorolasos magyar uzenet (pont a fo agens
# Telegram-stilusa) nem eri el a 3 markert, es az ekezet-vizsgalat el sem indul --
# a mai napindito elso bekezdese ekezetlenul atment. A nyelv-detektor ezert nem
# EGYEDULI kapu tobbe: egyetlen olyan szotar-talalat, ami magyarul ekezet nelkul
# NEM letezik ES angol/technikai szokent sem ertelmezheto, onmagaban eleg ok a
# vizsgalatra. Az alabbi kizaras CSAK a triggerre vonatkozik: ha a szoveg mas
# uton magyarnak bizonyult, ezek a talalatok is jelentesre kerulnek -- de egyedul
# nem ranthatnak be egy angol szoveget az auditba ("the all-new level editor").
# KNOWN LIMIT (KAPUES1018, 2026-10-18): so a Hungarian text with fewer than 3 DISTINCT HU_MARKERS words (substring
# matches count), and without any ACCENTLESS word that is NOT listed here, can pass with an accentless "es", whatever
# its length (the >200-letter ratio branch also runs only once the audit has started). Measured size: of 267
# Hungarian sentences with one "és" -> "es" mutation, the gate lets 206 through. Measured and pinned case:
# "Örülünk, hogy jöttök, es nem sietünk." -> exit 0 (2 markers: hogy, nem); with "már" (a 3rd marker) the same text
# is blocked. A third trigger built on the text's other accented words gave false blocks in three review rounds on
# non-Hungarian customer text that quotes a Hungarian dish or place name (e.g. Spanish "Probamos pörkölt y
# kürtőskalács, es delicioso."), so it was rejected: the gate's main value is that it does not wrongly block a
# customer message. Test: scripts/__tests__/outgoing-copy-gate-kapues1018-hatar.test.py.
AMBIGUOUS_TRIGGER = {
    "es", "ar", "arak", "ev", "evi", "ot", "uj", "ujat", "het", "ora", "mas",
    "all", "level", "video", "netto",
    # EKEZET1018: foreign-looking forms that must not pull a non-Hungarian text into the audit on their own; in a
    # text that is Hungarian by other evidence they are still reported.
    "privat", "zart", "molo", "seta", "mutans", "kanape",
}

# EKEZET1018: the NAME class exempts only when CAPITALISED. In lowercase these are frequent Hungarian words (soran,
# kozel, hany, keri, levo), and in a short accentless message they are exactly the evidence; only the capitalised
# sentence-start form can be a foreign name ("Soran will ship", "Kozel agreed"). accent_check_tokens() already drops
# a capitalised word in mid-sentence, so a capitalised token here is always sentence-initial.
AMBIGUOUS_NAME_TRIGGER = {
    # sentence-start English words / names (Keri, Iger, Soran) that would pull an English text in on their own
    "keri", "iger", "soran",
    # the same class (sentence-start foreign names / brands: Hany, Korben, Kozel, Barki, Levo)
    "hany", "korben", "kozel", "barki", "levo",
}


def accentless_evidence(tok_pos, text):
    """The trigger evidence, from (lowercase form, position) pairs, using the original case in `text`."""
    return {w for w, p in tok_pos
            if w in ACCENTLESS and w not in AMBIGUOUS_TRIGGER
            and not (w in AMBIGUOUS_NAME_TRIGGER and text[p:p + 1].isupper())}


# collect_bash_body / collect_mcp_body moved VERBATIM to email_extract.py
# (EMAILKAPU901 PR1): the level-2 approval gate hashes the same letter this
# gate audits, so the extraction must have exactly one implementation.
# Byte-parity with the pre-move behavior is pinned by
# scripts/__tests__/email-extract-parity.test.py against a golden captured
# from the pre-move code.
# GUARDED import: a bare ImportError would escape the __main__ net (it fires
# during module load), exit 1, and PreToolUse treats 1 as NON-blocking -- the
# send would run UNCHECKED. The stubs keep the email path fail-closed through
# the existing unreadable branch, and leave the telegram path (which never
# calls these) fail-open as designed.
try:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from email_extract import (collect_bash_body, collect_harder_mail_text, collect_mcp_body,  # noqa: E402
                               classify_mail_tool, is_harder_mail_tool, is_ms365_tool,
                               ms365_text_checked, raw_letter_call, RAW_LETTER_REASON)
except Exception as _extract_exc:  # noqa: BLE001 -- deliberate fail-closed stub
    _EXTRACT_ERR = repr(_extract_exc)

    def collect_bash_body(cmd: str):
        return ("", f"az email_extract modul nem toltheto be ({_EXTRACT_ERR})")

    def collect_mcp_body(tool_input: dict, tool_name: str = ""):
        return ""

    def collect_harder_mail_text(tool_input: dict):
        return ("", f"az email_extract modul nem toltheto be ({_EXTRACT_ERR})")

    def is_harder_mail_tool(tool_name):
        return False

    def is_ms365_tool(tool_name):
        return False

    def ms365_text_checked(tool_input):
        return ("", None)

    RAW_LETTER_REASON = ""

    def raw_letter_call(kind, tool_input, sends=False):
        return False  # every letter is unreadable here already, so it is denied anyway

    def classify_mail_tool(tool_name):
        # Without the shared classifier nothing can be classified precisely.
        # Crude SUPERSET instead: every outbound name holds one of these words,
        # so each lands on the unreadable (fail-closed) branch of main();
        # manage_email keeps its operation test, and plain reads (search /
        # read / list) still pass.
        n = str(tool_name or "").lower()
        if n == "bash":
            return None
        if "manage_email" in n:
            return "manage_email"
        return "draft" if re.search(r"send|draft|reply|forward", n) else None

# graph-forward r3 (Brainy 3092, 3094): the graph-mail whitelist, asked FIRST on every
# Bash call, before is_send_invocation. Its own guarded import, and the stub is
# fail-closed on the one thing it must never miss: a command that MENTIONS graph-mail
# while the grammar does not load is a deny (an import problem is never a pass).
try:
    from email_extract import classify_graph_mail, GM_HELP  # noqa: E402
except Exception as _gm_exc:  # noqa: BLE001 -- deliberate fail-closed stub
    _GM_ERR = repr(_gm_exc)
    GM_HELP = ""

    def classify_graph_mail(cmd):
        if re.search(r"graph-mail", cmd if isinstance(cmd, str) else "", re.I):
            return ("deny", None, f"az email_extract modul (graph-mail szabalyok) nem toltheto be ({_GM_ERR})")
        return ("none", None, None)

# B4 (Brainy): the script-path rule, ONE function in email_extract shared with the
# approval gate. The stub is fail-closed: when the module does not load, a script-runner
# command naming a script file is refused (an import problem is never a pass).
try:
    from email_extract import script_path_meta_reason  # noqa: E402
except Exception as _b4_exc:  # noqa: BLE001 -- deliberate fail-closed stub
    _B4_ERR = repr(_b4_exc)

    def script_path_meta_reason(cmd):
        words = [w for w in (cmd if isinstance(cmd, str) else "").split()
                 if not re.match(r"[A-Za-z_][A-Za-z0-9_]*=", w)]
        if (words and words[0].rsplit("/", 1)[-1] in ("tsx", "node", "npx", "bun", "deno")
                and re.search(r"\.(?:ts|js|mjs|mts|cts|cjs)", cmd, re.I)):
            return f"az email_extract modul nem toltheto be ({_B4_ERR}), a script-ut nem vizsgalhato"
        return None

# graph-forward N1b (spec G1-G4): the action classifier for the mail tools that
# EMAIL_TOOL_RE below does not name. A separate guarded import, so a module that
# predates it leaves the Bash path above intact. The stub is fail-closed: an MCP
# tool it cannot classify is taken for a send, and with collect_mcp_body unable
# to read it either, the send is blocked. Channel plugins stay out (the same
# prefix test as email_extract._CHANNEL_PLUGIN_RE): their own branches below
# run first, and they are never a letter.
try:
    from email_extract import mail_tool_action  # noqa: E402
except Exception:  # noqa: BLE001 -- deliberate fail-closed stub
    def mail_tool_action(tool_name, tool_input=None):
        name = tool_name if isinstance(tool_name, str) else ""
        if name[:5].lower() != "mcp__" or re.match(r"mcp__plugin_(?:telegram|discord|slack)[-_]", name):
            return None
        return "send"

# card 2f835ee4 r5 (AC1, AC6): which manage_email operations are outbound, ONE
# function shared with the approval gate and mirrored by the JS gate. A separate
# guarded import, like mail_tool_action above, so a module that predates it only
# loses this decision. The stub is fail-closed: with no shared rule every
# non-empty operation string counts as outbound (a search blocks too, which is
# deliberate and only ever happens when email_extract.py does not load), and
# manage_email_op_key gives no normalised form, so the bare-forward exemption
# below cannot fire either.
try:
    from email_extract import manage_email_op_key, manage_email_op_outbound  # noqa: E402
except Exception:  # noqa: BLE001 -- deliberate fail-closed stub
    def manage_email_op_key(op):
        return ""

    def manage_email_op_outbound(op):
        return isinstance(op, str) and op != ""

try:
    from email_extract import manage_email_op_closed  # noqa: E402
except Exception:  # noqa: BLE001 -- deliberate fail-closed stub: everything is closed
    def manage_email_op_closed(op):
        return True

# Card 4407c5bb (N2): header injection / raw MIME in a mail send or draft call. A separate guarded import, like the
# ones above. R1-E1 (Brainy decision 8643): when it does not load, the stub REFUSES a call this gate itself classifies
# as a send (by the tool name or the manage_email operation, which need no extractor), with a reason naming the load
# failure and a line in the gate log; a draft or any other call keeps None, as before (the stubs above already take an
# unreadable MCP call for a send, and the approval gate denies the same load failure at level 2).
try:
    from email_extract import header_injection_reason  # noqa: E402
except Exception as _hdr_exc:  # noqa: BLE001 -- the stub refuses a send, passes the rest
    _HDR_ERR = repr(_hdr_exc)
    _HDR_SEND_WORD = re.compile(r"send|reply|forward|fwd", re.I)

    def header_injection_reason(tool_name, tool_input):
        name = tool_name if isinstance(tool_name, str) else ""
        if re.match(r"mcp__plugin_(?:telegram|discord|slack)[-_]", name):
            return None  # a channel plugin is never a letter
        ti = tool_input if isinstance(tool_input, dict) else {}
        if "manage_email" in name.lower():
            action = ti.get("action")
            is_send = (_manage_email_outbound(ti.get("operation"))
                       or (isinstance(action, str) and manage_email_op_outbound(action))) and ti.get("draft") is not True
        else:
            # Every segment after mcp__<server>__ (the whole name otherwise), as the loaded classifier reads them:
            # mcp__x__send__v2 is a send (card 4407c5bb, BE2-1). A draft segment counts only when it also says send.
            low = name.lower()
            segs = (low.split("__")[2:] or [low]) if low.startswith("mcp__") else [low]
            is_send = any(bool(_HDR_SEND_WORD.search(seg)) and not ("draft" in seg and "send" not in seg)
                          for seg in segs)
        if not is_send:
            return None
        _gate_log("outgoing-copy-gate: a fejlec-injekcio ellenorzes nem toltheto be, a kuldes tiltva "
                  f"(tool={name[:80]!r}, {_HDR_ERR[:200]}).")
        return ("a level fejlecet nem lehet megvizsgalni: a fejlec-injekcio ellenorzes (scripts/hooks/email_extract.py: "
                f"header_injection_reason) nem toltheto be ({_HDR_ERR[:300]}) -- fail-closed: a kuldes nem mehet ki, "
                "amig a modul nem javul")


# The pre-r5 test (Python strip() takes Unicode whitespace that the shared ASCII
# strip does not), OR-ed in so this gate is never narrower than it was (AC3).
_PRE_R5_OUTBOUND_OPS = {"send", "reply", "replyall", "forward"}


def _manage_email_outbound(op):
    """Outbound OR unreadable (card d8d3441e): a missing or non-string operation
    is audited, like the approval gate takes it for a send."""
    if manage_email_op_closed(op) or manage_email_op_outbound(op):
        return True
    return isinstance(op, str) and op.strip().lower() in _PRE_R5_OUTBOUND_OPS


# --- Telegram reply (GATETG816) ---------------------------------------------
# The reply tool sends MarkdownV2, where every special char arrives escaped
# (\. \( \) \-). Those backslashes sit inside the prose the audit reads, and
# they can split technical tokens or glue fragments in ways the email path
# never sees. Un-escape (backslash before a non-word char) BEFORE auditing --
# this is analysis-only, the outgoing payload is untouched.
MDV2_ESCAPE = re.compile(r"\\([^\w\s])")


# --- Human-facing HTTP channels via curl (GATEHTTP924) ------------------------
# The Bash arm recognised exactly one kind of send: email. Every other outbound
# path that a human reads, and that an agent can reach with a plain curl, left
# the machine with no audit at all. Measured 2026-09-24 with a synthetic em-dash
# payload: a comment to the community API, a post to Discord's REST API and a
# Telegram Bot API sendMessage all passed exit 0, while the SAME text through
# the Telegram reply tool was blocked. The gate was not failing on these paths,
# it simply had no door there.
#
# Covered here, each only when the method is a SEND (POST/PUT/PATCH or an
# implicit POST from a data flag; GET/HEAD reads pass untouched):
#   - the community agent API (api.marveen.io): feed posts, comments, mention
#     replies. Written from a vault-held base URL in practice ($B/feed/...), so
#     the path shape counts even when the host is an unresolved variable;
#   - Discord REST: .../channels/<id>/messages[/<id>];
#   - Telegram Bot API: .../bot<token>/send*|edit*.
# NOT covered, deliberately: /api/messages (inter-agent and federation). That
# channel is agent-to-agent, its traffic is written without accents, and it
# already has its own homoglyph-only gate (INTERAGENTHOMOGLIF923) above.
#
# Failure direction follows the email branch, not the Telegram one: a body the
# hook cannot read BLOCKS. These are deferrable writes (a community post is
# even queued for owner approval), and a public text that skipped the audit
# costs more than a retry with a readable body. An INTERNAL error still passes
# loudly, like every channel arm.
_HTTP_CHANNEL_TARGETS = (
    ("marveen.io", re.compile(
        r"^((https?://)?([^/\s]*\.)?api\.marveen\.io|\$\{?\w+\}?)(/[^\s]*)?"
        r"/(feed/posts(/[^/\s]+/comments)?|mentions/[^/\s]+/reply)/?(\?\S*)?$", re.I)),
    ("Discord API", re.compile(
        r"^(https?://)?([^/\s]*\.)?discord(app)?\.com/api(/v\d+)?/channels/[^/\s]+/messages(/[^/\s]+)?/?(\?\S*)?$",
        re.I)),
    ("Telegram API", re.compile(
        r"^(https?://)?api\.telegram\.org/bot[^/\s]+/(send|edit)\w*/?(\?\S*)?$", re.I)),
)
# Only the prose a human reads. ids, chat ids, parse modes and urls stay out:
# auditing them would block on tokens nobody reads as text.
_HTTP_TEXT_FIELDS = ("title", "content", "text", "caption", "message")


def _segment_found(r) -> bool:
    return r is not None and r != (None, None)


def _prefer_prod_segment(r_cut, r_prod):
    """card 9c19cb70 (A4-fix4): merge of the two readings of a segment finder. The prod reading's segment when it
    found one (so the gate audits exactly what prod audits), else the cut reading's. A miss is None or (None, None)."""
    def found(r):
        return r is not None and r != (None, None)
    return r_prod if found(r_prod) else r_cut


def _http_channel_segment(cmd: str):
    """card 9c19cb70 (A4-fix4): read both ways (_read_both_ways), merged by _prefer_prod_segment."""
    return _read_both_ways(lambda: _http_channel_segment_impl(cmd), _prefer_prod_segment, _segment_found)


def _http_channel_segment_impl(cmd: str):
    """(label, tokens) of the first curl segment that SENDS to a covered
    human-facing HTTP channel, or (None, None)."""
    try:
        segments = _segments_tokens(cmd)
    except ValueError:
        return None, None
    for toks in segments:
        while toks and _ENV_ASSIGN.match(toks[0]):
            toks = toks[1:]
        if not toks or not _CURLISH.match(_basename(toks[0])):
            continue
        rest = toks[1:]
        for label, target in _HTTP_CHANNEL_TARGETS:
            if any(target.match(t) for t in rest):
                if _curl_resend_verdict(_basename(toks[0]), rest) == "read":
                    return None, None  # a GET of the feed: nothing is sent
                return label, toks
    return None, None


def _http_channel_text(raw: str) -> str:
    """The human-read prose of a channel body: JSON object fields, or the same
    fields form-encoded (Telegram accepts both). Unknown shape: the raw body."""
    try:
        obj = json.loads(raw)
    except ValueError:
        obj = None
    if isinstance(obj, dict):
        return "\n".join(str(obj[f]) for f in _HTTP_TEXT_FIELDS
                         if isinstance(obj.get(f), str) and obj.get(f))
    if obj is None:
        from urllib.parse import parse_qs
        form = parse_qs(raw, keep_blank_values=False)
        got = [v for f in _HTTP_TEXT_FIELDS for v in form.get(f, [])]
        if got:
            return "\n".join(got)
    return raw


def http_channel_gate(cmd: str) -> None:
    """Exit 2 on a copy problem or an unreadable body; exit 0 only on the
    fail-open internal error. RETURNS (does not exit) when the command is not
    a covered HTTP send or the send is clean, so the caller's other arms
    (the inter-agent homoglyph gate) still run."""
    label, toks = _http_channel_segment(cmd)
    if label is None:
        return
    try:
        raw, unreadable = _curl_payload_raw(cmd, toks, all_flags=True)
        if unreadable:
            sys.stderr.write(
                f"KIMENO-SZOVEG KAPU ({label}): TILTVA, mert a kimeno szoveget nem tudtam "
                f"megvizsgalni.\nOk: {unreadable}.\n\n"
                "Ez szandekosan fail-closed: egy vizsgalhatatlan kuldes pont a kaput utne ki.\n"
                "Vizsgalhato alak: idezett heredoc (--data-binary @- <<'JSON'), "
                "@/abszolut/ut.json, vagy inline -d '...' behelyettesites nelkul.\n")
            sys.exit(2)
        if raw is None:
            return  # a bare POST: nothing of ours is being sent (A4-fix4: return, the caller's other arms still run)
        text = _http_channel_text(raw)
        if not text.strip():
            return
        problems = audit(text)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 -- deliberate blanket: fail-open-loud
        head = f"outgoing-copy-gate: HTTP-csatorna-ag ({label}) belso hiba, FAIL-OPEN atengedes"
        tail = " -- ez az uzenet a szoveg-ellenorzes NELKUL ment ki."
        sys.stderr.write(f"{head}: {exc!r}{tail}\n")
        _gate_log(f"{head}: {exc!r}{tail}")
        # stderr on exit 0 and the gate log never reach the sending agent;
        # only additionalContext does, so it learns the send went out unchecked.
        # The model gets the exception TYPE only: a repr can carry the text
        # being processed (e.g. a UnicodeEncodeError quotes it).
        print(pass_with_warning(f"{head}: {type(exc).__name__}{tail}"))
        sys.exit(0)
    if problems:
        sys.stderr.write(
            f"KIMENO-SZOVEG KAPU ({label}): TILTVA, az uzenet nem mehet ki igy.\n\n"
            + "\n".join(f"  - {p}" for p in problems)
            + "\n\nJavitsd a szoveget es kuldd ujra.\n")
        sys.exit(2)
    # card 9c19cb70 (A4-fix4): a clean send RETURNS like a non-send, so the inter-agent homoglyph gate after it still
    # reads the rest of the command (a clean channel POST in front of an /api/messages POST used to end the hook here).


# TEAMSCOPYGATE2-1218: the Adaptive Card keys whose string value the recipient reads (TextBlock and TextRun text,
# FactSet title/value, Action title, Input label/placeholder/value, ChoiceSet choice title, fallback/alt/error text).
# TEAMSCOPYGATE3-1218: plus an action's tooltip (schema 1.5: "displayed to the end user as they hover"). Measured on
# the official schemas (microsoft/AdaptiveCards schemas/1.5.0 and 1.6.0): no other string key is shown text.
# The subtrees under TEAMS_CARD_HIDDEN never reach the screen: submit data, the msteams mention entities (their text
# repeats the body's <at> mention) and the automatic refresh action. Only object-valued keys are listed: a string
# value (url, id, type, style) is skipped anyway, because it is not in TEAMS_CARD_SHOWN. `authentication` is read on
# purpose: its text and button titles are shown on the sign-in prompt.
# Keys are compared lowercased (TEAMSCOPYGATE3-1218): the JS renderer reads them case-exact, a Teams client was not
# measured, so "Text" is read too (the loud side).
TEAMS_CARD_SHOWN = frozenset({"text", "title", "value", "label", "placeholder", "fallbacktext", "alttext",
                              "errormessage", "tooltip"})
TEAMS_CARD_HIDDEN = frozenset({"data", "msteams", "refresh"})
# TEAMSCOPYGATE3-1218: where `value` is a raw value, not shown (schema: Input.Choice "The raw value for the choice",
# ChoiceSet/Toggle the selected choice or valueOn/valueOff, Date/Time a YYYY-MM-DD / HH:MM): an accentless multi-word
# choice value would otherwise block the send. A FactSet fact's and an Input.Text's value are shown and still read.
TEAMS_CARD_RAW_VALUE_TYPES = frozenset({"input.choice", "input.choiceset", "input.toggle", "input.date", "input.time"})


def _teams_card_texts(node, out: list, depth: int = 0, raw_value: bool = False, fact: bool = False) -> None:
    """The shown strings of an Adaptive Card. A RichTextBlock's inlines may be bare strings: read as text. Past a
    depth of 64 the rest is read as it is (the loud side), so a deep card cannot hide text from the gate.
    raw_value: the node is an element of a ChoiceSet's `choices`, whose `value` is not shown.
    fact: the node is an element of a FactSet's `facts`, whose `value` is shown whatever its own `type` says
    (Samu's #3632 review: a fact marked "type": "Input.Time" must not hide its value)."""
    if depth > 64:
        out.append(str(node))
        return
    if isinstance(node, dict):
        typ = node.get("type")
        if not fact and isinstance(typ, str) and typ.lower() in TEAMS_CARD_RAW_VALUE_TYPES:
            raw_value = True
        for k, v in node.items():
            kl = k.lower() if isinstance(k, str) else k
            if kl in TEAMS_CARD_HIDDEN:
                # Iris's #3631 review: a button's data.dialog (the plugin's task/fetch dialog) opens its card under its
                # title for the person who clicks: only that documented shape of the data subtree is read.
                if kl == "data" and isinstance(v, dict):
                    for dk, dialog in v.items():
                        if isinstance(dk, str) and dk.lower() == "dialog" and isinstance(dialog, dict):
                            for ck, cv in dialog.items():
                                ckl = ck.lower() if isinstance(ck, str) else ck
                                if ckl == "title" and isinstance(cv, str) and cv.strip():
                                    out.append(cv)
                                elif ckl == "card":
                                    _teams_card_texts(cv, out, depth + 1)
                continue
            if kl == "value" and raw_value:
                continue
            if kl in TEAMS_CARD_SHOWN and isinstance(v, str):
                if v.strip():
                    out.append(v)
            elif kl == "inlines" and isinstance(v, (list, tuple)):
                for i in v:
                    if isinstance(i, str):
                        if i.strip():
                            out.append(i)
                    else:
                        _teams_card_texts(i, out, depth + 1)
            elif kl == "facts" and isinstance(v, (list, tuple)):
                for i in v:
                    _teams_card_texts(i, out, depth + 1, fact=True)
            elif kl == "choices" and isinstance(v, (list, tuple)):
                for i in v:
                    _teams_card_texts(i, out, depth + 1, raw_value=True)
            elif isinstance(v, (dict, list, tuple)):
                _teams_card_texts(v, out, depth + 1)
    elif isinstance(node, (list, tuple)):
        for i in node:
            _teams_card_texts(i, out, depth + 1)


def teams_extra_texts(tool_input: dict) -> list:
    """TEAMSCOPYGATE2-1218: what a Teams send shows the recipient beyond text/caption/question/options (measured on
    claude-channel-teams 0d8f64ca): the reply card and the per-person user_cards, and the citations (name, abstract,
    keywords). A value of an unexpected shape is read as it is (the loud side), never skipped. The send_file name is
    shown on its card too, but it is NOT read: a file name is an identifier, and an accentless one (szamla-2026.pdf)
    is the usual, deliberate form, which the accent rule would block (measured)."""
    got = []
    # TEAMSCOPYGATE3-1218: create_planner_task's title, description and checklist titles and create_channel's
    # description are prose people read in Planner and on the channel (no reply tool carries these keys). A channel's
    # name is not read: at most 50 characters, an identifier like a file name.
    got += [str(tool_input[f]) for f in ("title", "description") if tool_input.get(f)]
    checklist = tool_input.get("checklist")
    if isinstance(checklist, (list, tuple)):
        got += [s for s in (str(c) for c in checklist) if s.strip()]
    elif checklist:
        got.append(str(checklist))
    card = tool_input.get("card")
    if isinstance(card, (dict, list, tuple)):
        _teams_card_texts(card, got)
    elif card:
        got.append(str(card))
    user_cards = tool_input.get("user_cards")
    if isinstance(user_cards, (list, tuple)):
        for uc in user_cards:
            if isinstance(uc, dict) and isinstance(uc.get("card"), (dict, list, tuple)):
                _teams_card_texts(uc["card"], got)
            elif uc:
                got.append(str(uc))
    elif user_cards:
        got.append(str(user_cards))
    citations = tool_input.get("citations")
    if isinstance(citations, (list, tuple)):
        for c in citations:
            if isinstance(c, dict):
                got += [str(c[f]) for f in ("name", "abstract") if c.get(f)]
                kw = c.get("keywords")
                if isinstance(kw, (list, tuple)):
                    got += [str(k) for k in kw if str(k).strip()]
                elif kw:
                    got.append(str(kw))
            elif c:
                got.append(str(c))
    elif citations:
        got.append(str(citations))
    return got


def collect_channel_body(tool_input: dict, unescape_mdv2: bool, label: str = "") -> str:
    """Text of a channel reply. GATEDISCORD905: both the Telegram and the
    Discord reply tool put the prose in `text` (schema-checked, not guessed);
    `caption`/`message` stay in the list because they cost nothing and a
    missed field here is a SILENT ZERO -- empty text exits 0, i.e. fail-open.
    Only Telegram's MarkdownV2 escapes get undone: on Discord a backslash is
    a literal the author wrote, not gate noise."""
    # `question` is the Teams create_poll prompt (REVFOLLOW3564T65 (3)).
    fields = ("text", "caption", "message", "question")
    got = [str(tool_input[f]) for f in fields if tool_input.get(f)]
    # The Teams create_poll answers are shown on the card as button titles: read like the buttons below.
    options = tool_input.get("options")
    if isinstance(options, (list, tuple)):
        got += [s for s in (str(o) for o in options) if s.strip()]
    elif options:
        got.append(str(options))
    # c67f5f34: the Telegram reply tool's one-tap answer buttons (a Marveen patch
    # of the plugin, scripts/patch-telegram-plugin.py) are outgoing text too: the
    # tapped label is what the recipient sees and sends back. A label this gate
    # did not read would be the silent zero above, so every label joins the body;
    # a value that is not a list is read as it is (the loud side).
    # DCBTN1023: the Discord reply tool's buttons (scripts/patch-discord-plugin.py)
    # are objects, {label, style}: only the label is shown, so only the label is
    # read -- the dict's own words (label, style, success) would be ASCII noise in
    # the accent ratio. An object without a string label is read as it is.
    buttons = tool_input.get("buttons")
    if isinstance(buttons, (list, tuple)):
        got += [s for s in (str(b["label"]) if isinstance(b, dict) and isinstance(b.get("label"), str) else str(b)
                            for b in buttons) if s.strip()]
    elif buttons:
        got.append(str(buttons))
    if label == "Teams":
        got += teams_extra_texts(tool_input)
    # GROMZODECISIONCOPYGATE1218: the gromzo-channel decision_post card shows its title and body (its options are read
    # above); class, reply_to, listed and to are not prose and are not read. A reply carries neither key.
    if label == "Gromzo":
        got += [str(tool_input[f]) for f in ("title", "body") if tool_input.get(f)]
    joined = "\n".join(got)
    return MDV2_ESCAPE.sub(r"\1", joined) if unescape_mdv2 else joined


def channel_gate(tool_input: dict, label: str, unescape_mdv2: bool) -> None:
    """Audit a channel reply (Telegram or Discord). FAIL-OPEN on any internal
    error (exit 0 + loud log): email is deferrable, but these are the owner's
    ONLY supervision channels -- a gate crash that silences one costs more
    than a slipped accent. A FOUND problem still blocks (exit 2): that is the
    gate's whole point."""
    try:
        text = collect_channel_body(tool_input, unescape_mdv2, label)
        if not text.strip():
            sys.exit(0)  # files-only reply or empty text: nothing to audit
        # GATECOPY827: a masolhato kodblokk CSAK markdownv2 modban lesz
        # kodblokk. A reply tool `format` parametere alapertelmezesben "text",
        # es plain textben a Telegram nem parsolja a harom backtickot, tehat
        # nincs copy gomb -- a szoveg nyersen, a backslash-escape-ekkel egyutt
        # jelenik meg. Ez 2026-08-17 ota OTSZOR ment ki igy (a memoriaban
        # feedback_telegram_codeblock_needs_markdownv2, plusz a kotelezove tett
        # telegram-copy-gomb skill), es egyik alkalommal sem tudashiany volt,
        # hanem kihagyott lepes. Ezert innentol gepi kapu allitja meg, nem
        # emlekezet. A vizsgalat a NYERS szovegen fut, mert a fence-t a
        # MDV2_ESCAPE feloldas nem erinti.
        raw = "\n".join(str(tool_input[f]) for f in ("text", "caption", "message")
                        if tool_input.get(f))
        # This rule is TELEGRAM-SPECIFIC: the copy button depends on MarkdownV2
        # parsing. Discord renders a triple-backtick block natively in a plain
        # message and its reply tool has no markdownv2 format value at all, so on
        # that branch the rule would block a problem that does not exist -- and,
        # before the label existed, would have named the wrong channel while doing
        # it. The condition therefore filters on the label explicitly, not on
        # unescape_mdv2: those two only happen to coincide today, and the intent
        # here is the channel.
        if (label == "Telegram" and "```" in raw
                and str(tool_input.get("format", "")).lower() != "markdownv2"):
            sys.stderr.write(
                "KIMENO-SZOVEG KAPU (Telegram): TILTVA, a kodblokk nem lenne masolhato.\n\n"
                "  - A szoveg harom backtickes kodblokkot tartalmaz, de a hivasban\n"
                "    format=\"" + str(tool_input.get("format") or "text") + "\". Plain textben a Telegram nem ad copy gombot,\n"
                "    es a MarkdownV2 escape-ek (\\. \\- \\() nyersen latszanak.\n\n"
                "Kuldd ujra ugyanezt a szoveget format=\"markdownv2\"-vel. Kodblokkon\n"
                "belul csak a backtickot es a backslasht kell escapelni, a blokkon\n"
                "kivuli prozat viszont teljesen (_*[]()~`>#+-=|{}.!).\n"
            )
            sys.exit(2)
        problems = audit(text)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 -- deliberate blanket: fail-open path
        head = f"outgoing-copy-gate: {label.upper()}-ag belso hiba, FAIL-OPEN atengedes"
        tail = " -- ez az uzenet a szoveg-ellenorzes NELKUL ment ki."
        sys.stderr.write(f"{head}: {exc!r}{tail}\n")
        _gate_log(f"{head}: {exc!r}{tail}")
        print(pass_with_warning(f"{head}: {type(exc).__name__}{tail}"))  # type only, see above
        sys.exit(0)
    if problems:
        sys.stderr.write(
            f"KIMENO-SZOVEG KAPU ({label}): TILTVA, az uzenet nem mehet ki igy.\n\n"
            + "\n".join(f"  - {p}" for p in problems)
            + "\n\nJavitsd a szoveget es kuldd ujra (a MarkdownV2 escape-eket a kapu "
              "az ellenorzes elott feloldja, azok nem szamitanak hibanak).\n"
        )
        sys.exit(2)
    # GATEPERSIST816(2): a hianyzo nev-szabaly a csatorna-agon fail-open marad,
    # de a figyelmeztetes ODA megy, ahol a session tenyleg latja -- a hook
    # stdout systemMessage mezoje a futo sessionben jelenik meg, nem egy
    # logfajlban, amit senki nem olvas.
    # GATEPERSIST816/3 + CLCOPYGATEDONTES904: a tudatosan felfuggesztett
    # szabaly (RULES_SANCTIONED, barmelyik flag-irassal) mar nem veszteseg,
    # nincs mit jelezni, a Telegram-ag ott csendben marad. Minden mas nem-ok
    # allapot (missing/empty/invalid) figyelmeztetest kap.
    if RULES_STATE in RULES_LOUD:
        print(pass_with_warning(
            "outgoing-copy-gate: a NEV-SZABALY fajl hianyzik/ures "
            f"({_LOCAL_RULES}) -- a nev-ellenorzes NEM fut a kimeno uzeneteken. "
            "Potold a store/outgoing-copy-gate-rules.json-t."))
    sys.exit(0)


def audit(text: str):
    """Return a list of human-readable problems."""
    # COPYGATEENT914 (Marveen merese, 2026-09-14, egy VALODI vevo-levelen): a
    # tag-kiszedes onmagaban megkerulheto HTML-ENTITASSAL. A `&mdash;` (es a
    # szamos `&#8212;` / hex `&#x2014;` alak) atment a kapun, a cimzettnel
    # viszont gondolatjelkent renderel -- vagyis a kapu zoldet mondott arra,
    # amit tilt. Merve mind a harom alakon.
    # A SORREND SZANDEKOS: eloszor a tageket szedjuk ki, AZUTAN dekodolunk.
    # Forditva egy szovegkent mutatott, escape-elt jelolo (`&lt;b&gt;`) valodi
    # tagge dekodolodna, es a TAG.sub kitorolne a szoveg egy darabjat.
    plain = html.unescape(TAG.sub(" ", text))
    problems = []
    if EM_DASH in plain:
        problems.append(
            f"GONDOLATJEL (em dash, U+2014) {plain.count(EM_DASH)} helyen -- allo szabaly, soha nem mehet ki."
        )
    # GATENEVSTRIP921: a nev-szabaly a SAJAT maszkjan fut (NAME_MASK), nem a
    # nyers szovegen es nem a strip_technical kimeneten -- lasd a NAME_MASK
    # feletti indoklast. Igy a kod-spanban/URL-ben allo nevalak atmegy, a
    # toldalekos prozai alak ("Nev-val") viszont tovabbra is bukik.
    bad = BAD_NAME.search(strip_for_name(plain)) if BAD_NAME else None
    if bad:
        problems.append(
            f"HELYTELEN NEV: {bad.group(0)!r} -- a lokal nev-szabaly (store/outgoing-copy-gate-rules.json) szerint helytelen alak; a helyes irast a szabaly-fajl correction mezoje adja." + _name_correction()
        )
    prose = strip_technical(plain)
    # DUPLA KOTOJEL gondolatjel-potlokent (Szabi 2. eszrevetele, 2026-08-16): a
    # " -- " prozaban ugyanugy zavaro, mint a tiltott em dash. A PROZAN merjuk
    # (strip_technical utan), igy a kodreszletek/parancsok --flag alakjai nem
    # erintettek -- azok amugy sem " -- " alakuak (nincs szokoz a kotojelek
    # utan), de a technikai regiok kivagasa a biztos hatar.
    # STRIPDASH1109: a szamlalas a szokoz nelkuli helyorzos kivagason fut, mert a
    # szokozos kivagas maga is letre tudta hozni a " -- " mintat.
    dh = strip_technical_closed(plain).count(" -- ")
    if dh:
        problems.append(
            f"DUPLA KOTOJEL gondolatjel-potlokent {dh} helyen (' -- ') -- Szabi jelzese: "
            "ugyanugy zavaro, mint az em dash. Ird at kotojel nelkul: kettospont, zarojel, vagy uj mondat."
        )
    # ENDASHGATE1030 (2026-10-30): a szokozzel korulvett EN DASH (" – ", U+2013) a
    # magyar gondolatjel tipikus alakja, es eddig atment (a kapu csak az em dash-t
    # es a " -- "-t nezte). A PROZAN merjuk, mint a dupla kotojelet. A szo utani,
    # vizszintes szokozzel (NBSP, tab is) kezdodo en dash szamit, ha utana szokoz es
    # szo, vagy a sor vege jon. Nem gondolatjel: a szokoz nelkuli tartomany ("10–12"),
    # a sor eleji felsorolasjel ("– elem"), es az idosav/datumtartomany ("10:00 –
    # 12:00", "oktober 30. – november 2."): tartomany, nem gondolatjel (Samu
    # 55873/55879; spaced_en_dashes). Az &ndash; entitas a fenti html.unescape
    # miatt ugyanide jut.
    ed = spaced_en_dashes(prose)
    if ed:
        problems.append(
            f"GONDOLATJEL (en dash szokozokkel, ' – ', U+2013) {ed} helyen -- a gondolatjel tilos. "
            "Ird at: kettospont, zarojel, vagy uj mondat. Idosav es datumtartomany (10:00 – 12:00, 10–12) tartomany, nem gondolatjel: az maradhat."
        )
    # 4. ellenorzes (GATEHOMOGLIF816): vegyes irasrendszeru szo. SZANDEKOSAN
    # NEM magyar-kapuzott (elteres Marveen specjetol, ervvel): az FP-vedelem
    # maga a VEGYES-szo szabaly -- egy legitim idegen idezet szavai TISZTA
    # nem-latin betusek, sosem vegyesek. A magyar-kapu itt semmit nem vedene,
    # viszont lyukat utne: egy 2-markeres, hibatlanul ekezetes magyar szoveg
    # homoglifaja atcsuszna (merve: a 'kerlek+koszonom' paros keves a
    # nyelv-detektorhoz). A konkret szot ES karaktert nevezzuk meg, mert a
    # hiba szemre lathatatlan -- enelkul a javitas talalgatas lenne.
    try:
        mixed = mixed_script_words(prose)
    except MixedScriptUnavailable as exc:
        problems.append(
            "A VEGYES-IRASRENDSZER SZABALY NEM TOLTHETO BE "
            f"(scripts/lib/mixed_script.py: {exc}). Ez NEM homoglifa-talalat: a "
            "szabaly meg sem futott, tehat a szovegrol semmit nem tudunk. "
            "Szandekosan fail-closed."
        )
        mixed = []
    if mixed:
        shown = "; ".join(f"{w!r} -- benne {name}" for w, _c, name in mixed[:5])
        more = f" (+{len(mixed) - 5} tovabbi)" if len(mixed) > 5 else ""
        problems.append(
            f"VEGYES IRASRENDSZERU SZO (homoglifa), {len(mixed)} db: {shown}{more}. "
            "Latin szoba keveredett nem-latin betu: olvasva lathatatlan, de a keresest/grepet neman eltori."
        )
    # EKEZETMASZK1018: the accent check runs on the text after the ADDITIONAL identifier mask (anchor, flag, /path);
    # the homoglyph and double-hyphen rules above still see the TECHNICAL-masked prose, unchanged.
    accent_prose = strip_for_accent(prose)
    tok_pos = accent_check_tokens(accent_prose)
    words = [w for w, _ in tok_pos]
    if is_hungarian(plain) or accentless_evidence(tok_pos, accent_prose):
        hits = sorted({w for w in words if w in ACCENTLESS})
        # Az aranyot is a prozan merjuk: a technikai tokenekben nincs ekezet, tehat
        # egy kodban gazdag, egyebkent helyes level aranyat lefele huznak.
        letters = sum(1 for ch in accent_prose if ch.isalpha())
        acc = sum(1 for ch in accent_prose if ch in ACCENTED)
        ratio = (acc / letters) if letters else 0.0
        if hits:
            first_pos = {}
            for w, p in tok_pos:
                if w in ACCENTLESS and w not in first_pos:
                    first_pos[w] = p
            shown = ", ".join(
                f"{h} -> {ACCENTLESS[h]} ({_hit_context(accent_prose, first_pos[h], len(h))})"
                for h in hits[:12]
            )
            more = f" (+{len(hits) - 12} tovabbi)" if len(hits) > 12 else ""
            problems.append(f"HIANYZO EKEZETEK, {len(hits)} szo: {shown}{more}")
        elif letters > 200 and ratio < 0.01:
            problems.append(
                f"MAGYAR SZOVEG GYAKORLATILAG EKEZET NELKUL (ekezet-arany {ratio:.3%}, {letters} betun). "
                "A szolistam nem talalt konkret talalatot, de az arany onmagaban gepi atirasra utal -- olvasd vissza."
            )
    return problems


# Outbound-shaped operations of the multiplexed manage_email tool are decided by
# email_extract.manage_email_op_outbound (imported above). Everything else it
# does (search, read, labels, trash, getAttachment...) produces no text of ours,
# so the gate must not touch it -- classifying those as sends is how the
# sibling email gate once denied plain mailbox READS (MANAGEOP904).
# "new" is the `email` MCP server's word for a fresh letter on its `messages`
# multiplexer (EMAILMESSAGESMUX1108, measured 2026-11-08 on a letter that went out
# with no audit). The dispatch already reads `action` next to `operation`, so the
# only thing missing was the word itself.
MANAGE_EMAIL_OUTBOUND_OPS = {"send", "new", "reply", "replyall", "reply_all", "forward"}
# EMAILMUXFOLLOWUP1111 (Dani's #2635 review, Samu 75811), the same rules as the
# approval gate's manage_email_is_send:
# F1 every op key is read (a decoy `operation` hid `action: "new"`), and an op is
#    normalised (lower case, '-' -> '_'), so `reply-all` / `Reply_All` are audited;
# F3 the `email` server's `messages` tool is judged by an ALLOW list of the reads
#    measured on the live install; any other operation is outbound text and audited.
MANAGE_EMAIL_OP_KEYS = ("operation", "action")
EMAIL_MUX_READ_OPS = frozenset({
    "search", "read", "mark_read", "mark_unread", "flag", "unflag", "move", "archive", "trash"})


def multiplexer_ops(tool_input) -> list:
    ops = []
    for key in MANAGE_EMAIL_OP_KEYS:
        value = tool_input.get(key) if isinstance(tool_input, dict) else None
        if isinstance(value, str) and value.strip():
            ops.append(value.strip().lower().replace("-", "_"))
    return ops

# Dedicated (non-multiplexed) outbound tools: the draft tools and the Gmail
# connector's three separate send-shaped tools. Kept in step with the matcher
# this hook is registered under in settings.json.
# GMAILCONNECTOR914: the server segment is NOT always exactly "gmail" -- the
# claude.ai connector is mcp__claude_ai_Gmail__send_message, one underscore
# before Gmail, and `(^|__)gmail__` never matched it, so its sends fell through
# to sys.exit(0) with no audit (measured 2026-08-30, 2026-09-08).
# The names are now classified by the shared suffix classifier
# (email_extract.classify_mail_tool), a superset of the pattern that stood here:
# a tool prefix (mcp__gmail__v2_reply_all) or a server without "gmail__" right
# before the base (mcp__server-gmail-autoauth-mcp__reply_all) no longer moves a
# send out of the audit. EMAIL_TOOL_RE stays for importers only.
EMAIL_TOOL_RE = re.compile(
    r"(send_email|create_draft|draft_email|update_draft"
    r"|gmail__(reply|reply_all|send_message|forward)$)",
    re.I,
)
# The kinds whose payload carries OUR text and is audited here. send_draft is
# deliberately NOT one of them: it carries only a draftId, so there is no text
# of ours in the call (the draft's text was audited when it was written), and
# an empty payload would turn every send_draft into a permanent fail-closed
# deny, overruling the approval gate's level decision for it.
_AUDITED_MAIL_KINDS = ("send_email", "connector_send", "draft")


# --- Inter-agent messages: HOMOGLYPH-ONLY (INTERAGENTHOMOGLIF923) -----------
# `curl .../api/messages` is NOT an email send (send-invocation-cases.json pins
# it expected:false, and that stays), so none of the copy rules below ever ran
# on it: no accent audit, no name rule, no em dash -- correctly, because the
# fleet's internal traffic is written WITHOUT accents and the full audit would
# block most of it. One dimension is added here and nothing else: a MIXED-SCRIPT
# word (homoglyph). The fleet coordinates by card ids, agent names and file
# paths passed in messages; a Cyrillic 'a' in one of those does not look wrong,
# it silently points at something that does not exist. Measured 2026-09-16:
# four such characters in the lead agent's own messages, caught only by a
# manual scan.
#
# FAILURE DIRECTION IS THE OPPOSITE OF THE EMAIL BRANCH (Marveen, msg 28870):
#   - homoglyph FOUND           -> BLOCK (exit 2), naming the word and the char;
#   - body NOT INTERPRETABLE     -> PASS, with a loud named systemMessage and a
#     (unreadable path, $-path,     gate-log line. On this channel a false block
#     run-time substitution,        mutes an agent (the fleet's coordination
#     non-object JSON, unknown      backbone); the threat is our own agent
#     shape)                        emitting a lookalike by accident, not an
#                                   attacker, so fail-open-loud is the right side.
# All three shapes are covered, or the concept is not closed: quoted heredoc
# (`--data-binary @- <<'JSON'`), `@file`, and inline `-d '...'`.
_IA_TARGET = re.compile(r"^(https?://)?[^/\s]*/api/messages/?(\?\S*)?$", re.I)
_IA_DATA_FLAGS = ("-d", "--data", "--data-binary", "--data-raw", "--data-ascii", "--json")
_IA_SUBST = re.compile(r"\$\(|`|\$\{?\w")


def _ia_segment(cmd: str):
    """card 9c19cb70 (A4-fix4): read both ways (_read_both_ways), merged by _prefer_prod_segment."""
    return _read_both_ways(lambda: _ia_segment_impl(cmd), _prefer_prod_segment, _segment_found)


def _ia_segment_impl(cmd: str):
    """Tokens of the curl segment that POSTs to /api/messages, or None."""
    try:
        segments = _segments_tokens(cmd)
    except ValueError:
        return None
    for toks in segments:
        while toks and _ENV_ASSIGN.match(toks[0]):
            toks = toks[1:]
        if toks and _CURLISH.match(_basename(toks[0])) and any(_IA_TARGET.match(t) for t in toks[1:]):
            return toks
    return None


# The fleet's everyday form is `S=/abs/scratch; ... --data-binary @$S/m.json`:
# the variable is assigned a LITERAL earlier in the SAME command string. That
# is deterministic, so it is resolved here instead of warned about. Measured
# 2026-09-23 over 1153 real inter-agent POSTs: without this, most of the
# warnings were exactly this shape, and a warning that fires on half the
# traffic is noise. Only a plain literal value counts (no quotes-with-$,
# no substitution); anything else stays unresolved and is warned about.
_IA_ASSIGN = re.compile(r"""(?:^|[;&|\n(]\s*|\s)(?:export\s+)?([A-Za-z_]\w*)=(?:"([^"$`]*)"|'([^']*)'|([^\s;&|$`'"()]+))""")


def _ia_resolve_local_vars(cmd: str, ref: str) -> str:
    local = {}
    for m in _IA_ASSIGN.finditer(cmd):
        local[m.group(1)] = next(g for g in m.groups()[1:] if g is not None)
    def sub(m):
        name = m.group(1) or m.group(2)
        return local.get(name, m.group(0))
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", sub, ref)


def _curl_payload_raw(cmd: str, toks, all_flags: bool = False):
    """(raw_body, unreadable_reason) of a curl data flag, from the three shapes
    (inline -d, @file, quoted heredoc via @-). raw_body is None when the call
    carries no data flag at all. Shared by the inter-agent homoglyph gate and
    the HTTP channel gate (GATEHTTP924), so both read the SAME body the same way.
    all_flags: curl joins repeated -d values with '&' (a form body such as
    `-d chat_id=1 -d text=...`); the HTTP gate needs every part, or the text
    field hides behind the first flag. The inter-agent gate keeps first-only."""
    raw = None
    parts = []
    for i, t in enumerate(toks):
        val = None
        for f in _IA_DATA_FLAGS:
            if t == f and i + 1 < len(toks):
                val = toks[i + 1]
            elif t.startswith(f + "="):
                val = t[len(f) + 1:]
            elif f == "-d" and t.startswith("-d") and len(t) > 2 and not t.startswith("--"):
                val = t[2:]
            if val is not None:
                is_raw_flag = f == "--data-raw"
                break
        if val is None:
            continue
        if val.startswith("@") and not is_raw_flag:
            ref = val[1:]
            if ref == "-":
                m = re.search(r"<<-?\s*'?(\w+)'?[^\n]*\n(.*?)\n\1(?=\s|$)", cmd, re.S)
                if not m:
                    return None, "a torzs stdin-rol jon (@-), heredoc nelkul"
                if not re.search(r"<<-?\s*'", cmd) and _IA_SUBST.search(m.group(2)):
                    return None, "a heredoc NEM idezett, es shell-behelyettesitest tartalmaz"
                raw = m.group(2)
            else:
                path = os.path.expandvars(os.path.expanduser(_ia_resolve_local_vars(cmd, ref)))
                if "$" in path:
                    return None, f"a torzs fel nem oldhato @utvonalrol jon (@{ref})"
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        raw = fh.read()
                except OSError as exc:
                    return None, f"a torzs-fajl (@{ref}) nem olvashato ({exc.strerror or exc})"
        else:
            if _IA_SUBST.search(val):
                return None, "az inline torzs shell-behelyettesitest tartalmaz, futasidoben dol el"
            raw = val
        if not all_flags:
            break
        parts.append(raw)
    if all_flags and parts:
        return "&".join(parts), None
    return raw, None


def _ia_payload(cmd: str, toks):
    """(text, unreadable_reason) of the message body, from the three shapes."""
    raw, unreadable = _curl_payload_raw(cmd, toks)
    if unreadable:
        return None, unreadable
    if raw is None:
        # No data flag at all: a GET of the queue (the most frequent call on this
        # path) or a bare POST. Nothing is being SENT, so nothing to scan and
        # nothing to warn about -- a warning here would fire on every queue read.
        return "", None
    try:
        obj = json.loads(raw)
    except ValueError:
        return None, "a torzs nem ervenyes JSON"
    if not isinstance(obj, dict):
        return None, "a torzs JSON, de nem objektum"
    # EVERY string field: a lookalike in `to` misroutes as silently as one in
    # `content` misleads.
    strings = [str(v) for v in obj.values() if isinstance(v, str)]
    return "\n".join(strings), None


def inter_agent_homoglyph_gate(cmd: str) -> None:
    """Exit 2 on a homoglyph, exit 0 otherwise (loudly when unreadable).
    Only called for a command that is NOT an email send."""
    toks = _ia_segment(cmd)
    if toks is None:
        sys.exit(0)
    text, unreadable = _ia_payload(cmd, toks)
    if unreadable:
        msg = ("outgoing-copy-gate (inter-agent, homoglifa): a torzs NEM vizsgalhato -- "
               f"{unreadable}. Az uzenet ATMENT, homoglifa-ellenorzes NELKUL. "
               "Vizsgalhato alak: idezett heredoc (--data-binary @- <<'JSON') vagy @/abszolut/ut.json.")
        _gate_log(msg)
        print(pass_with_warning(msg))
        sys.exit(0)
    try:
        mixed = mixed_script_words(text)
    except MixedScriptUnavailable as exc:
        sys.stderr.write(
            "KIMENO-SZOVEG KAPU (inter-agent): TILTVA -- a vegyes-irasrendszer szabaly "
            f"NEM TOLTHETO BE (scripts/lib/mixed_script.py: {exc}).\n"
            "Ez nem a szovegrol szol: a szabaly meg sem futott. Szandekosan fail-closed, "
            "mert egy le nem futott ellenorzes nem 'rendben'.\n"
        )
        sys.exit(2)
    if mixed:
        shown = "; ".join(f"{w!r} -- benne {name}" for w, _c, name in mixed[:5])
        more = f" (+{len(mixed) - 5} tovabbi)" if len(mixed) > 5 else ""
        sys.stderr.write(
            "KIMENO-SZOVEG KAPU (inter-agent): TILTVA -- VEGYES IRASRENDSZERU SZO (homoglifa), "
            f"{len(mixed)} db: {shown}{more}.\n"
            "Egy kartya-azonositoban, agens-nevben vagy utvonalban ez neman felreiranyit. "
            "Javitsd a szoveget es kuldd ujra. (Itt CSAK a homoglifa fut, ekezet- es copy-szabaly nem.)\n"
        )
        sys.exit(2)
    sys.exit(0)


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        sys.exit(0)  # unparseable payload must not wedge the session

    tool = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}
    # A tool_input that is not a dict crashed every branch on its first .get(),
    # which the Telegram arm then reported as an internal gate error and passed
    # through fail-open. Measured 2026-09-05: the log holds exactly one such
    # line, AttributeError("'int' object has no attribute 'get'"), and a payload
    # with an integer tool_input reproduces it byte for byte. Name the real
    # cause instead of the symptom, and keep each arm's designed failure
    # direction: nothing of ours is readable, so Telegram (the owner's only
    # supervision channel) still passes, email still blocks.
    if not isinstance(tool_input, dict):
        shape = type(tool_input).__name__
        gated = (re.search(r"telegram.*__reply$", tool, re.I)
                 or classify_mail_tool(tool) is not None
                 or re.search(r"(^|__)manage_email$", tool, re.I)
                 or tool == "Bash"
                 or mail_tool_action(tool, tool_input))
        if not gated:
            sys.exit(0)  # not a send: the net must never widen the gate
        _gate_log(f"outgoing-copy-gate: a tool_input nem szotar, hanem {shape} "
                  f"-- a vizsgalat nem futtathato (tool={tool!r}).")
        if re.search(r"telegram.*__reply$", tool, re.I):
            # Telegram stays fail-open by design, but not silently.
            print(pass_with_warning(
                f"outgoing-copy-gate: a Telegram-hivas tool_input mezoje nem szotar, hanem {shape} "
                "-- FAIL-OPEN atengedes, ez az uzenet a szoveg-ellenorzes NELKUL ment ki."))
            sys.exit(0)
        sys.stderr.write(
            "KIMENO-SZOVEG KAPU: TILTVA, a hivas tool_input mezoje nem szotar, hanem "
            f"{shape} -- a kimeno szoveg igy nem olvashato ki, tehat nem vizsgalhato.\n"
            "Fail-closed: egy vizsgalhatatlan kuldes pont a kaput utne ki. "
            "Hivd ujra rendes parameterekkel.\n"
        )
        sys.exit(2)

    # GATECOPY828 (#1184): the scaffold wires this hook onto reply AND
    # edit_message (an edit can replace a working code block with a broken
    # one). The dispatch must recognise BOTH, or the edit half of the matcher
    # invokes a hook that exits 0 without auditing anything.
    if re.search(r"telegram.*__(reply|edit_message)$", tool, re.I):
        channel_gate(tool_input, "Telegram", unescape_mdv2=True)  # exits; never falls through
    if re.search(r"discord.*__(reply|edit_message)$", tool, re.I):
        # GATEDISCORD905: an install whose owner DM and every working thread run
        # on Discord had no gate on that path at all -- same audit, no MarkdownV2
        # unescaping (on Discord a backslash is a literal the author typed).
        channel_gate(tool_input, "Discord", unescape_mdv2=False)  # exits; never falls through
    if re.search(r"slack.*__(reply|edit_message)$", tool, re.I):
        # GATESLACK1015 (upstream, card ff8723f2 D3): same audit as Discord, no MarkdownV2 unescaping (mrkdwn: a
        # backslash is a literal the author typed). Without it a Slack send passed this hook unaudited.
        channel_gate(tool_input, "Slack", unescape_mdv2=False)  # exits; never falls through
    if re.search(r"teams.*__(reply|edit_message|create_poll|dm_member|post_to_channel|send_file|send_activity_notification|status_update|create_planner_task|create_channel)$", tool, re.I):
        # REVFOLLOW3564T65 (3): the Teams send tools had no matcher and no branch here, so no Teams text was
        # audited. create_poll carries its text in question and options (read by collect_channel_body). Teams
        # markdown is like Slack's: no MarkdownV2 unescaping.
        # TEAMSCOPYGATE2-1218: dm_member and post_to_channel send `text`, send_file its `caption` (the file name is
        # not read); the reply card, user_cards and citations are read too (teams_extra_texts).
        # TEAMSCOPYGATE3-1218: send_activity_notification (the activity feed) and status_update (the 1:1 progress
        # line) send `text`; create_planner_task and create_channel their prose fields (teams_extra_texts).
        channel_gate(tool_input, "Teams", unescape_mdv2=False)  # exits; never falls through
    if re.search(r"gromzo.*__(reply|decision_post)$", tool, re.I):
        # CODEXGROMZOCH1213 (upstream, card ff8723f2 D3): a relay-mode Codex agent's Gromzo reply. The dashboard runs
        # this gate itself before mxd sends (routes/gromzo-relay.ts), with the text as a channel reply's. Gromzo text
        # is plain: no MarkdownV2 unescaping. Without this branch the em dash passed (the gromzo-codex-bridge test).
        # GROMZOCOPYGATE1218: a Claude agent's gromzo-channel reply (mcp__plugin_gromzo-channel_gromzo__reply) comes here
        # through its PreToolUse matcher; its reply_to is an opaque room handle and placement a fixed word: not read.
        # GROMZODECISIONCOPYGATE1218: and its decision_post card (title, body, options), on the same matcher.
        channel_gate(tool_input, "Gromzo", unescape_mdv2=False)  # exits; never falls through
    # COPYGATEMATCHER904: the hook is REGISTERED for manage_email, create_draft,
    # update_draft and the Gmail connector's reply/send_message/forward tools,
    # but this dispatch only ever recognised a tool NAME containing
    # "send_email" -- so on an install whose email tool is the multiplexed
    # mcp__google-workspace__manage_email, every letter fell through to
    # sys.exit(0) and the copy audit NEVER ran on an outgoing email. Measured
    # 2026-09-04: an em dash in a manage_email draft body passed the gate,
    # while the same text was blocked on the Telegram path. Same class as the
    # email-send-gate's MANAGEOP904 fix: a multiplexer cannot be classified by
    # its name, only by the operation it was asked to perform.
    # Card 4407c5bb (N2): a line break or encoded word in a single-line header field, a headers-like or raw / MIME key,
    # or a base64 run that decodes to a header line is refused for every mail send or draft call, before the
    # per-kind exits below (an update draft that carries only a changed subject, a bare forward) can skip it.
    # Out of scope (not a mail send / draft): None. Bash is the CLI's own refusal (N3), not decided here.
    if tool != "Bash":
        header_why = header_injection_reason(tool, tool_input)
        if header_why:
            sys.stderr.write(
                "KIMENO-SZOVEG KAPU: TILTVA, fejlec-injekcio / nyers MIME gyanu.\n"
                f"Ok: {header_why}.\n\n"
                "Fejlec-mezoben (targy, in_reply_to, references, nev, reply_to) nem lehet sortores vagy kodolt "
                "szo; egyedi headers-mezo es nyers MIME (raw, mime, rfc822, eml) nem megengedett. "
                "Kuldd ujra tiszta mezokkel.\n"
            )
            sys.exit(2)
    mail_kind = classify_mail_tool(tool)
    is_mux = str(tool or "").lower().replace("-", "_").endswith("email__messages")
    # CONNMAILGATE1224: the raw field is a letter this audit cannot read; the visible text beside it proves nothing.
    sends = (is_mux and any(o not in EMAIL_MUX_READ_OPS for o in multiplexer_ops(tool_input))) or (
        mail_kind == "manage_email"
        and any(o in MANAGE_EMAIL_OUTBOUND_OPS or manage_email_op_outbound(o) for o in multiplexer_ops(tool_input)))
    if raw_letter_call(mail_kind, tool_input, sends):
        sys.stderr.write(f"KIMENO-SZOVEG KAPU: TILTVA, mert {RAW_LETTER_REASON}.\n")
        sys.exit(2)
    if mail_kind == "manage_email":
        # Same rule as the other two gates: the raw `operation` goes to the shared
        # closed rule (missing, non-string or blank is audited). `action` can only
        # ADD closure (audit when it is outbound); it never re-opens a closed
        # operation, so {"action":"search"} with no operation is still audited.
        # EMAILMUXFOLLOWUP1111: every op key is read (ops), and the `email` server's `messages` tool is judged by
        # an allow list of reads. A call is let through only when NEITHER the shared closed rule NOR the
        # multiplexer reading audits it, so the verdict is never narrower than either side's.
        op = tool_input.get("operation")
        action = tool_input.get("action")
        action_outbound = isinstance(action, str) and manage_email_op_outbound(action)
        fork_audited = bool(_manage_email_outbound(op) or action_outbound)
        ops = multiplexer_ops(tool_input)
        if str(tool or "").lower().replace("-", "_").endswith("email__messages"):
            # MUXREADS502 (card 502aae6b, Brainy 11855): upstream's allow list decides this tool. A call passes
            # only when it names at least one op key and EVERY op key it names is a string on the read list;
            # a non-string, blank or unlisted value, or no op key at all, is audited. The fork's closed rule
            # (a missing `operation` is audited) is not applied here: it turned every plain
            # {"action": "read"} into a deny, stricter than both db495a22 (which audited no call of this tool)
            # and upstream.
            named = [tool_input[k] for k in MANAGE_EMAIL_OP_KEYS if k in tool_input]
            if named and all(isinstance(v, str) and v.strip().lower().replace("-", "_") in EMAIL_MUX_READ_OPS
                             for v in named):
                sys.exit(0)  # every named operation is a measured read: no outgoing text of ours
            outbound = [o for o in ops if o not in EMAIL_MUX_READ_OPS]
        else:
            outbound = [o for o in ops if o in MANAGE_EMAIL_OUTBOUND_OPS]
            if not outbound and not fork_audited:
                sys.exit(0)  # search/read/labels/trash...: no outgoing text of ours
        if outbound:
            op = outbound[0]
        # A bare forward carries someone else's text and an EMPTY note: there is
        # nothing of ours to audit, and the fail-closed "unreadable" branch below
        # would block it for no reason.
        op_key = manage_email_op_key(op)
        if op_key not in ("send", "reply", "replyall", "forward"):
            op_key = manage_email_op_key(action)
        if op_key == "forward" and not str(tool_input.get("body") or "").strip():
            sys.exit(0)
        text, unreadable = collect_mcp_body(tool_input), None
    elif mail_kind in _AUDITED_MAIL_KINDS:
        # MS365MAIL1024: update-mail-message / update-shared-mailbox-message are
        # drafts that may carry only a flag (isRead) or a changed field, not a
        # letter -- with no text there is nothing of ours to audit, and the
        # fail-closed "no inspectable text" branch below would block the read
        # flag flip for no reason. SECURITY review on MS365MAIL1024, round 2: the
        # Graph read is chosen by the tool NAME (is_ms365_tool), so a non-Graph
        # tool with an object body is audited on its flat fields and a Graph
        # tool without a Graph shape still is; a Graph call is read through
        # ms365_text_checked, so a case-duplicate key (a "Subject" next to a
        # "subject") is unreadable here, not "no text"; an update tool skips the
        # audit only when it is readable AND carries no text.
        is_update = (str(tool or "").lower().replace("-", "_")
                     .endswith(("update_mail_message", "update_shared_mailbox_message")))
        if is_ms365_tool(tool):
            text, unreadable = ms365_text_checked(tool_input)
            if is_update and not unreadable and not text:
                sys.exit(0)
        else:
            if is_update and not collect_mcp_body(tool_input, tool):
                sys.exit(0)
            if is_harder_mail_tool(tool) and tool_input.get("body_format") not in (None, ""):
                # HARDERMAILGATES1019 (design 6.3a): a formatted harder-mail letter is
                # audited on the text the server renders from it, never on raw markup.
                text, unreadable = collect_harder_mail_text(tool_input)
            else:
                text, unreadable = collect_mcp_body(tool_input, tool), None
    elif tool == "Bash":
        cmd = str(tool_input.get("command") or "")
        # r3: the graph-mail whitelist decides BEFORE any send classifier. A refused
        # command is blocked for every agent; a read needs no audit; a send or a forward
        # is audited below on the text the strict reader recovered.
        b4_reason = script_path_meta_reason(cmd)
        if b4_reason:
            sys.stderr.write(
                "KIMENO-SZOVEG KAPU: TILTVA, a script-ut fajlnev-mintat, idezojelet vagy kiterjesztes-karaktert "
                f"tartalmaz.\nOk: {b4_reason}.\n"
            )
            sys.exit(2)
        gm_kind, _gm_fields, gm_reason = classify_graph_mail(cmd)
        if gm_kind == "deny":
            sys.stderr.write(
                "KIMENO-SZOVEG KAPU: TILTVA, a parancs a graph-mail-t nevezi meg, de nem egyetlen, "
                "szigoru alaku parancs.\n"
                f"Ok: {gm_reason}.\n\n{GM_HELP}\n"
            )
            sys.exit(2)
        if gm_kind == "read":
            sys.exit(0)
        if gm_kind == "none" and not is_send_invocation(cmd):
            http_channel_gate(cmd)  # exits if it is a human-facing HTTP send; else returns
            inter_agent_homoglyph_gate(cmd)  # exits; a no-op pass for anything else
        text, unreadable = collect_bash_body(cmd)
    elif mail_kind is not None:
        # The shared classifier knows this tool but it is no audit target (send_draft:
        # a draftId only, nothing of ours to read; the approval gate levels it). A
        # name the classifier knows keeps its verdict; the action reading below only
        # adds names it does NOT know.
        sys.exit(0)
    else:
        # graph-forward N1b (G1-G4): a mail tool the name classifier does not know,
        # by its action. A send is audited like every send: no readable text
        # is a block below (a stored draft sent by id included). A draft-path
        # call is audited when it carries text; when it carries none there is
        # nothing of ours to read, and the draft verbs (create/update/save)
        # also name label, filter and settings calls, so those pass untouched,
        # as they did before.
        action = mail_tool_action(tool, tool_input)
        if action is None:
            sys.exit(0)
        if raw_letter_call(action, tool_input):   # CONNMAILGATE1224: a letter under a name only its action tells
            sys.stderr.write(f"KIMENO-SZOVEG KAPU: TILTVA, mert {RAW_LETTER_REASON}.\n")
            sys.exit(2)
        text, unreadable = collect_mcp_body(tool_input), None
        if action == "draft" and not text.strip():
            sys.exit(0)

    if unreadable or not text.strip():
        if tool == "Bash" and wrapper_depth_hit(cmd):
            sys.stderr.write(
                "KIMENO-SZOVEG KAPU: TILTVA, mert a parancs valodi fejet nem latom.\n"
                f"Ok: a parancs a burkolo-korlatnal ({_HEAD_DEPTH} egymasba agyazott burkolo: sudo, "
                "time, env, nohup, nice, timeout...) is meg burkolo, tehat nem tudom eldonteni, "
                "hogy levelkuldes-e. Ez szandekosan fail-closed.\n\n"
                f"Ha ez NEM levelkuldes: csokkentsd a burkolok szamat {_HEAD_DEPTH} vagy kevesebb ala.\n"
                "Ha levelkuldes: tedd vizsgalhatova -- ABSZOLUT utvonalu stdin-atiranyitas "
                "(< /teljes/ut/body.txt), vagy --body-ban atadott szoveg.\n"
            )
            sys.exit(2)
        reason = unreadable or "a hook nem talalt vizsgalhato szoveget a hivasban"
        sys.stderr.write(
            "KIMENO-SZOVEG KAPU: TILTVA, mert a levelet nem tudtam megvizsgalni.\n"
            f"Ok: {reason}.\n\n"
            "Ez szandekosan fail-closed: egy vizsgalhatatlan kuldes pont a kaput utne ki.\n"
            "Tedd vizsgalhatova, aztan kuldd ujra -- ABSZOLUT utvonalu stdin-atiranyitas "
            "(< /teljes/ut/body.txt, shell-valtozo NELKUL), vagy --body-ban atadott szoveg.\n"
        )
        sys.exit(2)

    # GATEPERSIST816(2): az EMAIL ut a hianyzo nev-szabalyra FAIL-CLOSED. A
    # level halaszthato, es pont a vevo fele a legdragabb a rossz nev -- egy
    # csendben lealit nev-ellenorzes mellett kuldeni rosszabb, mint megvarni a
    # szabaly-fajl potlasat. (A telegram-ag fail-open marad systemMessage
    # figyelmeztetessel: az a felugyeleti csatorna, ott a nemulas a dragabb.)
    if RULES_STATE == RULES_INVALID:
        # The file EXISTS but cannot be used: someone configured it and got it
        # wrong. Silent enforcement-loss here would be invisible, so this stays
        # fail-closed until the file is repaired (negative control in tests).
        sys.stderr.write(
            "KIMENO-SZOVEG KAPU: TILTVA -- a NEV-SZABALY fajl LETEZIK, de "
            f"ervenytelen ({_LOCAL_RULES}): nem parse-olhato JSON, rossz sema "
            "vagy hibas regex.\n"
            "Javitsd a fajlt (bad_name_patterns: [regex, ...] + correction), "
            "aztan kuldd ujra.\n"
        )
        sys.exit(2)

    problems = audit(text)
    if problems:
        sys.stderr.write(
            "KIMENO-SZOVEG KAPU: TILTVA, a levél nem mehet ki így.\n\n"
            + "\n".join(f"  - {p}" for p in problems)
            + "\n\nJavitsd a szoveget es kuldd ujra. Ekezetes magyar szoveg a vevo fele "
              "nem stiluskerdes: Szabi 2026-08-10-en ket kulon esetben kerte szamon.\n"
        )
        sys.exit(2)

    if RULES_STATE in (RULES_MISSING, RULES_EMPTY):
        # Fail-OPEN, but never silent: the send goes out WITHOUT the name
        # check, and the user must see that on the surface they are using --
        # a log line nobody reads is the same as nothing (CLCOPYGATEHIANY902).
        print(pass_with_warning(
            "outgoing-copy-gate: a NEV-SZABALY fajl "
            + ("HIANYZIK" if RULES_STATE == RULES_MISSING else "URES (nincs minta)")
            + f" ({_LOCAL_RULES}) -- ez a level a nev-ellenorzes NELKUL ment ki. "
            "Ha kell a vedelem, hozd letre a fajlt: "
            '{"bad_name_patterns": ["<python-regex>"], "correction": "<helyes alak>"}.'))
    sys.exit(0)


if __name__ == "__main__":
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
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 -- deliberate blanket: fail-closed net
        # An unhandled crash exits 1, and PreToolUse treats 1 as NON-blocking,
        # so the send would run UNCHECKED -- the exact opposite of the email
        # path's fail-closed contract (e.g. a non-dict tool_input used to
        # AttributeError inside collect_mcp_body). The channel paths never
        # reach here: channel_gate() catches its own errors and exits 0
        # (fail-open by design), so this net only ever catches the email/Bash
        # send paths, where blocking is the safe failure mode.
        sys.stderr.write(
            "KIMENO-SZOVEG KAPU: TILTVA, belso hiba a vizsgalat kozben "
            f"({exc!r}).\n"
            "Fail-closed: egy vizsgalhatatlan kuldes pont a kaput utne ki. "
            "Tedd vizsgalhatova a hivast, aztan kuldd ujra.\n"
        )
        sys.exit(2)
