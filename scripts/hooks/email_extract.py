#!/usr/bin/env python3
"""Shared email-payload extraction (EMAILKAPU901 PR1).

Single source of truth for recovering the OUTGOING LETTER (recipients, subject,
body) from a send invocation, used by BOTH gates:
  - scripts/hooks/outgoing-copy-gate.py (copy audit: accents, names, em dash)
  - the level-2 email approval gate (PR2): content-hash anchor over
    to + cc + subject + body -- the approval record pins the EXACT letter, and
    a send is allowed only on an exact match.

The extraction boundary (Marveen, msg 17900) is deterministic-or-deny:
  - readable literal (--body "...", < /abs/path, heredoc, MCP fields) -> text
  - anything shell-expanded at run time ($(cat), `...`, $VAR, unresolvable
    path, pipe) -> unreadable_reason, and the CALLER must fail closed.
The SAME boundary applies to recipients (msg 17936): a --to that comes from a
variable is not "approximately right", it is unreadable -> deny. A body+subject
hash alone would let an approved letter be re-sent to a DIFFERENT recipient.

collect_bash_body / collect_mcp_body moved here VERBATIM from
outgoing-copy-gate.py (behavior-neutral; parity proven byte-for-byte against a
golden captured from the pre-move code -- scripts/__tests__/email-extract-parity.test.py).

graph-forward (Brainy 2958, N2): the Graph CLI's `forward` is read here too, by
its own strict reader (parse_forward_command, below), and never by the general
branches. Both gates reach it through the two entry points they already call:
collect_bash_body (copy gate: the comment is the text it audits) and
collect_email_envelope (approval gate: the envelope gains a `forward` field).

graph-forward r3 (Brainy 3092, 3094): every Bash command that mentions graph-mail is
classified FIRST by classify_graph_mail, a whitelist grammar (see the section below).
Both gates call it before any send classifier, level, standing-list or approval branch;
a command it cannot prove simple is denied at every level. The old heuristics that
guessed what a shell would make of such a command are gone.
"""
# EMAILGATEPY39-1104: the hooks run under the PATH's python3, which is 3.9 on a Mac without Homebrew python. A
# `str | None` annotation is evaluated at def time before 3.10 and raised a TypeError on import, so the approval gate
# denied every send and the credential gate every call. Deferred annotations keep them plain strings.
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import subprocess

def collect_bash_body(cmd: str):
    """Return (text, unreadable_reason). text is '' when nothing was recovered."""
    # graph-forward (spec-delta KD2, r3): a command that mentions graph-mail is read by
    # the whitelist grammar and by NO general branch below -- they would take other
    # parts of the command (a `<` path, an @file, the lax --body-file of the wget form)
    # for the letter. A forward's text is the comment only: the forwarded subject is
    # third-party (B6). A send's text is its subject and body, in command order, the
    # body from the strict outbox reader when it comes from a file.
    kind, fields, why = classify_graph_mail(cmd)
    if kind == "forward":
        return (fields["comment"], None)
    if kind == "send":
        return _graph_send_text(fields)
    if kind == "deny":
        return ("", why)
    parts = []
    for m in re.finditer(r"--(?:body|subject)[= ]+(\"([^\"]*)\"|'([^']*)'|(\S+))", cmd):
        val = m.group(2) or m.group(3) or m.group(4) or ""
        # A shell-expanded --body ($(cat f), `cat f`, $VAR) reaches this hook
        # UNEXPANDED: what we would audit is the literal command text, not the
        # letter. That is worse than useless -- it fires on words that happen to
        # sit in the PATH while the real copy goes uninspected. Measured
        # 2026-08-11 on a live customer letter: `--body "$(cat .../hidli_zaro_
        # level.txt)"` blocked on "level" from the FILENAME, and the letter
        # itself was never read. Same fail-closed rule as the `<` branch below.
        if re.search(r"\$\(|`|\$\{?\w", val):
            return ("\n".join(parts),
                    "a --body shell-behelyettesitest tartalmaz, amit a hook nem old fel "
                    f"({val[:60]}...) -- igy a parancs szoveget vizsgalnam, nem a levelet")
        parts.append(val)
    # heredoc payloads sit inline in the command string
    for m in re.finditer(r"<<-?\s*'?(\w+)'?\n(.*?)\n\1", cmd, re.S):
        parts.append(m.group(2))
    # A single `<` only. Without the lookarounds a heredoc (`<<'EOF'`) matches
    # here and the quoted delimiter is taken for a filename -- caught by the
    # first live probe of this gate, which blocked with "'EOF': No such file".
    # `(?<![<=])`: a `=<` is curl's `-F "name=<file"` (read by the file-body
    # forms below), not a shell redirect; the quoted form would otherwise be
    # taken as a redirect to a path ending in the closing quote.
    redirect = re.search(r"(?<![<=])<(?!<)\s*([^\s|;&<>]+)", cmd)
    if redirect:
        raw = redirect.group(1)
        path = os.path.expandvars(os.path.expanduser(raw))
        if "$" in path:
            return ("\n".join(parts), f"a torzs egy fel nem oldhato utvonalrol jon ({raw})")
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                parts.append(fh.read())
        except OSError as exc:
            return ("\n".join(parts), f"a torzs-fajl nem olvashato ({path}: {exc})")
    # GATEBINVAK916: curl's `@file` payload (-d/--data/--data-binary/--json/
    # --data-urlencode @path). Before this branch the body of such a call was
    # never read: on the Resend path that made every @file letter -- clean ones
    # too -- fail closed with the generic "no inspectable text" reason, and the
    # real content was never audited. --data-raw is deliberately NOT here: it
    # sends a literal "@path", it reads no file.
    # Every curl/wget shape that sends a FILE as the body, each with its own
    # label: an unreadable one then says WHICH shape failed, instead of the
    # generic "no inspectable text" that this change exists to retire
    # (Marveen's #1507 review: `--data-urlencode name@file` LOOKED handled --
    # the flag was in the @ regex -- but the name@ form never matched).
    for label, rx in _FILE_BODY_FORMS:
        for m in rx.finditer(cmd):
            ref = m.group(1)
            if ref in ("-", "."):
                # stdin: a heredoc is already in `parts`; a pipe is not readable.
                if not parts:
                    return ("", f"a torzs stdin-rol jon ({label} {ref}), heredoc nelkul -- a hook nem latja")
                continue
            text, reason = _read_body_file(ref, label)
            if reason:
                return ("\n".join(parts), reason)
            parts.append(text)
    if not parts and re.search(r"\|\s*(python3?|node|tsx)?[^|]*send", cmd):
        return ("", "a torzs egy pipe-bol jon, a hook nem latja")
    return ("\n".join(parts), None)


# GATEBINVAK916: the file-body shapes. Each flag must stand alone (leading
# space or start), so an address like x@y.hu or an @ inside a quoted payload is
# never taken for a file. Measured list (Marveen's #1507 review, against the
# gate's own _CURL_BODY_OPTS): the six @-flags, plus the five shapes that also
# send a FILE but were not read: --data-urlencode name@file, -F/--form
# name=@file or name=<file, wget --post-file / --body-file, curl -T.
# NOT here, deliberately: --data-raw (sends a literal "@path", reads nothing)
# and --form-string (literal). The inline literal flags (-d '...',
# --post-data '...') stay outside this branch as before.
_REF = r"['\"]?([^\s'\"|;&<>]+)"
_FILE_BODY_FORMS = (
    ("@", re.compile(
        r"(?:^|\s)(?:-d|--data|--data-binary|--data-ascii|--json|--data-urlencode)"
        r"(?:=|\s+|(?<=-d))['\"]?@([^\s'\"|;&<>]+)")),
    ("--data-urlencode name@", re.compile(
        r"(?:^|\s)--data-urlencode(?:=|\s+)['\"]?[A-Za-z0-9_.-]+@([^\s'\"|;&<>]+)")),
    ("-F/--form name=@|<", re.compile(
        r"(?:^|\s)(?:-F|--form)(?:=|\s+)['\"]?[^\s'\"=]+=[@<]([^\s'\";|&<>]+)")),
    ("wget --post-file/--body-file", re.compile(
        r"(?:^|\s)--(?:post|body)-file(?:=|\s+)" + _REF)),
    ("curl -T/--upload-file", re.compile(
        r"(?:^|\s)(?:-T|--upload-file)(?:=|\s+)" + _REF)),
)


def _read_body_file(ref: str, label: str):
    """(text, unreadable_reason) for a file named as a request body."""
    shown = f"@{ref}" if label == "@" else f"{label} {ref}"  # as the user typed it
    path = os.path.expandvars(os.path.expanduser(ref))
    if "$" in path:
        return ("", f"a torzs egy fel nem oldhato utvonalrol jon ({shown})")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            data = fh.read()
    except OSError as exc:
        return ("", f"a torzs-fajl ({shown}) nem olvashato ({path}: {exc})")
    return _payload_text(data, ref)


# The prose fields of a JSON payload. A JSON body is audited through these,
# DECODED: the raw file would show "\u00e1" for "a" with an accent, and the
# accent audit would read escape sequences instead of the letter.
_PAYLOAD_TEXT_FIELDS = ("subject", "text", "html", "body", "content", "message")


def _payload_text(data: str, raw: str):
    """(text, unreadable_reason) for a payload read from an @file."""
    try:
        obj = json.loads(data)
    except ValueError:
        return (data, None)  # not JSON: the file IS the text
    if not isinstance(obj, dict):
        return ("", f"a torzs-fajl (@{raw}) JSON, de nem objektum -- a hook nem tudja, mi benne a szoveg")
    got = [str(obj[f]) for f in _PAYLOAD_TEXT_FIELDS if obj.get(f)]
    if not got:
        return ("", f"a torzs-fajl (@{raw}) JSON-jaban nincs ismert szoveg-mezo "
                    f"({', '.join(_PAYLOAD_TEXT_FIELDS)})")
    return ("\n".join(got), None)


_MCP_BODY_FIELDS = ("body", "text", "html", "htmlBody", "message", "subject", "content", "forwardText")


def collect_mcp_body(tool_input: dict, tool_name: str = ""):
    # By NAME when the caller knows it (MS365MAIL1024 round 2): a non-Graph tool
    # with an object body keeps the flat read, and a Graph tool without a Graph
    # shape is still read the Graph way. The shape remains the fallback for the
    # callers that have no name (collect_email_envelope's Bash path passes "").
    if (is_ms365_tool(tool_name) if tool_name else is_ms365_shaped(tool_input)):
        return ms365_text(tool_input)
    got = [str(tool_input[f]) for f in _MCP_BODY_FIELDS if tool_input.get(f)]
    return "\n".join(got)

# --- recipients (new in PR1; consumed by the PR2 approval gate) --------------
# Same unreadable boundary as the body branches above: shell substitution in a
# recipient value means the hook would hash the COMMAND TEXT while the real
# recipient is decided at run time -- deny, never approximate.
_SHELL_SUBST = re.compile(r"\$\(|`|\$\{?\w")


def collect_bash_recipients(cmd: str):
    """Return (to, cc, bcc, unreadable_reason); recipient lists hold literal
    values. bcc is part of the envelope since EMAILBCCHORGONY903: an anchor
    that ignores it lets an approved letter be re-sent WITH an added --bcc,
    delivering to a recipient nobody approved."""
    to, cc, bcc = [], [], []
    buckets = {"to": to, "cc": cc, "bcc": bcc}
    for m in re.finditer(r"--(to|cc|bcc)[= ]+(\"([^\"]*)\"|'([^']*)'|(\S+))", cmd):
        val = m.group(3) or m.group(4) or m.group(5) or ""
        if _SHELL_SUBST.search(val):
            return (to, cc, bcc,
                    f"a --{m.group(1)} shell-behelyettesitest tartalmaz, amit a hook "
                    f"nem old fel ({val[:60]}...) -- a cimzett futasidoben dol el")
        buckets[m.group(1)].append(val)
    return (to, cc, bcc, None)


def collect_mcp_recipients(tool_input: dict):
    """Return (to, cc, bcc, unreadable_reason). Values are kept RAW (no
    splitting, no lowercasing): the hash anchor needs exact bytes, not address
    semantics. bcc: see collect_bash_recipients (EMAILBCCHORGONY903)."""
    def norm(v):
        if v is None or v == "":
            return []
        if isinstance(v, (list, tuple)):
            return [str(x) for x in v]
        return [str(v)]
    return (norm(tool_input.get("to")), norm(tool_input.get("cc")),
            norm(tool_input.get("bcc")), None)


# --- HTML body and attachments (EMAILHTMLHORGONY929) -------------------------
# A send.py-style command can carry the letter's HTML alternative (--html <file>)
# and attachments (--attach <file>, repeatable). Neither is in `text` (the copy
# gate audits the plain letter), so an anchor over to/cc/bcc/text alone let an
# APPROVED letter go out with a different HTML body or with an added or changed
# attachment: the owner received something other than what was approved. The
# envelope carries their sha256 digests; the approval gate's anchor takes them
# only when present, so every existing anchor stays byte-identical. Same
# unreadable boundary as the body and the recipients: a shell-expanded, empty
# or unreadable path is not approximated -- the caller denies.
#
# The flag is read the way argparse reads it (a tester's finding): it may be quoted
# ("--attach") or an unambiguous prefix (--att, --ht); after "=" the value is
# literal; after whitespace the next token is the value ONLY if it does not start
# with "-", because argparse takes such a token as the next option. So a
# store_true switch of the same name is not a file flag: scripts/support-mail/
# send.py's --html ("... --html --cc x") stays a switch, and the anchor of that
# letter is unchanged. The value is captured in a lookahead, so a token after a
# switch (another --attach) is still seen by the next match. --html-wrap is not
# --html (the flag must end in "=" or whitespace).
_FILE_FLAG_RE = re.compile(
    r"(?:^|\s)([\"']?)--(html|htm|ht|attach|attac|atta|att)\1"
    r"(?=(=|\s+)(?:\"([^\"]*)\"|'([^']*)'|([^\s|;&<>]+)))")


def collect_bash_attachments(cmd: str):
    """Return (html_sha256 or None, attachments, unreadable_reason); attachments
    is a list of {"name", "sha256", "size"} sorted by name then digest, so the
    order of the flags on the command line does not change the anchor."""
    html, atts = None, []
    for m in _FILE_FLAG_RE.finditer(cmd):
        flag = "html" if m.group(2).startswith("ht") else "attach"
        ref = next(g for g in (m.group(4), m.group(5), m.group(6)) if g is not None)
        if m.group(3) != "=" and ref.startswith("-"):
            continue  # the next token is an option: a switch of this name, not a file
        if not ref or _SHELL_SUBST.search(ref):
            return (None, [], f"a --{flag} ures vagy shell-behelyettesitest tartalmaz ({ref[:60]}) "
                              "-- a fajl futasidoben dol el")
        path = os.path.expanduser(ref)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            return (None, [], f"a --{flag} fajl nem olvashato ({path}: {exc})")
        digest = hashlib.sha256(data).hexdigest()
        if flag == "html":
            if html is not None:
                return (None, [], "tobb --html egy hivasban -- nem donthato el, melyik a level HTML-je")
            html = digest
        else:
            atts.append({"name": os.path.basename(path), "sha256": digest, "size": len(data)})
    atts.sort(key=lambda a: (a["name"], a["sha256"]))
    return (html, atts, None)


_MCP_INLINE_KEYS = frozenset({"filename", "mimeType", "content"})
_MCP_ATTACH_MAX = 50 * 1024 * 1024  # above any mail provider's limit; a bigger "file" is not a letter
_MCP_ATTACH_HINT = ("-- adj meg abszolut, olvashato fajlutat, vagy filename/mimeType/content objektumot "
                    "a csatolmany tartalmaval")


def mcp_attachments(value):
    """(attachments, unreadable_reason) for an MCP tool's `attachments` field, in
    the Bash path's {"name", "sha256", "size"} shape (LEVELKAPUGOOGLE1201, v1.56.0
    8fd1d3f2). A dict item must be the inline form (keys within
    filename/mimeType/content, a string content) and is hashed as canonical JSON,
    so any field change re-anchors; a dict naming a path, URL or Drive id would
    anchor the reference, not the bytes, and the file could be swapped after the
    approval. A string item is an absolute path to a regular file, hashed by
    content. Any other shape is not approximated -- the caller denies."""
    if value in (None, [], ""):
        return [], None
    if not isinstance(value, list):
        return [], f"az attachments nem lista ({type(value).__name__}) {_MCP_ATTACH_HINT}"
    atts = []
    for item in value:
        if isinstance(item, dict):
            if set(item) - _MCP_INLINE_KEYS or not isinstance(item.get("content"), str):
                return [], f"a csatolmany-objektum nem inline alak (kulcsok: {sorted(item)[:6]}) {_MCP_ATTACH_HINT}"
            data = json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            name = str(item.get("filename") or "")
        elif isinstance(item, str) and os.path.isabs(os.path.expanduser(item)):
            path = os.path.expanduser(item)
            # isfile: a FIFO or /dev/zero would hang or exhaust the hook
            if not os.path.isfile(path):
                return [], f"a csatolmany nem letezo vagy nem kozonseges fajl ({path}) {_MCP_ATTACH_HINT}"
            try:
                if os.path.getsize(path) > _MCP_ATTACH_MAX:
                    return [], f"a csatolmany tul nagy ({path}, > {_MCP_ATTACH_MAX} bajt)"
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError as exc:
                return [], f"a csatolmany nem olvashato ({path}: {exc}) {_MCP_ATTACH_HINT}"
            name = os.path.basename(path)
        else:
            return [], f"a csatolmany nem abszolut ut es nem objektum ({str(item)[:60]!r}) {_MCP_ATTACH_HINT}"
        atts.append({"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
    atts.sort(key=lambda a: (a["name"], a["sha256"]))
    return atts, None


# vendor/gmail-mcp-fork InlineImageSchema (src/tools.ts): {cid, path | content, contentType?, filename?}.
_MCP_IMAGE_KEYS = frozenset({"cid", "path", "content", "contentType", "filename"})
_MCP_IMAGE_HINT = ("-- egy inlineImages elem: cid + abszolut fajlut (path), VAGY cid + base64 content + "
                   "contentType, mas kulcs nelkul")


def mcp_inline_images(value):
    """(images, unreadable_reason) for the vendored Gmail MCP's `inlineImages`,
    with the mcp_attachments rules: a `content` item is hashed as canonical JSON
    (every field); a `path` item must be an absolute regular file, hashed by
    content, the MCP attaching it as it is at send time. Each image is
    {"cid", "name", "sha256", "size"} plus "content_type" when given: the cid is
    the htmlBody reference it answers, the name the MCP's own default (filename,
    else the path's basename, else the cid). Any other shape -> the caller denies."""
    if value in (None, [], ""):
        return [], None
    if not isinstance(value, list):
        return [], f"az inlineImages nem lista ({type(value).__name__}) {_MCP_IMAGE_HINT}"
    imgs = []
    for item in value:
        if (not isinstance(item, dict) or set(item) - _MCP_IMAGE_KEYS
                or not all(isinstance(v, str) for v in item.values()) or not item.get("cid")
                or ("path" in item) == ("content" in item) or not (item.get("path") or item.get("content"))):
            keys = sorted(item)[:6] if isinstance(item, dict) else type(item).__name__
            return [], f"az inlineImages elem nem ismert alak ({keys}) {_MCP_IMAGE_HINT}"
        if "content" in item:
            data = json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            name = item.get("filename") or item["cid"]
        else:
            path = item["path"]  # no expanduser: the MCP (node fs) reads the string as is
            if not os.path.isabs(path) or not os.path.isfile(path):
                return [], f"az inlineImages path nem abszolut, letezo, kozonseges fajl ({path[:80]}) {_MCP_IMAGE_HINT}"
            try:
                if os.path.getsize(path) > _MCP_ATTACH_MAX:
                    return [], f"az inlineImages fajl tul nagy ({path}, > {_MCP_ATTACH_MAX} bajt)"
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError as exc:
                return [], f"az inlineImages fajl nem olvashato ({path}: {exc}) {_MCP_IMAGE_HINT}"
            name = item.get("filename") or os.path.basename(path)
        img = {"cid": item["cid"], "name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        if item.get("contentType"):
            img["content_type"] = item["contentType"]
        imgs.append(img)
    imgs.sort(key=lambda a: (a["cid"], a["name"], a["sha256"]))
    return imgs, None


# The send fields of vendor/gmail-mcp-fork's SendEmailSchema (src/tools.ts) beyond
# to/cc/bcc/body/attachments, as their anchor key: each changes the letter (the
# send-as alias, the content type, the thread it lands in).
MCP_OPTIONAL_FIELDS = (("from", "from"), ("mimeType", "mime_type"),
                       ("threadId", "thread_id"), ("inReplyTo", "in_reply_to"))


def connector_anchor_extras(tool_name, ti: dict, to: list):
    """(to, attachments, extras, unreadable_reason) for a connector send: what
    LEVELKAPUGOOGLE1201 (v1.56.0 8fd1d3f2 + c22d03ff) adds to the anchor, each key
    only when present, so every older letter's envelope stays byte-identical.
    - a forward names its original (messageId) AND a `to`: the id is anchored as
      message_id (with an empty `to` it is already the messageId:<id> recipient);
    - replyAll (not None/False) -> reply_all, as a string like the other optional keys;
    - the reply_all / forward TOOL -> mcp_op, so a reply approval does not cover reply_all;
      such a call may carry only the fields the anchor knows (CONNECTOR_OP_FIELDS),
      any other key is unreadable -> denied;
    - attachments and inlineImages are hashed; from/mimeType/threadId/inReplyTo anchored."""
    extras, reason, attachments = {}, None, []
    if not to and ti.get("messageId"):
        to = [f"messageId:{ti['messageId']}"]
    elif ti.get("messageId"):
        extras["message_id"] = str(ti["messageId"])
    if ti.get("replyAll") is not None and ti.get("replyAll") is not False:
        extras["reply_all"] = str(ti["replyAll"])
    op = re.search(r"(reply_all|forward)$", str(tool_name).lower().replace("-", "_"))
    if op:
        extras["mcp_op"] = op.group(1)
        unknown = sorted(k for k, v in ti.items() if k not in CONNECTOR_OP_FIELDS and v not in (None, ""))
        if unknown:
            reason = (f"a hivasban a horgony altal nem fedett mezo van ({', '.join(unknown)}) -- "
                      "egy ilyen mezo a levelet a horgony valtozasa nelkul valtoztatna meg")
    if not reason:
        attachments, reason = mcp_attachments(ti.get("attachments"))
    if not reason:
        images, reason = mcp_inline_images(ti.get("inlineImages"))
        if images:
            extras["inline_images"] = images
    for field, key in MCP_OPTIONAL_FIELDS:
        if ti.get(field) not in (None, ""):
            extras[key] = str(ti[field])
    # An IMAP-connector send answers a message by reply_to_uid + reply_to_folder: the original joins the anchor
    # (as the harder-mail reply_to does, which overrides it), only when present.
    if ti.get("reply_to_uid") not in (None, ""):
        extras["reply_to"] = [str(ti.get("reply_to_folder") or ""), str(ti["reply_to_uid"])]
    return to, attachments, extras, reason


# The claude.ai Gmail connector's send-shaped tools (mcp__claude_ai_Gmail__*):
# no "send_email" in the name, so the name-based test above never saw them.
# Kept for importers; the gates classify with classify_mail_tool below, which
# matches every name this pattern matches.
CONNECTOR_SEND_RE = re.compile(r"gmail__(reply|reply_all|send_message|forward)$", re.I)


# --- tool-name classification -------------------------------------------------
# ONE classifier for the main agent's mail gates (email-approval-gate.py,
# outgoing-copy-gate.py, credential-gate.py) and, as a JS twin, for the
# sub-agent gate (scripts/email-send-gate.mjs classifyMailTool). Both copies
# are bound by the shared case list scripts/hooks/mail-tool-name-cases.json,
# which src/__tests__/email-gate-matcher-drift.test.ts runs through both.
#
# Why the base-name SUFFIX: vendor/gmail-mcp-fork prepends its tool prefix
# (--tool-prefix / GMAIL_MCP_TOOL_PREFIX) to every tool name VERBATIM, with no
# separator guaranteed ("v2_", "v2", "work-", ...). The patterns the gates
# carried described what stands BEFORE the base name (`gmail__reply_all$`,
# `(^|__)draft_email$`, `(^|__)manage_email$`), so every prefixed name slipped
# past them: mcp__gmail__v2_reply_all was not a send for any gate, and
# mcp__gmail__v2_draft_email skipped the sub-agent recipient ledger. A verbatim
# prefix leaves exactly one invariant intact, that the base name is the END of
# the tool name, so the test is endswith(base) and nothing is assumed about
# what precedes it. The same holds for the server segment: reply_all and
# send_draft are sends on a server of any name (the vendored server registered
# as server-gmail-autoauth-mcp never matched `gmail__reply_all$`).
#
# The classifier covers every name the patterns it replaces matched:
#   - send_email and the three draft names keep the SUBSTRING match the
#     widest of the old gates used;
#   - manage_email is the suffix: a prefixed mcp__x__v2_manage_email is the
#     multiplexer, a look-alike such as manage_emails_bulk is not (the
#     sub-agent gate's pinned rule). The approval gate, whose scope always
#     matched the substring, keeps that on top (its scope_kind);
#   - `gmail__(reply|reply_all|send_message|forward)$` implies "gmail" in the
#     name plus the suffix, which is what the connector test checks;
#   - the generic words send_message / reply / forward count only with "gmail"
#     somewhere in the qualified name, because the Telegram plugin's tool is
#     `..._telegram__reply` and the mail gates must never fire on it;
#   - send_gmail_message / draft_gmail_message (the Google Workspace MCP's
#     Gmail send and draft tools) carry neither "send_email" nor a known
#     draft name, so they are matched by name (substring) as send_email and
#     draft kinds;
#   - send_draft is NEW: it sends an existing draft by draftId and no gate knew
#     it. The vendored server ships it next to draft_email, so a sub-agent
#     could draft (ledger-checked) and then send the draft with no gate at all.
#   - send_mail / send_mail_auto (the harder-mail MCP's sends) are suffixes too
#     (HARDERMAILGATES1019): measured 2026-10-19, no gate saw them. They are
#     connector_send, not send_email: a reply names the original message
#     (reply_to_uid + reply_folder) instead of a `to`, as a connector reply does
#     by messageId, and the sub-agent gate's thread-reply narrowing reads
#     send_email-shaped Gmail fields, which must never release these. Its
#     create_draft is a draft by the substring rule above.
# A read tool whose name happens to END in a send-shaped base is classified as
# a send: that false positive fails closed, the direction a mail gate may err
# in. lowercase + endswith/in, no regex, so the two copies cannot drift on
# `$`-before-newline semantics.
_CONNECTOR_GENERIC_SUFFIXES = ("send_message", "reply", "forward")
_DRAFT_NAMES = ("draft_email", "create_draft", "update_draft", "draft_gmail_message")
_MAILBOX_SEND_SUFFIXES = ("send_mail", "send_mail_auto")
# Microsoft Graph MCP names, hyphens normalized (MS365MAIL1024).
_MS365_SEND_SUFFIXES = ("send_mail", "send_shared_mailbox_mail", "reply_mail_message",
                        "reply_all_mail_message", "forward_mail_message", "reply_shared_mailbox_mail",
                        "reply_all_shared_mailbox_mail", "forward_shared_mailbox_mail",
                        "forward_calendar_event", "reply_to_group_thread")
_MS365_DRAFT_SEND_SUFFIXES = ("send_draft_message", "send_shared_mailbox_draft")
_MS365_DRAFT_SUFFIXES = ("create_draft_email", "create_shared_mailbox_draft", "create_reply_draft",
                         "create_reply_all_draft", "create_forward_draft",
                         "create_shared_mailbox_reply_draft", "create_shared_mailbox_reply_all_draft",
                         "create_shared_mailbox_forward_draft", "update_mail_message",
                         "update_shared_mailbox_message")

# Kinds (the same vocabulary as classifyMailTool in email-send-gate.mjs):
#   "send_email"     address-carrying direct send (to/cc/bcc fields)
#   "connector_send" reply_all, or a Gmail send_message / reply / forward
#                    (often addressed by messageId), or a send_mail /
#                    send_mail_auto (a reply addressed by reply_to_uid)
#   "send_draft"     sends an existing draft by draftId: no envelope visible
#   "manage_email"   the multiplexer: the operation decides
#   "draft"          writes a draft (draft_email / create_draft / update_draft)
#   None             not an outbound mail tool (reads, search, labels, delete)
MAIL_TOOL_KINDS = ("send_email", "connector_send", "send_draft", "manage_email", "draft")


def is_email_messages_mux(tool_name):
    """Is this the `email` MCP server's `messages` multiplexer? (EMAILMESSAGESMUX1108)

    Deliberately narrow: the name must END in `email__messages`, i.e. the tool is
    `messages` on a server whose name ends in `email`. A bare `messages` suffix
    would also claim a chat server's tool (mcp__slack__messages) and fail-close
    it, and this gate's job is letters.
    """
    n = str(tool_name or "").lower().replace("-", "_")
    return n.endswith("email__messages")


def mail_server_name(tool_name) -> str:
    """The server part of a qualified tool name, lowercase: everything between the first `mcp__` and the
    LAST `__` (so a plugin's whole mcp__plugin_x_y__ middle counts). '' for a name without one."""
    raw = str(tool_name or "").lower()
    start, end = raw.find("mcp__"), raw.rfind("__")
    return raw[start + 5:end] if start >= 0 and end >= start + 5 else ""


def connectors_letter_kind(tool_name):
    """CONNMAILGATE1224: "outlook" or "icloud" for the connectors.hu letter senders, read by their own schema,
    else None. The prefixed names count on a server of any name. A bare send_message (the per-connector
    endpoint's iCloud sender) counts when the SERVER name holds "mail"; it is read by the iCloud schema, the
    only one known here, and a field outside it is refused, so another server's sender is stopped, not
    misread. The Gmail senders (a "gmail" anywhere in the name) keep the read they had."""
    n = str(tool_name or "").lower().replace("-", "_")
    if n.endswith("send_outlook_message"):
        return "outlook"
    if n.endswith("icloud_mail_send_message"):
        return "icloud"
    if n.endswith("send_message") and "gmail" not in n and "mail" in mail_server_name(tool_name):
        return "icloud"
    return None


def has_raw_letter(tool_input) -> bool:
    """CONNMAILGATE1224: does the call carry a `raw` field (any case, an empty value too)? It holds a whole
    encoded letter no gate reads, and a server that takes it may send it INSTEAD of the visible fields."""
    return isinstance(tool_input, dict) and any(str(k).strip().lower() == "raw" for k in tool_input)


_RAW_LETTER_OPS = frozenset({"send", "new", "reply", "reply_all", "replyall", "forward"})


def raw_letter_call(kind, tool_input, sends: bool = False) -> bool:
    """Is this a letter-writing call (a send or a draft, by its mail kind) with a `raw` field? A multiplexer
    call counts when it writes a letter: `sends` (the caller's own send test), a send or draft operation, or
    no readable operation; a read with a raw field is no letter. Twin of hasRawLetter in email-send-gate.mjs."""
    if kind is None or not has_raw_letter(tool_input):
        return False
    if kind != "manage_email" or sends:
        return True
    ops = [v.strip().lower().replace("-", "_") for v in (tool_input.get("operation"), tool_input.get("action"))
           if isinstance(v, str) and v.strip()]
    return not ops or any(op in _RAW_LETTER_OPS or "draft" in op for op in ops)


RAW_LETTER_REASON = (
    "a hivasban raw mezo van: ebben egy teljes, kodolt level mehet, amit a kapu nem olvas, es a szerver a "
    "lathato mezok helyett ezt kuldheti ki. Ez minden szinten tiltott, jovahagyassal is. Irj olvashato "
    "mezokkel (to, subject, body), raw mezo nelkul, olyan eszkozzel, amelyik ilyet fogad "
    "(peldaul send_email vagy manage_email)")


def classify_mail_tool(tool_name):
    """Classify a (possibly prefixed, qualified) tool name. Strictest kind
    first, so a name that fits two kinds lands in the one that gates harder."""
    n = str(tool_name or "").lower().replace("-", "_")
    if not n or n == "bash":
        return None
    if "send_email" in n or "send_gmail_message" in n:
        return "send_email"
    if n.endswith("reply_all"):
        return "connector_send"
    if "gmail" in n and n.endswith(_CONNECTOR_GENERIC_SUFFIXES):
        return "connector_send"
    if connectors_letter_kind(tool_name):
        return "connector_send"
    if n.endswith(_MAILBOX_SEND_SUFFIXES):
        return "connector_send"
    if n.endswith(_MS365_SEND_SUFFIXES):
        return "connector_send"
    if n.endswith(_MS365_DRAFT_SEND_SUFFIXES):
        return "send_draft"
    if n.endswith("send_draft"):
        return "send_draft"
    if n.endswith("manage_email"):
        return "manage_email"
    # EMAILMESSAGESMUX1108: the `email` MCP server's `messages` tool is a second
    # multiplexer (search/read/mark/move/new/reply/forward), so it is gated like
    # manage_email and its OPERATION decides. The test is deliberately narrow --
    # the name must end in `email__messages`, i.e. the tool is `messages` on a
    # server whose name ends in `email` -- because a bare `messages` suffix would
    # also claim a chat server's tool (mcp__slack__messages) and fail-close it.
    if is_email_messages_mux(n):
        return "manage_email"
    if n.endswith(_MS365_DRAFT_SUFFIXES):
        return "draft"
    if any(d in n for d in _DRAFT_NAMES):
        return "draft"
    return None


# --- Microsoft Graph letters (MS365MAIL1024) ------------------------------------
# The ms365 MCP server names its tools with hyphens and carries the letter
# Graph-shaped: body.Message.{subject, body:{contentType, content},
# toRecipients/ccRecipients/bccRecipients:[{emailAddress:{address, name?}}]},
# a reply's Comment, a forward's ToRecipients, a group-thread post's Post.
# The server reads keys in ANY case (so a key twice in different case is
# ambiguous -> reason), and moves a stray top-level field into body (so a
# stray is read wherever it sits). Reading is STRICT for the anchor (any
# field the anchor does not cover is a reason: fail-closed) and LENIENT for
# the copy audit's text (subject, body content, comment, post content).
# SECURITY review on MS365MAIL1024: the anchor now knows WHICH Graph send it
# anchors (per-tool body keys, an op token, one address per recipient entry,
# contentType in the anchor); the lenient text reader is case-strict about
# duplicates, because a "Subject" and a "subject" could otherwise be audited
# as one text and delivered as the other.
# Per Graph send: the top-level keys (path parameters) each send takes, besides body.
# A key another send takes is NOT allowed on this one (MS365MAIL1024 round 2): a
# userId accepted on send-mail was never read by the server, so the anchor would
# cover a field that does not exist, and stay silent about one that does.
_MS365_SEND_TOP_KEYS = {
    "send_mail": frozenset({"body"}),
    "send_shared_mailbox_mail": frozenset({"body", "userid"}),
    "reply_mail_message": frozenset({"body", "messageid"}),
    "reply_all_mail_message": frozenset({"body", "messageid"}),
    "forward_mail_message": frozenset({"body", "messageid"}),
    "reply_shared_mailbox_mail": frozenset({"body", "messageid", "userid"}),
    "reply_all_shared_mailbox_mail": frozenset({"body", "messageid", "userid"}),
    "forward_shared_mailbox_mail": frozenset({"body", "messageid", "userid"}),
    "forward_calendar_event": frozenset({"body", "eventid"}),
    "reply_to_group_thread": frozenset({"body", "groupid", "conversationthreadid"}),
}
_MS365_ANCHOR_TOKEN_RE = re.compile(r"^(messageId|userId|eventId|groupThread|op|saveToSentItems):")
_MS365_MESSAGE_KEYS = frozenset({"subject", "body", "torecipients", "ccrecipients", "bccrecipients"})
_MS365_CONTENT_KEYS = frozenset({"contenttype", "content"})
_MS365_RECIPIENT_FIELDS = ("torecipients", "ccrecipients", "bccrecipients")
# Per Graph send: the body keys Graph actually reads. Any other body key is not delivered and not anchored.
_MS365_SEND_BODY_KEYS = {
    "send_mail": frozenset({"message", "savetosentitems"}),
    "send_shared_mailbox_mail": frozenset({"message", "savetosentitems"}),
    "reply_mail_message": frozenset({"message", "comment"}),
    "reply_all_mail_message": frozenset({"message", "comment"}),
    "reply_shared_mailbox_mail": frozenset({"message", "comment"}),
    "reply_all_shared_mailbox_mail": frozenset({"message", "comment"}),
    "forward_mail_message": frozenset({"message", "comment", "torecipients"}),
    "forward_shared_mailbox_mail": frozenset({"message", "comment", "torecipients"}),
    "forward_calendar_event": frozenset({"torecipients", "comment"}),
    "reply_to_group_thread": frozenset({"post"}),
}
_MS365_TOP_GRAPH_KEYS = frozenset({"torecipients", "ccrecipients", "bccrecipients"})
_MS365_ADDR_RE = re.compile(r"^[^\s<>,;:\"'()\[\]@]+@[^\s<>,;:\"'()\[\]@]+$")


def ms365_op(tool_name) -> str | None:
    """The Graph send this tool is (a key of _MS365_SEND_BODY_KEYS), from its normalized name."""
    n = str(tool_name or "").lower().replace("-", "_")
    for op in sorted(_MS365_SEND_BODY_KEYS, key=len, reverse=True):
        if n.endswith(op):
            return op
    return None


def ms365_tool_kind(tool_name) -> str | None:
    """'send' / 'draft_send' / 'draft' for a Microsoft Graph MCP mail tool, by NAME, else None.
    The Graph server names its tools with hyphens; the last segment of the qualified name
    must contain one, so the harder-mail server's underscored send_mail is never Graph."""
    raw = str(tool_name or "").lower()
    last = raw.rsplit("__", 1)[-1]
    if "-" not in last:
        return None
    n = raw.replace("-", "_")
    if any(n.endswith(op) for op in _MS365_SEND_BODY_KEYS):
        return "send"
    if n.endswith(_MS365_DRAFT_SEND_SUFFIXES):
        return "draft_send"
    if n.endswith(_MS365_DRAFT_SUFFIXES) or n.endswith("create_draft_email"):
        return "draft"
    return None


# --- The ACTION of a mail tool (graph-forward N1b, spec G1-G5) ----------------
# Every gate recognised mail tools by a fixed list of NAMES (send_email,
# gmail__reply ...), so a send under a name nobody listed walked through:
# mcp__gmail-v2__v2_send_draft and __v2_reply_all reach the hooks (the
# "[Gg]mail" matcher fires on them) and left with exit 0 -- a send with no
# approval, no copy audit and, for a sub-agent, no hard deny. This classifier
# reads the OPERATION instead, whatever the server name or version prefix:
#   - only MCP tools (mcp__<server>__<tool>) are classified; the action is the
#     part after the server, each "__"-separated segment on its own, and the
#     most severe segment wins (the last segment is the spec's reading; a tool
#     named send_message__v2 must not hide behind its suffix);
#   - a segment is split into words: camelCase and acronyms apart, every
#     non-alphanumeric character a separator, lowercase, leading v<n> version
#     words dropped;
#   - a word is a VERB when it is one of the verbs below, alone or glued to a
#     mail noun ("sendmessage", "replyall", "createdraft");
#   - send: a send/resend verb anywhere (get_send_as is an accepted false
#     positive), or the FIRST verb is reply/forward/fwd ("message_reply": the
#     noun before it is not a verb);
#   - draft: the first verb drafts or writes (draft/create/update/save/compose/
#     edit) and there is no send verb;
#   - anything else, and every channel-plugin tool (Telegram/Discord/Slack
#     reply is the owner's channel, never a letter), is None.
# It ADDS to the name patterns, it never replaces them: every gate asks its own
# legacy pattern first and unchanged, so a name it matched keeps its verdict,
# envelope and anchor byte for byte (spec G6, pinned by the golden). The same
# rules live in scripts/email-send-gate.mjs (mailToolAction); the shared
# vectors (scripts/hooks/mail-tool-action-cases.json) bind the two.
_MAIL_SEND_VERBS = frozenset({"send", "resend", "reply", "replyall", "forward", "fwd"})
_MAIL_SEND_ANYWHERE = frozenset({"send", "resend"})
_MAIL_DRAFT_VERBS = frozenset({"draft", "create", "update", "save", "compose", "edit"})
# Verbs that are neither: they only matter as the FIRST verb, so that a later
# reply/forward/draft word does not decide (get_reply_settings, delete_draft).
# A verb missing here is skipped like a noun, which can only move a name
# towards send or draft (the fail-closed side), never away from it.
_MAIL_OTHER_VERBS = frozenset({
    "search", "find", "query", "lookup", "read", "get", "fetch", "list", "show", "view",
    "open", "download", "export", "count", "check", "describe", "inspect", "summarize",
    "delete", "remove", "trash", "untrash", "archive", "unarchive", "move", "copy",
    "mark", "label", "unlabel", "tag", "untag", "star", "unstar", "flag", "unflag",
    "modify", "set", "unset", "add", "watch", "unwatch", "stop", "subscribe",
    "unsubscribe", "block", "unblock", "mute", "unmute", "snooze", "sync", "refresh",
    "import", "upload", "attach", "detach", "parse", "extract", "verify", "validate",
    "ping", "auth", "authenticate", "login", "logout", "revoke", "whoami", "poll",
    "clear", "purge", "restore", "preview", "print", "filter", "sort", "scan",
    "report", "track", "translate", "convert", "render",
})
_MAIL_VERBS = _MAIL_SEND_VERBS | _MAIL_DRAFT_VERBS | _MAIL_OTHER_VERBS
_MAIL_GLUE_NOUNS = ("mail", "email", "emails", "message", "messages", "msg",
                    "draft", "drafts", "all", "now", "reply")
_CHANNEL_PLUGIN_RE = re.compile(r"mcp__plugin_(?:telegram|discord|slack)[-_]")
_VERSION_WORD = re.compile(r"v[0-9]+")


# Channel-like servers, the same exclusions the hook matcher carries
# (NON_MAIL_SERVERS in src/web/agent-scaffold.ts; card 6151bb4d): the slack
# server unless the rest of the name says "mail" (mcp__slack__send_email stays
# in), and the ms365 chat / channel / activity tools (its mail tools stay in).
# Applied to what follows "mcp__". ASCII-only case folding, like the JS twin
# (_NON_MAIL_SERVER_RE <-> NON_MAIL_SERVER_RE in scripts/email-send-gate.mjs).
_NON_MAIL_SERVER_RE = re.compile(
    r"(?:slack__(?![\s\S]*mail)|ms365[^_]*__(?![\s\S]*mail)[^\n\r]*(?:chat|channel|activity))",
    re.IGNORECASE | re.ASCII)
# One invariant for "create" (card 6151bb4d, direction of msg 6348, r1 B1): create
# is a DRAFT (ledger-checked) by default, whatever follows it (create_draft,
# create_reply, create_event, create_appointment, create_rsvp ...). It is not mail
# only when EVERY word after `create` is on the closed noun list or on the closed
# modifier list, and at least one is a noun (create_label, createGoogleDoc,
# create_shared_folder ...). Any other word (reply, forward, message, mail, email,
# invite, event, to, for, send ...) keeps it a draft: fail-closed, no synonym list
# of mail words to grow. rule / filter are nouns only when the tool INPUT is clean
# of forwarding (_has_forward_key); with forwarding input the call is a send
# (mail_rule_forward), which the approval gate then puts behind an approval.
# Twin: CREATE_NONMAIL_NOUNS / CREATE_MODIFIERS in scripts/email-send-gate.mjs.
_MAIL_CREATE_NOUNS = ("draft", "drafts", "message", "messages", "msg", "mail", "email", "emails")
_CREATE_NONMAIL_NOUNS = frozenset({
    "label", "labels", "folder", "folders", "doc", "docs", "document", "documents",
    "googledoc", "googledocs", "contact", "contacts", "task", "tasks", "note", "notes",
    "tag", "tags", "category", "categories",
})
_CREATE_RULE_NOUNS = frozenset({"rule", "rules", "filter", "filters"})
_CREATE_MODIFIERS = frozenset({"google", "new", "shared", "smart", "custom", "user", "personal"})
# A tool that writes a rule / filter: a rule noun plus a write verb, apart or glued.
_RULE_WRITE_VERBS = frozenset({
    "create", "update", "set", "add", "save", "edit", "modify", "put", "patch", "upsert",
    "replace", "new", "insert", "import", "enable", "apply",
})
_FORWARD_WALK_MAX_DEPTH = 12
_FORWARD_WALK_MAX_NODES = 5000
_FORWARD_JSON_MAX_CHARS = 100000
_FORWARD_JSON_START = re.compile(r"[ \t\n\r]*[{\[\"]")


def _walker_json_loads(text: str):
    """The JSON reader of the three walkers (_has_forward_key, _has_forward_key_name, mail_endpoint_write).
    json.loads with integers read as float: an integer literal of more than 4300 digits makes int() raise
    ValueError on Python 3.9.14+ / 3.10.7+ (int max str digits), which the walkers would step over
    (fail-open) while the JS twin walks it; as a float it parses on every version, like JS (Number, Infinity
    when huge). The walkers read keys, strings and containers only, never number values (card 5e3c31c5); bool
    and null are not affected. Bare NaN / Infinity / -Infinity are accepted, as json.loads always did; the JS
    twin accepts the same language (parseWalkerJson in scripts/email-send-gate.mjs)."""
    return json.loads(text, parse_int=float)
_FORWARD_ADDRESS = re.compile(r"[^@]@[^@]")
_GLUED_READ_VERB = re.compile(r"[a-z0-9]{1,2}(get|delete)")


def _mail_verb(word: str):
    """(verb, glued noun) a word stands for ("sendmessage" -> ("send", "message")), or None."""
    if word in _MAIL_VERBS:
        return word, ""
    for noun in _MAIL_GLUE_NOUNS:
        if word.endswith(noun) and word[:-len(noun)] in _MAIL_VERBS:
            return word[:-len(noun)], noun
    # A version or one-letter prefix glued to get / delete (v2get_draft,
    # xdelete_draft) is that read verb. It only narrows: a send or draft verb
    # behind a prefix is not touched. Twin: the regex in mailVerb (email-send-gate.mjs).
    m = _GLUED_READ_VERB.fullmatch(word)
    if m:
        return m.group(1), ""
    return None


def _create_not_mail(noun: str, words, index: int, rule_ok: bool) -> bool:
    """The create verb is no letter only when every word after it is a closed noun or a
    closed modifier, with at least one noun (see above). rule / filter count as nouns
    only with a clean input (rule_ok); a glued mail noun (createmessage) is a letter."""
    if noun:
        return False
    after = words[index + 1:]
    if not after:
        return False
    nouns = 0
    for w in after:
        if w in _CREATE_NONMAIL_NOUNS:
            nouns += 1
        elif w in _CREATE_RULE_NOUNS:
            if not rule_ok:
                return False
            nouns += 1
        elif w not in _CREATE_MODIFIERS:
            return False
    return nouns > 0


def _has_forward_key(value) -> bool:
    """Does the tool input carry forwarding anywhere (card 6151bb4d r2, B3)? Forwarding is:
    a KEY containing forward / redirect (forwardTo, autoForward, action.forward ...),
    case-insensitive; a STRING VALUE containing forward / redirect (type "forward", a
    Sieve `redirect :copy "x@y"`), case-insensitive, or `mailto:` (the enotify method
    that mails out; card 61fcac1e), or an address (an "@" with a character on both
    sides); a string value that parses as JSON is walked too
    (a stringified rule body, also escape-hidden keys), double encoding included.
    The walk is bounded: too deep, too many nodes, a string too long to parse, or a
    parse that blows the stack counts as forwarding (fail-closed), and so does an
    input that is not a dict / list. Twin: hasForwardKey in scripts/email-send-gate.mjs."""
    if not isinstance(value, (dict, list)):
        return True
    nodes = 0
    stack = [(value, 0)]
    while stack:
        v, depth = stack.pop()
        if depth > _FORWARD_WALK_MAX_DEPTH:
            return True
        if isinstance(v, str):
            low = v.lower()
            if "forward" in low or "redirect" in low or "mailto:" in low or _FORWARD_ADDRESS.search(v):
                return True
            if _FORWARD_JSON_START.match(v):
                if len(v) > _FORWARD_JSON_MAX_CHARS:
                    return True
                try:
                    parsed = _walker_json_loads(v)
                except RecursionError:
                    return True
                except ValueError:
                    continue
                if isinstance(parsed, (dict, list, str)):
                    stack.append((parsed, depth + 1))
            continue
        items = list(v.items()) if isinstance(v, dict) else [(None, x) for x in v]
        for k, x in items:
            nodes += 1
            if nodes > _FORWARD_WALK_MAX_NODES:
                return True
            if isinstance(k, str):
                key = k.lower()
                if "forward" in key or "redirect" in key:
                    return True
            if isinstance(x, (str, dict, list)):
                stack.append((x, depth + 1))
    return False


# The recipients a draft- or send-class call carries beyond the flat RECIPIENT_FIELDS (card e057e7bf):
# the values of an attendee key (the closed list below, key case ignored) and of every key containing
# forward / redirect, at any depth, JSON strings walked like _has_forward_key. Twin of
# extendedRecipientValues in scripts/email-send-gate.mjs; every rule is documented there and copied here
# exactly, the shared vectors are the `ledger_recipients` block of mail-tool-action-cases.json.
# Review round 1 (card e057e7bf): the list also holds attendee, participants, attendeeEmails, attendee_emails,
# emailAddresses, organizer and the hyphen spellings required-attendees / optional-attendees; and a to / cc /
# bcc under an `event` / `events` object is a recipient (_WALK_EVENT), any other parent is still not.
_ATTENDEE_KEYS = frozenset({"attendees", "requiredattendees", "optionalattendees", "required_attendees",
                            "optional_attendees", "invitees", "guests", "attendee", "participants",
                            "attendeeemails", "attendee_emails", "emailaddresses", "organizer",
                            "required-attendees", "optional-attendees"})
_EVENT_KEYS = frozenset({"event", "events"})
_EVENT_RECIPIENT_KEYS = frozenset({"to", "cc", "bcc"})
# Review round 2 (card e057e7bf): for a calendar-like tool (`calendar_like`) these keys are recipients under ANY
# parent at ANY depth, not only under an event object: the flat RECIPIENT_FIELDS plus the Graph spellings.
_CALENDAR_RECIPIENT_KEYS = frozenset({"to", "cc", "bcc", "recipients", "recipient", "recipient_email",
                                      "torecipients", "ccrecipients", "bccrecipients",
                                      "replyto", "reply_to", "reply-to"})
# Card cd5dfa13 (R2): the key reading of a calendar-like or draft-class call (ff62df96 behaviour, kept so that no call the
# parent denied is allowed): a string (or a list of strings) under one of these keys, key case ignored, at any depth, is
# free text that may hold a GraphQL mutation: every address found in it is a recipient (unknown = deny). The address
# shape is the BARE_ADDRESS class of recipient_ledger.py, also stopping at a brace, an equals sign and a single quote.
_GRAPHQL_KEYS = frozenset({"query", "mutation", "graphql"})
_GRAPHQL_ADDRESS = re.compile(r"""[^ \t\r\n\f\v"'<>()\[\]{}\\,;:=@]+@[^ \t\r\n\f\v"'<>()\[\]{}\\,;:=@]+""")
# Card cd5dfa13 (R1): a DRAFT-class call (`draft_like`) is measured by VALUE SHAPE, not by key name. Every string anywhere
# in the input (any depth, object keys included; a JSON-in-JSON string is just text) that holds an email-address shape,
# after its escapes are decoded, is a recipient candidate and must be in the ledger. Key lists never converged (to, To,
# sendTo, to_recipients, recipientList, a GraphQL variable ...); a value shape does not depend on a name.
# The ONLY exemption is the closed list below of content / metadata keys (key case, "_" and "-" ignored) whose STRING value
# (or list of strings) is letter text or an id, not a recipient: body, text, html, content, subject, signature, snippet,
# preview, bodyPreview, htmlBody, textBody, message_id, in_reply_to, references, thread_id, internetMessageId.
# `headers`, `from`, `sender`, `reply_to` and `description` are NOT on it. An OBJECT under such a key is walked normally
# (a `body` that wraps the message is not text), and so is a content string that starts like JSON ({ [ "). No exemption at all when a key named query / mutation / graphql /
# document exists anywhere in the input (a GraphQL variable may be called "body"). The flat keys at the TOP level keep
# their own path (RECIPIENT_FIELDS, EXACT case-sensitive key: a top-level "To" is measured here).
_SHAPE_CONTENT_KEYS = frozenset({"body", "text", "html", "content", "subject", "signature", "snippet", "preview",
                                 "bodypreview", "htmlbody", "textbody", "messageid", "inreplyto", "references",
                                 "threadid", "internetmessageid"})
_SHAPE_GRAPHQL_KEYS = frozenset({"query", "mutation", "graphql", "document"})
_SHAPE_FLAT_TOP_KEYS = frozenset({"to", "cc", "bcc", "recipients", "recipient", "recipient_email"})
# A run is the text between separators (whitespace, quotes, brackets, backslash, comma, semicolon, colon, equals sign);
# it is a candidate when it holds an "@" at all. R2: EVERY "@" of a scanned value must be covered by a recognised address,
# so a run whose "@" sits at its edge (a quoted local part, an IP literal, a comment before the "@") is unparseable
# (fail-closed), never dropped. Linear (no leading-class backtracking).
_SHAPE_RUN = re.compile(r"""[^ \t\r\n\f\v"'<>()\[\]{}\\,;:=]+""")
# \uXXXX, \u{X}, \xHH (one or more backslashes: a JSON-in-JSON string doubles them), a backslash before an @, %HH
# (ASCII only), &#N; &#xH; &commat; &amp;: decoded (and NFKC-normalized) until stable. The lookbehind keeps a long
# run of backslashes linear (the match starts only at the first backslash of a run).
_SHAPE_ESCAPE = re.compile(r"(?<!\\)\\+(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|@)|%([0-9a-fA-F]{2})"
                           r"|&#[xX]([0-9a-fA-F]{1,6});|&#([0-9]{1,7});|&(commat|amp);")
_SHAPE_DECODE_PASSES = 8
# A non-ASCII space (NBSP, en / em space, ideographic space ...) would become a plain space under NFKC and so split an
# "x@<nbsp>y.de" into two harmless-looking runs while a lenient tool may still read one address: it is kept as a
# non-separator character ("_") instead, so the run stays one (unknown) address shape.
_SHAPE_UNICODE_SPACE = re.compile("[   -   　]")
_ADDRESS_FIELD_KEYS = frozenset({"email", "address", "emailaddress"})
# The piece split of recipient_ledger.parse_addresses (_ADDR_SEPARATOR, _ADDR_TRIM), for the K3 name check.
_RECIPIENT_PIECE_SEPARATOR = re.compile(r"[,;]")
_RECIPIENT_PIECE_WS = " \t\r\n\f\v"
_UNPARSEABLE_SHOWN_MAX = 200
_WALK_NEUTRAL, _WALK_ATTENDEE, _WALK_FORWARD = 0, 1, 2
# An object under an `event` / `events` key: read as a plain object, except that its to / cc / bcc are recipients.
_WALK_EVENT = 3
# A string (or a list of strings) under a GraphQL key: read for addresses with _GRAPHQL_ADDRESS.
_WALK_GRAPHQL = 4
_recipient_ledger_parse_cache = []


def _recipient_ledger_parse():
    """parse_addresses of the sibling scripts/hooks/recipient_ledger.py, loaded by path on first use: this
    module is itself loaded by path from several places (the hooks directory need not be on sys.path), and
    a call that reads no recipient never loads it. A load failure raises; the approval gate passes its own,
    already checked parse_addresses instead."""
    if not _recipient_ledger_parse_cache:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "recipient_ledger.py")
        spec = importlib.util.spec_from_file_location("_email_extract_recipient_ledger", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _recipient_ledger_parse_cache.append(mod.parse_addresses)
    return _recipient_ledger_parse_cache[0]


def _js_length_over(s: str, limit: int) -> bool:
    """len(s) > limit counted as JS counts a string (UTF-16 code units), so a JSON-looking string with
    characters outside the BMP hits the walk limit at the same length in both twins."""
    if len(s) > limit:
        return True
    if 2 * len(s) <= limit:
        return False
    return len(s.encode("utf-16-le", "surrogatepass")) // 2 > limit


_JS_SAFE_INT = 2 ** 53


def _js_number_str(v) -> str:
    """Number::toString of a finite JS number (an int or float read from JSON; an int beyond 2**53 is the
    double JS would hold). Shortest round-trip digits, positional between 1e-6 and 1e21, else exponent form
    ("1e+21", "1e-7"); -0 reads "0". For the shown unparseable piece only."""
    from decimal import Decimal
    if isinstance(v, int):
        if abs(v) <= _JS_SAFE_INT:
            return str(v)
        try:
            v = float(v)
        except OverflowError:
            return "Infinity" if v > 0 else "-Infinity"
    if v == 0:
        return "0"
    sign, digits, exp = Decimal(repr(abs(v))).as_tuple()
    ds = "".join(str(d) for d in digits).rstrip("0") or "0"
    exp += len(digits) - len(ds)  # trailing zeros of the digit string moved into the exponent
    k = len(ds)
    n = k + exp  # the decimal point sits after n digits
    if k <= n <= 21:
        out = ds + "0" * (n - k)
    elif 0 < n <= 21:
        out = ds[:n] + "." + ds[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + ds
    else:
        e = n - 1
        mant = ds if k == 1 else ds[0] + "." + ds[1:]
        out = f"{mant}e{'+' if e >= 0 else '-'}{abs(e)}"
    return ("-" if v < 0 else "") + out


def _js_scalar(v) -> str:
    """String(v) of a JSON scalar, for the shown unparseable piece only. A bare NaN reads "Infinity": the JS
    twin's reader turns NaN into Infinity (parseWalkerJson). A float 5.0 reads "5" as in JS."""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, float):
        if v != v:
            return "Infinity"
        if v in (float("inf"), float("-inf")):
            return "Infinity" if v > 0 else "-Infinity"
        return _js_number_str(v)
    if isinstance(v, int):
        return _js_number_str(v)
    return str(v)


def _js_json_dumps(v) -> str:
    """JSON.stringify(v) of a value read from JSON, for the shown unparseable piece only: compact, no ASCII
    escaping, NaN / Infinity / -Infinity read null, numbers print as JS prints them (a float 5.0 is 5, an int
    beyond 2**53 is its double). A key order that JS re-sorts (integer-like keys first) is not mirrored."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, float):
        return "null" if (v != v or v in (float("inf"), float("-inf"))) else _js_number_str(v)
    if isinstance(v, int):
        s = _js_number_str(v)
        return "null" if s in ("Infinity", "-Infinity") else s
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(str(k), ensure_ascii=False) + ":" + _js_json_dumps(x) for k, x in v.items()) + "}"
    return "[" + ",".join(_js_json_dumps(x) for x in v) + "]"


def _shown_recipient_value(v) -> str:
    if isinstance(v, str):
        s = v
    elif isinstance(v, (dict, list, tuple)):
        try:
            s = _js_json_dumps(v)
        except Exception:  # noqa: BLE001 -- a cycle or a blown stack: shown, not walked
            s = "[object]"
    else:
        s = _js_scalar(v)
    return s[:_UNPARSEABLE_SHOWN_MAX] + "..." if len(s) > _UNPARSEABLE_SHOWN_MAX else s


# Would _walker_json_loads(text) parse, Python's recursion aside? An iterative check of the same language
# (JSON, plus the bare NaN / Infinity / -Infinity values). Only asked after a RecursionError: V8's JSON.parse
# does not recurse, so in the JS twin a nested-deep string that is valid parses (and the walk stops on its
# depth), one that is not is a SyntaxError and is read as text; this tells the two apart the same way.
_WJ_WS = re.compile(r"[ \t\n\r]*")
_WJ_SCALAR = re.compile(r"null|true|false|NaN|Infinity|-Infinity|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?")
_WJ_STRING_RUN = re.compile(r'[^"\\\x00-\x1f]*')
_WJ_ESCAPE = re.compile(r'\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})')


def _wj_string_end(s: str, i: int) -> int:
    """The index after the JSON string starting at s[i] ('"'), or -1."""
    i += 1
    while True:
        i = _WJ_STRING_RUN.match(s, i).end()
        if i >= len(s):
            return -1
        if s[i] == '"':
            return i + 1
        m = _WJ_ESCAPE.match(s, i) if s[i] == "\\" else None
        if not m:
            return -1  # a bad escape or a control character
        i = m.end()


def _wj_member_value(s: str, i: int) -> int:
    """At s[i] an object key is expected: the index of its value after `"key" :`, or -1."""
    if i >= len(s) or s[i] != '"':
        return -1
    i = _wj_string_end(s, i)
    if i < 0:
        return -1
    i = _WJ_WS.match(s, i).end()
    if i >= len(s) or s[i] != ":":
        return -1
    return _WJ_WS.match(s, i + 1).end()


def _walker_json_valid(s: str) -> bool:
    n = len(s)
    i = _WJ_WS.match(s, 0).end()
    closers = []
    while True:
        # a value is expected at i
        if i >= n:
            return False
        c = s[i]
        if c in "[{":
            i = _WJ_WS.match(s, i + 1).end()
            if i < n and s[i] == ("]" if c == "[" else "}"):
                i += 1
            else:
                if c == "{":
                    i = _wj_member_value(s, i)
                    if i < 0:
                        return False
                closers.append("]" if c == "[" else "}")
                continue
        elif c == '"':
            i = _wj_string_end(s, i)
            if i < 0:
                return False
        else:
            m = _WJ_SCALAR.match(s, i)
            if not m:
                return False
            i = m.end()
        # after a value: close containers, or a comma and the next value
        while True:
            i = _WJ_WS.match(s, i).end()
            if not closers:
                return i == n
            if i >= n:
                return False
            if s[i] == closers[-1]:
                closers.pop()
                i += 1
                continue
            if s[i] != ",":
                return False
            i = _WJ_WS.match(s, i + 1).end()
            if closers[-1] == "}":
                i = _wj_member_value(s, i)
                if i < 0:
                    return False
            break


def _name_pieces(s: str):
    """The non-empty pieces of a recipient string that hold no "@" (parse_addresses steps over them)."""
    return [p for p in (raw.strip(_RECIPIENT_PIECE_WS) for raw in _RECIPIENT_PIECE_SEPARATOR.split(s))
            if p and "@" not in p]


def _shape_unescape(m) -> str:
    if m.group(7) is not None:
        return "@" if m.group(7) == "commat" else "&"
    if m.group(6) is not None:
        n = int(m.group(6))
    elif m.group(4) is not None:
        n = int(m.group(4), 16)
        if n > 0x7F:
            return m.group(0)  # a percent escape is read as ASCII only
    else:
        h = m.group(1) or m.group(2) or m.group(3) or m.group(5)
        if h is None:
            return "@"  # backslashes before an @
        n = int(h, 16)
    return chr(n) if n <= 0x10FFFF else m.group(0)


def _shape_decode(s: str):
    """The string with its escapes decoded (_SHAPE_ESCAPE) and NFKC-normalized, repeated until stable; None when it is
    still changing after _SHAPE_DECODE_PASSES passes (over the limit). Twin: shapeDecode."""
    import unicodedata
    for _ in range(_SHAPE_DECODE_PASSES):
        t = unicodedata.normalize("NFKC", _SHAPE_UNICODE_SPACE.sub("_", _SHAPE_ESCAPE.sub(_shape_unescape, s)))
        if t == s:
            break
        s = t
    else:
        return None
    try:  # a surrogate pair written as two escapes is one character, as it is in JS
        s = s.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
    except Exception:  # noqa: BLE001
        pass
    return s


def _shape_norm_key(k) -> str:
    return (k if isinstance(k, str) else str(k)).lower().replace("_", "").replace("-", "")


def _shape_scan_string(s: str, parse, addresses, unparseable) -> bool:
    """Read the address-shaped runs of one string into addresses / unparseable; True when over the limit.
    Twin: shapeScanString."""
    if "@" not in s and "\\" not in s and "%" not in s and "&" not in s and s.isascii():
        return False  # no "@", and nothing that decodes to one
    d = _shape_decode(s)
    if d is None:
        return True
    for run in _SHAPE_RUN.findall(d):
        if "@" not in run:
            continue
        a, u = parse(run.rstrip(".!?"))
        addresses.extend(a)
        unparseable.extend(_shown_recipient_value(p) for p in u)
    return False


def _shape_walk(tool_input, parse, addresses, unparseable) -> bool:
    """card cd5dfa13 (R1), the draft_like value-shape reading: appends the addresses / unparseable pieces of every
    address-shaped string of the input, content keys excepted (see _SHAPE_CONTENT_KEYS). True when over the limits
    (depth, nodes, an escape chain that never settles). Twin: shapeWalk in scripts/email-send-gate.mjs."""
    nodes = 0
    graphql = False
    stack = [(tool_input, 0)]
    while stack:  # pre-pass: does a GraphQL key exist anywhere? Then no content key is exempt.
        v, depth = stack.pop()
        if depth > _FORWARD_WALK_MAX_DEPTH:
            return True
        if isinstance(v, dict):
            for k, x in v.items():
                nodes += 1
                if nodes > _FORWARD_WALK_MAX_NODES:
                    return True
                if _shape_norm_key(k) in _SHAPE_GRAPHQL_KEYS:
                    graphql = True
                if isinstance(x, (dict, list, tuple)):
                    stack.append((x, depth + 1))
        elif isinstance(v, (list, tuple)):
            for x in v:
                nodes += 1
                if nodes > _FORWARD_WALK_MAX_NODES:
                    return True
                if isinstance(x, (dict, list, tuple)):
                    stack.append((x, depth + 1))
    nodes = 0
    stack = [(tool_input, 0, False)]
    while stack:
        v, depth, exempt = stack.pop()
        if depth > _FORWARD_WALK_MAX_DEPTH:
            return True
        if isinstance(v, str):
            # a content string that starts like JSON ({ [ ") may be a request body, not letter text: read as well
            if (not exempt or _FORWARD_JSON_START.match(v)) and _shape_scan_string(v, parse, addresses, unparseable):
                return True
        elif isinstance(v, (list, tuple)):
            for x in v:
                nodes += 1
                if nodes > _FORWARD_WALK_MAX_NODES:
                    return True
                stack.append((x, depth + 1, exempt))
        elif isinstance(v, dict):
            for k, x in v.items():
                nodes += 1
                if nodes > _FORWARD_WALK_MAX_NODES:
                    return True
                key = k if isinstance(k, str) else str(k)
                if depth == 0 and key in _SHAPE_FLAT_TOP_KEYS:
                    continue  # their own flat path measures them (exact, case-sensitive key)
                if _shape_scan_string(key, parse, addresses, unparseable):
                    return True
                stack.append((x, depth + 1, not graphql and _shape_norm_key(key) in _SHAPE_CONTENT_KEYS))
    return False


# card 4407c5bb (N1): header injection and raw MIME in a mail tool call. A line break in a single-line field can open a
# new header line (a hidden Bcc:), and a raw / MIME body hides To / Cc / Bcc lines in base64. Refusal, not measurement
# (the target tool's own encoding is not measurable here). Every explicit character class below (no \s, no
# str.splitlines, no re.M) is what keeps this function and its twin headerInjectionReason (scripts/email-send-gate.mjs)
# on the same verdict; scripts/hooks/mail-header-cases.json binds them.
# The closed list of text-body keys (normalized): the ONLY strings that may hold line breaks. Adding to it is a loosening.
_HDR_BODY_KEYS = frozenset({"body", "text", "html", "content", "message", "htmlbody", "textbody", "comment",
                            "forwardtext", "signature", "description"})
_HDR_HEADERS_KEYS = frozenset({"headers", "internetmessageheaders", "customheaders", "extraheaders"})
_HDR_RAW_KEYS = frozenset({"raw", "rawmessage", "mime", "mimecontent", "mimemessage", "rfc822", "rfc2822", "rfc5322",
                           "eml"})
# NUL, LF, CR, VT, FF, FS, GS, RS, NEL, LS, PS.
_HDR_LB = re.compile(r"[\x00\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
# A line break written as text: a backslash before r / n / v / f / 0, or the HTML entity &NewLine;. ONE backslash, not a
# run: a field of N backslashes would backtrack O(N^2) (80k took 14.8 s), and the match set is the same (a run before n
# still matches at its last backslash) (card 4407c5bb, BE-B1).
# ASCII-only case folding (re.A): the HTML entity name is ASCII, so a dotless i (U+0131) must not match i, the same as
# the JS twin (card 4407c5bb, R1-E3).
_HDR_LITERAL_ESCAPE = re.compile(r"\\(?:[rnvf]|0)|&newline;", re.I | re.A)
# The UTF-8 bytes of NEL / LS / PS written as percent escapes: _shape_unescape reads a percent escape as ASCII only, so
# these stay as text after decoding, and a lenient mail library may decode them to a line break (BE-B4).
_HDR_PCT_UTF8_LB = re.compile(r"%c2%85|%e2%80%a[89]", re.I | re.A)
# ASCII whitespace stripped from the ends of a key before the headers / raw membership test (BE-B2).
_HDR_KEY_WS = " \t\r\n\x0b\x0c"


def _hdr_key(k) -> str:
    """The normalized key (_shape_norm_key) without ASCII whitespace at either end: 'headers ' and ' raw' are the
    headers / raw keys for the membership tests. Twin: hdrKey."""
    return _shape_norm_key(k).strip(_HDR_KEY_WS)


_HDR_ENCODED_WORD = re.compile(r"=\?[^?]*\?[BbQq]\?[^?]*\?=")
_HDR_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
# What may sit between two runs of one folded base64 text: CR, LF, space, tab (R1-E2).
_HDR_B64_GAP = re.compile(r"[\r\n \t]+")
# A header line at the start of the decoded text or after any line-break character.
_HDR_LINE = re.compile(r"(?:^|[\n\r\x0b\x0c\x1c-\x1e\x85])(?:resent-)?(?:to|cc|bcc|from|sender|reply-to|subject)[ \t]*:",
                       re.I)
_HDR_B64_RUN_MAX = 65536
_HDR_B64_TOTAL_MAX = 1048576


def _hdr_show(s) -> str:
    return str(s)[:60].encode("unicode_escape").decode("ascii")


def _hdr_label(parent: str, key: str) -> str:
    return (parent + "." + _hdr_show(key))[-150:]


def _hdr_empty(v) -> bool:
    return v is None or (isinstance(v, (str, list, tuple, dict)) and len(v) == 0)


_HDR_THREADING_NAMES = frozenset({"message-id", "in-reply-to", "references"})


def _hdr_ascii_lower(s: str) -> str:
    """Lower-case ASCII letters only: no Unicode case folding (the Kelvin sign and the long s must not fold onto k and s),
    the same as the JS twin."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _hdr_threading_only(x) -> bool:
    """True when x is an object whose keys are Message-ID, In-Reply-To and References (ASCII case-insensitive, no other
    spelling) and whose values are all strings. Anything else (a list, a string, another key, a nested value) is False."""
    if not isinstance(x, dict):
        return False
    for k, v in x.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return False
        if _hdr_ascii_lower(k) not in _HDR_THREADING_NAMES:
            return False
    return True


def _hdr_b64_check(t: str, total):
    """A reason when t (base64 / base64url, padding already stripped) is over the decode cap or decodes to bytes that hold
    a header line; else None. total: one-element list, the decoded bytes so far."""
    size = len(t) * 3 // 4
    total[0] += size
    if size > _HDR_B64_RUN_MAX or total[0] > _HDR_B64_TOTAL_MAX:
        return "a base64 run above the decode cap"
    t = t.replace("-", "+").replace("_", "/")
    if len(t) % 4 == 1:
        t = t[:-1]
    t += "=" * (-len(t) % 4)
    dec = base64.b64decode(t).decode("latin-1")
    while dec.startswith("\xef\xbb\xbf"):  # a UTF-8 BOM before the first header line (BE-B4)
        dec = dec[3:]
    if _HDR_LINE.search(dec):
        return "a base64 run that decodes to a mail header line"
    return None


def _hdr_b64_scan(s: str, total):
    """A reason when a base64 / base64url run (24+ characters, padding optional) of s, or the concatenation of adjacent
    runs separated only by CR / LF / space / tab (a folded base64 text, split at any width), is over the decode cap or
    decodes to bytes that hold a header line; else None. total: one-element list, the decoded bytes so far."""
    chain = []
    prev_end = 0
    for m in _HDR_B64_RUN.finditer(s):
        t = m.group(0).rstrip("=")
        why = _hdr_b64_check(t, total)
        if why:
            return why
        if chain and _HDR_B64_GAP.fullmatch(s[prev_end:m.start()]):
            chain.append(t)
        else:
            if len(chain) > 1:
                why = _hdr_b64_check("".join(chain), total)
                if why:
                    return why
            chain = [t]
        prev_end = m.end()
    if len(chain) > 1:
        return _hdr_b64_check("".join(chain), total)
    return None


def _hdr_string(s: str, label: str, exempt: bool, total):
    """The reason one string value is refused, or None. exempt: a text-body value (line breaks allowed there; only the
    base64 reading applies)."""
    texts = (s,)
    if not exempt:
        if _HDR_LB.search(s):
            return "%s: a line break character in a single-line field (%s)" % (label, _hdr_show(s))
        d = _shape_decode(s)
        if d is None:
            return "%s: an escape chain that never settles" % label
        texts = (s, d) if d != s else (s,)
        for t in texts:
            if _HDR_LB.search(t) or _HDR_LITERAL_ESCAPE.search(t):
                return "%s: an encoded line break in a single-line field (%s)" % (label, _hdr_show(s))
            if _HDR_PCT_UTF8_LB.search(t):
                return "%s: a percent-encoded UTF-8 line break in a single-line field (%s)" % (label, _hdr_show(s))
            if _HDR_ENCODED_WORD.search(t):
                return "%s: an RFC 2047 encoded word (%s)" % (label, _hdr_show(s))
    for t in texts:
        why = _hdr_b64_scan(t, total)
        if why:
            return "%s: %s" % (label, why)
    return None


def _header_injection_walk(tool_input):
    nodes = 0
    total = [0]
    stack = [(tool_input, 0, "input", False)]
    while stack:
        v, depth, label, exempt = stack.pop()
        if depth > _FORWARD_WALK_MAX_DEPTH:
            return "%s: nested deeper than the %d-level walk limit" % (label, _FORWARD_WALK_MAX_DEPTH)
        if isinstance(v, str):
            why = _hdr_string(v, label, exempt, total)
            if why:
                return why
        elif isinstance(v, (list, tuple)):
            for i, x in enumerate(v):
                nodes += 1
                if nodes > _FORWARD_WALK_MAX_NODES:
                    return "%s: more than %d nodes (walk limit)" % (label, _FORWARD_WALK_MAX_NODES)
                stack.append((x, depth + 1, "%s[%d]" % (label, i), exempt))
        elif isinstance(v, dict):
            for k, x in v.items():
                nodes += 1
                if nodes > _FORWARD_WALK_MAX_NODES:
                    return "%s: more than %d nodes (walk limit)" % (label, _FORWARD_WALK_MAX_NODES)
                key = k if isinstance(k, str) else str(k)
                kl = _hdr_label(label, key)
                if _HDR_LB.search(key):
                    return "%s: a line break character in a field name" % kl
                dk = _shape_decode(key)
                if dk is None:
                    return "%s: an escape chain that never settles in a field name" % kl
                names = {_hdr_key(key), _hdr_key(dk)}  # the body-key test below stays exact: a stripped key must not exempt
                if not _hdr_empty(x):
                    if names & _HDR_HEADERS_KEYS:
                        # Decision 6: a plain `headers` object may carry the three threading headers and nothing else;
                        # the values are then read by this same walk as single-line fields.
                        if not (_hdr_ascii_lower(key) == "headers" and dk == key and _hdr_threading_only(x)):
                            return "%s: custom header fields are refused (a hidden Bcc / Resent-To would pass)" % kl
                    if names & _HDR_RAW_KEYS:
                        return "%s: a raw / MIME message body is refused (its To / Cc / Bcc lines are not measured)" % kl
                stack.append((x, depth + 1, kl, _shape_norm_key(key) in _HDR_BODY_KEYS))
    return None


def _header_injection_in_scope(tool_name, tool_input) -> bool:
    """A send or a draft call: the mail_tool_action / classify_mail_tool classes, and manage_email with an outbound or
    unreadable operation (a manage_email search is a read)."""
    if mail_tool_action(tool_name, tool_input) in ("send", "draft"):
        return True
    kind = classify_mail_tool(tool_name)
    if kind in ("send_email", "connector_send", "send_draft", "draft"):
        return True
    if kind == "manage_email" or "manage_email" in str(tool_name).lower():
        ti = tool_input if isinstance(tool_input, dict) else {}
        action = ti.get("action")
        return bool(manage_email_op_closed(ti.get("operation"))
                    or (isinstance(action, str) and manage_email_op_outbound(action)))
    return False


def header_injection_reason(tool_name, tool_input):
    """Why a mail send / draft call is refused for header injection or raw MIME, or None (card 4407c5bb, spec A1-A8).
    Out of scope (not a send or draft): None. Every string value at any depth whose normalized key is not on the closed
    text-body list (_HDR_BODY_KEYS) must hold no line-break character, raw or decoded (_shape_decode, literal \\r \\n),
    and no RFC 2047 encoded word; a non-empty headers-like or raw / MIME key is refused whatever it holds, except a plain
    `headers` object whose keys are only Message-ID, In-Reply-To and References with string values (those values are
    single-line fields like any other; decision 6); a base64 run
    of 24+ characters in ANY string (body included) that decodes to a header line is refused, and so is one over the
    decode cap. The walk limits are the shared ones; over them is a refusal. Never raises: an exception is a refusal
    (fail closed). Twin: headerInjectionReason in scripts/email-send-gate.mjs."""
    try:
        if not _header_injection_in_scope(tool_name, tool_input):
            return None
        why = _header_injection_walk(tool_input)
        return "header injection: " + why if why else None
    except Exception as exc:  # noqa: BLE001 -- fail closed
        return "header injection: the check failed closed (%s)" % type(exc).__name__


def extended_recipient_values(tool_input, parse_addresses=None, calendar_like=False, draft_like=False):
    """(addresses, unparseable, over_limit) of the attendee and forward / redirect keys of a tool input --
    extendedRecipientValues in scripts/email-send-gate.mjs, rule for rule. A string under such a key is the
    parse_addresses reading plus its name pieces (a non-empty piece without "@") as unparseable; a
    JSON-looking string is parsed and read the same way (if it does not parse, as an address string); a
    list item by item; an object must carry email / address / emailAddress holding exactly one address (or
    a Graph {address} object), its other keys walked like any key. Decision K3: a number or bool under an
    attendee key is unparseable, under a forward key it is skipped; null and "" are nothing. The flat
    RECIPIENT_FIELDS at the top are not collected (their own path measures them). The walk has the
    _has_forward_key bounds: past the depth, the node count, a JSON-looking string too long to parse, or a
    parse that blows the stack -> ([], [], True). Addresses come lowercased and may repeat.
    parse_addresses: recipient_ledger.parse_addresses (the approval gate passes its checked copy); loaded
    from the sibling file on first need when omitted.
    calendar_like (review round 2): also read the _CALENDAR_RECIPIENT_KEYS at any depth under any parent as
    attendee keys (no verb is exempt); default False: the collector is as before.
    draft_like (card cd5dfa13, R2): the UNION of two readings, a call is denied when either denies. The walk above also
    reads the _CALENDAR_RECIPIENT_KEYS at any depth (the flat keys at the top level excepted) and the addresses of a
    _GRAPHQL_KEYS string (so does calendar_like), and every address-shaped
    string anywhere in the input is a recipient (_shape_walk: by value shape, content keys excepted, every "@" covered);
    default False: as before."""
    addresses, unparseable = [], []
    over = ([], [], True)
    if tool_input is None:
        return addresses, unparseable, False
    parse = parse_addresses
    nodes = 0
    stack = [(tool_input, 0, _WALK_NEUTRAL)]

    def push_entry(key, x, depth):
        # an entry of an object read as a plain object: the key decides the mode of its value
        if key in _ATTENDEE_KEYS:
            stack.append((x, depth + 1, _WALK_ATTENDEE))
        elif "forward" in key or "redirect" in key:
            stack.append((x, depth + 1, _WALK_FORWARD))
        elif calendar_like and key in _CALENDAR_RECIPIENT_KEYS:
            stack.append((x, depth + 1, _WALK_ATTENDEE))
        # card cd5dfa13 (R2): a draft-class call is read by key AND by value shape (_shape_walk below): the recipient keys
        # at any depth, except the flat keys at the top level (their own path measures them)
        elif draft_like and key in _CALENDAR_RECIPIENT_KEYS and not (depth == 0 and key in _SHAPE_FLAT_TOP_KEYS):
            stack.append((x, depth + 1, _WALK_ATTENDEE))
        elif (calendar_like or draft_like) and key in _GRAPHQL_KEYS and isinstance(x, (str, list, tuple)):
            stack.append((x, depth + 1, _WALK_GRAPHQL))
        elif isinstance(x, (str, dict, list, tuple)):
            stack.append((x, depth + 1, _WALK_EVENT if key in _EVENT_KEYS else _WALK_NEUTRAL))

    while stack:
        v, depth, mode = stack.pop()
        if depth > _FORWARD_WALK_MAX_DEPTH:
            return over
        if v is None:
            continue
        if isinstance(v, str):
            if mode == _WALK_GRAPHQL:
                for piece in _GRAPHQL_ADDRESS.findall(v):
                    if parse is None:
                        parse = _recipient_ledger_parse()
                    a, u = parse(piece)
                    addresses.extend(a)
                    unparseable.extend(_shown_recipient_value(p) for p in u)
                continue
            if _FORWARD_JSON_START.match(v):
                if _js_length_over(v, _FORWARD_JSON_MAX_CHARS):
                    return over
                ok = True
                try:
                    parsed = _walker_json_loads(v)
                except ValueError:  # the JS twin's SyntaxError: not JSON, read as text
                    ok = False
                except RecursionError:
                    # nested too deep for json.loads: valid -> the JS twin parses it and stops on the depth
                    # (over); not valid -> a SyntaxError there, read as text here too
                    if _walker_json_valid(v):
                        return over
                    ok = False
                except Exception:  # noqa: BLE001 -- the JS twin's other errors
                    return over
                if ok and isinstance(parsed, (dict, list, str)):
                    stack.append((parsed, depth + 1, mode))
                    continue
            if mode in (_WALK_NEUTRAL, _WALK_EVENT):
                continue
            if parse is None:
                parse = _recipient_ledger_parse()
            a, u = parse(v)
            addresses.extend(a)
            unparseable.extend(_shown_recipient_value(p) for p in _name_pieces(v))
            unparseable.extend(_shown_recipient_value(p) for p in u)
            continue
        if not isinstance(v, (dict, list, tuple)):
            if mode == _WALK_ATTENDEE:
                unparseable.append(_js_scalar(v))
            continue
        if not isinstance(v, dict):
            for x in v:
                nodes += 1
                if nodes > _FORWARD_WALK_MAX_NODES:
                    return over
                if mode not in (_WALK_NEUTRAL, _WALK_EVENT) or isinstance(x, (str, dict, list, tuple)):
                    stack.append((x, depth + 1, mode))
            continue
        if mode in (_WALK_NEUTRAL, _WALK_EVENT, _WALK_GRAPHQL):
            for k, x in v.items():
                nodes += 1
                if nodes > _FORWARD_WALK_MAX_NODES:
                    return over
                key = (k if isinstance(k, str) else str(k)).lower()
                if mode == _WALK_EVENT and key in _EVENT_RECIPIENT_KEYS:
                    stack.append((x, depth + 1, _WALK_ATTENDEE))
                else:
                    push_entry(key, x, depth)
            continue
        # an object under an attendee / forward key: one recipient, read from its address field(s)
        found = False
        bad = False
        for k, x in v.items():
            nodes += 1
            if nodes > _FORWARD_WALK_MAX_NODES:
                return over
            key = (k if isinstance(k, str) else str(k)).lower()
            if key not in _ADDRESS_FIELD_KEYS:
                push_entry(key, x, depth)
                continue
            found = True
            if isinstance(x, dict):
                stack.append((x, depth + 1, mode))
                continue
            # an address field holds exactly ONE address: not empty, not two, no name piece beside it
            r = None
            if isinstance(x, str):
                if parse is None:
                    parse = _recipient_ledger_parse()
                r = parse(x)
            if r is not None and len(r[0]) == 1 and not r[1] and not _name_pieces(x):
                addresses.append(r[0][0])
            else:
                bad = True
        if not found or bad:
            unparseable.append(_shown_recipient_value(v))
    if draft_like:
        # card cd5dfa13 (R2): the value-shape reading of the whole input, besides the key-based walk above
        def shape_parse(run):
            nonlocal parse
            if parse is None:
                parse = _recipient_ledger_parse()
            return parse(run)

        if _shape_walk(tool_input, shape_parse, addresses, unparseable):
            return over
    return addresses, unparseable, False


def _action_words(segment: str):
    """The words of one action segment, leading version words dropped."""
    s = re.sub(r"[^\x00-\x7f]", "_", segment)  # ASCII only: same lowercasing in python and JS
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    words = [w for w in re.split(r"[^a-z0-9]+", s.lower()) if w]
    while words and _VERSION_WORD.fullmatch(words[0]):
        words.pop(0)
    return words


def _new_mail(words) -> bool:
    """"new" + a mail noun (new_email, newEmail, new-mail, new_draft, newmail) starts a
    letter: a draft, ledger-checked. "new" alone, new_folder and new_label are not mail.
    Only ADDS, after the verb rules found nothing, and only when the name has no
    recognised verb at all (list_new_emails, get_new_messages stay readers; card
    6151bb4d). Twin: newMail in scripts/email-send-gate.mjs."""
    return any((w == "new" and i + 1 < len(words) and words[i + 1] in _MAIL_CREATE_NOUNS)
               or (w.startswith("new") and w[3:] in _MAIL_CREATE_NOUNS)
               for i, w in enumerate(words))


def _segment_action(segment: str, rule_ok: bool = False):
    words = _action_words(segment)
    entries = [(v, i) for i, v in ((i, _mail_verb(w)) for i, w in enumerate(words)) if v]
    if any(v[0] in _MAIL_SEND_ANYWHERE for v, _ in entries):
        return "send"
    if entries and entries[0][0][0] in _MAIL_SEND_VERBS:
        return "send"
    if entries and entries[0][0][0] in _MAIL_DRAFT_VERBS:
        (verb, noun), index = entries[0]
        if verb == "create" and _create_not_mail(noun, words, index, rule_ok):
            return None
        return "draft"
    return "draft" if not entries and _new_mail(words) else None


def _segment_writes_rule(segment: str) -> bool:
    """Is this action segment a rule / filter WRITE (create_rule, update_filter,
    set_inbox_rules, createRule, createrule ...)? Twin: segmentWritesRule."""
    noun = write = False
    for w in _action_words(segment):
        if w in _CREATE_RULE_NOUNS:
            noun = True
        if w in _RULE_WRITE_VERBS:
            write = True
        for n in _CREATE_RULE_NOUNS:
            if len(w) > len(n) and w.endswith(n) and w[:-len(n)] in _RULE_WRITE_VERBS:
                noun = write = True
    return noun and write


def is_ms365_tool(tool_name) -> bool:
    return ms365_tool_kind(tool_name) is not None


def is_ms365_anchor_token(value) -> bool:
    """An id/op token ms365_send_fields puts into `to` (never a recipient address)."""
    return bool(_MS365_ANCHOR_TOKEN_RE.match(str(value)))


def is_ms365_shaped(tool_input) -> bool:
    """A Microsoft Graph-shaped call: a `body` (key in any case) that is an object, a
    `Message`/`Post` that is an object, or a Graph recipient list at the top. A call
    whose fields all sit at the top level is Graph-shaped too; the server moves them
    into body."""
    if not isinstance(tool_input, dict):
        return False
    for k, v in tool_input.items():
        lk = str(k).lower()
        if isinstance(v, dict) and lk in ("body", "message", "post"):
            return True
        if isinstance(v, list) and lk in _MS365_TOP_GRAPH_KEYS:
            return True
    return False


def ms365_flat_conflict(tool_input) -> str | None:
    """A Graph-shaped call that ALSO carries flat to/cc/bcc is ambiguous: one reader would hide the other's addresses."""
    if not isinstance(tool_input, dict):
        return None
    flat = [k for k in tool_input if str(k).lower() in ("to", "cc", "bcc") and tool_input[k] not in (None, "", [])]
    return f"a hivas lapos ({', '.join(sorted(flat))}) es Graph-alaku cimzettet is visz -- nem egyertelmu" if flat else None


def _ms365_lower(d: dict, where: str):
    """(the dict with lowercased keys, reason). A key twice in different case is ambiguous."""
    out = {}
    for k, v in d.items():
        lk = str(k).lower()
        if lk in out:
            return None, f"{where}: a(z) {lk!r} mezo ketszer szerepel (kis/nagybetu) -- nem egyertelmu"
        out[lk] = v
    return out, None


def _ms365_recipients(value, where: str):
    """[{emailAddress: {address, name?}}] -> (addresses, reason). Strict: nothing else is accepted."""
    if value is None:
        return [], None
    if not isinstance(value, list):
        return [], f"{where}: nem lista"
    out = []
    for i, item in enumerate(value):
        here = f"{where}[{i}]"
        if not isinstance(item, dict):
            return [], f"{here}: nem objektum"
        it, reason = _ms365_lower(item, here)
        if reason:
            return [], reason
        if set(it) - {"emailaddress"}:
            return [], f"{here}: ismeretlen mezo {sorted(set(it) - {'emailaddress'})}"
        ea = it.get("emailaddress")
        if not isinstance(ea, dict):
            return [], f"{here}.emailAddress: nem objektum"
        e, reason = _ms365_lower(ea, f"{here}.emailAddress")
        if reason:
            return [], reason
        if set(e) - {"address", "name"}:
            return [], f"{here}.emailAddress: ismeretlen mezo {sorted(set(e) - {'address', 'name'})}"
        addr = e.get("address")
        if not isinstance(addr, str) or not addr.strip():
            return [], f"{here}.emailAddress.address: hianyzik vagy nem szoveg"
        # One bare address, nothing around it: a '"owner@x" <stranger@y>' entry
        # would let the owner-CC check find the owner while the letter goes to
        # the stranger (SECURITY review on MS365MAIL1024).
        if not _MS365_ADDR_RE.match(addr.strip()):
            return [], f"{here}.emailAddress.address: nem egyetlen puszta cim ({addr[:60]!r})"
        if "name" in e and not isinstance(e["name"], str):
            return [], f"{here}.emailAddress.name: nem szoveg"
        out.append(addr.strip())
    return out, None


def _ms365_content(value, where: str):
    """A Graph itemBody {contentType, content} -> (content, content_type, reason).
    content_type is the lowercased contentType ("text"/"html") or None, so the
    caller can anchor Text and HTML differently."""
    if value is None:
        return "", None, None
    if not isinstance(value, dict):
        return "", None, f"{where}: nem objektum (MIME vagy szoveges torzs nem horgonyozhato)"
    b, reason = _ms365_lower(value, where)
    if reason:
        return "", None, reason
    if set(b) - _MS365_CONTENT_KEYS:
        return "", None, f"{where}: ismeretlen mezo {sorted(set(b) - _MS365_CONTENT_KEYS)}"
    ctype = b.get("contenttype")
    if ctype is not None:
        if not isinstance(ctype, str) or ctype.lower() not in ("text", "html"):
            return "", None, f"{where}.contentType: csak Text vagy HTML"
        ctype = ctype.lower()
    content = b.get("content")
    if content is not None and not isinstance(content, str):
        return "", None, f"{where}.content: nem szoveg"
    if content and ctype is None:
        # The server defaults an absent contentType (to Text today): the anchor
        # must not cover a letter whose rendering the sender did not pin down,
        # because a later default change would re-deliver it as something else.
        return "", None, f"{where}.contentType: hianyzik (Text vagy HTML kell)"
    return content or "", ctype, None


def _ms365_body_text(content, content_type, parts):
    """An itemBody's content into the anchor parts: HTML is marked, so the same
    letter sent as Text and as HTML never shares an anchor (what the recipient
    sees differs)."""
    if content_type == "html":
        parts.append(f"[{content_type}]\n{content}" if content else "[html]")
    else:
        parts.append(content)


def ms365_send_fields(tool_input: dict, tool_name: str = ""):
    """(to, cc, bcc, text, reason) for a Graph-shaped SEND, read strictly: any field the anchor
    does not cover (attachments, from, replyTo, headers, importance, a MIME body, a stray
    top-level field the server would move into body) is a reason, so the caller fails closed.
    The ids the call answers or sends from go into `to` as tokens, and so does the Graph
    operation itself (op:<name>, from the tool name): an approval for a reply must not answer
    a reply-all of the same message, and a body key one Graph send reads (a forward's
    ToRecipients) is an undelivered field on another (sendMail never delivers body.ToRecipients)."""
    empty = ([], [], [], "")
    op = ms365_op(tool_name)
    if op is None:
        return (*empty, f"nem ismert Graph-kuldes ({tool_name!r}) -- nem horgonyozhato")
    flat = ms365_flat_conflict(tool_input)
    if flat:
        return (*empty, flat)
    top, reason = _ms365_lower(tool_input, "a hivas")
    if reason:
        return (*empty, reason)
    extra = set(top) - _MS365_SEND_TOP_KEYS[op]
    if extra:
        return (*empty, f"a {op} hivasban nem vart mezo {sorted(extra)}")
    body, reason = (_ms365_lower(top["body"], "body") if isinstance(top.get("body"), dict)
                    else (None, "body: hianyzik vagy nem objektum (MIME vagy szoveges torzs nem horgonyozhato)"))
    if reason:
        return (*empty, reason)
    extra = set(body) - _MS365_SEND_BODY_KEYS[op]
    if extra:
        return (*empty, f"a {op} body-jaban nem kezbesitett/nem horgonyozhato mezo {sorted(extra)}")
    to, cc, bcc, parts = [], [], [], []
    msg = body.get("message")
    if msg is not None:
        if not isinstance(msg, dict):
            return (*empty, "body.Message: nem objektum")
        m, reason = _ms365_lower(msg, "body.Message")
        if reason:
            return (*empty, reason)
        extra = set(m) - _MS365_MESSAGE_KEYS
        if extra:
            return (*empty, f"ismeretlen mezo a body.Message-ben {sorted(extra)} -- a level a horgony nelkul valtozhatna")
        subject = m.get("subject")
        if subject is not None and not isinstance(subject, str):
            return (*empty, "body.Message.subject: nem szoveg")
        if subject:
            parts.append(subject)
        content, content_type, reason = _ms365_content(m.get("body"), "body.Message.body")
        if reason:
            return (*empty, reason)
        _ms365_body_text(content, content_type, parts)
        for field, bucket in zip(_MS365_RECIPIENT_FIELDS, (to, cc, bcc)):
            got, reason = _ms365_recipients(m.get(field), f"body.Message.{field}")
            if reason:
                return (*empty, reason)
            bucket.extend(got)
    got, reason = _ms365_recipients(body.get("torecipients"), "body.ToRecipients")
    if reason:
        return (*empty, reason)
    to.extend(got)
    comment = body.get("comment")
    if comment is not None and not isinstance(comment, str):
        return (*empty, "body.Comment: nem szoveg")
    if comment:
        parts.append(comment)
    post = body.get("post")
    if post is not None:
        if not isinstance(post, dict):
            return (*empty, "body.Post: nem objektum")
        p, reason = _ms365_lower(post, "body.Post")
        if reason:
            return (*empty, reason)
        if set(p) - {"body"}:
            return (*empty, f"ismeretlen mezo a body.Post-ban {sorted(set(p) - {'body'})}")
        content, content_type, reason = _ms365_content(p.get("body"), "body.Post.body")
        if reason:
            return (*empty, reason)
        _ms365_body_text(content, content_type, parts)
    stsi = body.get("savetosentitems")
    if stsi is not None and not isinstance(stsi, bool):
        # A bool check, not a truthy one: in Python 0 == False and 1 == True, so
        # a 0/1 SaveToSentItems would slip a changed value past the anchor.
        return (*empty, "body.SaveToSentItems: nem igaz/hamis")
    if stsi is not None:
        # The copy-to-Sent-Items decision is part of what is approved (a send
        # with it off leaves no trace in the owner's mailbox), so it joins the
        # anchor when present -- absent keeps every existing anchor unchanged.
        to.append(f"saveToSentItems:{'true' if stsi else 'false'}")
    for key, label in (("messageid", "messageId"), ("userid", "userId"), ("eventid", "eventId")):
        v = top.get(key)
        if v is None:
            continue
        if not isinstance(v, str) or not v:
            return (*empty, f"{label}: nem szoveg vagy ures")
        to.append(f"{label}:{v}")
    g, t = top.get("groupid"), top.get("conversationthreadid")
    if g is not None or t is not None:
        if not (isinstance(g, str) and g and isinstance(t, str) and t):
            return (*empty, "groupId / conversationThreadId: hianyzik vagy nem szoveg")
        to.append(f"groupThread:{g}/{t}")
    to.append(f"op:{op}")
    return to, cc, bcc, "\n".join(parts), None


def ms365_recipients(tool_input: dict, include_top: bool = True):
    """(to, cc, bcc, reason) of a Graph-shaped call, for the recipient checks (owner CC, ledger,
    a draft): only the recipient fields are read, each strictly, wherever the server would take
    them from -- the top level (a stray the server moves into body), body itself (create-draft-email,
    update-mail-message), body.Message, and body.ToRecipients (a forward)."""
    flat = ms365_flat_conflict(tool_input)
    if flat:
        return [], [], [], flat
    to, cc, bcc = [], [], []
    top, reason = _ms365_lower(tool_input, "a hivas")
    if reason:
        return [], [], [], reason
    # include_top=False: the owner-CC check must not count an address in a stray top-level
    # field the server may not deliver; the ledger and the drafts read it, the stricter way.
    places = [("a hivas", top)] if include_top else []
    msg = top.get("message")
    if msg is not None and include_top:
        if not isinstance(msg, dict):
            return [], [], [], "a hivas.Message: nem objektum"
        m, reason = _ms365_lower(msg, "a hivas.Message")
        if reason:
            return [], [], [], reason
        places.append(("a hivas.Message", m))
    body = top.get("body")
    if isinstance(body, dict):
        b, reason = _ms365_lower(body, "body")
        if reason:
            return [], [], [], reason
        places.append(("body", b))
        msg = b.get("message")
        if msg is not None:
            if not isinstance(msg, dict):
                return [], [], [], "body.Message: nem objektum"
            m, reason = _ms365_lower(msg, "body.Message")
            if reason:
                return [], [], [], reason
            places.append(("body.Message", m))
    for where, d in places:
        for field, bucket in zip(_MS365_RECIPIENT_FIELDS, (to, cc, bcc)):
            got, reason = _ms365_recipients(d.get(field), f"{where}.{field}")
            if reason:
                return [], [], [], reason
            bucket.extend(x for x in got if x not in bucket)
    return to, cc, bcc, None


def ms365_text_checked(tool_input):
    """The letter text of a Graph-shaped call for the copy audit, from wherever the server
    takes it (the top level, body, a Message or Post in either, an itemBody). A key twice
    in different case is a reason (the server could take the other one)."""
    parts = []
    def take(d, where, depth=0):
        if not isinstance(d, dict) or depth > 3:
            return None
        low, reason = _ms365_lower(d, where)
        if reason:
            return reason
        for key in ("subject", "comment"):
            if isinstance(low.get(key), str) and low[key]:
                parts.append(low[key])
        if isinstance(low.get("content"), str) and low["content"]:
            parts.append(low["content"])
        for key in ("body", "message", "post"):
            if isinstance(low.get(key), dict):
                reason = take(low[key], f"{where}.{key}", depth + 1)
                if reason:
                    return reason
        return None
    reason = take(tool_input, "a hivas")
    return ("\n".join(parts), reason) if not reason else ("", reason)


def ms365_text(tool_input) -> str:
    return ms365_text_checked(tool_input)[0]


# --- harder-mail letters (HARDERMAILGATES1019) --------------------------------
# What a harder-mail call carries beyond the shared to/cc/subject/body: the
# account it sends from, a reply's original (reply_to_uid + reply_folder, the
# server resolves the recipient from it, so a reply may carry no `to`), and a
# body_format. The classifier above decides THAT these tools are gated; the
# helpers below only read their letter.
HARDER_RENDERED_FORMATS = ("markdown", "html")
_HARDER_RENDER_TIMEOUT_S = 8
# The input fields the send anchor covers. Any other field (an attachment)
# changes the letter without changing the anchor, so its presence is
# fail-closed until the anchor learns it.
HARDER_SEND_FIELDS = frozenset(
    {"account", "to", "cc", "subject", "body", "reply_to_uid", "reply_folder", "body_format"})

# The input fields the flat path anchors for a reply_all / forward TOOL (mcp_op),
# including the Gmail MCP fields (MCP_OPTIONAL_FIELDS, inlineImages). Any other
# key (an `id` naming the original) changes the letter without changing the
# anchor, so its presence is fail-closed: an allow-list, because the claude.ai
# connector's schema is not available locally (c22d03ff).
CONNECTOR_OP_FIELDS = frozenset(
    {"to", "cc", "bcc", "messageId", "replyAll", "attachments", "inlineImages", *_MCP_BODY_FIELDS,
     *(field for field, _ in MCP_OPTIONAL_FIELDS)})


def is_harder_mail_tool(tool_name) -> bool:
    """A harder-mail letter tool: a send by its suffix, or any tool of the
    harder-mail server (its create_draft is a generic name another MCP may
    carry, so the draft is recognised by the server segment)."""
    n = str(tool_name or "").lower()
    return n.endswith(_MAILBOX_SEND_SUFFIXES) or "__harder-mail__" in n or "__harder_mail__" in n


def _harder_mail_python():
    """The python of the harder-mail server's venv: HARDER_MAIL_PYTHON, else the
    `command` of the harder-mail MCP entry in this session's Claude config
    ($CLAUDE_CONFIG_DIR/.claude.json, else ~/.claude.json). None if not found."""
    explicit = os.environ.get("HARDER_MAIL_PYTHON", "").strip()
    if explicit:
        return explicit
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~")
    try:
        with open(os.path.join(base, ".claude.json"), encoding="utf-8") as fh:
            entry = (json.load(fh).get("mcpServers") or {}).get("harder-mail") or {}
    except (OSError, ValueError):
        return None
    command = entry.get("command")
    return command if isinstance(command, str) and command else None


def collect_harder_mail_text(tool_input: dict):
    """(text, unreadable_reason) for a harder-mail draft/send carrying body_format
    markdown/html (design 6.3a): the TEXT the server puts in the plain part, from
    the server's own `python -m harder_mail_mcp.render`, plus the subject. The raw
    markup is never audited instead: a tag inside a word ("k<b>uldom</b>") splits
    it for the accent check, so the raw text can pass what the reader sees.
    Render missing, failing or rejecting -> unreadable (fail-closed)."""
    fmt = str(tool_input.get("body_format") or "plain")
    if fmt == "plain":
        return collect_mcp_body(tool_input), None
    if fmt not in HARDER_RENDERED_FORMATS:
        return "", f"ismeretlen body_format ({fmt[:20]!r}) -- csak plain, markdown vagy html lehet"
    python = _harder_mail_python()
    if not python:
        return "", ("a harder-mail render nem talalhato (HARDER_MAIL_PYTHON vagy a .claude.json "
                    "harder-mail bejegyzese kell), a formazott level szovege igy nem vizsgalhato")
    if not os.path.isabs(python):
        return "", (f"a harder-mail render interpretere nem abszolut utvonal ({python[:80]!r}) -- "
                    "PATH-bol feloldott python mas modult futtathatna")
    # Security review: `-m` puts the cwd on sys.path, and the hook runs in the
    # agent's working dir -- a harder_mail_mcp/render.py planted there would answer
    # "clean" for the real one (measured). -I keeps cwd, PYTHON* env and the user
    # site off the path; the fixed cwd is belt and braces.
    try:
        proc = subprocess.run([python, "-I", "-m", "harder_mail_mcp.render", "--format", fmt],
                              input=str(tool_input.get("body") or ""), capture_output=True,
                              text=True, timeout=_HARDER_RENDER_TIMEOUT_S,
                              cwd=os.path.dirname(python) or "/")
    except (OSError, subprocess.SubprocessError) as exc:
        return "", f"a harder-mail render nem futtathato ({type(exc).__name__})"
    if proc.returncode == 1:
        return "", "a harder-mail render elutasitotta a levelet: " + proc.stderr.strip()[:600]
    if proc.returncode != 0:
        return "", f"a harder-mail render hibaval lepett ki (rc={proc.returncode})"
    try:
        text = str(json.loads(proc.stdout)["text"])
    except (ValueError, KeyError, TypeError):
        return "", "a harder-mail render kimenete nem ertelmezheto"
    subject = str(tool_input.get("subject") or "")
    # The floor (security review): the interpreter comes from config the agent
    # can write, so a stand-in render could answer "clean". The raw body, its
    # tags stripped and entities decoded here, is audited too, so the audit is
    # never weaker than a deterministic local reading of the same letter.
    floor = _strip_markup(str(tool_input.get("body") or ""))
    return "\n".join(part for part in (text, floor, subject) if part), None


_BLOCK_TAG = re.compile(r"</?(p|div|br|li|ul|ol|h[1-6]|tr|td|th|table|blockquote)\b[^>]*>", re.I)


def _strip_markup(body: str) -> str:
    """Tags out (a block tag is a line break, an inline tag joins its word, so
    "k<b>uldom</b>" reads "kuldom"), entities decoded."""
    return html.unescape(re.sub(r"<[^>]*>", "", _BLOCK_TAG.sub("\n", body)))


def _harder_send_envelope(ti: dict, to: list, reason):
    """(to, reason, extra) for a harder-mail send: the reply's original is the
    recipient anchor when there is no `to`, and the account, a non-plain
    body_format and the original join the anchor (extra)."""
    extra = {}
    unknown = sorted(k for k, v in ti.items() if k not in HARDER_SEND_FIELDS and v not in (None, ""))
    if unknown:
        reason = (f"a hivasban a horgony altal nem fedett mezo van ({', '.join(unknown)}) -- "
                  "egy ilyen mezo a levelet a horgony valtozasa nelkul valtoztatna meg")
    if ti.get("account"):
        extra["account"] = str(ti["account"])
    # Design 6.3b: the same body as plain, markdown or html is three different
    # letters. Only a non-plain format joins the anchor, so a plain letter's
    # anchor (with or without an explicit body_format="plain") stays unchanged.
    if ti.get("body_format") not in (None, "", "plain"):
        extra["body_format"] = str(ti["body_format"])
    if ti.get("reply_to_uid") not in (None, ""):
        # Structured, not ':'-joined: a ':' in the folder must not collide with a uid.
        extra["reply_to"] = [str(ti.get("reply_folder") or ""), str(ti["reply_to_uid"])]
        if not to:
            to = ["reply_to:" + json.dumps(extra["reply_to"], ensure_ascii=False)]
    return to, reason, extra


_NO_INPUT = object()


# ---- Name-independent forwarding rule (card 3d6e5181 N3) ----------------------------
# The closed rule / filter name lists above (_RULE_WRITE_VERBS, _segment_writes_rule)
# did not converge: a rule or forwarding setting under a name nobody listed
# (manage_rules, define_rule, configure_filter, set_messagerules,
# update_auto_forwarding ...) passed. The rule below does not read the name's nouns at
# all, it asks two questions: is the tool a READER (_is_read_action: a closed list,
# fail-closed), and does its input FORWARD (_has_forward_key_name)? A non-reader whose
# input forwards is a send under ANY name; a reader only when its input has a forward
# KEY (card 1239a7ad: a reader is a reader only without a forward key; a forward word
# in a value is exempt on a reader; 3d6e5181 AC11 narrows to this). The 6151bb4d rule stays on top of it,
# unchanged (it also counts a bare address, but only for rule / filter names).
#
# READER = some word of the action segment(s) is a READ word (whole word, or the start
# of a glued word: getrules, listemails) AND no word contains a write / forwarding SIGN
# (substring, so createrule, get_or_create_rule, list_and_forward are not readers).
# Nouns (rule, filter, setting, alias, vacation, label) are NOT signs: list_rules,
# get_rules and get_settings are readers. Everything else is NOT a reader: an unknown
# verb is a write. No position is looked at, so a prefix (v2_, gmail_) does not matter.
# 'watch' and 'export' are readers (spec 3.3). Benign look-alikes (address, settings,
# input, output, asset, offset ...) are stripped before the sign test: they contain
# 'add', 'set', 'put' without being verbs. A sign can only make the call a non-reader,
# i.e. stricter. Twin: isReadAction in scripts/email-send-gate.mjs.
_READ_WORDS = ("get", "list", "search", "read", "fetch", "count", "watch", "describe", "view",
               "find", "query", "peek", "show", "check", "download", "export", "lookup", "preview", "verify")
_NON_READ_SIGNS = (
    "create", "update", "set", "add", "save", "edit", "modify", "put", "patch",
    "upsert", "replace", "insert", "import", "enable", "disable", "apply", "manage", "configure",
    "define", "toggle", "change", "write", "post", "make", "delete", "remove", "move", "mark",
    "forward", "redirect", "fwd", "send", "reply", "delegate", "purge", "clear", "empty", "trash",
    "archive", "unsubscribe", "subscribe", "block", "snooze", "run", "exec", "submit", "grant",
    "share", "invite", "register", "schedule", "copy", "clone", "route", "relay", "bounce",
    "deliver", "dispatch", "publish", "push", "transfer", "assign", "link", "append", "attach",
    "upload", "init", "rename", "reset", "restore", "revoke", "sync",
)
_NON_READ_WORDS = frozenset({"and", "then"})
_BENIGN_LOOKALIKES = re.compile(r"settings?|address(?:es)?|inputs?|outputs?|assets?|datasets?|offsets?|bookmarks?|rulesets?")


def _is_read_action(segments, read_words=None) -> bool:
    """`read_words` is the closed list of read verbs (default _READ_WORDS); no caller passes a
    shorter one any more. Twin: isReadAction in scripts/email-send-gate.mjs."""
    if read_words is None:
        read_words = _READ_WORDS
    words = []
    for s in segments:
        words.extend(_action_words(str(s)))
    read = False
    for w in words:
        if w in _NON_READ_WORDS:
            return False
        bare = _BENIGN_LOOKALIKES.sub("", w)
        if any(n in bare for n in _NON_READ_SIGNS):
            return False
        if any(w == r or w.startswith(r) for r in read_words):
            read = True
    return read


# Forwarding in the tool INPUT, name-independent (card 3d6e5181 N3, decisions Q3, Q4;
# the free-text invariant is card 61fcac1e, the class-bound exemptions card ea9215f6).
# A KEY containing forward / redirect (any depth, also inside a string that parses as
# JSON, double encoding included), case-insensitive; and, only with value_words, a
# forward / redirect WORD in a string value (word start: "type":"forward", `redirect
# :copy`, autoForward count; "straightforward" does not). A bare address ("@") does NOT
# count here (IMAP Message-IDs).
#
# The invariant. A message can leave the house through a rule / script only by a Sieve
# `redirect` or an enotify `mailto:` (or a forward KEY of a settings API), and the
# command name cannot be encoded (encoded-character acts inside a string literal
# only), so the word test finds it whatever the syntax around it. No syntax pattern
# is kept: Sieve is an executable language and a closed list of its spellings did not
# converge (card 3d6e5181 N4 B2). So there are two modes, chosen by the CALLER from the
# tool NAME (which the installed MCP server gives, not the attacker; a name-side list
# can only err towards strict):
#   - strict (a tool that is NOT a plain draft, see _is_plain_draft): every string value
#     gets the word test and the `mailto:` test, whatever its key, except the keys the
#     tool's CLASS exempts (see below). Free text is not exempt here: a rule description
#     or a settings message that says "forwarded" is denied (fail-closed price of the
#     invariant, Brainy 6415).
#   - plain draft: prose keys (_FREE_TEXT_KEYS, or a key that ENDS in body / text /
#     content / html: message_body, plainText) and the file NAMES of an attachment
#     (_ATTACH_FILE_KEYS: filename, attachmentName, name, but only INSIDE an attachment
#     container, _ATTACH_KEYS: attachments, attachment, and files below one; the strings
#     directly in the container count too: Fwd_invoice.pdf) are letter content and exempt
#     from the word test; every other value still gets the word test, but not `mailto:`
#     (a link in a signature is no forwarding). A bare `path`, `paths`, `file`, `files`
#     key is NOT a file name (a JSON-patch `path: /forwardTo` is one), and the match is
#     exact or by suffix on purpose, so `actionName` or `bodyAction` are NOT free text,
#     and a rule script (`sieveScript`) is not either.
# No key is exempt GLOBALLY (card ea9215f6; the global _INERT_KEYS of 61fcac1e let a Sieve
# command through under `label`, `folder`, `query` ... on a rule, script or settings tool,
# and every global fix of a name key reopened a hole: 61fcac1e B1, B4). Every exemption
# belongs to a tool CLASS, which the caller picks from the tool NAME (_exemption_class,
# _tool_exemptions), and is passed in as `ex` = {inert, name, file}, three frozensets of
# normalised keys. Without `ex` nothing is exempt.
#   - inert: the value is never word-tested (a selector `query` only picks messages,
#     a stored auto-reply text or signature is not executed).
#   - name: the value is exempt only if it has the shape of a label / folder NAME
#     (_NAME_SHAPE: letters, digits, spaces and . _ / ( ) & + = , # - and the Latin
#     range, no quote, `;`, `:`, braces or line break, no "@"), so a Sieve command
#     (`redirect :copy "x"; stop;`) or a sentence with an address cannot hide in a
#     name key: a name does not send anything, a script does.
#   - file: the value is exempt only if it has the shape of a FILE name (_FILE_SHAPE: a
#     1-10 character extension, no quote, `;`, braces, `$`, `@` and so on), so the
#     JSON-patch `filePath: /forwardTo` stays denied.
# Which class uses which keys: a plain draft (name: the label / folder value keys, file:
# the attachment name keys, inert: signature); a label / folder tool (name: its NAME keys
# and the value keys, plus to / from / newName / oldName on a non-apply label tool and
# addLabels / removeLabels on both, inert: the selector keys when it applies a label
# to a message); a move / copy tool (name: the target folder keys); a message-operation tool (name: the
# value keys, inert: the selectors); a reply / settings tool (inert: the auto-reply text
# keys). Any other tool (Sieve, rule, filter, B5 settings names, unknown names) has no
# exemption at all. The class lists are closed and the name is the server's, so a miss
# only makes a tool stricter. A forward KEY below an exempt key (also inside a JSON
# string in the value) still counts, in every mode and class. Same bounds and
# fail-closed exits as _has_forward_key (too deep, too many nodes, a string too long to
# parse, a non-container input = True).
# Twin: hasForwardKeyName in scripts/email-send-gate.mjs.
_FREE_TEXT_KEYS = frozenset({
    "body", "htmlbody", "textbody", "plaintext", "plainbody", "bodypreview",
    "subject", "text", "content", "html", "snippet",
    "title", "description", "comment", "note", "summary", "preview", "message", "name",
})
# label / folder identifiers: a value is a place name ("Forwarded"), not a command
_LABEL_VALUE_KEYS = frozenset({"label", "labels", "labelids", "addlabelids", "removelabelids", "labelid", "labelname",
                               "folder", "folderid", "foldername", "parentfolderid", "mailbox"})
# the name keys of a label / folder tool (_exemption_class label, label-apply)
_LABEL_NAME_KEYS = frozenset({"name", "displayname", "label", "labelname", "foldername", "title"})
# card acf545e0: a label tool's rename source / target (_exemption_class label only: `to` / `from` mean something else
# on a move or a send tool) and the labels it adds / removes (label and label-apply). Name-shaped values only: an
# address or mailto: fails _NAME_SHAPE and a forward KEY below them still counts. Not part of _LABEL_VALUE_KEYS,
# because the plain and msgop classes use that set. Twin: LABEL_RENAME_KEYS / LABEL_APPLY_KEYS in email-send-gate.mjs.
_LABEL_RENAME_KEYS = frozenset({"to", "from", "newname", "oldname"})
_LABEL_APPLY_KEYS = frozenset({"addlabels", "removelabels"})
# the target folder of a move / copy tool (a bare destination / target on any other tool is a script value: 61fcac1e B4)
_FOLDER_TARGET_KEYS = frozenset({"destination", "target", "targetfolder", "targetfolderid", "destinationfolder",
                                 "destinationfolderid"})
_SELECTOR_KEYS = frozenset({"query", "q", "search", "keyword", "keywords"})
_REPLY_TEXT_KEYS = frozenset({"responsebodyplaintext", "responsebodyhtml", "internalreplymessage", "externalreplymessage",
                              "autoreplymessage", "signature"})
# the file-name keys of a plain draft (value must have _FILE_SHAPE); a bare `path` / `file` is not one
_FILE_NAME_KEYS = frozenset({"filename", "filenames", "filepath", "filepaths", "attachmentname", "attachmentnames",
                             "attachmentpath", "attachmentpaths"})
# BMP only (the JS UTF-16 and the python code point length agree); the Latin range is written as escapes on purpose
_NAME_SHAPE = re.compile(r"[A-Za-z0-9 _./()&+=,#\-\u00c0-\u024f]{1,128}")
_FILE_SHAPE = re.compile(r"[^\x00-\x1f\"'`;{}<>|$*?@\ud800-\udfff\U00010000-\U0010ffff]{1,1024}\.[A-Za-z0-9]{1,10}")
# an attachment container (and `files` below one), and the file-name keys that count inside it
_ATTACH_KEYS = frozenset({"attachments", "attachment"})
_ATTACH_FILE_KEYS = frozenset({"filename", "attachmentname", "name"})
_FREE_TEXT_SUFFIX = re.compile(r"(?:body|text|content|html)$")
_FORWARD_WORD = re.compile(r"(?<![A-Za-z])(?:forward|redirect|fwd)", re.IGNORECASE | re.ASCII)
_MAILTO = re.compile(r"mailto:", re.IGNORECASE | re.ASCII)
_FORWARD_WORD_CAMEL = re.compile(r"[a-z](?:Forward|Redirect)")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_EMPTY = frozenset()
NO_EXEMPT = {"inert": _EMPTY, "name": _EMPTY, "file": _EMPTY}


def _has_forward_key_name(value, value_words: bool = True, strict: bool = False, ex=None) -> bool:
    ex = NO_EXEMPT if ex is None else ex
    if not isinstance(value, (dict, list)):
        return True
    nodes = 0
    # free: 0 not free text, 1 prose, 2 inert key, 3 attachment file name,
    # 4 attachment container (its own strings are file names, its keys are classified again),
    # 5 name key (exempt if the value has _NAME_SHAPE), 6 file key (exempt if _FILE_SHAPE)
    stack = [(value, 0, 0)]
    while stack:
        v, depth, free = stack.pop()
        if depth > _FORWARD_WALK_MAX_DEPTH:
            return True
        if isinstance(v, str):
            exempt = (free == 2 or (free == 5 and _NAME_SHAPE.fullmatch(v) is not None)
                      or (free == 6 and _FILE_SHAPE.fullmatch(v) is not None)
                      or (not strict and free in (1, 3, 4)))
            if value_words and not exempt and (_FORWARD_WORD.search(v) or _FORWARD_WORD_CAMEL.search(v)):
                return True
            if value_words and strict and not exempt and _MAILTO.search(v):
                return True
            if _FORWARD_JSON_START.match(v):
                if len(v) > _FORWARD_JSON_MAX_CHARS:
                    return True
                try:
                    parsed = _walker_json_loads(v)
                except RecursionError:
                    return True
                except ValueError:
                    continue
                if isinstance(parsed, str):
                    stack.append((parsed, depth + 1, free))
                elif isinstance(parsed, (dict, list)):
                    stack.append((parsed, depth + 1, 0))
            continue
        is_list = isinstance(v, list)
        items = [(None, x) for x in v] if is_list else list(v.items())
        for k, x in items:
            nodes += 1
            if nodes > _FORWARD_WALK_MAX_NODES:
                return True
            child_free = free if is_list else 0
            if isinstance(k, str):
                key = k.lower()
                if "forward" in key or "redirect" in key:
                    return True
                norm = _NON_ALNUM.sub("", key)
                if norm in ex["inert"]:
                    child_free = 2
                elif norm in ex["name"]:
                    child_free = 5
                elif norm in ex["file"]:
                    child_free = 6
                elif norm in _ATTACH_KEYS or (free == 4 and norm == "files"):
                    child_free = 4
                elif free == 4 and norm in _ATTACH_FILE_KEYS:
                    child_free = 3
                elif norm in _FREE_TEXT_KEYS or _FREE_TEXT_SUFFIX.search(norm):
                    child_free = 1
                else:
                    child_free = 0
            if isinstance(x, (str, dict, list)):
                stack.append((x, depth + 1, child_free))
    return False


def _name_independent_forward(segments, tool_input) -> bool:
    """A call whose input forwards, under any name. A name the NAME classifier calls a send
    is left to the send branches (False here). A READER is a reader only while its input
    has no forward / redirect KEY (card 1239a7ad; it narrows 3d6e5181 AC11, where a reader
    never matched): only the KEY test runs on it (value_words off, no exemptions), so a
    forward WORD in a value (query: "forward", a GET path, select: ["forwardTo"]) stays
    exempt on a reader. Accepted over-block (Q3): a reader's key that merely contains the
    word (isForwarded, includeRedirects) denies; a non-object input or a walk-limit
    overflow on a reader name fails closed (Q4), since an unreadable input does not prove
    there is no forward key. Every other tool, the draft class included (update_settings, create_forwarding_address,
    update_auto_forwarding: update / create are draft verbs), needs a forward / redirect
    KEY or a forward / redirect WORD in a value (decision Q4, AC10); a plain draft
    (_is_plain_draft) is read in the lenient mode, every other tool in the strict one, and
    the exemptions come from the tool's class (_tool_exemptions; see the comment above
    _FREE_TEXT_KEYS). The "looking forward" of a plain draft body is prose and a bare
    address is no forwarding, so a draft still goes the ledger way (AC8, AC12). Note:
    decision Q3 said KEY only for drafts; AC10 (update_settings with a Sieve `redirect`
    value, a `type: forward` action) needs the value words for the draft class too.
    Twin: nameIndependentForward in scripts/email-send-gate.mjs."""
    classes = [_segment_action(p, False) for p in segments]
    if "send" in classes:
        return False
    # a reader is a reader only while its input has no forward / redirect KEY (card 1239a7ad)
    if _is_read_action(segments):
        return _has_forward_key_name(tool_input, False, False, NO_EXEMPT)
    # manage_email multiplexes its operations in a VALUE (operation: "forward"), and its own
    # branch decides those: only a forward KEY counts here, so the existing manage_email
    # verdicts do not change.
    multiplexed = any("_".join(_action_words(s)) == "manage_email" for s in segments)
    plain = _is_plain_draft(segments, classes)
    return _has_forward_key_name(tool_input, not multiplexed, not plain, _tool_exemptions(segments, plain))


# A mail-writing API endpoint in the input of a tool the name classifier does not know
# (card 31d8fc36; 1239a7ad gap 2a). A generic gateway tool (request, call_api, fetch ...) of
# a mail server carries a raw API request, and the name says nothing about it: any string
# value of the input (walked like _has_forward_key_name, JSON strings included, the same
# limits) that is a path of the closed table below makes the call a send.
# Table source: Microsoft Graph v1.0 mail API (sendMail, message send / reply / replyAll /
# forward, messageRules, mailboxSettings), Gmail API v1 users.* (messages.send, drafts.send,
# settings.*), JMAP RFC 8620 / 8621 and Sieve RFC 9661 (the method names).
# Matching is on path SEGMENTS, ASCII case-insensitive; a row is (id, class, first, then):
# one of `then` somewhere after one of `first` (no adjacency, so an inserted or dot segment
# hides nothing); empty `first` means `then` anywhere. Class A is a send whatever the
# method; class B (rules, settings) only with a writing request: the string's own request
# line, else the nearest method key of the object holding it or of an ancestor, else (no
# method anywhere) a non-empty body key there or in an ancestor. Reading methods are GET,
# HEAD, OPTIONS only; every other value, a non-string too, writes.
# Outside the table (accepted remainder, Q6): (a) a method in a sibling sub-object of the
# path is not read; (b) a name-shaped parameter (separate `resource` / `action` keys) has no
# slash and does not match; (c) a string with whitespace is prose, not a path; (d) a text
# field that is only a table URL denies. Not covered either (Q3): Graph createReply /
# createForward and the draft endpoints, calendar-event forward, Teams sendMessage, Gmail
# import / insert, the dotted Google method ids.
# Twin: MAIL_ENDPOINT_TABLE and mailEndpointWrite in scripts/email-send-gate.mjs; the rows are
# pinned by the endpoint_write block of scripts/hooks/mail-tool-action-cases.json.
MAIL_ENDPOINT_TABLE = (
    ("A1", "A", (), ("sendmail",)),
    ("A2", "A", ("messages", "drafts"), ("send", "reply", "replyall", "forward")),
    ("A3", "A", ("emailsubmission",), ("set",)),
    ("A3", "A", ("sievescript",), ("set",)),
    ("A3", "A", ("vacationresponse",), ("set",)),
    ("A3", "A", ("identity",), ("set",)),
    ("B1", "B", (), ("messagerules",)),
    ("B2", "B", (), ("mailboxsettings",)),
    ("B3", "B", ("settings",),
     ("filters", "forwardingaddresses", "autoforwarding", "sendas", "delegates", "vacation")),
)
_ENDPOINT_READ_METHODS = ("get", "head", "options")
_ENDPOINT_METHOD_KEYS = ("method", "httpmethod", "verb", "requestmethod")
_ENDPOINT_BODY_KEYS = ("body", "data", "json", "payload", "requestbody", "content")
# Explicit ASCII sets, never str.strip() / str.lower() / \s: the JS twin must agree byte for byte.
_ENDPOINT_WS = " \t\r\n\f\v"
_ENDPOINT_WS_RE = re.compile(r"[ \t\r\n\f\v]")
_ENDPOINT_REQ_LINE = re.compile(r"(get|head|options|post|put|patch|delete|merge)[ \t]+")
_ENDPOINT_SCHEME = re.compile(r"[a-z][a-z0-9+.\-]*://[^/\\]*")
_ENDPOINT_PCT = re.compile(r"%([0-9a-fA-F]{2})")
_ENDPOINT_SPLIT = re.compile(r"[/\\]+")
_ENDPOINT_LOWER = {c: c + 32 for c in range(65, 91)}
_ENDPOINT_KEY_DROP = re.compile(r"[^a-z0-9]")
# The envelope reason of an endpoint send (collect_email_envelope; ASCII like the other reasons).
_ENDPOINT_UNREADABLE = ("atjaro-hivas: a cimzett a nyers API-kerelemben van, azt a kapu nem olvassa "
                        "-- jovahagyas nem horgonyozhato ra")


def _endpoint_lower(s: str) -> str:
    return s.translate(_ENDPOINT_LOWER)


def _endpoint_strip_http_version(t: str) -> str:
    """Drops a trailing "<space/tab run>http/<digits and dots>" (t is lower-case). A loop, not a regex:
    the regex backtracks quadratically on a long run of blanks (review E1/B1)."""
    i = t.rfind("http/")
    if i <= 0 or t[i - 1] not in " \t":
        return t
    tail = t[i + 5:]
    if not tail or tail.strip("0123456789."):
        return t
    j = i
    while j > 0 and t[j - 1] in " \t":
        j -= 1
    return t[:j]


def _endpoint_decode(s: str) -> str:
    """Percent-decoding by hand (ASCII hex only; a bad escape stays), at most 3 rounds."""
    for _ in range(3):
        d = _ENDPOINT_PCT.sub(lambda m: chr(int(m.group(1), 16)), s)
        if d == s:
            break
        s = d
    return s


def _endpoint_segment(raw: str) -> str:
    x = _endpoint_lower(raw)
    cut = re.search(r"[;(]", x)
    if cut:
        x = x[:cut.start()]
    if x.startswith("microsoft.graph."):
        x = x[16:]
    return x


def _endpoint_of(s: str):
    """None (not path-shaped or no table row) or (class, request-line method or None)."""
    t = _endpoint_lower(s.strip(_ENDPOINT_WS))
    req_method = None
    m = _ENDPOINT_REQ_LINE.match(t)
    if m:
        req_method = m.group(1)
        t = _endpoint_strip_http_version(t[m.end():])
    if _ENDPOINT_WS_RE.search(t) or ("/" not in t and "\\" not in t):
        return None
    m = _ENDPOINT_SCHEME.match(t)
    if m:
        t = t[m.end():]
    q = re.search(r"[?#]", t)
    if q:
        t = t[:q.start()]
    segs = [g for g in (_endpoint_segment(p) for p in _ENDPOINT_SPLIT.split(_endpoint_decode(t)))
            if g not in ("", ".", "..")]
    for _row_id, cls, first, then in MAIL_ENDPOINT_TABLE:
        start = 0
        if first:
            idx = next((i for i, g in enumerate(segs) if g in first), -1)
            if idx < 0:
                continue
            start = idx + 1
        if any(g in then for g in segs[start:]):
            return cls, req_method
    return None


def _endpoint_non_read(v) -> bool:
    return not isinstance(v, str) or _endpoint_lower(v.strip(_ENDPOINT_WS)) not in _ENDPOINT_READ_METHODS


def _endpoint_non_empty(x) -> bool:
    return x is not None and x != "" and not (isinstance(x, (dict, list)) and len(x) == 0)


def mail_endpoint_write(tool_input) -> bool:
    """True when a string value anywhere in the input is a table endpoint (class A, or class B
    with a writing request). Walk limits as in _has_forward_key_name (the same constants): too
    deep, too many nodes, a JSON-looking string too long to parse, or a parse that blows the
    stack counts as a hit (fail-closed). A non-object input is False: the forward rule already
    denies it. Pure, never raises. Twin: mailEndpointWrite in scripts/email-send-gate.mjs."""
    if not isinstance(tool_input, (dict, list)):
        return False
    nodes = 0
    # (value, depth, a non-read method in the nearest object that has method keys (None: no such object; computed once per object, review B3: per-hit recomputation was quadratic), a body key seen)
    stack = [(tool_input, 0, None, False)]
    while stack:
        v, depth, non_read, has_body = stack.pop()
        if depth > _FORWARD_WALK_MAX_DEPTH:
            return True
        if isinstance(v, str):
            e = _endpoint_of(v)
            if e is not None:
                cls, req_method = e
                if cls == "A":
                    return True
                if req_method is not None:
                    if req_method not in _ENDPOINT_READ_METHODS:
                        return True
                elif non_read is not None:
                    if non_read:
                        return True
                elif has_body:
                    return True
            if _FORWARD_JSON_START.match(v):
                if len(v) > _FORWARD_JSON_MAX_CHARS:
                    return True
                try:
                    parsed = _walker_json_loads(v)
                except RecursionError:
                    return True
                except ValueError:
                    continue
                if isinstance(parsed, (dict, list, str)):
                    stack.append((parsed, depth + 1, non_read, has_body))
            continue
        is_list = isinstance(v, list)
        own_non_read = non_read
        body = has_body
        if not is_list:
            own = []
            for k, x in v.items():
                norm = _ENDPOINT_KEY_DROP.sub("", _endpoint_lower(k)) if isinstance(k, str) else ""
                if norm in _ENDPOINT_METHOD_KEYS:
                    own.append(x)
                if norm in _ENDPOINT_BODY_KEYS and _endpoint_non_empty(x):
                    body = True
            if own:
                own_non_read = any(_endpoint_non_read(x) for x in own)
        for x in (v if is_list else v.values()):
            nodes += 1
            if nodes > _FORWARD_WALK_MAX_NODES:
                return True
            if isinstance(x, (str, dict, list)):
                stack.append((x, depth + 1, own_non_read, body))
    return False


def mail_endpoint_call(tool_name, tool_input=_NO_INPUT) -> bool:
    """The endpoint test for a call: only a name the name classifier does not know, so a named
    class (send_email, connector send, send_draft, draft, manage_email) keeps its verdict
    (Q4). Same name scope as mail_rule_forward. Pure, never raises.
    Twin: mailEndpointCall in scripts/email-send-gate.mjs."""
    if tool_input is _NO_INPUT:
        return False
    name = tool_name if isinstance(tool_name, str) else ""
    parts = name.split("__")
    if len(parts) < 3 or parts[0].lower() != "mcp" or _CHANNEL_PLUGIN_RE.match(name):
        return False
    if _NON_MAIL_SERVER_RE.match(name[5:]):
        return False
    if classify_mail_tool(name) is not None:
        return False
    return mail_endpoint_write(tool_input)


# A rule / filter / script / settings / automation word in a segment: such a tool is no
# letter. A word is matched as a substring (automat: automation, automatic; auto:
# autoreply, auto_forward).
_RULE_CLASS_WORDS = ("rule", "filter", "script", "sieve", "setting", "vacation", "forwarding", "alias",
                     "automat", "flow", "policy", "auto", "responder", "config", "hook", "trigger", "route",
                     "routing", "account", "profile")
# A mail or calendar item noun: a draft verb with no such noun in its name (create_label,
# create_thing) is no letter either. A noun matches a WHOLE name segment word (after the
# camelCase / _ / - split), never a substring: "profile" is not "file", "gmailbox" is not "mail".
_MAIL_NOUNS = frozenset({
    "draft", "drafts", "message", "messages", "mail", "mails", "email", "emails", "reply", "replies",
    "compose", "forward", "event", "events", "appointment", "appointments", "calendar", "calendars", "rsvp",
    "response", "responses", "answer", "answers", "file", "files", "doc", "docs", "document", "documents",
})
# The plain-draft grammar (card ea9215f6, B5): the words from the first plain verb on are
# all letter vocabulary (a plain verb, a mail noun, a modifier, or a verb glued to a mail
# noun: createdraft, updateemail), and at least one STANDALONE segment word is a mail
# noun (a glued name anchors the verb only: updateemail alone stays strict). What stands BEFORE the
# verb (a namespace: work-, shared_inbox_, v2) is free. update_mail_preferences,
# update_email_options, create_mail_delegate are not plain: preferences, options, delegate
# are no letter words.
_PLAIN_VERBS = ("draft", "create", "update", "save", "compose", "edit", "new")
_PLAIN_MODIFIERS = frozenset({"to", "for", "with", "from", "a", "an", "the", "my", "html", "text", "plain",
                              "gmail", "outlook", "ms365", "m365", "o365", "office365", "graph", "exchange", "imap", "jmap", "all", "shared", "mailbox", "entry"})


def _glued_plain(w) -> bool:
    return any(len(w) > len(v) and w.startswith(v) and w[len(v):] in _MAIL_NOUNS for v in _PLAIN_VERBS)


def _plain_word(w) -> bool:
    return w in _PLAIN_VERBS or w in _MAIL_NOUNS or w in _PLAIN_MODIFIERS or _glued_plain(w)


def _is_plain_draft(segments, classes) -> bool:
    """A plain draft is identified POSITIVELY: the NAME classifier calls it a draft, no
    segment has a rule-class word (the rule word wins: compose_rule, draft_filter), and
    every draft segment is a plain verb followed by letter vocabulary only. Its prose and
    file values are letter content (a body that says "please forward this to x@y" is a
    letter, the ledger checks the recipients); every other non-reader tool is read in
    strict mode. The lists are closed on purpose: the name comes from the installed MCP
    server, not from the attacker, so a miss only makes a tool strict (it never opens the
    exemption for an unknown name).
    Twin: isPlainDraft in scripts/email-send-gate.mjs."""
    if "draft" not in classes:
        return False
    if any(r in w for s in segments for w in _action_words(s) for r in _RULE_CLASS_WORDS):
        return False
    noun = False
    for k, s in enumerate(segments):
        if k >= len(classes) or classes[k] != "draft":
            continue
        allw = _action_words(s)
        at = next((i for i, w in enumerate(allw) if w in _PLAIN_VERBS or _glued_plain(w)), -1)
        if at < 0:
            return False
        ws = allw[at:]
        if not all(_plain_word(w) for w in ws):
            return False
        # Only a standalone mail-noun segment word counts as the noun: a glued name (updateemail,
        # savedraft) anchors the verb but is no noun, so it keeps the base (strict) behaviour.
        if any(w in _MAIL_NOUNS for w in ws):
            noun = True
    return noun


# Tool CLASSES for the exemptions (card ea9215f6). The class is picked from the tool NAME
# in this order, the first that fits wins: plain draft, label / folder tool, move / copy
# tool, message-operation tool, reply / settings tool, none. All lists are closed and
# whole-word (a rule-class word in any segment word, as a substring, keeps a tool out of
# the first four classes; a forward, redirect or fwd word keeps it out of the label, move
# and message-operation classes, while in the plain class `forward` stays a mail noun, so
# createForward is a plain draft), so a miss only makes a tool stricter. A version or one-letter prefix glued to a VERB (v2modify, 2move, xcreate) is cut
# off for the verb test only; the excluding words always count as substrings.
#   label / folder tool (create_label, update_folder, delete_label, modify_labels,
#     create_mailbox ...): names a container, not a letter or a rule; its NAME ("Forwarded",
#     "Forwarded Items") is not a forward. A mailbox counts only with create / rename /
#     delete: a mailbox object carries forwarding settings, so update_mailbox stays strict.
#   move / copy tool (move_message, copy_email ...), message-operation tool
#     (modify_labels, batch_modify, mark_read, trash, archive ...): act on mail that exists.
#   reply / settings tool (set_vacation, update_settings, update_mailbox_settings ...): the
#     auto-reply text and the signature are stored text. Any rule, filter, script, sieve,
#     flow, hook, trigger, route, policy, alias, automation, forward, redirect, fwd or
#     delegate word keeps a tool out.
# Twin: isLabelFolderTool and the siblings in scripts/email-send-gate.mjs.
_NOT_EXEMPT_WORDS = _RULE_CLASS_WORDS + ("forward", "redirect", "fwd", "delegat", "send")
_LABEL_FOLDER_NOUNS = frozenset({"label", "labels", "folder", "folders", "category", "categories", "tag", "tags"})
_LABEL_FOLDER_VERBS = frozenset({"create", "update", "rename", "add", "move", "delete", "remove", "modify"})
_MAILBOX_VERBS = frozenset({"create", "rename", "delete"})
_MSG_NOUNS = frozenset({"message", "messages", "mail", "mails", "email", "emails", "thread", "threads",
                        "conversation", "conversations", "item", "items"})
_MSGOP_VERBS = frozenset({"modify", "batch", "mark", "trash", "untrash", "archive", "delete", "remove", "star", "unstar",
                          "flag", "unflag", "snooze", "move", "copy", "label", "unlabel", "spam"})
_REPLY_SETTINGS_SIGNS = ("vacation", "autorepl", "automaticrepl", "outofoffice", "responder", "setting", "signature",
                         "sendas")
_REPLY_NOT_WORDS = ("rule", "filter", "script", "sieve", "flow", "hook", "trigger", "route", "policy", "alias",
                    "automation", "forward", "redirect", "fwd", "delegat")


def _tool_words(segments):
    return [w for s in segments for w in _action_words(str(s))]


_VERB_PREFIX = re.compile(r"^(?:v[0-9]{1,2}|[0-9]{1,2}|x)(?=[a-z]{3,}$)")


def _verb_in(w, lst) -> bool:
    return w in lst or _VERB_PREFIX.sub("", w) in lst


def _any_word_has(ws, lst) -> bool:
    return any(r in w for w in ws for r in lst)


def _is_label_folder_tool(segments) -> bool:
    ws = _tool_words(segments)
    if _any_word_has(ws, _RULE_CLASS_WORDS + ("forward", "redirect", "fwd")):
        return False
    if any(w in _LABEL_FOLDER_NOUNS for w in ws) and any(_verb_in(w, _LABEL_FOLDER_VERBS) for w in ws):
        return True
    return any(w in ("mailbox", "mailboxes") for w in ws) and any(_verb_in(w, _MAILBOX_VERBS) for w in ws)


def _is_move_copy_tool(segments) -> bool:
    ws = _tool_words(segments)
    return (not _any_word_has(ws, _NOT_EXEMPT_WORDS) and any(_verb_in(w, ("move", "copy")) for w in ws)
            and any(w in _MSG_NOUNS for w in ws))


def _is_message_op_tool(segments) -> bool:
    ws = _tool_words(segments)
    return not _any_word_has(ws, _NOT_EXEMPT_WORDS) and any(_verb_in(w, _MSGOP_VERBS) for w in ws)


# a label tool that applies a label to a message (modify / add / remove / move) also takes a selector
_LABEL_APPLY_VERBS = frozenset({"modify", "add", "remove", "move"})


def _label_applies(segments) -> bool:
    return any(_verb_in(w, _LABEL_APPLY_VERBS) for w in _tool_words(segments))


def _is_reply_settings_tool(segments) -> bool:
    ws = _tool_words(segments)
    joined = "".join(ws)
    return not _any_word_has(ws, _REPLY_NOT_WORDS) and any(r in joined for r in _REPLY_SETTINGS_SIGNS)


_EX_BY_CLASS = {
    "plain": {"inert": frozenset({"signature"}), "name": _LABEL_VALUE_KEYS, "file": _FILE_NAME_KEYS},
    "label": {"inert": _EMPTY, "name": _LABEL_NAME_KEYS | _LABEL_VALUE_KEYS | _LABEL_RENAME_KEYS | _LABEL_APPLY_KEYS,
              "file": _EMPTY},
    "label-apply": {"inert": _SELECTOR_KEYS, "name": _LABEL_NAME_KEYS | _LABEL_VALUE_KEYS | _LABEL_APPLY_KEYS,
                    "file": _EMPTY},
    "move": {"inert": _SELECTOR_KEYS, "name": _FOLDER_TARGET_KEYS | _LABEL_VALUE_KEYS, "file": _EMPTY},
    "msgop": {"inert": _SELECTOR_KEYS, "name": _LABEL_VALUE_KEYS, "file": _EMPTY},
    "reply": {"inert": _REPLY_TEXT_KEYS, "name": _EMPTY, "file": _EMPTY},
    "none": NO_EXEMPT,
}


def _exemption_class(segments, plain) -> str:
    """'plain' | 'label' | 'label-apply' | 'move' | 'msgop' | 'reply' | 'none'; `plain`
    is the _is_plain_draft verdict. Twin: exemptionClass in scripts/email-send-gate.mjs."""
    if plain:
        return "plain"
    if _is_label_folder_tool(segments):
        return "label-apply" if _label_applies(segments) else "label"
    if _is_move_copy_tool(segments):
        return "move"
    if _is_message_op_tool(segments):
        return "msgop"
    if _is_reply_settings_tool(segments):
        return "reply"
    return "none"


def _tool_exemptions(segments, plain):
    return _EX_BY_CLASS[_exemption_class(segments, plain)]


def mail_rule_forward(tool_name, tool_input=_NO_INPUT) -> bool:
    """A rule / filter write whose input forwards (_has_forward_key), or any non-reader
    call whose input forwards (_name_independent_forward): a standing rule that sends
    mail out. Needs the input: name only, there is nothing to classify. Pure, never
    raises. The JS gate denies it outright (kind mail-rule-forward); here it is a send,
    so the approval gate asks for an approval (card 6151bb4d r2 B2, card 3d6e5181 N3).
    Twin: mailRuleForward in scripts/email-send-gate.mjs."""
    if tool_input is _NO_INPUT:
        return False
    name = tool_name if isinstance(tool_name, str) else ""
    parts = name.split("__")
    if len(parts) < 3 or parts[0].lower() != "mcp" or _CHANNEL_PLUGIN_RE.match(name):
        return False
    if _NON_MAIL_SERVER_RE.match(name[5:]):
        return False
    segments = parts[2:]
    if any(_segment_writes_rule(p) for p in segments) and _has_forward_key(tool_input):
        return True
    return _name_independent_forward(segments, tool_input)


def mail_tool_action(tool_name, tool_input=_NO_INPUT):
    """Return "send", "draft" or None for a tool name (spec G1-G4). Pure, never raises.
    Name only: create + rule / filter is a draft (fail-closed). With the tool INPUT as
    the second argument the input-aware layer lowers create_rule / create_filter to
    None when the input carries no forwarding (_has_forward_key), and classifies a
    rule / filter write that forwards as a send (mail_rule_forward). A name the classifier
    does not know whose input holds a mail-writing API endpoint is a send too
    (mail_endpoint_call), checked after the forward rule."""
    name = tool_name if isinstance(tool_name, str) else ""
    parts = name.split("__")
    if len(parts) < 3 or parts[0].lower() != "mcp" or _CHANNEL_PLUGIN_RE.match(name):
        return None
    if _NON_MAIL_SERVER_RE.match(name[5:]):
        return None
    if mail_rule_forward(name, tool_input):
        return "send"
    if mail_endpoint_call(name, tool_input):
        return "send"
    rule_ok = tool_input is not _NO_INPUT and not _has_forward_key(tool_input)
    found = {_segment_action(p, rule_ok) for p in parts[2:]}
    if "send" in found:
        return "send"
    if "draft" in found:
        return "draft"
    return None


# Is this a calendar / invite-like tool (card e057e7bf, review round 2, Brainy decision 7160)? The verb
# classifier above calls only some calendar verbs a draft, and round 1 added a reader/writer split on top; a
# reader under a compound name (get_or_create_event, list_and_invite, find_meeting_times_and_book ...) slipped
# through that split. There is NO verb exemption any more: the tool is calendar-like when the SERVER name holds
# `calendar`, or the TOOL name holds calendar, event, invite, meeting, attendee, guest or appointment (the words
# the sub-agent matcher routes on, as substrings of the lower-cased tool part). The JS gate then treats it as a
# draft-class call whatever its verb (flat fields, attendee / forward keys, and the to / cc / bcc / recipients
# keys at any depth under any parent); ledger_gate in email-approval-gate.py reads the same for the tools that
# reach it. A reader with no recipient-like key passes as before; one that carries an unknown address in such a
# key is denied (an over-block, never a pass). A non-ASCII character in a name stands for any ONE letter of
# those words, so a look-alike letter cannot hide a noun (ev<Cyrillic e>nt). Pure, never raises. The channel
# plugins and the non-mail servers stay out, as in mail_tool_action.
# Twin: calendarLikeTool in scripts/email-send-gate.mjs.
_CALENDAR_TOOL_NOUNS = ("calendar", "event", "invite", "meeting", "attendee", "guest", "appointment")


def _calendar_noun_pattern(word: str) -> str:
    return "".join("(?:" + c + r"|[^\x00-\x7f])" for c in word)


_CALENDAR_SERVER_RE = re.compile(_calendar_noun_pattern("calendar"))
_CALENDAR_TOOL_RE = re.compile("|".join(_calendar_noun_pattern(w) for w in _CALENDAR_TOOL_NOUNS))


def calendar_like_tool(tool_name) -> bool:
    name = tool_name if isinstance(tool_name, str) else ""
    parts = name.split("__")
    if len(parts) < 3 or parts[0].lower() != "mcp" or _CHANNEL_PLUGIN_RE.match(name):
        return False
    if _NON_MAIL_SERVER_RE.match(name[5:]):
        return False
    tool = "__".join(parts[2:]).lower()
    return bool(_CALENDAR_SERVER_RE.search(parts[1].lower()) or _CALENDAR_TOOL_RE.search(tool))


# Outbound-shaped operations of the multiplexed manage_email tool, in NORMALISED
# form (see manage_email_op_key): everything else it does (search, read, labels,
# trash, getAttachment...) puts no text of ours on the wire. JS twin:
# manageEmailOpOutbound in scripts/email-send-gate.mjs, bound by the manage_email_ops
# block of mail-tool-action-cases.json (card 2f835ee4 r5).
MANAGE_EMAIL_OUTBOUND_OPS = frozenset({"send", "reply", "replyall", "forward"})

# Explicit ASCII whitespace, NOT str.strip(): Python's strip() and JS trim() take
# different sets (NBSP, U+001C-1F, U+FEFF...), and the two twins must agree.
_ASCII_WS = " \t\r\n\f\v"
# Explicit code-point set for the "nothing but blank" part of manage_email_op_closed
# (E2). Spelled out, NOT str.isspace()/strip(): the JS twin carries the identical
# literal list. ASCII " \t\r\n\f\v", U+001C-U+001F, U+0085, U+00A0, U+1680, U+2000-U+200B,
# U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF. manage_email_op_key and
# manage_email_op_outbound keep the ASCII-only rule.
_CLOSED_BLANK_CHARS = (
    " \t\r\n\f\v"
    "\u001c\u001d\u001e\u001f\u0085\u00a0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u200b"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)
_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
_OP_SEPARATORS = {ord("-"): None, ord("_"): None}


def manage_email_op_key(op) -> str:
    """The normalised form of a manage_email `operation`: ASCII-whitespace strip,
    ASCII lower-case, every "-" and "_" removed ("Reply-All" and "reply_all" both
    give "replyall"). A non-ASCII character is never folded to ASCII (a Cyrillic
    "a" stays a Cyrillic "a"). "" for anything that is not a string. Pure, never raises."""
    if not isinstance(op, str):
        return ""
    return op.strip(_ASCII_WS).translate(_ASCII_LOWER).translate(_OP_SEPARATORS)


def manage_email_op_outbound(op) -> bool:
    """Is this manage_email `operation` an outbound one (send, reply, reply all,
    forward)? EXACT match on the normalised key, so "reply_all_settings" or
    "forwarding_rules" are not. The caller owns the policy for a missing or
    non-string operation; here it is simply not outbound. Pure, never raises."""
    return manage_email_op_key(op) in MANAGE_EMAIL_OUTBOUND_OPS


def manage_email_op_closed(op) -> bool:
    """The ONE fail-closed rule for a manage_email `operation` (card d8d3441e): True
    when the operation is outbound OR cannot be read (not a str, or empty after the
    normalisation), because that is the case where nobody can prove it is not a send.
    Shared by the approval gate and the copy gate; JS twin manageEmailOpClosed in
    scripts/email-send-gate.mjs. Pure, never raises."""
    if not isinstance(op, str):
        return True
    key = manage_email_op_key(op)
    return key == "" or key in MANAGE_EMAIL_OUTBOUND_OPS or op.strip(_CLOSED_BLANK_CHARS) == ""


def _stored_content_reason(tool_name: str, tool_input: dict):
    """Why a send by the action classifier cannot be anchored, or None (G5).
    A send of a stored draft (a draft word in the action, or a draft id in the
    input) puts the DRAFT's content on the wire, which this hook never sees:
    a body in the same call is not what goes out, so it must not be what is
    approved. A call with no text at all has nothing to anchor either."""
    words = [w for seg in tool_name.split("__")[2:] for w in _action_words(seg)]
    names_draft = any(w in ("draft", "drafts") or (w.endswith(("draft", "drafts")) and _mail_verb(w))
                      for w in words)
    keys = {re.sub(r"[^a-z0-9]", "", str(k).lower()) for k in tool_input}
    if names_draft or keys & {"draftid", "draftids"}:
        return ("a kuldendo level egy mentett piszkozat (draftId), a tartalma nincs a hivasban "
                "-- a hook nem latja, mi menne ki")
    if not collect_mcp_body(tool_input).strip():
        return "a level tartalma nincs a hivasban -- a hook nem latja, mi menne ki"
    return None


# --- graph-mail forward (graph-forward N2: spec B, C, D; spec-delta KA-KF) ----
# `npx tsx scripts/graph-mail.ts forward --id I --to T --orig-subject S` plus ONE
# comment source: (a) `--comment C`, or (b) `--comment-file <ROOT>/<NAME>
# --comment-sha256 <hex>`. The general extractor above never read --comment, so
# a forward had no text and no recipient anchor; and a forward is not a send:
# the recipient gets SOMEONE ELSE's letter, with our comment on top. So it gets
# its own reader, and it is deliberately narrow, because the approval gate
# applies its rules at EVERY level, before the level is even read:
#   - one simple command, run exactly as `npx tsx <path>/graph-mail.ts forward`
#     or `tsx <path>/graph-mail.ts forward` (B2). No `$`, backtick or backslash
#     anywhere (B3): with those gone, and with no operator, glob, `#` or
#     newline outside quotes, the only quoting left is plain '...' and "...",
#     where shlex and bash split a command into the same words;
#   - every flag once, as its own token, never --flag=value, nothing unknown and
#     nothing positional; --cc, --bcc, --attach and --html are refused by name
#     (B1, B3); the recipient is one plain @fireeng.hu address (D1);
#   - each flag's value as the extractor's regex reads it must equal the shlex
#     token (B4): where the two parsers disagree, so may bash, and a letter must
#     not go to an address the gate did not look at.
# The reader REFUSES (reason) rather than approximates: the caller denies.
# Since r3 (Brainy 3092) this reader is the `forward` verb of the whitelist grammar
# further down (classify_graph_mail), which both gates ask FIRST; a comment may no
# longer hold a newline, inline or in a file-form command.
FORWARD_COMMENT_FILE = 1  # the CLI's gate probe (E6, KE2) asks for this capability
SEND_BODY_FILE = 1  # the same for `send --body-file` + `--body-sha256` (r3): read by the strict outbox reader
FORWARD_COMMENT_MAX_BYTES = 16384

try:
    _REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
except NameError:  # source exec'd without a file (the parity test's mutation harness)
    _REPO_ROOT = None
_FWD_MENTION_CLI = re.compile(r"graph-mail", re.I)
# Outside quotes, the rest of a forward command may hold only these (plus space,
# TAB and the two quote characters): no operator, redirect, glob, `#`, `~`, `!`,
# brace or newline, and nothing non-ASCII.
_FWD_BARE_OK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/@+=,:%-")
_FWD_FLAGS = ("--id", "--to", "--comment", "--comment-file", "--comment-sha256", "--orig-subject")
_FWD_REFUSED_FLAGS = ("--cc", "--bcc", "--attach", "--html")
# B4: the extractor's own regex shape (collect_bash_recipients / collect_bash_body),
# over every flag a forward has or must not have, each flag scanned ON ITS OWN, as
# the extractor scans --to/--cc/--bcc apart from --body/--subject. So a flag
# written inside another value (`--comment 'x --to evil@evil.com'`) is seen
# too, and it is a disagreement with the shlex words, not a hidden extra.
_FWD_REGEX_FLAGS = ("comment-sha256", "comment-file", "orig-subject", "comment", "subject", "body",
                    "attach", "html", "bcc", "cc", "to", "id")
_FWD_REGEX = tuple((f, re.compile(r"--" + re.escape(f) + r"[= ]+(\"([^\"]*)\"|'([^']*)'|(\S+))"))
                   for f in _FWD_REGEX_FLAGS)
_GRAPH_MESSAGE_ID = re.compile(r"[A-Za-z0-9_=+/-]{16,512}\Z")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}\Z")
_OUTBOX_ROOT_RE = re.compile(r"/[A-Za-z0-9._/-]+\Z")
_OUTBOX_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_LOCAL_PART_RE = re.compile(r"[A-Za-z0-9._+-]{1,64}\Z")
_ASCII_DOMAIN_RE = re.compile(r"[A-Za-z.]+\Z")
# KB7: a CLOSED list of code points, the same list in the CLI
# (src/graph-forward-comment-file.ts), written as numbers and not as Unicode
# categories, so the two runtimes' Unicode versions cannot disagree. TAB and LF
# are allowed; CR, the other C0/C1 controls, DEL, zero-width and bidi controls,
# the line/paragraph separators and U+FEFF (a BOM too) are not.
_FWD_FORBIDDEN_RANGES = ((0x00, 0x08), (0x0B, 0x1F), (0x7F, 0x9F), (0x200B, 0x200F),
                         (0x2028, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069), (0xFEFF, 0xFEFF))
_FWD_FORBIDDEN = frozenset(cp for lo, hi in _FWD_FORBIDDEN_RANGES for cp in range(lo, hi + 1))


def forward_recipient_ok(addr) -> bool:
    """Spec D1, the Python twin of isForwardRecipient (src/graph-forward-validate.ts):
    one plain `local@fireeng.hu`, ASCII only; the local part 1-64 of
    [A-Za-z0-9._+-], no leading or trailing dot, no `..`; the domain exactly
    fireeng.hu up to ASCII case. The ASCII test comes BEFORE the case fold, so a
    non-ASCII lookalike cannot fold into the real domain."""
    if not isinstance(addr, str) or addr.count("@") != 1:
        return False
    local, domain = addr.split("@")
    if not _LOCAL_PART_RE.match(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    return bool(_ASCII_DOMAIN_RE.match(domain)) and domain.lower() == "fireeng.hu"


_BARE_LOCAL_RE = re.compile(r"[A-Za-z0-9._+-]{1,64}\Z")
_BARE_DOMAIN_RE = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def bare_address_ok(addr) -> bool:
    """Card efa58ad2 (S2), the twin of isBareAddress (src/graph-forward-validate.ts):
    one `local@domain`, ASCII only; the local part 1-64 of [A-Za-z0-9._+-] without a
    leading or trailing dot or `..`; the domain at least two dot-separated ASCII
    labels, none starting or ending with a hyphen."""
    if not isinstance(addr, str) or len(addr) > 254 or addr.count("@") != 1:
        return False
    local, domain = addr.split("@")
    if not _BARE_LOCAL_RE.match(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    return bool(_BARE_DOMAIN_RE.match(domain))


def bare_address_list_ok(value) -> bool:
    """The twin of isBareAddressList: a comma-separated list of bare addresses and
    nothing else (no display name, quote, angle bracket, comment, semicolon,
    whitespace or empty element). Shared vectors: graph-bare-recipient-cases.json.
    The CLI splits on ',' and the gate reads the same string with getaddresses; on
    a list that passes this test the two readings are the same set of mailboxes."""
    return isinstance(value, str) and value != "" and all(bare_address_ok(a) for a in value.split(","))


def graph_message_id_ok(mid) -> bool:
    """Spec E2, the twin of isGraphMessageId: 16-512 of [A-Za-z0-9_=+/-]."""
    return isinstance(mid, str) and bool(_GRAPH_MESSAGE_ID.match(mid))


def _forbidden_codepoint(text: str):
    """(1-based position, code point) of the first KB7 character, or None."""
    for i, ch in enumerate(text):
        if ord(ch) in _FWD_FORBIDDEN:
            return i + 1, ord(ch)
    return None


# --- graph-mail whitelist grammar (graph-forward r3, Brainy 3092 and 3094) ---------
# ONE function, classify_graph_mail, which BOTH gates call before any send classifier
# and before any level, standing-list or approval branch. It replaces the heuristics
# of review rounds 1 and 2 (raw-word scans, wrapper recursion, reader lists), which
# tried to guess what a shell would do with a command and were beaten twice (B1, X1).
# A whitelist does not guess: a command that mentions graph-mail passes only when its
# TEXT is provably simple, and everything else is denied at every level.
#
# The decision, in order:
#   1. no "graph-mail" in the text (any case, any path): "none", and the old
#      classifiers decide exactly as before;
#   2. NUL, CR, LF, `$`, backtick or backslash anywhere: deny. With these gone, the
#      two quote kinds have no escape in them, so the quote state is unambiguous and
#      shlex and bash cut a command into the same words;
#   3. outside quotes only plain safe characters (_FWD_BARE_OK, blank, TAB, the
#      quotes): no `# ; & | < > ( ) { } * ? [ ] ~ !`, nothing non-ASCII; an
#      unterminated quote: deny;
#   4. the head word is one of a CLOSED read-only list (cat grep head tail wc ls,
#      Brainy 3094), bare or exactly /bin/<name> or /usr/bin/<name> (B3, any other
#      path is no reader; no alias is resolved): "read". Only the program is trusted here, steps 2 and 3 already
#      removed everything that could chain, redirect or substitute;
#   5. any other head must be exactly `[npx] tsx <path>/graph-mail.ts <verb>` with a
#      bare literal verb (verify, list, show, send, forward, dmarc-sweep), and the rest must fit
#      that verb's closed flag table, each flag once, as its own token, never
#      --flag=value, nothing unknown, nothing positional; for send and forward the
#      regex reading and the shlex reading of every value must be the same;
#   6. anything else: deny.
# Kinds: "none", "read", "send", "forward", "deny". fields: the parsed forward (the
# comment already read, once) or the parsed send (no file is read here: the body file
# is read by collect_bash_body, by the ONE strict reader). reason: why a deny is one,
# never quoting a comment or a body.
_GM_BANNED = (("\x00", "NUL"), ("\r", "CR"), ("\n", "ujsor"),
              # card 4407c5bb (N3): the rest of the line-break set of header_injection_reason (VT, FF, FS, GS, RS, NEL,
              # LS, PS): a command text with one of them is a header line break once the CLI value reaches a header.
              ("\x0b", "VT (fuggoleges tab)"), ("\x0c", "FF (lapdobas)"), ("\x1c", "FS"), ("\x1d", "GS"),
              ("\x1e", "RS"), ("\x85", "NEL (U+0085)"), (chr(0x2028), "LS (U+2028)"), (chr(0x2029), "PS (U+2029)"),
              ("$", "dollarjel ($: valtozo vagy parancs-behelyettesites)"),
              ("`", "backtick (parancs-behelyettesites)"), ("\\", "backslash"))
_GM_READ_HEADS = frozenset(("cat", "grep", "head", "tail", "wc", "ls"))
_GM_FIRST_WORD = re.compile(r"[ \t]*([A-Za-z0-9._/-]+)(?=[ \t]|\Z)")
# B3 (Brainy): a reader head counts ONLY as the bare name or exactly /bin/<name> or
# /usr/bin/<name>; every other path (./x/grep, x/cat, /opt/bin/grep) is no reader.
_GM_READ_PATHS = frozenset(p + n for n in _GM_READ_HEADS for p in ("/bin/", "/usr/bin/"))
# Q2: the CLI path is exactly scripts/graph-mail.ts or <repo>/scripts/graph-mail.ts, the
# repo derived from this file's own place (never hardcoded).
_GM_CLI_PATHS = frozenset(("scripts/graph-mail.ts",) + (
    (_REPO_ROOT + "/scripts/graph-mail.ts",) if _REPO_ROOT else ()))
_GM_HEAD_RE = re.compile(
    r"^[ \t]*(?:npx[ \t]+)?tsx[ \t]+((?:[A-Za-z0-9._/-]*/)?graph-mail\.ts)[ \t]+"
    r"(verify|list|show|send|forward|dmarc-sweep)(?=[ \t]|\Z)")


def _gm_head(cmd):
    """The strict CLI head match with the Q2 path pin; None for any other path."""
    m = _GM_HEAD_RE.search(cmd)
    return m if m and m.group(1) in _GM_CLI_PATHS else None


_GM_FLAGS = {
    "list": {"--unread": 0, "--top": 1, "--folder": 1, "--since": 1},
    "show": {"--id": 1},
    "dmarc-sweep": {"--dry": 0},
    "send": {"--to": 1, "--cc": 1, "--subject": 1, "--body": 1, "--body-file": 1,
             "--body-sha256": 1, "--html": 0, "--attach": 1, "--render": 1},
}
_GM_REFUSED = {"send": ("--bcc",)}
# The extractor's own regex shape over the value flags of a send (collect_bash_recipients,
# collect_bash_body, collect_bash_attachments), each flag scanned ON ITS OWN.
_GM_SEND_REGEX_FLAGS = ("body-sha256", "body-file", "body", "subject", "attach", "bcc", "cc", "to", "render")
# Card ff0a0d2a: the one render mode of --render (graph-mail.ts send); the CLI turns the hash-checked body
# into HTML itself. Anything else, or --render together with --html, is a deny.
_GM_RENDER_MODES = ("lines-v1",)
_GM_SEND_REGEX = tuple((f, re.compile(r"--" + re.escape(f) + r"[= ]+(\"([^\"]*)\"|'([^']*)'|(\S+))"))
                       for f in _GM_SEND_REGEX_FLAGS)
_GM_HTML_SWITCH = re.compile(r"(?:^|[ \t'\"])--html(?=$|[ \t'\"=])")
_GM_TOP_RE = re.compile(r"[0-9]{1,3}\Z")
# Same shapes as parseSince in src/graph-mail.ts: a date, or a time with Z / +HH:MM / -HH:MM.
_GM_SINCE_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}(?::[0-9]{2})?(?:Z|[+-][0-9]{2}:[0-9]{2}))?\Z")
GM_HELP = ("Helyes alakok (egy sorban, `npx tsx scripts/graph-mail.ts` utan, operator, valtozo es "
           "ujsor nelkul): verify | list [--unread] [--top N] [--since YYYY-MM-DD|ISO-ido Z vagy +HH:MM] "
           "[--folder inbox|sentitems|dmarc] | show --id <id> | dmarc-sweep [--dry] | "
           "send --to <cim> --subject '<targy>' --body '<egysoros szoveg>' [--cc <cim>] [--html | --render lines-v1] "
           "[--attach '<abszolut ut>'] (vagy --body-file <kimeno-mappa>/<nev> --body-sha256 <hex> a --body "
           "helyett) | forward --id <id> --to <cim>@fireeng.hu --comment-file <kimeno-mappa>/<nev> "
           "--comment-sha256 <hex> --orig-subject '<targy>' (vagy --comment '<egysoros szoveg>'). "
           "A graph-mail fajlt csak cat, grep, head, tail, wc es ls olvashatja, operator nelkul.")


def _gm_walk(toks, verb):
    """(vals, order, None) or (None, None, reason): the shlex words of the part after the
    verb, read against the closed flag table of that verb. A switch maps to True."""
    spec = _GM_FLAGS.get(verb, {})
    refused = _GM_REFUSED.get(verb, ())
    vals, order, i = {}, [], 0
    while i < len(toks):
        tok = toks[i]
        if tok in refused:
            return None, None, f"{tok} nem adhato a {verb} parancsnak: a boritek elterne attol, ami kimegy"
        if tok.startswith("--") and "=" in tok:
            return None, None, f"a {tok.split('=', 1)[0]}=ertek alak nem megengedett: a zaszlo es az erteke kulon szo"
        if tok not in spec:
            if tok.startswith("-"):
                return None, None, f"ismeretlen zaszlo a {verb} parancsnal: {tok[:60]!r}"
            return None, None, f"felesleges pozicionalis argumentum a {verb} parancsnal ({len(tok)} karakter)"
        if tok in vals:
            return None, None, f"a {tok} tobbszor szerepel"
        order.append(tok)
        if spec[tok] == 0:
            vals[tok] = True
            i += 1
            continue
        if i + 1 >= len(toks):
            return None, None, f"a {tok} utan nincs ertek"
        if toks[i + 1].startswith("--"):
            return None, None, f"a {tok} erteke helyen egy zaszlo all"
        vals[tok] = toks[i + 1]
        i += 2
    return vals, order, None


def _gm_send_fields(rest, vals, order):
    """(fields, None) or (None, reason) for a send whose flags walked clean."""
    for flag in ("--to", "--subject"):
        if not vals.get(flag):
            return None, f"hianyzik vagy ures a {flag}"
    if "--cc" in vals and not vals["--cc"]:
        return None, "ures a --cc"
    # Card efa58ad2 (S2): the CLI splits on ',', the gate reads with getaddresses; only a
    # bare list reads the same in both, so anything else is a deny, at every level.
    for flag in ("--to", "--cc"):
        if flag in vals and not bare_address_list_ok(vals[flag]):
            return None, (f"a {flag} csak sima cimek vesszovel elvalasztott listaja lehet (a@b.hu,c@d.hu): "
                          "megjelenitett nev, idezojel, <>, zarojel, pontosvesszo, szokoz vagy ures elem nelkul")
    has_body, has_file, has_sha = "--body" in vals, "--body-file" in vals, "--body-sha256" in vals
    if has_body and (has_file or has_sha):
        return None, "egyszerre csak egy torzs-forras lehet: --body VAGY --body-file + --body-sha256"
    if not has_body and not (has_file and has_sha):
        if has_file or has_sha:
            return None, "a --body-file es a --body-sha256 csak egyutt adhato meg"
        return None, "hianyzik a torzs: --body, vagy --body-file + --body-sha256"
    if "--attach" in vals and not vals["--attach"].startswith("/"):
        return None, ("az --attach csak abszolut utat kaphat (a kapu a fajlt a sajat munkakonyvtarabol "
                      "olvasna, a CLI a csatolmany-mappabol: a ketto nem lehet ugyanaz a fajl)")
    if "--render" in vals:
        if vals["--render"] not in _GM_RENDER_MODES:
            return None, "a --render erteke csak: " + ", ".join(_GM_RENDER_MODES)
        if "--html" in vals:
            return None, "a --render es a --html egyutt nem adhato meg"
    # B4 for a send: the extractor's regexes, value for value, against the shlex words.
    by_regex = {}
    for flag, rx in _GM_SEND_REGEX:
        for m in rx.finditer(rest):
            val = m.group(2) if m.group(2) is not None else m.group(3) if m.group(3) is not None else m.group(4)
            by_regex.setdefault("--" + flag, []).append(val)
    by_shlex = {k: [v] for k, v in vals.items() if k in {"--" + f for f in _GM_SEND_REGEX_FLAGS}}
    if by_regex != by_shlex:
        diff = sorted(k for k in set(by_regex) | set(by_shlex) if by_regex.get(k) != by_shlex.get(k))
        return None, ("a parancs ketfele olvasata elter (regex es shlex) itt: " + ", ".join(diff)
                      + " -- egy zaszlo idezojelben, osszefuzott idezet, vagy zaszlo-szoveg egy masik ertekben")
    if len(_GM_HTML_SWITCH.findall(rest)) != (1 if "--html" in vals else 0):
        return None, "a --html kapcsolo szovegben vagy idezetben is szerepel -- a ketfele olvasat elter"
    fields = {"to": vals["--to"], "cc": vals.get("--cc"), "subject": vals["--subject"],
              "html": "--html" in vals, "attach": vals.get("--attach"), "order": order,
              "render": vals.get("--render")}
    if has_body:
        fields.update(source="inline", body=vals["--body"])
        return fields, None
    sha = vals["--body-sha256"]
    if not _SHA256_HEX.match(sha):
        return None, "a --body-sha256 nem 64 kisbetus hex jel (a shasum -a 256 kimenetenek elso mezoje)"
    root = forward_outbox_root()
    name = forward_comment_name(vals["--body-file"], root)
    if name is None:
        return None, (f"a --body-file nem pontosan <kimeno-mappa>/<nev> alaku (kimeno-mappa: {root}; "
                      "nev: betu vagy szam az elejen, utana betu, szam, . _ -, legfeljebb 128 jel, .. nelkul)")
    fields.update(source="file", body_file=vals["--body-file"], body_sha256=sha, body_file_name=name)
    return fields, None


def classify_graph_mail(cmd):
    """(kind, fields, reason): see the grammar above. Pure apart from the strict forward
    reader's one read of a comment file; never raises on a string."""
    cmd = cmd if isinstance(cmd, str) else ""
    if not _FWD_MENTION_CLI.search(cmd):
        return ("none", None, None)
    for ch, what in _GM_BANNED:
        if ch in cmd:
            return ("deny", None, f"a parancsban {what} all -- a kapu igy nem tudja, mit kap a CLI")
    reason = _unquoted_reason(cmd, "a parancsban")
    if reason:
        return ("deny", None, reason)
    first = _GM_FIRST_WORD.match(cmd)
    if first and (first.group(1) in _GM_READ_HEADS or first.group(1) in _GM_READ_PATHS):
        return ("read", None, None)
    head = _gm_head(cmd)
    if not head:
        return ("deny", None, "a graph-mail-t nevezo parancs csak egyetlen egyszeru, pontosan "
                              "`npx tsx <ut>/graph-mail.ts <ige> ...` vagy `tsx <ut>/graph-mail.ts <ige> ...` "
                              "alaku parancs lehet (az ige csupasz szo), vagy cat, grep, head, tail, wc, ls "
                              "olvasas: elotte nem allhat valtozo-ertekadas, burkolo (env, sudo, bash -c), cd "
                              "vagy masik parancs, es a tsx-nek nem lehet sajat kapcsoloja")
    verb = head.group(2)
    if verb == "forward":
        fwd, reason = parse_forward_command(cmd)
        return ("forward", fwd, None) if fwd is not None else ("deny", None, reason)
    rest = cmd[head.end():]
    toks, reason = _forward_tokens(rest)
    if reason:
        return ("deny", None, reason)
    if verb == "verify":
        return ("read", None, None) if not toks else ("deny", None, "a verify nem fogad argumentumot")
    vals, order, reason = _gm_walk(toks, verb)
    if reason:
        return ("deny", None, reason)
    if verb == "list":
        if "--top" in vals and not _GM_TOP_RE.match(vals["--top"]):
            return ("deny", None, "a --top 1-3 szamjegy lehet")
        if "--since" in vals and not _GM_SINCE_RE.match(vals["--since"]):
            return ("deny", None, "a --since YYYY-MM-DD vagy ISO-ido (Z vagy +HH:MM) lehet")
        if "--folder" in vals and vals["--folder"] not in ("inbox", "sentitems", "dmarc"):
            return ("deny", None, "a --folder inbox, sentitems vagy dmarc lehet")
        return ("read", None, None)
    if verb == "show":
        if "--id" not in vals:
            return ("deny", None, "hianyzik a --id")
        if not graph_message_id_ok(vals["--id"]):
            return ("deny", None, f"a --id nem Graph-uzenetazonosito alaku ({vals['--id'][:60]!r})")
        return ("read", None, None)
    if verb == "dmarc-sweep":
        # Reads the inbox, writes only <repo>/store/dmarc-reports and moves mails into the DMARC folder:
        # it never sends, so it is no "send" and must not reach _gm_send_fields (the walk allowed only --dry).
        return ("read", None, None)
    fields, reason = _gm_send_fields(rest, vals, order)
    return ("send", fields, None) if fields is not None else ("deny", None, reason)


# --- card f2d5627b (N2): the gog Gmail CLI, a strict whitelist ------------------------------------------------
# The approval gate routes a command here when the send recogniser (outgoing-copy-gate.gog_send_invocation) says it
# sends through gog. Only ONE form is anchorable: one simple command, `gog [globals] (gmail|mail|email) send` or
# `gog send`, the mail fields --to --subject --body (required) and --cc --bcc (optional), each once, literal values,
# and only the harmless global options below. Everything else is "deny": a body file, an HTML body, an attachment,
# a reply or thread, --from / --reply-to, tracking, dry-run, a draft send -- none of them is in the envelope the
# anchor covers, so one approved letter could go out with other content.
# Literal means literal to the SHELL, not only to shlex: outside quotes only _GOG_BARE_OK may stand (no glob, brace,
# tilde, operator, redirection, comment or line break), `$` and backtick are refused everywhere, a backslash
# everywhere except inside single quotes (inside double quotes the shell drops a backslash-newline, shlex keeps it),
# and an unquoted `=` only right after an option name (`--to=x`; zsh expands a word that starts with `=`).
_GOG_BARE_OK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/@+=,:%-")
_GOG_HEAD_RE = re.compile(r"(?:gog|/[A-Za-z0-9._/-]*/gog)\Z")
_GOG_FIELDS = ("--to", "--cc", "--bcc", "--subject", "--body")
# The account and the OAuth client are not part of the anchored envelope, so the strict form sends from the default
# account only (Brainy 13105): -a/--account and --client are denied by name. Anchoring the account is a separate card.
_GOG_ACCOUNT_OPTS = ("-a", "--account", "--client")
_GOG_GLOBAL_SWITCH = ("--no-input", "-j", "--json", "-p", "--plain", "-v", "--verbose")
_GOG_OPT_NAME = re.compile(r"--?[a-z][a-z-]*\Z")
GOG_FORM = ("gog gmail send --to '<cim>' --subject '<targy>' --body '<szoveg>' [--cc '<cim>'] [--bcc '<cim>'] "
            "(a gmail helyett mail vagy email is allhat, vagy csak gog send; csak az alapfiokrol, -a/--account es "
            "--client nelkul; globalis kapcsolo csak --no-input, -j/--json, -p/--plain, -v/--verbose)")


def _gog_words(cmd: str):
    """([(raw, value), ...], None) or (None, reason): the words exactly as the shell splits them, with `$`, backtick
    and a backslash outside single quotes already refused (then a single-quoted part and a double-quoted part are
    both literal, and this splitter is the shell's)."""
    if "$" in cmd:
        return None, "a parancsban $ all (valtozo vagy behelyettesites; idezojelben is tiltott)"
    if "`" in cmd:
        return None, "a parancsban backtick all (parancs-behelyettesites; idezojelben is tiltott)"
    words, raw, val, q, started = [], [], [], None, False
    for i, ch in enumerate(cmd):
        if q == "'":
            if ch == "'":
                q = None
            else:
                val.append(ch)
            raw.append(ch)
            continue
        if q == '"':
            if ch == "\\":
                return None, "forditott perjel a dupla idezojelben (a shell maskepp olvassa, mint a kapu)"
            if ch == '"':
                q = None
            else:
                val.append(ch)
            raw.append(ch)
            continue
        if ch in " \t":
            if started:
                words.append(("".join(raw), "".join(val)))
                raw, val, started = [], [], False
            continue
        if ch in "'\"":
            q, started = ch, True
            raw.append(ch)
            continue
        if ch not in _GOG_BARE_OK:
            shown = "ujsor" if ch == "\n" else f"U+{ord(ch):04X}" if not ch.isprintable() or ord(ch) > 0x7e else repr(ch)
            return None, (f"idezojelen kivul nem megengedett karakter ({shown}, a(z) {i + 1}. helyen): egyetlen "
                          "egyszeru parancs kell, operator, atiranyitas, glob, kapcsos zarojel, tilde, megjegyzes "
                          "es ujsor nelkul")
        if ch == "=" and not _GOG_OPT_NAME.match("".join(raw)):
            return None, "idezojelen kivuli = csak egy kapcsolo neve utan allhat (--to=cim)"
        raw.append(ch)
        val.append(ch)
        started = True
    if q:
        return None, "lezaratlan idezojel"
    if started:
        words.append(("".join(raw), "".join(val)))
    return words, None


def classify_gog_mail(cmd):
    """(kind, fields, reason). kind "send" with fields {"to", "cc", "bcc", "subject", "body", "order"} (cc/bcc None
    when absent, order = the mail fields in command order), or "deny" with the reason. Never "none": the caller asks
    only about a command the recogniser already called a gog send, and a command this reader cannot see as one is a
    deny. Pure; never raises on a string."""
    import shlex
    cmd = cmd if isinstance(cmd, str) else ""
    words, reason = _gog_words(cmd)
    if reason:
        return ("deny", None, reason)
    try:
        posix = shlex.split(cmd, posix=True)
    except ValueError as exc:
        return ("deny", None, f"a parancs nem bonthato szavakra ({exc})")
    if posix != [v for _, v in words]:
        return ("deny", None, "a parancs szavai ketfelekeppen olvashatok (shlex es a kapu bontasa elter)")
    if not words or not _GOG_HEAD_RE.match(words[0][0]):
        return ("deny", None, "a parancs elso szava nem pontosan gog (vagy /abszolut/ut/gog): futtasd elotag, "
                              "burkolo (env, timeout, sudo, bash -c), ertekadas es idezojel nelkul")
    fields, order, path = {}, [], []
    i, n = 1, len(words)
    while i < n:
        raw, val = words[i]
        if val.startswith("-"):
            name, eq, inline = val.partition("=")
            if not raw.startswith(name) or not _GOG_OPT_NAME.match(name):
                return ("deny", None, f"a kapcsolo neve idezojelben vagy szokatlan alakban all ({val[:60]!r})")
            if name in _GOG_GLOBAL_SWITCH:
                if eq:
                    return ("deny", None, f"a {name} kapcsolo nem kap erteket")
                i += 1
                continue
            if name in _GOG_ACCOUNT_OPTS:
                return ("deny", None, f"a {name} nem engedett: a szigoru alak csak az alapfiokrol kuld (a fiok "
                                      "nincs a horgonyban)")
            if name not in _GOG_FIELDS:
                return ("deny", None, f"nem engedett kapcsolo: {name[:60]}")
            if path[-1:] != ["send"]:
                return ("deny", None, f"a {name} csak a send ige utan allhat")
            if eq:
                value = inline
                i += 1
            else:
                if i + 1 >= n:
                    return ("deny", None, f"a {name} utan nincs ertek")
                value = words[i + 1][1]
                if value.startswith("-"):
                    return ("deny", None, f"a {name} erteke helyen kapcsolo all (-vel kezdodo ertek)")
                i += 2
            if name in fields:
                return ("deny", None, f"a {name} tobbszor szerepel")
            if not value:
                return ("deny", None, f"ures a {name}")
            # B3 (BE r1): a single-line field never holds a line break (the 4407c5bb header rule, same class as
            # header_injection_reason); otherwise `--subject 'A<LF>B' --body C` and `--subject A --body 'B<LF>C'`
            # would share one anchor. Only --body may be multi-line.
            if name != "--body" and _HDR_LB.search(value):
                return ("deny", None, f"a {name} erteke sortorest vagy vezerlo karaktert tartalmaz (egysoros mezo)")
            fields[name] = value
            order.append(name)
            continue
        if path[-1:] == ["send"]:
            return ("deny", None, f"felesleges pozicionalis szo a send utan ({len(val)} karakter)")
        if raw != val:
            return ("deny", None, "a parancsut szava idezojelben all")
        k = len(path)
        if val.lower() in ("drafts", "draft") and k <= 1:
            return ("deny", None, "piszkozat kuldese (drafts send|post) nem horgonyozhato: a hivas csak egy "
                                  "piszkozat-azonositot visz, a cimzettet es a szoveget a kapu nem latja")
        if val != val.lower():
            return ("deny", None, f"a parancsut csak kisbetus lehet ({val[:30]!r})")
        if val == "send" or (k == 0 and val in ("gmail", "mail", "email")):
            path.append(val)
            i += 1
            continue
        return ("deny", None, "a parancsut nem gog gmail send (vagy mail send, email send, gog send)")
    if path[-1:] != ["send"]:
        return ("deny", None, "hianyzik a send ige")
    for name in ("--to", "--subject", "--body"):
        if name not in fields:
            return ("deny", None, f"hianyzik a {name}")
    return ("send", {"to": fields["--to"], "cc": fields.get("--cc"), "bcc": fields.get("--bcc"),
                     "subject": fields["--subject"], "body": fields["--body"], "order": order}, None)


def _graph_send_text(fields):
    """(text, reason) of a classified send: subject and body in the order the flags stand
    in the command, joined by LF -- the same text the general branches built for an inline
    send, so every inline anchor stays what it was. A body file is read by the ONE strict
    outbox reader (never by _read_body_file) and only once."""
    parts = []
    for flag in fields["order"]:
        if flag == "--subject":
            parts.append(fields["subject"])
        elif flag == "--body":
            parts.append(fields["body"])
        elif flag == "--body-file":
            text, reason = read_graph_body_file(fields["body_file"], fields["body_sha256"])
            if reason:
                return ("\n".join(parts), reason)
            parts.append(text)
    return ("\n".join(parts), None)


# --- B4 (Brainy): glob or quote in a script path, whatever the script is called ---------
# The whitelist above keys on the text "graph-mail"; a shell glob or a quoted/assembled
# script path (scripts/graph-mai?.ts, 'scripts/graph-mail.ts', graph-mai{l,}.ts) hides
# the name from it while the shell still runs the CLI. So BOTH gates ask this ONE
# function first, and it keys neither on the verb nor on the name: a command whose head
# is a script runner and that has a script-looking RAW word (split on blanks, no quote
# removal) with a metacharacter below is refused at every level. Fail-closed on purpose;
# beyond Brainy's list: { } $ backtick backslash (a shell-assembled path).
_B4_RUNNERS = frozenset(("tsx", "node", "npx", "bun", "deno"))
_B4_SCRIPT_WORD = re.compile(r"\.(?:ts|js|mjs|mts|cts|cjs)", re.I)
_B4_META = frozenset("*?[]'\"{}$`\\")
_B4_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def script_path_meta_reason(cmd):
    """None, or the reason a script-runner command is refused: a raw argument word that
    looks like a script path holds a glob, quote or expansion character. Pure."""
    if not isinstance(cmd, str):
        return None
    words = cmd.split()
    i = 0
    while i < len(words) and _B4_ASSIGN.match(words[i]):  # VAR=value in front of the head
        i += 1
    if i >= len(words) or words[i].rsplit("/", 1)[-1] not in _B4_RUNNERS:
        return None
    for w in words[i + 1:]:
        if _B4_SCRIPT_WORD.search(w) and any(ch in _B4_META for ch in w):
            return ("a scriptet futtato parancs egyik szavaban (" + w[:60] + ") fajlnev-minta, idezojel vagy "
                    "kiterjesztes-karakter (* ? [ ] ' \" { } $ backtick backslash) van: a kapu igy nem tudja, "
                    "melyik scriptet futtatja a shell")
    return None


def is_forward_invocation(cmd) -> bool:
    """Is this Bash command a forward, or a graph-mail command the whitelist refuses?
    Kept under its old name and call shape (the approval gate and the CLI's E6 probe
    call it); the meaning is now `kind in (forward, deny)`, so a caller that asks "must
    the strict rules judge this?" gets yes for the forward AND for everything the
    grammar cannot prove simple: the refusal reason then comes from the same place."""
    return classify_graph_mail(cmd)[0] in ("forward", "deny")


def forward_outbox_root() -> str:
    """KF1: <repo>/store/mail-outbox, from this file's own place; GRAPH_MAIL_OUTBOX_DIR
    overrides it (tests; the CLI reads the same variable). The content is bound by
    the sha256 in the command, so a moved root cannot change what goes out."""
    root = os.environ.get("GRAPH_MAIL_OUTBOX_DIR")
    if root is None:
        # no known place: "" matches no root pattern, so every file forward is refused
        return os.path.join(_REPO_ROOT, "store", "mail-outbox") if _REPO_ROOT else ""
    return root


def forward_comment_name(path, root: str):
    """KA4: the NAME when `path` is exactly <root>/<NAME>, else None."""
    if not isinstance(path, str) or not _OUTBOX_ROOT_RE.match(root or "") or not path.startswith(root + "/"):
        return None
    name = path[len(root) + 1:]
    if not _OUTBOX_NAME_RE.match(name) or ".." in name:
        return None
    return name


def _read_outbox_file(path, sha256_hex, what, file_flag, hash_flag):
    """KB1-KB10: (text, None) or (None, reason). The ONE reader both gates use, for a forward's
    comment file and (r3) a send's body file alike: `what` names the file in a reason, the two
    flags name the command words. The rules are the same for both, by construction.

    Never blocks and never follows a link: the root is checked with lstat and
    realpath, opened O_DIRECTORY|O_NOFOLLOW and pinned by (dev, ino); the file is
    opened relative to that descriptor with O_NOFOLLOW|O_NONBLOCK, and its fstat
    decides (regular, ours, one link, <= 16 KiB) BEFORE a byte is read, so a FIFO,
    a directory or a link is refused without reading. One read of at most
    16385 bytes; everything after works on those bytes only. The reason never
    carries the content: only hash prefixes, a code point and its position."""
    import stat as _stat
    root = forward_outbox_root()
    if not _OUTBOX_ROOT_RE.match(root):
        return None, f"a kimeno-mappa utja nem megengedett alaku ({root[:120]!r})"
    if not isinstance(sha256_hex, str) or not _SHA256_HEX.match(sha256_hex):
        return None, f"a {hash_flag} nem 64 kisbetus hex jel"
    name = forward_comment_name(path, root)
    if name is None:
        return None, f"a {file_flag} nem pontosan <kimeno-mappa>/<nev> alaku (kimeno-mappa: {root})"
    try:
        st_root = os.lstat(root)
    except FileNotFoundError:
        return None, f"a kimeno-mappa hianyzik ({root}); egyszer letre kell hozni 0700-as joggal"
    except OSError as exc:
        return None, f"a kimeno-mappa nem vizsgalhato ({root}: {exc.strerror or exc})"
    if _stat.S_ISLNK(st_root.st_mode):
        return None, f"a kimeno-mappa symlink ({root})"
    if not _stat.S_ISDIR(st_root.st_mode):
        return None, f"a kimeno-mappa nem konyvtar ({root})"
    if st_root.st_uid != os.geteuid():
        return None, f"a kimeno-mappa nem a futo felhasznaloe ({root})"
    if st_root.st_mode & 0o022:
        return None, f"a kimeno-mappa csoport- vagy mindenki-irhato ({root}, {oct(st_root.st_mode & 0o777)})"
    if os.path.realpath(root) != root:
        return None, f"a kimeno-mappa utjaban symlink van (realpath: {os.path.realpath(root)})"
    if os.open not in os.supports_dir_fd:
        return None, "a Python itt nem tud konyvtar-leirohoz kepest megnyitni (dir_fd) -- fail-closed"
    rootfd = fd = None
    try:
        try:
            rootfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            return None, f"a kimeno-mappa nem nyithato meg ({exc.strerror or exc})"
        st_fd = os.fstat(rootfd)
        if (st_fd.st_dev, st_fd.st_ino) != (st_root.st_dev, st_root.st_ino):
            return None, "a kimeno-mappa megvaltozott a vizsgalat kozben"
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=rootfd)
        except FileNotFoundError:
            return None, f"a {what} nem letezik ({name})"
        except OSError as exc:
            return None, f"a {what} nem nyithato meg symlink-kovetes nelkul ({name}: {exc.strerror or exc})"
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            return None, f"a {what} nem rendes fajl ({name})"
        if st.st_uid != os.geteuid():
            return None, f"a {what} nem a futo felhasznaloe ({name})"
        if st.st_nlink != 1:
            return None, f"a {what}nak tobb hard linkje van ({name}, nlink={st.st_nlink})"
        if st.st_size > FORWARD_COMMENT_MAX_BYTES:
            return None, f"a {what} nagyobb, mint {FORWARD_COMMENT_MAX_BYTES} bajt ({st.st_size})"
        chunks, total = [], 0
        while total <= FORWARD_COMMENT_MAX_BYTES:
            chunk = os.read(fd, FORWARD_COMMENT_MAX_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
    finally:
        for d in (fd, rootfd):
            if d is not None:
                os.close(d)
    if len(data) > FORWARD_COMMENT_MAX_BYTES:
        return None, f"a {what} nagyobb, mint {FORWARD_COMMENT_MAX_BYTES} bajt"
    got = hashlib.sha256(data).hexdigest()
    if got != sha256_hex:
        return None, (f"a {what} sha256-ja nem egyezik a {hash_flag} ertekevel "
                      f"(vart {sha256_hex[:16]}..., kapott {got[:16]}...)")
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        return None, f"a {what} nem ervenyes UTF-8 (a(z) {exc.start + 1}. bajtnal)"
    bad = _forbidden_codepoint(text)
    if bad:
        return None, f"tiltott karakter a {what}ban: U+{bad[1]:04X} a(z) {bad[0]}. karakternel"
    if not text.strip():
        return None, f"a {what} ures vagy csak whitespace"
    return text, None


def read_forward_comment_file(path: str, sha256_hex: str):
    """The comment file of a forward (--comment-file + --comment-sha256)."""
    return _read_outbox_file(path, sha256_hex, "komment-fajl", "--comment-file", "--comment-sha256")


def read_graph_body_file(path: str, sha256_hex: str):
    """The body file of a graph-mail send (--body-file + --body-sha256), r3: the SAME reader."""
    return _read_outbox_file(path, sha256_hex, "torzs-fajl", "--body-file", "--body-sha256")


def _unquoted_reason(text: str, where: str):
    """Why `text` is not simple enough, or None. Outside quotes only _FWD_BARE_OK, space
    and TAB may stand, and a quote must be closed. Run AFTER `$`, backtick and backslash
    are refused: the two quote kinds then have no escape in them, so the state machine
    below is exactly the shell's (single quotes literal, double quotes literal too)."""
    q = None
    for i, ch in enumerate(text):
        if q:
            if ch == q:
                q = None
            continue
        if ch in "'\"":
            q = ch
        elif ch not in " \t" and ch not in _FWD_BARE_OK:
            shown = "ujsor" if ch == "\n" else f"U+{ord(ch):04X}" if not ch.isprintable() or ord(ch) > 0x7e else repr(ch)
            return (f"idezojelen kivul nem megengedett karakter ({shown}, a(z) {i + 1}. helyen {where}): "
                    "egyetlen egyszeru parancs lehet, operator, atiranyitas, glob, megjegyzes (#) es ujsor nelkul")
    if q:
        return "lezaratlan idezojel"
    return None


def _forward_tokens(rest: str):
    """(tokens, None) or (None, reason) for the part after the verb. Outside quotes
    only _FWD_BARE_OK, space and TAB may stand; with `$`, backtick and backslash
    already refused, shlex then splits it into the words bash would pass."""
    reason = _unquoted_reason(rest, "a parancs-ige utan")
    if reason:
        return None, reason
    import shlex
    try:
        lex = shlex.shlex(rest, posix=True)
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex), None
    except ValueError as exc:
        return None, f"a parancs nem bonthato szavakra ({exc})"


def parse_forward_command(cmd: str):
    """(fields, None) or (None, reason) for a forward command (spec B1-B5, KA1-KA5,
    KB via read_forward_comment_file). fields: id, to, subject, comment, source
    ("inline" | "file"), comment_sha256 (of the comment's UTF-8 bytes), comment_file
    (the NAME, file source only). The reason never quotes the comment."""
    for ch, what in _GM_BANNED:  # r3: LF is banned too, a comment is ONE line
        if ch in cmd:
            return None, f"a tovabbito parancsban {what} all -- a kapu igy nem tudja, mit kap a CLI"
    head = _gm_head(cmd)
    if not head or head.group(2) != "forward":
        return None, ("a tovabbitas csak egyetlen egyszeru parancs lehet, pontosan "
                      "`npx tsx <ut>/graph-mail.ts forward ...` vagy `tsx <ut>/graph-mail.ts forward ...` "
                      "alakban: elotte nem allhat valtozo-ertekadas, burkolo (env, sudo, bash -c), cd vagy "
                      "masik parancs, es a tsx-nek nem lehet sajat kapcsoloja")
    toks, reason = _forward_tokens(cmd[head.end():])
    if reason:
        return None, reason
    vals = {}
    i = 0
    while i < len(toks):
        tok = toks[i]
        if tok in _FWD_REFUSED_FLAGS:
            return None, f"{tok} nem adhato tovabbitasnal: egy level egy cimzettnek megy, cc, bcc, csatolmany es HTML nelkul"
        if "=" in tok and tok.startswith("--"):
            return None, f"a {tok.split('=', 1)[0]}=ertek alak nem megengedett: a zaszlo es az erteke kulon szo"
        if tok not in _FWD_FLAGS:
            if tok.startswith("-"):
                return None, f"ismeretlen zaszlo: {tok[:60]!r}"
            return None, f"felesleges pozicionalis argumentum ({len(tok)} karakter)"
        if tok in vals:
            return None, f"a {tok} tobbszor szerepel"
        if i + 1 >= len(toks):
            return None, f"a {tok} utan nincs ertek"
        val = toks[i + 1]
        if val.startswith("--"):
            return None, f"a {tok} erteke helyen egy zaszlo all"
        vals[tok] = val
        i += 2
    # B4: the extractor's regex, value for value, against the shlex words.
    by_regex = {}
    for flag, rx in _FWD_REGEX:
        for m in rx.finditer(cmd[head.end():]):
            val = m.group(2) if m.group(2) is not None else m.group(3) if m.group(3) is not None else m.group(4)
            by_regex.setdefault("--" + flag, []).append(val)
    by_shlex = {k: [v] for k, v in vals.items()}
    if by_regex != by_shlex:
        diff = sorted(k for k in set(by_regex) | set(by_shlex) if by_regex.get(k) != by_shlex.get(k))
        return None, ("a parancs ketfele olvasata elter (regex es shlex) itt: " + ", ".join(diff)
                      + " -- egy zaszlo idezojelben, osszefuzott idezet, vagy zaszlo-szoveg egy masik ertekben")
    for flag in ("--id", "--to", "--orig-subject"):
        if flag not in vals:
            return None, f"hianyzik a {flag}"
    has_inline = "--comment" in vals
    has_file = "--comment-file" in vals
    has_hash = "--comment-sha256" in vals
    if has_inline and (has_file or has_hash):
        return None, "egyszerre csak egy komment-forras lehet: --comment VAGY --comment-file + --comment-sha256"
    if not has_inline and not (has_file and has_hash):
        if has_file or has_hash:
            return None, "a --comment-file es a --comment-sha256 csak egyutt adhato meg"
        return None, "hianyzik a komment: --comment, vagy --comment-file + --comment-sha256"
    if not graph_message_id_ok(vals["--id"]):
        return None, f"a --id nem Graph-uzenetazonosito alaku ({vals['--id'][:60]!r})"
    if not forward_recipient_ok(vals["--to"]):
        return None, (f"a --to nem egyetlen, sima @fireeng.hu cim ({vals['--to'][:80]!r}): "
                      "tovabbitas csak egy @fireeng.hu cimzettnek mehet")
    fields = {"id": vals["--id"], "to": vals["--to"], "subject": vals["--orig-subject"]}
    if has_inline:
        comment = vals["--comment"]
        bad = _forbidden_codepoint(comment)
        if bad:
            return None, f"tiltott karakter a --comment ertekeben: U+{bad[1]:04X} a(z) {bad[0]}. karakternel"
        if not comment.strip():
            return None, "a --comment ures vagy csak whitespace"
        fields.update(comment=comment, source="inline",
                      comment_sha256=hashlib.sha256(comment.encode("utf-8")).hexdigest())
        return fields, None
    sha = vals["--comment-sha256"]
    if not _SHA256_HEX.match(sha):
        return None, "a --comment-sha256 nem 64 kisbetus hex jel (a shasum -a 256 kimenetenek elso mezoje)"
    root = forward_outbox_root()
    name = forward_comment_name(vals["--comment-file"], root)
    if name is None:
        return None, (f"a --comment-file nem pontosan <kimeno-mappa>/<nev> alaku (kimeno-mappa: {root}; "
                      "nev: betu vagy szam az elejen, utana betu, szam, . _ -, legfeljebb 128 jel, .. nelkul)")
    comment, reason = read_forward_comment_file(vals["--comment-file"], sha)
    if reason:
        return None, reason
    fields.update(comment=comment, source="file", comment_sha256=sha, comment_file=name)
    return fields, None


def forward_envelope(cmd: str):
    """The approval gate's envelope for a forward (spec C1, KC1-KC2). The anchor
    covers to, cc, text (the comment) and forward {message_id, subject}; the other
    comment_* keys are for the summary and the trace only -- content_anchor takes
    an explicit field list, so they never reach the hash. A refused forward has
    no `forward` key and carries the reason; the caller denies at every level."""
    fwd, reason = parse_forward_command(cmd)
    if reason:
        return {"to": [], "cc": [], "bcc": [], "text": "", "unreadable_reason": reason}
    return forward_envelope_from_fields(fwd)


def forward_envelope_from_fields(fwd: dict):
    """The envelope of a forward the grammar already parsed (the comment file is read ONCE,
    by classify_graph_mail; a gate that has the fields must not open the file again)."""
    env = {"to": [fwd["to"]], "cc": [], "bcc": [], "text": fwd["comment"], "unreadable_reason": None,
           "forward": {"message_id": fwd["id"], "subject": fwd["subject"]},
           "comment_source": fwd["source"], "comment_sha256": fwd["comment_sha256"]}
    if fwd["source"] == "file":
        env["comment_file"] = fwd["comment_file"]
    return env


# CONNMAILGATE1224: the input fields of the connectors.hu letter senders, from their own schema.
CONNECTORS_LETTER_FIELDS = {
    "icloud": frozenset({"to", "cc", "subject", "body", "attach_from"}),
    "outlook": frozenset({"to", "cc", "bcc", "subject", "body", "bodyType", "saveToSentItems"}),
}


def _attach_from_note(value):
    """(note, reason) of an iCloud attach_from: the existing letter whose attachments go on. The values are
    JSON-quoted, so a folder name cannot continue the sentence the owner reads."""
    if not isinstance(value, dict) or set(value) - {"folder", "uid", "parts"}:
        return None, "az attach_from nem csak a folder, uid es parts mezobol all"
    folder, uid, parts = value.get("folder"), value.get("uid"), value.get("parts")
    if folder is not None and not isinstance(folder, str):
        return None, "az attach_from folder mezoje nem szoveg"
    if isinstance(uid, bool) or not re.fullmatch(r"[1-9][0-9]*", str(uid)):
        return None, "az attach_from uid mezoje nem pozitiv egesz szam"
    if parts is not None and not (isinstance(parts, list) and all(isinstance(p, str) for p in parts)):
        return None, "az attach_from parts mezoje nem szovegek listaja"
    source = json.dumps({"folder": folder or "INBOX", "uid": str(uid), "parts": "mind" if parts is None else parts},
                        ensure_ascii=False, sort_keys=True)
    return f"egy MEGLEVO level melleklete megy tovabb, a mellekletet a kapu NEM latta: {source}", None


def _connectors_letter_envelope(kind: str, tool_name: str, ti: dict):
    """(reason, extra) for a connectors.hu letter: what changes the letter beyond the flat fields joins the
    anchor (extra) in fields the owner's summary already shows; anything it cannot carry is a reason."""
    extra = {"sender_tool": str(tool_name)}
    if not any(x.strip() for x in collect_mcp_recipients(ti)[0]):
        return "nincs cimzett a to mezoben", extra
    unknown = sorted(str(k) for k, v in ti.items() if k not in CONNECTORS_LETTER_FIELDS[kind] and v not in (None, ""))
    if unknown:
        return (f"a hivasban ennek az eszkoznek nem ismert mezo van ({', '.join(unknown)}) -- "
                "a kapu nem tudja, mit valtoztat a levelen"), extra
    notes = []
    if kind == "icloud" and ti.get("attach_from") is not None:
        note, reason = _attach_from_note(ti["attach_from"])
        if reason:
            return reason, extra
        notes.append(note)
    if kind == "outlook":
        if ti.get("bodyType") not in (None, "", "Text", "HTML"):
            return "a bodyType csak Text vagy HTML lehet", extra
        if ti.get("bodyType") == "HTML":
            extra["body_format"] = "HTML"
        if ti.get("saveToSentItems") not in (None, "") and not isinstance(ti["saveToSentItems"], bool):
            return "a saveToSentItems csak true vagy false lehet", extra
        if ti.get("saveToSentItems") is False:
            notes.append("a level NEM kerul az elkuldott elemek koze (saveToSentItems: false)")
    if notes:
        # mcp_op also keeps the letter off the standing list: the gate has not seen all of it.
        extra["mcp_op"] = "kuldes; " + "; ".join(notes)
    return None, extra


def collect_email_envelope(tool_name: str, tool_input: dict):
    """PR2 entry point: one dict for the recipient+content hash anchor (to/cc/bcc/text), built from the
    SAME collectors the copy gate runs (no second extraction implementation).
    Returns {"to", "cc", "bcc", "text", "unreadable_reason"}; text is the combined
    subject+body exactly as the copy gate audits it. On the Bash path the dict
    also carries "html_sha256" and "attachments" when the command names them
    (EMAILHTMLHORGONY929). The CALLER decides policy
    (e.g. an empty recipient list on a send is itself grounds to deny)."""
    html_sha256, attachments, harder = None, [], {}
    render = None  # card ff0a0d2a: set on a graph-mail send that delivers the body as HTML, else the key stays out
    # A prefixed name (mcp__gmail__v2_reply_all) is extracted like the bare one.
    # The `email__messages` multiplexer carries the envelope FLAT (to, cc, bcc,
    # subject, body), exactly like a send_email tool, so it is read on the flat
    # path. Without this it would land in the `else` branch below and every send
    # on it would be denied as "not a mail tool" -- safe, but unusable: no
    # approval could ever let the letter through (EMAILMESSAGESMUX1108).
    if classify_mail_tool(tool_name) in ("send_email", "connector_send") or is_email_messages_mux(tool_name):
        ti = tool_input if isinstance(tool_input, dict) else {}
        if ms365_tool_kind(tool_name) == "send":
            # A Graph send, decided by NAME alone (MS365MAIL1024 round 2): a non-Graph
            # mail tool with an object `body` keeps its flat path below, and a Graph
            # send with no Graph shape (no body, a MIME string body, a non-list
            # top-level toRecipients, a lone top-level Subject) still lands here --
            # strictly read, so the anchor covers it or the caller denies, instead
            # of sliding to the flat path where its recipients were never seen.
            to, cc, bcc, text, reason = ms365_send_fields(ti, tool_name)
            # Card 4407c5bb (N2): a header-injected or raw-MIME send has no envelope an approval could anchor.
            reason = reason or header_injection_reason(tool_name, tool_input)
            return {"to": to, "cc": cc, "bcc": bcc, "text": text, "unreadable_reason": reason}
        text = collect_mcp_body(ti, tool_name)
        to, cc, bcc, reason = collect_mcp_recipients(ti)
        # A connector reply/forward addresses the ORIGINAL message: its
        # recipient is fixed by messageId, not by a `to` field, so the id is
        # the recipient anchor (GMAILCONNECTOR914). Same bytes-exact rule as
        # the addresses: an approval for one message cannot answer another.
        # LEVELKAPUGOOGLE1201 (v1.56.0): the forward's original, replyAll, the reply_all/forward op,
        # MCP attachments and inline images join the anchor; see connector_anchor_extras.
        to, attachments, harder, extras_reason = connector_anchor_extras(tool_name, ti, to)
        reason = reason or extras_reason
        if is_harder_mail_tool(tool_name):
            to, reason, extra = _harder_send_envelope(ti, to, reason)
            harder.update(extra)
        letter = connectors_letter_kind(tool_name)
        if letter:
            why, extra = _connectors_letter_envelope(letter, tool_name, ti)
            reason = reason or why
            harder.update(extra)
        if has_raw_letter(ti):
            reason = RAW_LETTER_REASON
        # Card 4407c5bb (N2): same refusal as the Graph branch; runs after every other collector.
        reason = reason or header_injection_reason(tool_name, tool_input)
    elif mail_tool_action(tool_name, tool_input) == "send":
        # graph-forward N1b (G5): a send the NAME patterns above do not know,
        # recognised by its action. Same collectors and the same messageId
        # anchor as the connector branch; the legacy names never reach here,
        # so their envelopes stay byte-identical.
        ti = tool_input if isinstance(tool_input, dict) else {}
        text = collect_mcp_body(ti)
        to, cc, bcc, reason = collect_mcp_recipients(ti)
        if not to and ti.get("messageId"):
            to = [f"messageId:{ti['messageId']}"]
        elif ti.get("messageId"):
            # LEVELKAPUGOOGLE1201: the original is part of the letter when `to` is also named (card ff8723f2, A6).
            harder["message_id"] = str(ti["messageId"])
        if ti.get("replyAll") is not None and ti.get("replyAll") is not False:
            harder["reply_all"] = str(ti["replyAll"])
        op = re.search(r"(reply_all|forward)$", str(tool_name).lower().replace("-", "_"))
        if op:
            harder["mcp_op"] = op.group(1)
        reason = reason or _stored_content_reason(tool_name, ti)
        reason = reason or header_injection_reason(tool_name, tool_input)  # card 4407c5bb (N2)
        if mail_endpoint_call(tool_name, tool_input):
            # card 31d8fc36 (Q1): a gateway call carries its recipients in the raw API request
            # (toRecipients, MIME), which no collector above reads. The flat fields may not be
            # what goes out, so no approval can be anchored to this envelope: it is unreadable
            # and the caller refuses.
            reason = _ENDPOINT_UNREADABLE
    elif tool_name == "Bash":
        cmd = str((tool_input or {}).get("command") or "") if isinstance(tool_input, dict) else ""
        kind, fields, why = classify_graph_mail(cmd)
        if kind == "forward":
            return forward_envelope_from_fields(fields)
        if kind == "deny":
            # r3: a command the whitelist refuses has no envelope. (A "read" is no letter, and
            # both gates have exited before they ask for its envelope; it keeps the old
            # extraction below, byte for byte, so the N0 golden of the reads does not move.)
            return {"to": [], "cc": [], "bcc": [], "text": "", "unreadable_reason": why}
        text, reason = collect_bash_body(cmd)
        if not reason:
            to, cc, bcc, reason = collect_bash_recipients(cmd)
        else:
            to, cc, bcc = [], [], []
        if not reason:
            html_sha256, attachments, reason = collect_bash_attachments(cmd)
        if kind == "send" and fields:
            # Card ff0a0d2a (G3): the CLI puts the same value into its own envelope (--render lines-v1 ->
            # "lines-v1", the --html switch -> "--html"), so hook peek and CLI consume read one anchor.
            # Only a graph-mail send reaches here with kind "send"; every other path keeps its envelope.
            render = "lines-v1" if fields.get("render") else "--html" if fields.get("html") else None
    else:
        return {"to": [], "cc": [], "bcc": [], "text": "",
                "unreadable_reason": f"nem email-kuldo tool ({tool_name!r})"}
    env = {"to": to, "cc": cc, "bcc": bcc, "text": text, "unreadable_reason": reason}
    if html_sha256:
        env["html_sha256"] = html_sha256
    if render:
        env["render"] = render
    if attachments:
        env["attachments"] = attachments
    env.update(harder)
    return env
