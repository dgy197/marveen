#!/usr/bin/env python3
"""Level-aware email approval gate for the MAIN agent (EMAILKAPU901 PR2).

Wired in the repo's .claude/settings.json (PreToolUse: Bash + *send_email* +
*manage_email*), i.e. for sessions rooted at PROJECT_ROOT -- the main agent.
Sub-agents keep their unconditional hard-deny (scripts/email-send-gate.mjs in
their own settings); a sub-agent session that also loads this hook is still
blocked by that one, so this gate can never widen sub-agent rights.

The `email_send.level` in store/autonomy-config.json becomes a real switch:
  level 1  -> hard deny (signal-only autonomy).
  level 2  -> CHECK-BEFORE-SEND: the send is allowed only against an APPROVED,
              UNCONSUMED, IN-WINDOW approval whose content_hash equals the
              sha256 anchor of THIS letter's envelope (to + cc + bcc + subject +
              body). A body+subject hash alone would let an approved letter be
              re-sent to a different recipient -- hence every recipient field, bcc included (msg 17936, EMAILBCCHORGONY903).
  level 3  -> allow (autonomous; the outgoing-copy-gate still audits copy).

Tool scope comes from the shared name classifier
(email_extract.classify_mail_tool), which keys on the base-name suffix, so a
tool prefix (mcp__gmail__v2_reply_all) or a server of any name
(mcp__server-gmail-autoauth-mcp__reply_all) is in scope like the bare name.
send_draft carries only a draftId, so no envelope can be anchored: level 1
deny, level 2 deny with a pointer to send_email with the full envelope (which
the anchor CAN pin), level 3 allow. A draft tool puts nothing on the wire and
stays out of scope.

THE SENDERS CHECK THEMSELVES. A hook sees a command's text, not what runs:
a glob or variable script path, an interpreter option (python3 -u / -X utf8)
or a program read from stdin passes this hook as "not a send", and the
email_send level did not apply at all. So the project's own senders
(scripts/support-mail/send.py, scripts/graph-mail.ts) run the level check
THEMSELVES on the exact letter they deliver (scripts/hooks/sender_check.py,
built on this module's level reader, standing list and anchor): level 1
refuses, level 2 consumes the approval of the delivered envelope (or applies
the standing list), level 3 sends. To keep ONE consumption per send, this hook
passes a level-2 Bash send through WITHOUT consuming only when the WHOLE
command is one literal call of this project's own sender
(canonical_sender_send). Any OTHER spelling that still runs this project's
own sender (a cd prefix, a wrapper, a second command...) is denied WITHOUT
consuming and without an anchor (names_own_sender): the sender would anchor
the envelope it parses itself, so a hook anchor could never be the one it
consumes. Every other Bash send (another mailer, a sender copy elsewhere) is
levelled here as before.

RECIPIENT LEDGER, opt-in: with MAIN_AGENT_RECIPIENT_LEDGER=1 in the install's
.env, the verified-recipient ledger (store/verified-recipients.json, the one
the sub-agent gate enforces) applies to the main agent too: every to/cc/bcc
address of a send, a draft or a manage_email call, and of a Bash send, must be
in it, at every level and BEFORE any approval is consumed; the senders check
every address they deliver to as well. Off by default: whether the main agent
is held to the ledger is the install owner's decision.

At level 2 there is ONE narrow bypass, the standing recipient list
(store/email-standing-recipients.json, EMAILALLANDOCIMZETT926): a letter whose
sole recipient is on that list, with no cc and no bcc, is allowed without an
approval. It exists because the owner wants notifications to his own address
without clicking, and the alternative he was about to reach for -- raising the
level to 3 -- is far wider: the level knows nothing about WHO the letter goes
to, so it would also release every supplier letter. The list is checked only at
level 2; level 1 stays a hard deny, so "signal only" keeps meaning that.
Because that path authorises with no human deciding on THAT letter, it carries
two obligations the rest of the gate does not (review of #1608): it LEAVES A
TRACE the owner can read -- an append-only local log plus an entry in the
dashboard's daily log, and an unrecordable send is denied -- and the level-2
DENY MESSAGE does not name the list file or the way onto it. The old wording
did, and since the agent can write store/ itself, the gate's own refusal was
the manual for getting around it. The right to send still comes from the
owner; the route to it is no longer handed out by the thing doing the
refusing.
The list alone no longer grants anything (the review's third ask): an entry makes
an address a CANDIDATE, and a one-time, owner-resolved approval
(category email_standing_recipient, content_hash = sha256 of the normalised
address) makes it live. That approval is neither consumed nor time-windowed --
a standing right that expires or dies on first use is just a per-letter approval
under another name -- and the owner's LAST resolved decision wins, so a later
rejection revokes the right without anyone editing the file. Whoever can write
the list still cannot grant themselves the right; that separation is the whole
point, and it only holds where the approvals path is out of the agent's reach.
A live address still says nothing about WHAT the letter is (card 8e800916: a
free-form letter went out on it). The standing route therefore also needs the
TEXT to be a fixed template with bounded slots (store/email-standing-templates.json,
engine standing_templates.py) bound to that address in the templates file, and the
owner's approval of the digest of the WHOLE file (category email_standing_templates,
not consumed, not windowed, last resolved decision wins). The text is checked BEFORE
the address activation; a letter that does not fit leaves the standing route and the
per-letter approval decides -- with none, the reason is standing_template_mismatch and
the content anchor is handed out like for any other letter. standing_template_check()
is the one decision the hook, the CLI authorizer and sender_check share.

Anchor semantics (Marveen msg 17900, 5+1 conditions):
  1. the hash is computed from the SAME extraction the copy gate audits
     (email_extract.collect_email_envelope -- single implementation);
  2. an approval is ONE-SHOT: consumed atomically on allow;
  3. a TIME WINDOW (~30 min from approval) bounds the hash match;
  4. FAIL-CLOSED: unreadable letter, unrecoverable recipient, missing config,
     or unreachable approvals DB all DENY -- "cannot decide" never means
     "allowed";
  5. the deny message hands the agent the exact hash + a readable summary, so
     the approval's action_description is human-readable and the resend can
     only succeed with byte-identical content.

graph-forward (Brainy 2958): the Graph CLI's `forward` has its own rules, which
hold at EVERY level, before the level is read: one simple command, one plain
@fireeng.hu recipient, no cc/bcc/attachment/HTML, exactly one comment source
(inline, or a file pinned by its sha256), and the regex and shlex readings of
every value must agree (email_extract.parse_forward_command). After that the
usual level / standing / anchor flow decides; the anchor also covers the
forwarded message's id and subject.

graph-forward r3 (Brainy 3092, 3094): the rules above are one verb of a WHITELIST that
covers every Bash command mentioning graph-mail (email_extract.classify_graph_mail).
It runs FIRST, before is_send_invocation and before any level, standing-list or
approval branch: a command it cannot prove simple (operator, substitution, newline,
wrapper, any head but the strict CLI form or one of cat grep head tail wc ls) is a deny
at every level; a read (list, show, verify, cat/grep/...) exits 0; a send or a forward
goes on to the level, standing and anchor flow below. If the extractor does not load and
the command mentions graph-mail, the answer is a deny.

cli-send-enforce (card efa58ad2): the decision lives in authorize(env, mode, ...), which
the Graph CLI's authorizer (email_send_authorize.py) calls too. For a command that
mentions graph-mail (any case) this hook only PEEKS (mode "peek": nothing consumed, no
standing trace): the CLI is the one consumer, at the moment of sending. Every other send
path (MCP send_email, connectors, other Bash senders) still consumes here, as before.
find_and_consume() consumes under BEGIN IMMEDIATE and fills consumed_by/consumed_ref and
approval_events where the schema has them.

Exit codes (PreToolUse contract): 0 = allow, 2 = block. A crash must never
exit 1 (non-blocking) -- the __main__ net converts it to 2 on send paths.
The net only covers main(), so only the standard library loads at module
level (HOOKDEPLOAD1008): the two repo dependencies, email_extract.py and
outgoing-copy-gate.py, are loaded where they are first needed, and a load
failure is a deny that names the file. A syntax error in THIS file, or a
broken interpreter, still exits 1 before any of it runs; only the hook
command that starts the file can catch that.
EVERY malformed input (unparseable stdin included) blocks: unlike the copy
gate, which audits and stays alive on harness faults, this gate authorizes,
so "cannot decide" is always a deny.
"""
import email.utils
import hashlib
import importlib.util
import json
import os
import re
import sqlite3
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
# Always the install's own store (ENVRELAXGATE1104): the hook runs in the
# checked agent's own environment, so no environment variable may choose the
# store whose config, approvals and lists this gate decides by. A test runs the
# hook from a tmp install (<tmp>/scripts linked to the repo's scripts/;
# abspath, not realpath, keeps <tmp> as the root).
STORE_DIR = os.path.join(_ROOT, "store")
DB_PATH = os.path.join(STORE_DIR, "claudeclaw.db")
CONFIG_PATH = os.path.join(STORE_DIR, "autonomy-config.json")
# EMAILALLANDOCIMZETT926: a standing recipient list, consulted at level 2 ONLY.
# The owner asked for one address (his own) to receive notifications without a
# per-letter approval, WITHOUT widening the gate to every recipient -- which is
# what raising the level to 3 would do, because the level knows nothing about
# who the letter goes to.
STANDING_PATH = os.path.join(STORE_DIR, "email-standing-recipients.json")
# Card 8e800916: the standing route carries only a FIXED template bound to the address, from a
# templates file whose whole digest the owner approved (standing_template_check).
TEMPLATES_PATH = os.path.join(STORE_DIR, "email-standing-templates.json")


# The window from approval (resolved_at) to send: a fixed 1800 s, the SAME
# value as the dashboard's (src/web/routes/approvals.ts APPROVAL_WINDOW_S; a
# test pins the two). No environment override (ENVRELAXGATE1104): the hook runs
# in the agent's own environment, and a longer window is a longer life for an
# approval. Should it ever need tuning, it becomes a registry setting.
APPROVAL_WINDOW_S = 1800
WINDOW_S = APPROVAL_WINDOW_S


def _window_env_error():
    """The environment never sets the window (above), but a SET, non-integer EMAIL_APPROVAL_WINDOW_S still
    refuses a level-2 send (HOOKDEPLOAD1008, the fork's fail-closed rule, kept on top of ENVRELAXGATE1104): it can
    only tighten, never stretch. Returns the error text, or None."""
    raw = os.environ.get("EMAIL_APPROVAL_WINDOW_S")
    if raw is None:
        return None
    try:
        int(raw)
    except ValueError:
        return f"EMAIL_APPROVAL_WINDOW_S={raw!r} nem egesz szam"
    return None


_WINDOW_ERR = _window_env_error()

# GMAILCONNECTOR914: the claude.ai Gmail connector's send-shaped tools carry
# neither word (mcp__claude_ai_Gmail__send_message / reply / forward), so the
# gate exited 0 on them and an unapproved connector send was never denied.
# The scope test is now the shared classifier (email_extract.classify_mail_tool),
# which also reaches prefixed names and send_draft. It lives in email_extract.py,
# which loads lazily (HOOKDEPLOAD1008), so a name that cannot be any mail kind is
# let through BEFORE the load: every name the classifier can put in scope holds
# one of these words, so this is a superset of it, and a read-only call never
# needs the module (classify_tool below).
# EMAILMESSAGESMUX1108: `email__messages` holds NONE of these words -- the tool is
# `messages` and its send action is `new` -- so the gate exited 0 before the
# classifier was ever asked, and a real letter went out unapproved on the live
# install (2026-11-08). This is the superset test, so a name the classifier can
# put in scope must appear HERE too; the word list and classify_mail_tool have to
# be extended together, and the test file pins both.
_MAYBE_MAIL_TOOL = re.compile(
    r"send|reply|forward|fwd|draft|rule|filter|manage_email|email__messages"
    r"|update[-_]mail[-_]message|update[-_]shared[-_]mailbox[-_]message",
    re.I)

# Used only when email_extract.py fails to load (prefilter, main()): the last name
# segment starts with a reader verb, followed by "_" or the end of the segment.
_NAMED_READER_SEGMENT = re.compile(
    r"(?:read|search|list|get|find|query|count|download|view)(?:_|$)", re.I)


def _named_reader_tool(tool: str) -> bool:
    return bool(_NAMED_READER_SEGMENT.match(tool.rsplit("__", 1)[-1]))

# Compat shim, NOT used by main() any more (the scope test above is the shared
# classifier). The local helper scripts/approval-envelope.py (pinned, 345f34e2) and
# scripts/__tests__/mail-tool-action.test.py still call gate._SEND_TOOL.search and
# gate._MULTIPLEX_TOOL, so both stay defined; a miss there is only a refusal to BUILD
# an approval request, never a send let through.
_MULTIPLEX_TOOL = re.compile(r"manage_email", re.I)
_LEGACY_SEND_TOOL = re.compile(r"send_email|manage_email|gmail__(reply|reply_all|send_message|forward)$", re.I)


class _SendToolMatcher:
    """The send-tool test: the name pattern above, then the action classifier.

    graph-forward N1b (spec G1-G6): a send under a name the pattern does not
    list (mcp__gmail-v2__v2_send_draft, __v2_reply_all, __replyAll) reached
    this hook through the "[Gg]mail" matcher and left with exit 0, unapproved.
    email_extract.mail_tool_action reads the OPERATION instead of the name.
    The pattern is asked FIRST and is unchanged, so every name it matched keeps
    its verdict byte for byte (golden). Kept as an object with .search(tool):
    scripts/approval-envelope.py (pinned, 345f34e2) calls gate._SEND_TOOL.search.

    Only an MCP tool name loads the extractor, from main() where the deny net
    covers it (HOOKDEPLOAD1008); Bash and the built-in tools never do. A module
    that does not load (or predates the classifier) makes an unlisted MCP tool
    a send: fail-closed, and at level 2 the extractor load then denies naming
    the broken file."""

    def search(self, tool):
        hit = _LEGACY_SEND_TOOL.search(tool)
        if hit:
            return hit
        if str(tool)[:5].lower() != "mcp__":
            return None
        try:
            sys.path.insert(0, _HERE)
            from email_extract import mail_tool_action
        except Exception:  # noqa: BLE001 -- SyntaxError, ImportError, anything: fail-closed
            return True
        return True if mail_tool_action(tool) == "send" else None


_SEND_TOOL = _SendToolMatcher()

# manage_email is a MULTIPLEXER, not a send tool: the same MCP tool searches the
# mailbox, reads a thread, writes a draft AND sends. Scoping this gate on the
# tool NAME alone therefore denies reading the inbox whenever email_send sits at
# level 1 -- measured on a live install 2026-09-04, where `operation=search` and
# `operation=draft` were both refused with "a kuldes tiltott". That is not the
# gate this is meant to be: a draft-only workflow REQUIRES reading and drafting,
# and the level exists to stop the SEND.
#
# So manage_email is in scope only for the calls that actually put a letter on
# the wire: a send operation WITHOUT an explicit draft:true. Anything else
# passes, drafts included (MANAGEDRAFT905). Fail-closed on doubt: a missing or
# unreadable operation counts as a send, because that is the case where we
# cannot prove it is not one. `send_email` needs no such test -- it only sends.
#
# Which operations those are is decided by email_extract.manage_email_op_outbound,
# the ONE rule shared with the copy gate and mirrored by the JS gate (card
# 2f835ee4 r5). The local set below is the pre-r5 test: it also decides alone
# when email_extract.py does not load or predates the function, so the gate is
# never narrower than it was.
# "new" and the `action` key come from the `email` MCP server's `messages`
# multiplexer (EMAILMESSAGESMUX1108): there the send operations are new / reply /
# forward and the key is `action`, not `operation`. Adding them here rather than
# in a second code path keeps ONE send test for every multiplexer.
_MANAGE_EMAIL_SEND_OPS = {"send", "new", "reply", "reply_all", "replyall", "forward"}
# The keys a multiplexer may name its operation with.
_MANAGE_EMAIL_OP_KEYS = ("operation", "action")
# EMAILMUXFOLLOWUP1111 (Dani's #2635 review F3, Samu 75811): the `email` server's
# `messages` tool is judged by an ALLOW list of the operations measured as reads
# on the live install (the #2635 test list). Its full operation list is not in
# this repo, so a deny list of send words let an unknown one (`send_draft`,
# `compose`) through; here every operation not on this list is a send.
_EMAIL_MUX_READ_OPS = frozenset({
    "search", "read", "mark_read", "mark_unread", "flag", "unflag", "move", "archive", "trash"})


def _is_email_messages_mux(tool_name) -> bool:
    """The `email` MCP server's `messages` multiplexer (email_extract.is_email_messages_mux, same test)."""
    return str(tool_name or "").lower().replace("-", "_").endswith("email__messages")


def _multiplexer_ops(tool_input: dict) -> list:
    """Every operation the call names, normalised (lower case, '-' -> '_'), from EVERY op key.

    F1 of the #2635 review: reading only the first non-empty key let a decoy
    `operation: "search"` hide `action: "new"` (the key the `email` server reads).
    A key is judged whatever the server reads, so all of them are collected."""
    ops = []
    for key in _MANAGE_EMAIL_OP_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            ops.append(value.strip().lower().replace("-", "_"))
    return ops


def _manage_email_op_outbound(op: str) -> bool:
    """manage_email_op_outbound from the shared module, lazily and guarded (the
    module is not loaded for any other call, HOOKDEPLOAD1008). On any load
    problem the local pre-r5 test decides. The pre-r5 test is also OR-ed in when
    the module loads: Python strip() takes Unicode whitespace that the shared
    ASCII strip does not, and this gate must never be narrower than it was (AC3)."""
    if op.strip().lower().replace("-", "_") in _MANAGE_EMAIL_SEND_OPS:
        return True
    try:
        sys.path.insert(0, _HERE)
        from email_extract import manage_email_op_outbound
    except Exception:  # noqa: BLE001 -- SyntaxError, ImportError, anything: local fallback
        return False
    return manage_email_op_outbound(op)


def _manage_email_op_closed(op) -> bool:
    """email_extract.manage_email_op_closed (outbound OR unreadable), lazily and
    guarded like _manage_email_op_outbound; the local rule decides alone when the
    module does not load or predates the function, so the gate is never narrower."""
    if not isinstance(op, str) or not op.strip():
        return True
    if _manage_email_op_outbound(op):
        return True
    try:
        sys.path.insert(0, _HERE)
        from email_extract import manage_email_op_closed
        return manage_email_op_closed(op)
    except Exception:  # noqa: BLE001 -- SyntaxError, ImportError, NameError, anything: local rule stands
        return False


def _is_explicit_draft(tool_input: dict) -> bool:
    """Did the call EXPLICITLY ask for a draft? Only a literal true (bool) or the
    exact string "true" counts; everything else is treated as a send.

    Deliberately the SAME strict test as the sibling gate
    (scripts/email-send-gate.mjs: `draft === true || draft === 'true'`), so a
    call cannot be a draft for one gate and a send for the other. Anything
    fuzzier ("True", "yes", 1) stays a send: fail-closed."""
    draft = tool_input.get("draft")
    return draft is True or draft == "true"


# MAILCCGATE1016: the owner wants a copy of every letter the main agent sends.
# The rule lived only in memory; measured over four days, at least six letters
# left through send_email without it, and the owner noticed. So it is a gate
# now, and it runs at EVERY email_send level (the owner's CC is not an approval
# question). The address comes from MAIL_OWNER_CC in the install .env only (see
# owner_cc_address); unset or empty means the check is off, so a fresh install
# is unchanged. A draft is checked too: send_draft carries only a draft id, so the
# letter it sends can only be checked where the draft is written. An update of
# an existing draft is not checked: it may carry only the changed fields, and a
# missing cc there would be a false deny.
# Read on the name with hyphens as underscores: the Graph MCP's draft writers
# (create-draft-email, create-reply-draft, ...) are hyphenated, and before this
# their drafts skipped the owner-CC check (MS365MAIL1024). An update stays out.
_DRAFT_TOOL = re.compile(
    r"draft_email|create_draft|draft_gmail_message"
    r"|create_(shared_mailbox_)?(reply_all_|reply_|forward_)?draft", re.I)


def _draft_tool(tool: str) -> bool:
    return bool(_DRAFT_TOOL.search(str(tool or "").replace("-", "_")))
_ADDR = re.compile(r"[^\s<>,;:\"'()\[\]]+@[^\s<>,;:\"'()\[\]]+")


def owner_cc_address() -> str:
    """MAIL_OWNER_CC from the install .env ONLY, lowercased, or '' when the
    check is off. Never from the process environment: an empty value that ends
    up in the launch environment would switch the gate off with no trace (the
    mail senders read their recipient settings from .env only for the same
    reason). The .env is the one next to the store this gate uses, i.e. the
    install root (a test's tmp install is its own root)."""
    try:
        with open(os.path.join(os.path.dirname(STORE_DIR), ".env"), encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MAIL_OWNER_CC="):
                    return line.split("=", 1)[1].strip().strip("'\"").lower()
    except OSError:  # no .env: the check is off, as on a fresh install
        pass
    return ""


# The Graph mail tool names (email_extract's _MS365_SEND/_DRAFT_SEND/_DRAFT_SUFFIXES),
# copied so this precheck needs no module load; a test keeps the two in step.
_MS365_TOOL_SUFFIXES = (
    "send_mail", "send_shared_mailbox_mail", "reply_mail_message", "reply_all_mail_message",
    "forward_mail_message", "reply_shared_mailbox_mail", "reply_all_shared_mailbox_mail",
    "forward_shared_mailbox_mail", "forward_calendar_event", "reply_to_group_thread",
    "send_draft_message", "send_shared_mailbox_draft",
    "create_draft_email", "create_shared_mailbox_draft", "create_reply_draft", "create_reply_all_draft",
    "create_forward_draft", "create_shared_mailbox_reply_draft", "create_shared_mailbox_reply_all_draft",
    "create_shared_mailbox_forward_draft", "update_mail_message", "update_shared_mailbox_message")


def _maybe_ms365_tool(tool: str) -> bool:
    """Only a name hyphenated in its last segment AND ending in a Graph mail tool's name can be
    one (email_extract.ms365_tool_kind decides), so any other call -- a hyphenated non-Graph
    send-email or create-draft included -- never loads the extractor for these reads
    (HOOKDEPLOAD1008)."""
    raw = str(tool or "").lower()
    return "-" in raw.rsplit("__", 1)[-1] and raw.replace("-", "_").endswith(_MS365_TOOL_SUFFIXES)


def owner_cc_missing(tool_input: dict, owner: str, tool: str = "", draft: bool = False) -> bool:
    """True when the owner's address is in none of the call's to / cc / bcc
    fields. A Graph (ms365) call is decided by its NAME and read through
    email_extract: a send through ms365_send_fields (only what Graph DELIVERS
    counts, so a body-level recipient field a send does not read cannot satisfy
    the check), a draft through ms365_recipients(include_top=False); a reason
    (an unreadable list) means the owner cannot be proven in it, and a
    send-draft carries no recipient of its own (its letter was checked where the
    draft was written). Otherwise read straight from the MCP input, not through
    email_extract: that collector only reads send_email-shaped tools, and a
    draft or a manage_email call would come back with no recipients at all.
    `draft` no longer picks the Graph read -- the tool's kind does -- and stays
    in the signature for the callers' wording (piszkozat vs level)."""
    if _maybe_ms365_tool(tool):
        # Only a call a Graph tool NAME can be needs the extractor here, so a
        # broken email_extract.py leaves every other call's owner check as it
        # was (HOOKDEPLOAD1008); a load failure on this path is the loader's deny.
        gk = _load_email_extract().ms365_tool_kind(tool)
        if gk == "draft_send":
            return False
        if gk is not None:
            extract = _load_email_extract()
            if gk == "draft":
                to, cc, bcc, reason = extract.ms365_recipients(tool_input, include_top=False)
            else:
                to, cc, bcc, _text, reason = extract.ms365_send_fields(tool_input, tool)
            if reason:
                return True  # cannot prove the owner is in it: fail-closed
            found = set()
            # The id/op tokens a send's anchor carries in `to` are not addresses:
            # _ADDR would fish the owner out of "userId:owner@example.com" and
            # pass a letter that goes to nobody the check saw.
            for raw in [x for x in to + cc + bcc if not extract.is_ms365_anchor_token(x)]:
                found.update(a.lower().rstrip(".") for a in _ADDR.findall(str(raw)))
            return owner not in found
    found = set()
    for field in ("to", "cc", "bcc"):
        v = tool_input.get(field)
        for raw in (v if isinstance(v, (list, tuple)) else [v]):
            if raw:
                found.update(a.lower().rstrip(".") for a in _ADDR.findall(str(raw)))
    return owner not in found


# The pre-classifier send-name test, kept ONLY for owner_cc_scope when the
# extractor does not load (classify_tool -> "unclassified"), so a broken
# email_extract.py cannot switch the owner-CC check off at level 3.
# send_mail(_auto)$: the harder-mail sends (HARDERMAILGATES1019), the suffix
# classify_mail_tool gates them by.
_OWNER_CC_SEND_FALLBACK = re.compile(
    r"send_email|gmail__(reply|reply_all|send_message|forward)$|send_mail(_auto)?$"
    r"|(icloud_mail_send|send_outlook)_message$|mcp__.*mail.*__.*send[-_]message$", re.I)


def owner_cc_scope(tool: str, kind, tool_input: dict):
    """(is_mcp_draft, is_mcp_send) for the MAILCCGATE1016 check, from the
    shared classifier's kind. A draft is a draft-writing tool other than
    update_draft (an update may carry only the changed fields) or an explicit
    manage_email draft; a send is every address-carrying or connector send and
    a manage_email send. send_draft is neither: it carries only a draft id, and
    its letter was checked where the draft was written."""
    if kind == "unclassified":
        return _draft_tool(tool), bool(_OWNER_CC_SEND_FALLBACK.search(tool))
    is_send = kind in ("send_email", "connector_send") or (
        kind == "manage_email" and manage_email_is_send(tool_input, tool))
    is_draft = (kind == "draft" and _draft_tool(tool)) or (
        kind == "manage_email" and not is_send and _is_explicit_draft(tool_input)
        and not _is_email_messages_mux(tool))
    return is_draft, is_send


def owner_cc_gate(tool_input: dict, is_draft_only: bool, tool: str = "") -> None:
    """Deny (exit 2) when MAIL_OWNER_CC is set and the owner is in none of the
    call's to / cc / bcc. Returns normally when the check is off or passes."""
    owner = owner_cc_address()
    if not owner or not owner_cc_missing(tool_input, owner, tool=tool, draft=is_draft_only):
        return
    what = "piszkozat" if is_draft_only else "level"
    no_fields = not any(tool_input.get(f) for f in ("to", "cc", "bcc"))
    if no_fields and tool_input.get("messageId"):
        # A messageId-addressed reply/forward has no recipient field at
        # all, so "put the owner in cc" cannot be followed there.
        how = (f"Ez a hivas az eredeti uzenetre valaszol (messageId), cimzett-mezo "
               f"nelkul, igy a cc nem adhato hozza. Valaszolj send_email-lel: "
               f"threadId / inReplyTo + a teljes boritek (to, subject, body), "
               f"a cc-ben {owner}.")
    else:
        how = f"Tedd a cc-be ({owner}), aztan kuldd ujra."
    deny(f"A gazda masolata hianyzik: a {what} cimzettjei kozott (to, cc, bcc) "
         f"nincs ott a(z) {owner} cim.\n{how}\nA gazda minden kimeno "
         "levelrol masolatot ker (MAIL_OWNER_CC az install .env-jeben).")


def manage_email_is_send(tool_input: dict, tool_name: str = "") -> bool:
    """Is this manage_email call a send? Unreadable operation -> True (closed).

    MANAGEDRAFT905: the send OPERATIONS are also the only way to write a
    THREADED draft with this MCP tool -- `{"operation":"reply","draft":true}`
    is the exact call the sibling gate (scripts/email-send-gate.mjs) sends the
    agent back to write, and which it lets through on `draft === true`. Keying
    on the operation alone therefore denied the draft-only workflow itself at
    level 1: measured on the live install 2026-09-04, a reply draft to a
    customer thread was refused with "a kuldes tiltott", and the only way
    around it would have been an untreaded new letter -- the very thing the
    reply-as-new gate stops. A draft puts nothing on the wire; the level exists
    to stop the SEND. Fail-closed stays: only an explicit draft:true passes,
    a missing/ambiguous flag is a send.
    """
    ops = _multiplexer_ops(tool_input)
    if not ops:
        return True
    if _is_email_messages_mux(tool_name):
        # F3: allow list -- a read only when EVERY named operation is a measured read.
        # A non-string `action` next to a read `operation` is unreadable: a send (closed).
        action = tool_input.get("action")
        if action is not None and not (isinstance(action, str) and action.strip()):
            return True
        # F2: no draft:true exemption here. It is measured for manage_email only
        # (MANAGEDRAFT905); nothing shows this server keeps a letter as a draft.
        return not all(op in _EMAIL_MUX_READ_OPS for op in ops)
    # Card 6164c9cf: `action` can only ADD closure, never re-open a closed
    # operation -- the same rule as the copy gate. A non-string action adds nothing.
    # F1: a send when ANY key names a send operation; the fork's closure test (an unreadable `operation` is
    # closed, the shared rule email_extract.manage_email_op_closed) stays ON TOP of it, so the verdict is
    # never narrower than either side's.
    action = tool_input.get("action")
    action_outbound = isinstance(action, str) and _manage_email_op_outbound(action)
    if not (_manage_email_op_closed(tool_input.get("operation")) or action_outbound
            or any(op in _MANAGE_EMAIL_SEND_OPS for op in ops)):
        return False
    return not _is_explicit_draft(tool_input)


def _load_is_send_invocation():
    """Import is_send_invocation from outgoing-copy-gate.py (dashed filename,
    so importlib by path). Single implementation: the same classifier that
    decides what the copy gate audits decides what this gate levels.

    HOOKDEPLOAD1008: a load failure here was already a deny (the __main__ net), but
    its message told the agent to make the CALL checkable, and no rewrite of a
    command helps when the classifier itself does not load. Without it no Bash
    call can be told apart from a send, so every one is refused until the
    module loads again; the deny names the file to repair."""
    try:
        spec = importlib.util.spec_from_file_location(
            "outgoing_copy_gate", os.path.join(_HERE, "outgoing-copy-gate.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.is_send_invocation
    except Exception as exc:  # noqa: BLE001 -- SyntaxError, missing file, anything: fail-closed
        deny("A kapu fuggosege (scripts/hooks/outgoing-copy-gate.py) nem toltheto be "
             f"({exc!r}) -- fail-closed: nem dontheto el, hogy egy Bash-hivas levelet "
             "kuld-e, ezert minden Bash-hivas tiltva, amig a modul nem javul. A javitas "
             "fajl-szerkeszto eszkozzel mehet: ez a kapu csak a Bash- es a levelezo "
             "eszkozokon fut.")


def _load_send_route():
    """Import send_route from outgoing-copy-gate.py, built like _load_is_send_invocation (card a0ce5102, R1; it
    replaces card f2d5627b's gog_send_invocation loader): the route of a send is decided by negative proof ("general",
    "gog" or "unreadable"). A load failure answers "unreadable" for every command (fail-closed; denied after the
    level like any unreadable send). The module itself not loading is already denied by _load_is_send_invocation."""
    try:
        spec = importlib.util.spec_from_file_location(
            "outgoing_copy_gate", os.path.join(_HERE, "outgoing-copy-gate.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.send_route
    except Exception:  # noqa: BLE001 -- SyntaxError, missing file, a module without send_route: fail-closed
        return lambda _cmd, _cwd: "unreadable"


def default_paths():
    """The gate's own file locations (store dir from the env override or the
    repo root). The CLI authorizer (email_send_authorize.py) never uses this:
    it passes explicit paths derived from its own location, so no env variable
    can point the decision at a different DB."""
    return {"db": DB_PATH, "config": CONFIG_PATH, "standing": STANDING_PATH,
            "templates": TEMPLATES_PATH, "log": STANDING_LOG, "store": STORE_DIR}


def _load_script_run_sends():
    """Import script_run_sends from outgoing-copy-gate.py, built like
    _load_is_send_invocation (MAILGATESCRIPT1027): a mail send done by a script FILE
    is not visible in the command text, so the file is read too. Without the
    module no Bash call can be told apart from such a send, so a load failure is a
    deny that names the file."""
    try:
        spec = importlib.util.spec_from_file_location(
            "outgoing_copy_gate", os.path.join(_HERE, "outgoing-copy-gate.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.script_run_sends
    except Exception as exc:  # noqa: BLE001 -- SyntaxError, missing file, anything: fail-closed
        deny("A kapu fuggosege (scripts/hooks/outgoing-copy-gate.py) nem toltheto be "
             f"({exc!r}) -- fail-closed: nem dontheto el, hogy egy Bash-hivas scriptfajlbol "
             "levelet kuld-e, ezert minden Bash-hivas tiltva, amig a modul nem javul. A javitas "
             "fajl-szerkeszto eszkozzel mehet: ez a kapu csak a Bash- es a levelezo "
             "eszkozokon fut.")


def draft_hint_note(cmd: str, cwd) -> str:
    """COPYGATEDRAFTFP1104 (Samu 69345): the fix to name when a python run with an address is a send only because the
    interpreter was not isolated (outgoing-copy-gate.draft_isolation_hint). A hint, never a decision: any failure
    gives no hint."""
    try:
        spec = importlib.util.spec_from_file_location(
            "outgoing_copy_gate_hint", os.path.join(_HERE, "outgoing-copy-gate.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if not mod.draft_isolation_hint(cmd, cwd):
            return ""
    except Exception:  # noqa: BLE001 -- a hint only
        return ""
    return ("(Ha ez a szkript csak piszkozatot ir, futtasd igy: python3 -I -S <szkript> ... -- akkor a kapu a szkript "
            "tartalma alapjan dont, es egy csak a piszkozat-iro modulokat hasznalo szkript nem kuldes. A -I -S nelkul "
            "az indulaskor futo kod (.pth, sitecustomize) nem latszik, ezert a cimmel futtatott szkript kuldes.)\n")


def read_email_level(config_path=None, unreadable_level=2):
    """Return (level, note). Missing category / unreadable config -> level 2:
    fail-closed but recoverable through an approval, instead of a hard lockout
    on an install whose config never listed the category.

    unreadable_level: the CLI authorizer passes 1 -- a config it cannot read
    must never let a letter out (a missing CATEGORY in a readable config is
    still 2, as for the hook)."""
    try:
        with open(config_path or CONFIG_PATH, encoding="utf-8") as fh:
            cfg = json.load(fh)
        for cat in cfg.get("categories") or []:
            if cat.get("key") == "email_send":
                level = int(cat.get("level"))
                mx = cat.get("maxLevel")
                if isinstance(mx, int):
                    level = min(level, mx)
                return max(1, min(3, level)), None
        return 2, "az email_send kategoria hianyzik az autonomy-configbol -> level 2 (fail-closed)"
    except Exception as exc:  # noqa: BLE001 -- unreadable config is a fail-closed input
        return (unreadable_level,
                f"az autonomy-config nem olvashato ({exc!r}) -> level {unreadable_level} (fail-closed)")


def read_standing(path=None):
    """Return (addresses, note). A MISSING file means no standing rights, which
    is the normal state and not a fault. A CORRUPT or wrongly shaped file also
    yields no rights -- fail-closed -- but returns a note, because an empty set
    from a broken file looks exactly like an empty set from no file, and that is
    the silent failure this gate cannot afford.

    Accepted shapes: {"recipients": [...]} or a bare list. Each entry is either
    an address string or {"address": ..., "note": ...}; the note is for the
    human reading the file, the gate ignores it."""
    path = path or STANDING_PATH
    if not os.path.exists(path):
        return set(), None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:  # noqa: BLE001 -- unreadable list grants nothing
        return set(), (f"az allando cimzett-lista nem olvashato ({exc!r}) -> "
                       "nincs allando jog (fail-closed)")
    raw = data.get("recipients") if isinstance(data, dict) else data
    if not isinstance(raw, list):
        return set(), ("az allando cimzett-lista alakja nem lista -> nincs "
                       "allando jog (fail-closed)")
    out = set()
    for item in raw:
        addr = item.get("address") if isinstance(item, dict) else item
        if not isinstance(addr, str):
            continue
        _, parsed = email.utils.parseaddr(addr.strip())
        parsed = parsed.strip().lower()
        if "@" in parsed:
            out.add(parsed)
    return out, None


# The recipient-anchor tokens email_extract.collect_email_envelope (and the
# credential gate) put in `to` for a reply addressed by its original.
_ANCHOR_TOKEN_PREFIXES = ("messageId:", "reply_to:")


def standing_match(env: dict, standing):
    """The address this letter may be sent to WITHOUT an approval, or None.

    Deliberately narrow, because this is the one path that authorises without a
    human in the loop for THIS letter:
      - exactly ONE recipient resolves out of `to`, and it is on the list;
      - cc and bcc are empty.
    The extractor keeps recipients RAW and does NOT split them, so a single
    `to` entry can carry several comma-joined addresses; getaddresses expands
    that, and the count is taken AFTER expansion. Anything that does not parse
    to exactly one known address falls through to the approval path -- never to
    an allow."""
    if not standing:
        return None
    # A harder-mail reply is addressed by its original (reply_to), not by `to`:
    # the `to` the envelope holds is then a made-up anchor token, and an address
    # typed into reply_folder / reply_to_uid parses out of it as a recipient
    # (security review of HARDERMAILGATES1019). Such a letter is never on the list.
    if env.get("reply_to"):
        return None
    # A reply addressed by its ORIGINAL carries a made-up anchor token in `to`
    # (messageId:<id> for a connector reply, reply_to:[folder, uid] for a
    # harder-mail one), not a recipient. getaddresses reads an address typed
    # into the id as THE one listed recipient, and the reply -- whose real
    # recipient is the original's sender -- went out without an approval
    # (measured 2026-10-20: messageId "<listed@addr>" -> exit 0 at level 2).
    # A letter whose `to` holds such a token is never on the list.
    if any(str(v).startswith(_ANCHOR_TOKEN_PREFIXES) for v in (env.get("to") or [])):
        return None
    for field in ("cc", "bcc"):
        if any(str(v).strip() for v in (env.get(field) or [])):
            return None
    addrs = [a.strip().lower()
             for _, a in email.utils.getaddresses([str(v) for v in (env.get("to") or [])])
             if a and a.strip()]
    if len(addrs) != 1:
        return None
    return addrs[0] if addrs[0] in standing else None


# --- EMAILALLANDOCIMZETT926 / SZAMONKERHETOSEG ----------------------------
# The standing list is the ONLY path on this gate that puts a letter on the
# wire without a human deciding on THAT letter. Its entire accountability is
# therefore the trace it leaves, and the trace has to reach the OWNER -- a
# systemMessage is read by the very process this gate exists to constrain, so
# on its own it is not a record, it is a receipt handed to the sender.
# Every approval-free send is recorded twice:
#   - locally, in an append-only log next to the list (last-resort record);
#   - in the dashboard's daily log, which is where the owner actually reads.
# The two failure modes are handled DIFFERENTLY, on purpose:
#   - a failed LOCAL append DENIES the send. It is a file append into the same
#     directory the gate just read the list from; if that cannot be done, the
#     send cannot be recorded at all, and an unrecordable approval-free send is
#     precisely the invisible hole this list would otherwise open.
#   - a failed DASHBOARD post does NOT deny. The owner's own notifications must
#     not hinge on the dashboard being up. Instead the local line says in words
#     that the owner was not reached, and so does the systemMessage, so the gap
#     is itself on the record rather than being the absence of one.
STANDING_LOG = os.path.join(STORE_DIR, "email-standing-sends.log")


def _install_setting(key: str, default: str) -> str:
    """Env first, then the install .env, then the default. Never an
    install-specific hardcode (distribution rule)."""
    v = os.environ.get(key)
    if v and v.strip():
        return v.strip()
    try:
        with open(os.path.join(_ROOT, ".env"), encoding="utf-8") as fh:
            for line in fh:
                if line.startswith(key + "="):
                    val = line.split("=", 1)[1].strip()
                    if val:
                        return val
    except Exception:  # noqa: BLE001 -- a missing .env just means the default
        pass
    return default


def _env_file_setting(key: str, default: str = "") -> str:
    """The install .env value of `key`, else the default -- NEVER os.environ.
    For a setting that decides who may receive a letter: a sender runs in the
    agent's own shell, where `KEY=... python3 ...` sets the environment. The
    .env is the one next to the store this gate reads (<root>/.env for
    <root>/store; a test's tmp install brings its own)."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(STORE_DIR)), ".env"), encoding="utf-8") as fh:
            for line in fh:
                if line.startswith(key + "="):
                    val = line.split("=", 1)[1].strip().strip('"').strip("'")
                    if val:
                        return val
    except Exception:  # noqa: BLE001 -- a missing .env just means the default
        pass
    return default


LEDGER_SWITCH = "MAIN_AGENT_RECIPIENT_LEDGER"


def ledger_enabled() -> bool:
    """Is the verified-recipient ledger on for the main agent (and the senders)?"""
    return _env_file_setting(LEDGER_SWITCH).lower() in ("1", "true", "yes", "on")


def _standing_log_append(line: str, log_path=None) -> None:
    """Append ONE timestamped line. Deliberately lets OSError out: the caller
    turns it into a deny. Local time with offset, never UTC -- same reason as
    the copy gate's log (an entry that cannot be placed in time checks
    nothing)."""
    from datetime import datetime
    stamp = datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")
    with open(log_path or STANDING_LOG, "a", encoding="utf-8") as fh:
        fh.write(f"{stamp} {line}\n")


def _post_daily_log(text: str, store_dir=None):
    """Best-effort daily-log entry on the dashboard. Returns (ok, detail).
    Never raises: its failure is data for the local log, not an exception."""
    import urllib.request
    try:
        with open(os.path.join(store_dir or STORE_DIR, ".dashboard-token"), encoding="utf-8") as fh:
            token = fh.read().strip()
        if not token:
            return False, "ures dashboard-token"
        url = "http://127.0.0.1:%s/api/daily-log" % _install_setting("WEB_PORT", "3420")
        body = json.dumps({"agent_id": _install_setting("MAIN_AGENT_ID", "marveen"),
                           "content": text}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            code = getattr(resp, "status", None) or resp.getcode()
            if 200 <= int(code) < 300:
                return True, "ok"
            return False, f"HTTP {code}"
    except Exception as exc:  # noqa: BLE001 -- the local log carries the failure
        return False, repr(exc)


def standing_trace(addr: str, env: dict, paths=None, template_id=None):
    """Record an approval-free send. Returns None when the owner was reached,
    otherwise the reason he was not -- which the caller puts into the
    systemMessage, so the sending agent cannot believe the owner saw it.
    template_id: the standing template the text matched (card 8e800916); both
    records name it as `sablon=<id>`.

    Raises OSError when the LOCAL append fails; the caller denies on that."""
    paths = paths or default_paths()
    if env.get("forward"):
        return _forward_standing_trace(addr, env, paths, template_id)
    from datetime import datetime
    head = env.get("text", "").replace("\n", " ").strip()[:120] or "(nincs szoveg)"
    owner_entry = (
        f"## {datetime.now().astimezone().strftime('%H:%M')} -- Level ment ki "
        "JOVAHAGYAS NELKUL (allando cimzett)\n"
        f"Cimzett: {addr} | sablon={template_id}\n"
        f"Level eleje: {head}\n"
        "Ez a level az allando cimzett-lista alapjan ment ki, per-level jovahagyas "
        "nelkul. Ha erre a cimre nem akarod ezt, vedd ki a cimet a listabol.")
    ok, detail = _post_daily_log(owner_entry, paths["store"])
    _standing_log_append(
        f"allando cimzett, jovahagyas nelkuli kuldes | cimzett={addr} | sablon={template_id} | "
        f"level-eleje={head!r} | gazda-ertesites="
        + ("ok" if ok else f"NEM MENT KI ({detail})"), paths["log"])
    return None if ok else detail


def _comment_facts(env: dict):
    """(source, full sha256, characters, lines) of a forward's comment. The sha256
    is the one the command pinned (file) or of the comment's UTF-8 bytes (inline)."""
    text = env.get("text", "")
    sha = env.get("comment_sha256") or hashlib.sha256(text.encode("utf-8")).hexdigest()
    lines = text.count("\n") + (0 if not text or text.endswith("\n") else 1)
    return env.get("comment_source") or "inline", sha, len(text), lines


def _forward_standing_trace(addr: str, env: dict, paths=None, template_id=None):
    """standing_trace for a forward (spec C7, spec-delta KC5). The gate runs
    BEFORE the CLI, and the CLI can still refuse (subject or hash mismatch), so
    the trace says the forward was ALLOWED, never that a letter went out; the
    CLI's own output is the proof of sending. Same two records and the same
    failure handling as a send."""
    paths = paths or default_paths()
    from datetime import datetime
    fwd = env["forward"]
    src, sha, chars, _lines = _comment_facts(env)
    head = env.get("text", "").replace("\n", " ").strip()[:120] or "(nincs szoveg)"
    owner_entry = (
        f"## {datetime.now().astimezone().strftime('%H:%M')} -- Tovabbitas engedelyezve jovahagyas "
        "nelkul (allando cimzett); a tenyleges kuldest a CLI kimenete igazolja\n"
        f"Cimzett: {addr} | sablon={template_id}\n"
        f"Tovabbitott level: {_shown_text(fwd['subject'])} | id: {fwd['message_id'][:16]}...\n"
        f"Komment: komment-forras={src} | komment-sha256={sha} | komment-hossz={chars}\n"
        f"Komment eleje: {head}\n"
        "A kapu a CLI futasa ELOTT ir: ha a CLI utana elutasitotta a hivast (targy- vagy "
        "hash-elteres), level nem ment ki. Ha erre a cimre nem akarod ezt, vedd ki a cimet a listabol.")
    ok, detail = _post_daily_log(owner_entry, paths["store"])
    _standing_log_append(
        "allando cimzett, tovabbitas engedelyezve jovahagyas nelkul; a tenyleges kuldest a CLI "
        f"kimenete igazolja | cimzett={addr} | sablon={template_id} | tovabbitott-targy={_shown_text(fwd['subject'])!r} | "
        f"id={fwd['message_id'][:16]}... | komment-forras={src} | komment-sha256={sha} | "
        f"komment-hossz={chars} | komment-eleje={head!r} | gazda-ertesites="
        + ("ok" if ok else f"NEM MENT KI ({detail})"), paths["log"])
    return None if ok else detail

# --- BIRALOI KERES 3: a lista felvetel, nem elesites -----------------------
# The review's strongest ask: an address must not become live merely by being
# written into the list file. The list says WHICH addresses are candidates; a
# one-time, owner-resolved approval says which of them may actually be written
# to without a per-letter decision. Two separate acts, on purpose -- whoever can
# edit the file still cannot grant themselves the right.
#
# This approval is deliberately UNLIKE the per-letter one, and both differences
# are load-bearing:
#   - it is NOT consumed. A standing right that dies on first use is just a
#     per-letter approval wearing a different name.
#   - it is NOT time-windowed. The 30-minute window exists so an approved letter
#     cannot be re-sent days later; a standing recipient is a standing decision,
#     and an expiring one would silently turn every notification into a deny.
# What it IS: the owner's LAST resolved decision about this address. A later
# `rejected` row therefore revokes the right without anyone touching the file,
# which is the only revocation path that works when the file is not writable by
# the person who wants the right gone.
STANDING_CATEGORY = "email_standing_recipient"


def standing_anchor(addr: str) -> str:
    """sha256 over the NORMALISED address, matching read_standing's
    normalisation (parseaddr + lowercase), so the owner's approval and the
    list entry can never disagree about what was approved."""
    return hashlib.sha256(addr.strip().lower().encode("utf-8")).hexdigest()


def standing_authorized(addr: str, db_path=None):
    """Return (ok, detail) for THIS address. Raises on any DB problem -- the
    caller turns that into a fail-closed deny, exactly as the per-letter path
    does: "cannot decide" never means "allowed"."""
    db_path = db_path or DB_PATH
    if not os.path.exists(db_path):
        raise OSError(f"approvals DB hianyzik ({db_path})")
    anchor = standing_anchor(addr)
    con = sqlite3.connect(db_path, timeout=5)
    try:
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA busy_timeout=5000")
        # The LAST resolved decision wins, so a later rejection revokes an
        # earlier approval. Within one second anything but an approval wins (a
        # rejection, and here also a request that ran out), then rowid.
        row = con.execute(
            f"SELECT id, status FROM approvals WHERE category='{STANDING_CATEGORY}'"
            " AND content_hash=? AND resolved_at IS NOT NULL"
            " ORDER BY resolved_at DESC, (status = 'approved') ASC, rowid DESC LIMIT 1", (anchor,)).fetchone()
        if row and row[1] == "approved":
            return True, row[0]
        if row:
            return False, f"a gazda utolso dontese erre a cimre: {row[1]} ({row[0]})"
        pending = con.execute(
            f"SELECT id FROM approvals WHERE category='{STANDING_CATEGORY}'"
            " AND content_hash=? AND status='pending' LIMIT 1", (anchor,)).fetchone()
        if pending:
            return False, f"a cim elesitese FUGGOBEN van a gazdanal ({pending[0]})"
        return False, "ehhez a cimhez nincs gazdai elesites"
    finally:
        con.close()


# --- card 8e800916: a standing letter is a FIXED, owner-approved template --------
# The address right above says WHO may get a letter without a per-letter approval;
# it says nothing about WHAT the letter is, and a free-form letter to a live address
# went out on it. The standing route therefore also needs the TEXT to be a template
# from store/email-standing-templates.json that is bound to the address in that file
# (variant B: the binding lives in the templates file only), and the owner's approval
# of the digest of the WHOLE file -- the same non-consumed, non-windowed, last-decision-
# wins approval as an address activation, in its own category. Any edit of the file
# (a new template, a wider slot, a new binding) stops the right until the owner
# approves the new digest. A letter that does not fit is not refused for that: it
# leaves the standing route and the per-letter approval decides.
TEMPLATES_CATEGORY = "email_standing_templates"


def standing_templates_authorized(digest: str, db_path=None):
    """Return (ok, detail) for THIS templates-file digest: the owner's LAST
    resolved decision in category email_standing_templates, never consumed, never
    windowed (the standing_authorized() pattern). Raises on any DB problem; the
    caller refuses (db_unavailable)."""
    db_path = db_path or DB_PATH
    if not os.path.exists(db_path):
        raise OSError(f"approvals DB hianyzik ({db_path})")
    con = sqlite3.connect(db_path, timeout=5)
    try:
        con.execute("PRAGMA query_only=ON")
        con.execute("PRAGMA busy_timeout=5000")
        row = con.execute(
            f"SELECT id, status FROM approvals WHERE category='{TEMPLATES_CATEGORY}'"
            " AND content_hash=? AND resolved_at IS NOT NULL"
            " ORDER BY resolved_at DESC, rowid DESC LIMIT 1", (digest,)).fetchone()
        if row and row[1] == "approved":
            return True, row[0]
        if row:
            return False, f"a gazda utolso dontese a sablon-fajlra: {row[1]} ({row[0]})"
        pending = con.execute(
            f"SELECT id FROM approvals WHERE category='{TEMPLATES_CATEGORY}'"
            " AND content_hash=? AND status='pending' LIMIT 1", (digest,)).fetchone()
        if pending:
            return False, f"a sablon-fajl jovahagyasa FUGGOBEN van a gazdanal ({pending[0]})"
        return False, "a sablon-fajl jelenlegi tartalmat a gazda nem hagyta jova"
    finally:
        con.close()


def standing_template_check(env: dict, addr: str, paths=None, now=None):
    """(template_id, detail): may THIS letter's text use the standing route to addr?
    The one decision the hook, the CLI authorizer and sender_check share. An id comes
    back only when the templates file loads, a template in it is bound to addr, is of
    the letter's kind (forward when env has "forward"), is not expired and matches the
    WHOLE text (standing_templates.match), and the owner approved the file's digest.
    Otherwise (None, why) -- a missing file included: the list alone grants nothing.
    Raises only when the approvals DB cannot be read (the caller: db_unavailable)."""
    paths = paths or default_paths()
    path = paths.get("templates")
    if not path:
        return None, "nincs megadva a sablon-fajl utja -> nincs allando sablon (fail-closed)"
    if env.get("body_format"):
        # harder-mail: a markdown or HTML body renders the same text differently
        return None, "nem sima szoveges torzs (body_format) nem illeszkedhet sablonra"
    if env.get("account"):
        # R2-3: a harder-mail letter names the mailbox it is sent from; a template carries no account
        return None, "fiok (account) megadasa nem illeszkedhet sablonra"
    if env.get("attach_flag") and env.get("attachments_deferred") is not True:
        # (card eab94ec4: only the graph-mail hook's peek sets attachments_deferred; the engine then asks
        # just whether the template admits attachments, the CLI's consume call decides on measured files)
        # R2-2: the Bash command names --attach in some form. The extractor lists the attachments it could
        # read, but whatever it did not see must not default to "none": the button route decides.
        return None, "csatolmany (--attach) nem illeszkedhet sablonra"
    if "template_text" in env:
        # The hook's MCP view (standing_template_text): None fits nothing. The view exists only for a call
        # whose keys are all in _MCP_TEMPLATE_KEYS, which carries no attachment: that is what this empty
        # list declares (R1 W1; the engine reads an absent list as a mismatch).
        env = dict(env, text=env["template_text"], attachments=env.get("attachments") or [])
    else:
        # The CLI authorizer, sender_check and the Bash path put the attachments into env when there are
        # any; absent means none there (they parse the whole letter), so they declare the empty list.
        env = dict(env)
        if env.get("forward"):
            # FWDATT1107: a forward's attachments are the ORIGINAL letter's, which only the CLI can read
            # (Graph /forward sends them). An absent list is UNKNOWN, never "none": the engine reads it as
            # a mismatch. The one exception is the hook's own PEEK of a graph-mail forward (it cannot see
            # the original); the CLI's consume call then decides on the list it measured.
            if env.get("attachments_forward_peek") is True and not isinstance(env.get("attachments"), list):
                env["attachments"] = []
        else:
            env.setdefault("attachments", [])
    try:
        sys.path.insert(0, _HERE)
        import standing_templates
    except Exception as exc:  # noqa: BLE001 -- a broken engine grants nothing
        return None, (f"a sablon-motor (standing_templates.py) nem toltheto be ({exc!r}) -> "
                      "nincs allando sablon (fail-closed)")
    tset, note = standing_templates.load(path)
    if note:
        return None, note
    if tset is None:
        return None, "nincs allando sablon-fajl -> a cimzett-lista egymagaban semmit nem enged"
    kind = "forward" if env.get("forward") else "send"
    template_id, detail = standing_templates.match(tset, env, addr, kind, None, now)
    if template_id is None:
        return None, detail
    ok, why = standing_templates_authorized(tset.digest, paths["db"])
    if not ok:
        return None, why
    return template_id, detail


# The flat MCP extractor's text fields (email_extract.collect_mcp_body, same order).
_FLAT_TEXT_FIELDS = ("body", "text", "html", "htmlBody", "message", "subject", "content", "forwardText")


# The only keys of an MCP send that may take the standing-template route (R1 W1): the call's recipient,
# subject and body. Any other key (attachments, isHtml, from, replyTo, cc, bcc, ...) is something the MCP
# view cannot see through, so such a call fits no template, whatever its value (even an empty list).
# R2-3: the harder-mail `account` is no exception any more. It names the mailbox the letter is sent FROM
# (email_extract._harder_send_envelope puts it into the content anchor for that reason), the schema of the
# harder-mail MCP is not available here to prove a default, and a template carries no account: a call that
# names one goes the per-letter button route, whose anchor covers the account.
_MCP_TEMPLATE_KEYS = frozenset({"to", "subject", "body"})


def bash_names_attach(cmd: str) -> bool:
    """R2-2: True when the command text names an attachment flag in any form: quotes and backslashes are
    stripped first (so '--attach', "--att"ach, --att\\ach read as the flag), the match is case-insensitive
    and any prefix of --attach from --at on counts (the extractor accepts --att, --atta, --attac). It may
    over-match (--attr, --atomic): the only effect is the button route for that letter."""
    flat = re.sub(r"[\"'\\]", "", str(cmd or "")).lower()
    return re.search(r"(?:^|[\s=;&|(])--at", flat) is not None


def standing_template_text(tool_input: dict, env: dict):
    """The text a standing template is matched against for an MCP send (card 8e800916).
    A template reads a send as subject + LF + body, the order graph-mail and the senders
    build; the flat MCP extractor joins body BEFORE subject. Only the plainest shape is
    rebuilt: a one-line string subject and a string body as the ONLY text fields, with the
    extractor's text exactly body + LF + subject. Anything else -> None, which fits no
    template (the per-letter approval decides). A call with ANY key besides to / subject / body
    (R1 W1, R2-3: the harder-mail `account` included) is not the plain shape either."""
    if not isinstance(tool_input, dict) or set(tool_input) - _MCP_TEMPLATE_KEYS:
        return None
    present = sorted(f for f in _FLAT_TEXT_FIELDS if tool_input.get(f))
    subject, body = tool_input.get("subject"), tool_input.get("body")
    if present != ["body", "subject"] or not isinstance(subject, str) or not isinstance(body, str):
        return None
    if "\n" in subject or "\r" in subject or env.get("text") != body + "\n" + subject:
        return None
    return subject + "\n" + body


def content_anchor(env: dict) -> str:
    """sha256 over the envelope: to + cc + bcc + text (subject+body exactly as
    the copy gate audits it, from the shared extractor). Canonical JSON so the
    same letter always yields the same anchor.

    EMAILBCCHORGONY903: bcc joins the canon, but ONLY when non-empty. Two
    reasons, both load-bearing:
      - the gap this closes: without bcc in the hash, to=[owner], cc=[],
        bcc=[stranger] anchored identically to the approved bcc-less letter,
        so one approval could deliver to a recipient nobody approved;
      - the conditional inclusion keeps every bcc-less anchor BYTE-IDENTICAL
        to the pre-fix value, so open approvals (recorded before this change)
        stay valid for the letters they approved. There is no ambiguity to
        exploit: the extractor decides bcc deterministically, and any
        non-empty bcc changes the hash -- fail-closed in the only direction
        that matters.

    EMAILHTMLHORGONY929: the HTML body's and the attachments' sha256 join the
    canon the same way, ONLY when present: an approved letter re-sent with a
    different HTML or an added/changed attachment has another anchor, and a
    plain letter's anchor is unchanged.

    `render` follows the same rule: the render mode a sender delivers the body
    in (send.py --html / --html-wrap; graph-mail.ts --html, which puts "--html",
    and graph-mail.ts --render lines-v1, which puts "lines-v1", card ff0a0d2a),
    set by the senders' own check (sender_check.py) or by the graph-mail
    envelope builders (the CLI and the hook's peek, one value for one command)
    and absent for a plain letter, so an approved plain letter cannot go out as
    HTML, and a render-mode approval cannot release a plain letter. A separate
    field, so no body text can forge it.

    graph-forward (spec C1): a forward adds {"message_id", "subject"} under
    "forward", ONLY on a forward -- the extractor builds that key for nothing
    else -- so every send anchor stays byte-identical (C2), an approval for one
    message cannot forward another (C3), and a send approval with the same to and
    text cannot authorise a forward or the other way round (C4). The envelope's
    comment_* keys are deliberately NOT in this list (spec-delta KC2)."""
    fields = {"to": env["to"], "cc": env["cc"], "text": env["text"]}
    if env.get("bcc"):
        fields["bcc"] = env["bcc"]
    if env.get("render"):
        fields["render"] = env["render"]
    if env.get("html_sha256"):
        fields["html_sha256"] = env["html_sha256"]
    if env.get("attachments"):
        fields["attachments"] = env["attachments"]
    elif env.get("attachments_unknown") is True:
        # FWDATT1113: a forward whose attachment list is UNKNOWN (the CLI's read failed) has its own
        # anchor: a fixed marker that no declared list (not even []) can produce, so an approval given for
        # "no attachments" cannot release it. Set by authorize() on a consuming forward without a list only;
        # a declared [] is falsy here and leaves the canon (and every older anchor) unchanged.
        fields["attachments"] = "unknown"
    # HARDERMAILGATES1019: a harder-mail send names its account (the From), a
    # non-plain body_format and, for a reply, the original message; they join
    # the canon only when present, so every other anchor stays byte-identical.
    # LEVELKAPUGOOGLE1201 (v1.56.0, 8fd1d3f2): a connector forward's original (message_id), a reply_all flag, the
    # reply_all/forward tool (mcp_op), the Gmail MCP's inline images and its from/mimeType/threadId/inReplyTo fields
    # join the canon the same way, only when present: every older anchor stays byte-identical.
    # CONNMAILGATE1224: a connectors.hu letter names the tool that sends it (sender_tool), the same way.
    for key in ("account", "reply_to", "body_format", "message_id", "reply_all", "mcp_op",
                "inline_images", "from", "mime_type", "thread_id", "in_reply_to", "sender_tool"):
        if env.get(key):
            fields[key] = env[key]
    if env.get("forward"):
        fields["forward"] = {"message_id": env["forward"]["message_id"], "subject": env["forward"]["subject"]}
    canon = json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


# SQLite's unixepoch() only exists from 3.38 (2022-02). The hook runs under
# the HOST's python3, whose bundled sqlite3 can be older than the one node's
# better-sqlite3 carries -- measured 2026-09-02 on the live install: python
# sqlite3 3.37.2, so every such call raised OperationalError. That is
# not a crash the operator ever sees as a version problem: find_and_consume
# raises, the caller turns any DB fault into a fail-closed deny, and the
# message reads "approvals not available" -- i.e. at level 2 a genuinely
# APPROVED letter is refused and the reason looks like a missing approval.
# CI stayed green throughout because its SQLite is newer, so the suite tested
# every host except the one the gate actually runs on.
# strftime('%s') is present in every SQLite that ships a date function; the
# CAST keeps the comparison integer-to-integer against resolved_at.
NOW_S = "CAST(strftime('%s','now') AS INTEGER)"


def _consume_row(con, row_id, anchor, window, consumer, ref):
    """The one conditional UPDATE that decides a consumption (same conditions
    as src/db.ts consumeApproval). consumed_by / consumed_ref and the
    approval_events row are written when the schema has them: the installs the
    hook tests build carry only consumed_at, a real DB carries all of it."""
    cols = {r[1] for r in con.execute("PRAGMA table_info(approvals)")}
    sets, args = [f"consumed_at={NOW_S}"], []
    if "consumed_by" in cols:
        sets.append("consumed_by=?")
        args.append(consumer)
    if "consumed_ref" in cols:
        sets.append("consumed_ref=?")
        args.append(ref)
    cur = con.execute(
        f"UPDATE approvals SET {', '.join(sets)} WHERE id=? AND category='email_send'"
        " AND status='approved' AND consumed_at IS NULL AND content_hash=?"
        f" AND resolved_at IS NOT NULL AND resolved_at >= {NOW_S}-?",
        args + [row_id, anchor, window])
    if cur.rowcount > 0 and con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='approval_events'").fetchone():
        con.execute("INSERT INTO approval_events (approval_id, event, reason, actor, ref)"
                    " VALUES (?, 'consumed', NULL, ?, ?)", (row_id, consumer, ref))
    return cur.rowcount > 0


def find_and_consume(anchor: str, db_path=None, window_s=None, consume=True,
                     consumer="email-approval-gate", ref=None):
    """Return (verdict, detail). verdict: 'allowed' (the approval id; consumed
    when consume=True, only looked at when False), 'pending', 'consumed',
    'expired', 'none', 'race'. Raises on any DB problem -- the caller turns
    that into a fail-closed deny.

    consume=True runs SELECT + conditional UPDATE inside BEGIN IMMEDIATE, so
    two processes on one row serialise on the write lock and exactly one gets
    'allowed'. consume=False ("peek") is read-only (query_only): it writes
    nothing, not a consumed_at, not an event."""
    db_path = db_path or DB_PATH
    window = WINDOW_S if window_s is None else window_s
    if not os.path.exists(db_path):
        raise OSError(f"approvals DB hianyzik ({db_path})")
    con = sqlite3.connect(db_path, timeout=5, isolation_level=None)
    try:
        con.execute("PRAGMA busy_timeout=5000")
        if consume:
            con.execute("BEGIN IMMEDIATE")
        else:
            con.execute("PRAGMA query_only=ON")
        try:
            row = con.execute(
                "SELECT id FROM approvals WHERE category='email_send' AND status='approved'"
                f" AND content_hash=? AND consumed_at IS NULL AND resolved_at >= {NOW_S}-?"
                " ORDER BY resolved_at DESC LIMIT 1", (anchor, window)).fetchone()
            result = None
            if row and not consume:
                result = ("allowed", row[0])
            elif row:
                # Atomic one-shot: only the UPDATE that flips NULL->now wins.
                won = _consume_row(con, row[0], anchor, window, consumer, ref)
                result = ("allowed", row[0]) if won else ("race", row[0])
            else:
                for verdict, cond in (
                    ("pending", "status='pending'"),
                    ("consumed", "status='approved' AND consumed_at IS NOT NULL"),
                    ("expired", f"status='approved' AND consumed_at IS NULL AND resolved_at < {NOW_S}-{int(window)}"),
                ):
                    hit = con.execute(
                        f"SELECT id FROM approvals WHERE category='email_send' AND content_hash=? AND {cond} LIMIT 1",
                        (anchor,)).fetchone()
                    if hit:
                        result = (verdict, hit[0])
                        break
                else:
                    result = ("none", None)
            if consume:
                con.execute("COMMIT")
            return result
        except BaseException:
            if consume:
                try:
                    con.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
    finally:
        con.close()


# --- verified-recipient ledger on the main agent (opt-in, LEDGER_SWITCH) -----
# The same evidence store the sub-agent gate enforces (scripts/recipient-ledger.mjs),
# read through its Python twin scripts/hooks/recipient_ledger.py, which loads
# lazily like email_extract.py: only a call that needs the ledger needs it, and
# its load failure is a deny that names the file.
RECIPIENT_FIELDS = ("to", "cc", "bcc", "recipients", "recipient", "recipient_email")
LEDGER_SOURCE_HELP = "mail:<messageId> | site:<url> | owner | crm:<ref> | order:<id> | doc:<ref>"


def _load_recipient_ledger():
    try:
        sys.path.insert(0, _HERE)
        import recipient_ledger
        recipient_ledger.load_ledger  # noqa: B018 -- a stub without it is a load failure
        recipient_ledger.parse_addresses  # noqa: B018
    except Exception as exc:  # noqa: BLE001 -- SyntaxError, ImportError, anything: fail-closed
        deny(f"A kapu fuggosege (scripts/hooks/recipient_ledger.py) nem toltheto be ({exc!r}) "
             "-- fail-closed: a cimzett nem ellenorizheto, ezert a hivas nem mehet at.")
    return recipient_ledger


def ledger_gate(kind: str, tool_input: dict, cmd: str, tool: str = "") -> None:
    """Deny (exit 2) unless every recipient address of the call is in the
    ledger. Returns normally when the call is clean or carries no address
    field (a thread reply by messageId, a send_draft: nothing was typed)."""
    rl = _load_recipient_ledger()
    if kind == "bash":
        to, cc, bcc, reason = _load_email_extract().collect_bash_recipients(cmd)
        if reason:
            deny("A cimzett nem olvashato ki determinisztikusan, igy a cimzett-ledger nem "
                 f"ellenorizheti: {reason}.\n"
                 "Fail-closed: adj meg literal --to/--cc/--bcc cimet (shell-valtozo NELKUL).")
        fields = {"to": to, "cc": cc, "bcc": bcc}
    else:
        gk = None
        if _maybe_ms365_tool(tool):
            gk = _load_email_extract().ms365_tool_kind(tool)
        if gk == "send":
            # A Graph send, by NAME: read strictly (a reason fails closed, like
            # Bash), and keep only real addresses -- the anchor's id/op tokens in
            # `to` ("messageId:...", "op:...") are not things the ledger could vouch for.
            extract = _load_email_extract()
            to, cc, bcc, _text, reason = extract.ms365_send_fields(tool_input, tool)
            if reason:
                deny("A cimzett nem olvashato ki determinisztikusan, igy a cimzett-ledger nem "
                     f"ellenorizheti: {reason}.\n"
                     "Fail-closed.")
            fields = {"to": to, "cc": cc, "bcc": bcc}
            fields = {f: [x for x in v if not extract.is_ms365_anchor_token(x)]
                      for f, v in fields.items()}
        elif gk == "draft":
            # A Graph draft: the recipients sit in toRecipients/ccRecipients/
            # bccRecipients items wherever the server takes them from, read
            # strictly -- a reason fails closed, like Bash.
            to, cc, bcc, reason = _load_email_extract().ms365_recipients(tool_input, include_top=True)
            if reason:
                deny("A cimzett nem olvashato ki determinisztikusan, igy a cimzett-ledger nem "
                     f"ellenorizheti: {reason}.\n"
                     "Fail-closed.")
            fields = {"to": to, "cc": cc, "bcc": bcc}
        elif gk == "draft_send":
            # Sends an existing draft by id: nothing was typed here, as a
            # send_draft today -- its letter was checked where the draft was written.
            fields = {}
        else:
            fields = {f: tool_input.get(f) for f in RECIPIENT_FIELDS}
    addresses, unparseable = [], []
    for f in RECIPIENT_FIELDS:
        value = fields.get(f)
        if value is None or value == "" or value == []:
            continue
        a, u = rl.parse_addresses(value)
        addresses += [x for x in a if x not in addresses]
        unparseable += [x for x in u if x not in unparseable]
    if unparseable:
        deny(f"Nem ertelmezheto cimzett: {' | '.join(unparseable)}.\n"
             "A cimzett-mezo minden eleme (vesszovel vagy pontosvesszovel elvalasztva) "
             "pontosan EGY cim legyen: \"cim@pelda.hu\" vagy \"Nev <cim@pelda.hu>\". "
             "Ket cim egy elemben, cim a megjelenitett nevben vagy tobb <...> nem "
             "ellenorizheto a cimzett-ledgerrel (fail-closed).")
    if kind == "bash" and not addresses:
        # A Bash sender always has a recipient: when the hook cannot see it
        # (a positional sendmail address, a To: header in a piped file), it
        # cannot vouch for it.
        deny("A Bash-kuldesbol nem nyerheto ki cimzett, igy a cimzett-ledger nem "
             "ellenorizheti (pozicionalis cim vagy fajlban levo To: fejlec).\n"
             "Fail-closed: hasznalj explicit --to (es --cc/--bcc) flaget, aztan kuldd ujra.")
    known = None
    if addresses:
        known = _ledger_known(rl)
        _deny_unverified(rl, known, addresses)
    if kind == "bash":
        return
    # card e057e7bf: the attendee and forward / redirect recipients, after the flat fields, in the order of
    # the JS gate (gateDecision -> extendedRecipientDecision): the walk limits or a value that is not an
    # address deny as unparseable, an address the ledger does not know as unverified. No such address, no
    # ledger file read.
    # card cd5dfa13 (R1): a draft-class call (kind draft; manage_email with an outbound or unreadable operation, which
    # the JS gate decides the same way) also has EVERY address-shaped string of its input measured (value shape, content
    # keys excepted); a send and a manage_email read keep the narrower reading (a search `query` is not a recipient).
    # "unclassified" is the kind of every tool while the extractor does not load (classify_tool): the degraded-mode test
    # of _extended_recipients then cannot tell a draft from a send, so it reads the call as a draft (fail-closed).
    draft_like = (kind in ("draft", "unclassified")
                  or (kind == "manage_email" and _manage_email_closed_or_outbound(tool_input)))
    extended = _extended_recipients(rl, tool_input, tool, draft_like)
    if extended:
        _deny_unverified(rl, known if known is not None else _ledger_known(rl), extended)


# card e057e7bf: the shown wording of the JS twin (EXTENDED_OVER_LIMIT, EXTENDED_UNPARSEABLE_SHOWN in
# scripts/email-send-gate.mjs).
EXTENDED_OVER_LIMIT = "a resztvevo / tovabbito mezok tul melyek, tul sokak vagy tul hosszuak (bejarasi korlat)"
EXTENDED_UNPARSEABLE_SHOWN = 20
# Only when the extractor does not load (HOOKDEPLOAD1008): could the input carry an attendee or forward /
# redirect key at all? A coarse text test on the serialized input, deliberately wider than the collector's
# keys: any of the words in any case, and any backslash-u escape (a key hidden in a JSON string, such as
# "forwardTo" with its "f" written as backslash-u0066). A hit is a deny naming the module; no hit is a call
# that needs only the flat read, decided as before.
_EXTENDED_KEY_HINT = re.compile(r"attendee|invitee|guest|forward|redirect|\\u", re.IGNORECASE)
# Review round 2 (card e057e7bf): a calendar-like tool also reads to / cc / bcc / recipients keys at any depth. The
# extractor that classifies it is the module that did not load, so the name test is local and coarse: one of the
# calendar words in the name, or any non-ASCII character in it; then any recipient-like word in the serialized
# input is a hit (a deny naming the module), no hit is a call that needs only the flat read.
_CALENDAR_NAME_HINT = re.compile(r"calendar|event|invite|meeting|attendee|guest|appointment|[^\x00-\x7f]", re.IGNORECASE)
_CALENDAR_RECIPIENT_HINT = re.compile(r"\bto\b|\bcc\b|\bbcc\b|recipient", re.IGNORECASE)


# card cd5dfa13 (R1): a draft-class call is measured by VALUE SHAPE (any address-shaped string anywhere, content keys
# excepted). Coarse test on the serialized input in the same degraded mode: an "@", or the start of anything that decodes to
# one (a backslash escape, a percent escape, an entity, a fullwidth / small-form character), anywhere below the exact
# top-level flat keys, which their own read decides: a draft with flat to / cc / bcc keys and nothing else with an "@" is
# still decided by its flat read. The content-key exemption is not applied here: unreadable collector = fail closed.
_DRAFT_VALUE_HINT = re.compile(r"@|\\|%[0-9a-f]{2}|&#|&commat;|&amp;|[＀-￯﹐-﹯]", re.IGNORECASE)
_DRAFT_TOP_FLAT_FIELDS = frozenset({"to", "cc", "bcc", "recipients", "recipient", "recipient_email"})


def _may_carry_extended_recipients(tool_input, tool="", draft_like=False) -> bool:
    try:
        text = json.dumps(tool_input, ensure_ascii=False)
        below_top = text
        if draft_like and isinstance(tool_input, dict):
            below_top = json.dumps({k: v for k, v in tool_input.items()
                                    if not (isinstance(k, str) and k in _DRAFT_TOP_FLAT_FIELDS)}, ensure_ascii=False)
    except Exception:  # noqa: BLE001 -- cannot serialize = cannot rule it out
        return True
    if _EXTENDED_KEY_HINT.search(text):
        return True
    if draft_like and _DRAFT_VALUE_HINT.search(below_top):
        return True
    return bool(_CALENDAR_NAME_HINT.search(tool or "") and _CALENDAR_RECIPIENT_HINT.search(text))


def _manage_email_closed_or_outbound(tool_input) -> bool:
    """manage_email with a closed (outbound or unreadable) operation or an outbound `action`: a send or a draft of
    that multiplexer, the calls the JS gate's manage_email branch measures (a read is not one)."""
    if not isinstance(tool_input, dict):
        return True
    action = tool_input.get("action")
    action_outbound = isinstance(action, str) and _manage_email_op_outbound(action)
    return bool(_manage_email_op_closed(tool_input.get("operation")) or action_outbound)


def _extended_recipients(rl, tool_input, tool="", draft_like=False) -> list:
    """The attendee and forward / redirect addresses of an MCP call (email_extract.extended_recipient_values,
    read with the gate's own checked parse_addresses), deduplicated; deny on the walk limits or on a value
    that is not exactly one address. The extractor is loaded here; when it does not load (or predates the
    function), a call whose input cannot carry such a key is decided by its flat read as before, any other
    is denied naming the module (fail-closed, HOOKDEPLOAD1008). A calendar-like tool (email_extract.
    calendar_like_tool, review round 2) also has its to / cc / bcc / recipients keys read at any depth; so does
    a draft-class call (draft_like, card cd5dfa13 R1) has every address-shaped string of its input read."""
    try:
        sys.path.insert(0, _HERE)
        import email_extract
        collect = email_extract.extended_recipient_values
        if not callable(collect):
            raise TypeError("extended_recipient_values is not callable")
        calendar_like = bool(email_extract.calendar_like_tool(tool))
        if draft_like:
            # a collector that predates the draft_like parameter is a load failure, not a crash outside this try
            collect({}, rl.parse_addresses, False, True)
    except Exception as exc:  # noqa: BLE001 -- SyntaxError, ImportError, a stub: anything
        if not _may_carry_extended_recipients(tool_input, tool, draft_like):
            return []
        deny(f"A kapu fuggosege (scripts/hooks/email_extract.py) nem toltheto be ({exc!r}) "
             "-- fail-closed: a resztvevo / tovabbito cimzett nem ellenorizheto, ezert a hivas "
             "nem mehet at.")
    addresses, unparseable, over_limit = (collect(tool_input, rl.parse_addresses, calendar_like, True) if draft_like
                                          else collect(tool_input, rl.parse_addresses, calendar_like))
    if over_limit or unparseable:
        if over_limit:
            shown = [EXTENDED_OVER_LIMIT]
        else:
            pieces = list(dict.fromkeys(unparseable))
            shown = pieces[:EXTENDED_UNPARSEABLE_SHOWN]
            if len(pieces) > len(shown):
                shown.append(f"... (+{len(pieces) - len(shown)})")
        deny(f"Nem ertelmezheto cimzett: {' | '.join(shown)}.\n"
             "A resztvevo- es tovabbito-mezok (attendees, requiredAttendees, forwardTo, redirectTo ...) "
             "minden eleme pontosan EGY cim legyen: \"cim@pelda.hu\", \"Nev <cim@pelda.hu>\" vagy "
             "{\"email\": \"cim@pelda.hu\"}. Nev cim nelkul, szam, ket cim egy elemben vagy cim-mezo "
             "nelkuli objektum nem ellenorizheto a cimzett-ledgerrel (fail-closed).")
    return list(dict.fromkeys(addresses))


def _ledger_known(rl):
    """The recipients mapping of the ledger; deny when it is missing or unusable (fail-closed)."""
    cli = os.path.join(_ROOT, "scripts", "recipient-ledger.mjs")
    try:
        return rl.load_ledger(os.path.join(STORE_DIR, "verified-recipients.json"))
    except rl.LedgerUnreadable as exc:
        if exc.missing:
            fix = (f"Az elso igazolt cim felvetele letrehozza:\n  node {cli} add <cim> --source <forras> "
                   f"--note \"<honnan>\"\n  --source: {LEDGER_SOURCE_HELP}")
        else:
            fix = ("Javitsd a fajlt kezzel, vagy allitsd vissza mentesbol: amig hasznalhatatlan, a "
                   "recipient-ledger.mjs `add` parancsa megtagadja az irast.")
        deny(f"A cimzett-ledger nem hasznalhato: {exc}. Fail-closed: olvashatatlan "
             "bizonyitek-tar mellett egy cim sem igazolt.\n" + fix)


def _deny_unverified(rl, known, addresses) -> None:
    """Deny when an address is not in the ledger (`known`, from _ledger_known)."""
    cli = os.path.join(_ROOT, "scripts", "recipient-ledger.mjs")
    bad = [a for a in addresses if rl.normalize_address(a) not in known]
    if bad:
        deny(f"Nem igazolt cimzett: {', '.join(bad)}.\n"
             "A cimzett-ledger (store/verified-recipients.json) nem ismeri ezt a cimet, es "
             "ismeretlen cimre meg piszkozat sem mehet. Ne talalgass: keresd meg a cimet egy "
             "valodi forrasban (a toluk kapott level From fejlece, az elo oldaluk, a rendeles, "
             "a szerzodes), aztan vedd fel a ledgerbe:\n"
             f"  node {cli} add {bad[0]} --source <forras> --note \"<honnan>\"\n"
             f"  --source: {LEDGER_SOURCE_HELP}\n"
             "Ha nem talalsz forrast, a cim NINCS meg: mondd meg a gazdanak, ne kuldj levelet.")


# --- the level-2 pass-through for this project's own senders ----------------
# The senders consume the level-2 approval themselves (sender_check.py), so a
# Bash send of one of them must not be charged here too. The pass-through is
# deliberately NARROW, because whatever it lets through is not levelled by the
# hook: the WHOLE command must be exactly
#
#   python3 <SENDER.py> FLAGS...   or   [npx] tsx <SENDER.ts> send FLAGS...
#   [<<'EOF' ... EOF | < FILE] [2>&1] [| tail -N | head -N]
#
#   SENDER  literally <root>/scripts/support-mail/send.py or
#           <root>/scripts/graph-mail.ts (<root> = this hook's own project,
#           a path that is its own realpath), or the same relative path when
#           the payload's cwd IS <root>. No `cd`, no other path semantics: a
#           sender copy elsewhere (another checkout, an old worktree) may not
#           check anything itself, so it is levelled here as before.
#   FLAGS   the sender's own flags, spelled exactly (`--flag value` or
#           `--flag=value`), each value ONE literal word that does not start
#           with '-'; no `$`, backtick or command substitution anywhere; a
#           heredoc only with a QUOTED delimiter, and nothing after it.
#
# Anything else -- a second command, a wrapper, a variable, an unknown flag --
# is not passed through. When such a command still runs THIS project's own
# sender (names_own_sender), it is denied without consuming the approval and
# without an anchor: the sender checks itself, so a consumption here would
# burn the owner's approval and leave the sender none, and the hook's anchor
# (built from the flags it can read) is not the one the sender computes from
# the envelope it parses. The deny names the canonical forms. A command that
# runs some other mailer or a sender copy elsewhere is levelled here exactly as
# before.
_SENDER_FLAGS = {
    "send.py": ({"--to", "--cc", "--subject", "--body", "--attach"}, {"--no-owner-cc", "--html", "--html-wrap"}),
    "graph-mail.ts": ({"--to", "--cc", "--subject", "--body", "--attach"}, {"--html"}),
}
_CANONICAL_RELATIVE = {"scripts/support-mail/send.py": "send.py", "scripts/graph-mail.ts": "graph-mail.ts"}


class _NotCanonical(ValueError):
    pass


class _ShapeScanner:
    def __init__(self, s: str):
        self.s, self.i, self.n = s, 0, len(s)

    def fail(self, why):
        raise _NotCanonical(why)

    def peek(self, k=0):
        j = self.i + k
        return self.s[j] if j < self.n else ""

    def skip_ws(self):
        while self.i < self.n:
            if self.s[self.i] in " \t":
                self.i += 1
            elif self.s.startswith("\\\n", self.i):
                self.i += 2  # line continuation
            else:
                break

    def word(self):
        """One LITERAL word; anything run-time ($, backtick, glob...) fails."""
        text, start = "", self.i
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\n;&|<>()":
                break
            if c == "'":
                j = self.s.find("'", self.i + 1)
                if j < 0:
                    self.fail("unclosed '")
                text += self.s[self.i + 1:j]
                self.i = j + 1
            elif c == '"':
                j = self.i + 1
                while True:
                    if j >= self.n:
                        self.fail('unclosed "')
                    d = self.s[j]
                    if d == '"':
                        break
                    if d in "$`":
                        self.fail("$ or backtick inside double quotes")
                    if d == "\\" and j + 1 < self.n and self.s[j + 1] in '"\\\n':
                        if self.s[j + 1] != "\n":
                            text += self.s[j + 1]
                        j += 2
                        continue
                    text += d
                    j += 1
                self.i = j + 1
            elif c == "\\" and self.peek(1) == "\n":
                break
            elif re.match(r"[\w@.+:,/%=-]", c):
                text += c
                self.i += 1
            else:
                self.fail(f"character {c!r} outside quotes")
        if self.i == start:
            self.fail("empty word")
        return text

    def words_until_operator(self):
        out = []
        while True:
            self.skip_ws()
            if self.i >= self.n or self.peek() in "\n;&|<>()" or self.s.startswith("2>&1", self.i):
                return out
            out.append(self.word())


def _canonical_sender(word: str, cwd) -> str:
    """The sender's short name when `word` names this project's own sender
    by the literal rules above, else ''."""
    for rel, short in _CANONICAL_RELATIVE.items():
        canon = _ROOT + "/" + rel
        if os.path.realpath(canon) != canon:
            continue  # the project root runs through a symlink: never pass
        if word == canon:
            return short
        if word == rel and isinstance(cwd, str) and cwd == _ROOT and os.path.realpath(cwd) == _ROOT:
            return short
    return ""


def canonical_sender_send(cmd: str, cwd) -> bool:
    """True ONLY when the whole command is one literal send of this project's
    own sender (see above)."""
    try:
        sc = _ShapeScanner(cmd.strip(" \t\n"))
        words = sc.words_until_operator()
        if words[:1] == ["python3"]:
            k = 1
        elif words[:2] == ["npx", "tsx"]:
            k = 2
        elif words[:1] == ["tsx"]:
            k = 1
        else:
            return False
        if k >= len(words):
            return False
        short = _canonical_sender(words[k], cwd)
        if not short or (short == "send.py") != (words[0] == "python3"):
            return False
        value_flags, bool_flags = _SENDER_FLAGS[short]
        args = words[k + 1:]
        if short == "graph-mail.ts":
            if args[:1] != ["send"]:
                return False
            args = args[1:]
        j = 0
        while j < len(args):
            name, eq, value = args[j].partition("=")
            if name in value_flags:
                if not eq:
                    j += 1
                    if j >= len(args):
                        return False
                    value = args[j]
                if value.startswith("-"):
                    return False
            elif not (name in bool_flags and not eq):
                return False
            j += 1
        heredoc, seen_stdin, seen_2to1 = None, False, False
        while True:
            sc.skip_ws()
            if sc.s.startswith("2>&1", sc.i) and not seen_2to1:
                seen_2to1 = True
                sc.i += 4
                continue
            if sc.peek() == "<" and not seen_stdin and not seen_2to1:
                seen_stdin = True
                if sc.s.startswith("<<", sc.i):
                    sc.i += 2
                    if sc.peek() in "<-":
                        return False
                    sc.skip_ws()
                    m = re.compile(r"'(\w+)'|\"(\w+)\"").match(sc.s, sc.i)
                    if not m:
                        return False  # an unquoted delimiter expands the body
                    sc.i = m.end()
                    heredoc = m.group(1) or m.group(2)
                else:
                    sc.i += 1
                    sc.skip_ws()
                    sc.word()
                continue
            break
        if sc.peek() == "|" and sc.peek(1) != "|":
            sc.i += 1
            tt = sc.words_until_operator()
            if not tt or tt[0] not in ("tail", "head") or not (
                    (len(tt) == 2 and re.match(r"^-\d+$", tt[1]))
                    or (len(tt) == 3 and tt[1] == "-n" and tt[2].isdigit())):
                return False
        sc.skip_ws()
        if heredoc is not None:
            if sc.peek() != "\n":
                return False
            lines = sc.s[sc.i + 1:].split("\n")
            if heredoc not in lines:
                return False
            return not any(line.strip() for line in lines[lines.index(heredoc) + 1:])
        return sc.i >= sc.n
    except _NotCanonical:
        return False


def names_own_sender(cmd: str, cwd) -> bool:
    """Does any word of `cmd` name THIS project's own sender file, read
    literally or against the payload cwd or a `cd DIR` target in the command
    (realpath on both sides)? Used only to DENY: a false positive refuses a
    call, it never lets one through."""
    import shlex
    try:
        lexer = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        # MAINGATENLCOMMENT1104: shlex starts a comment at a `#` inside a word and runs it to the end of the line, so
        # `echo a#b; python3 scripts/send.py` hid the sender's name; this check only denies, so every word is kept.
        lexer.commenters = ""
        words = list(lexer)
    except ValueError:
        words = cmd.split()
    targets = set()
    for rel in _CANONICAL_RELATIVE:
        p = os.path.realpath(os.path.join(_ROOT, rel))
        if os.path.exists(p):
            targets.add(p)
    if not targets:
        return False
    here = cwd if isinstance(cwd, str) and os.path.isabs(cwd) else None
    bases = [here] if here else []
    for i, w in enumerate(words[:-1]):
        if w == "cd":
            d = os.path.expanduser(words[i + 1])
            if os.path.isabs(d):
                bases.append(d)
            elif here:
                bases.append(os.path.join(here, d))
    for w in words:
        if os.path.basename(w) not in ("send.py", "graph-mail.ts", "graph-mail.js"):
            continue
        cands = [w] if os.path.isabs(w) else [os.path.join(b, w) for b in bases if os.path.isabs(b)]
        if any(os.path.realpath(c) in targets for c in cands):
            return True
    return False


def canonical_forms_text() -> str:
    """The Bash send forms whose level-2 approval the SENDER consumes."""
    return ("`python3 scripts/support-mail/send.py --flag 'ertek' ...` vagy "
            "`npx tsx scripts/graph-mail.ts send --flag 'ertek' ...` a projekt gyokerebol, cd "
            "nelkul, vagy ugyanez a projekt abszolut (szimlink nelkuli) utvonalaval; a torzs "
            "literal, vagy <<'EOF' heredoc, utana semmi mas parancs")


def _qa_problems(text: str):
    """Hungarian copy QA before any consumption: the same audit() the
    outgoing-copy-gate hook runs, loaded from its file. Returns a list of
    problems; a gate that does not load, or a rules file that exists but is
    unusable, is itself a problem (fail-closed)."""
    try:
        spec = importlib.util.spec_from_file_location(
            "outgoing_copy_gate", os.path.join(_HERE, "outgoing-copy-gate.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if mod.RULES_STATE == mod.RULES_INVALID:
            return ["a nev-szabaly fajl letezik, de ervenytelen -- fail-closed"]
        return list(mod.audit(text))
    except Exception as exc:  # noqa: BLE001 -- QA that cannot run is a refusal
        return [f"a masolat-ellenorzes (outgoing-copy-gate.py) nem futtathato ({exc!r}) -- fail-closed"]


def authorize(env: dict, mode: str, paths=None, consumer="email-approval-gate", ref=None,
              level_info=None, run_qa=False, unreadable_level=2, window=None,
              bare_recipients=False, no_standing=False):
    """The whole decision for one outgoing letter, as data (no exit, no print).
    mode "consume": an approval is spent / a standing send is traced.
    mode "peek": nothing is written -- no consumption, no standing trace.
    no_standing: the call names its original (a connector reply, reply_all or
    forward by messageId): it is never a standing-list send, whatever `to` says
    (PR #2098), so the list is not consulted.

    Result keys: decision ("allow"|"refuse"), reason, approval_id, anchor,
    standing (the standing recipient or None), detail, note (config notes to
    put in front of a message), owner_gap (None = owner reached), level, exc,
    template_miss (why a standing address's letter left the standing route, or None).
    Reasons: allow -> level3, standing, approval; refuse -> level1, qa_failed,
    config_invalid, unreadable, no_text, no_recipient, standing_not_live (listed, not
    live, no approval for this letter; standing and anchor set), trace_unwritable, db_unavailable, none, pending, consumed, expired, race,
    standing_template_mismatch (card 8e800916: a standing address, but the letter is
    not a bound template of an owner-approved file, and it has no approval; the
    anchor is set, detail says which part failed)."""
    paths = paths or default_paths()
    window_s, window_err = window if window is not None else (WINDOW_S, _WINDOW_ERR)
    out = {"decision": "refuse", "reason": None, "approval_id": None, "anchor": None,
           "standing": None, "detail": None, "note": "", "owner_gap": None,
           "level": None, "exc": None, "mode": mode, "template_miss": None}

    def done(decision, reason, **kw):
        out.update(decision=decision, reason=reason, **kw)
        return out

    if bare_recipients:
        # Card efa58ad2 (S2), graph-mail only: the CLI splits --to/--cc on ',' while this
        # gate reads them with getaddresses. Only a bare address list reads the same in
        # both, so anything else is refused here at EVERY level, before any approval or
        # standing recipient is looked at (peek and consume alike).
        try:
            sys.path.insert(0, _HERE)
            from email_extract import bare_address_list_ok
        except Exception as exc:  # noqa: BLE001 -- cannot decide = refuse
            return done("refuse", "bad_request", detail=f"email_extract nem toltheto be ({exc!r})")
        for field in ("to", "cc", "bcc"):
            entries = env.get(field) or []
            if not all(isinstance(v, str) and bare_address_list_ok(v) for v in entries):
                return done("refuse", "bad_request",
                            detail=f"a {field} nem sima cimek vesszovel elvalasztott listaja (S2)")

    level, note = level_info or read_email_level(paths["config"], unreadable_level)
    out["level"] = level
    prefix = f"({note})\n" if note else ""
    if level <= 1:
        return done("refuse", "level1", note=prefix)
    if run_qa:
        problems = _qa_problems(str(env.get("text") or ""))
        if problems:
            return done("refuse", "qa_failed", note=prefix, detail="; ".join(problems))
    if level >= 3:
        return done("allow", "level3", note=prefix)

    if window_err:
        return done("refuse", "config_invalid", note=prefix, detail=window_err)
    if env.get("unreadable_reason"):
        return done("refuse", "unreadable", note=prefix, detail=env["unreadable_reason"])
    if not str(env.get("text") or "").strip():
        return done("refuse", "no_text", note=prefix)
    if mode == "consume" and env.get("attachments_deferred"):
        # Card eab94ec4: deferral is a peek-only declaration; a consuming caller is measured on its real list.
        env = {k: v for k, v in env.items() if k != "attachments_deferred"}
    if mode == "consume" and env.get("attachments_forward_peek"):
        # FWDATT1107: like attachments_deferred, a peek-only declaration; a consuming caller needs the real list.
        env = {k: v for k, v in env.items() if k != "attachments_forward_peek"}
    if mode == "consume" and env.get("forward") and not isinstance(env.get("attachments"), list):
        # FWDATT1113: a consuming forward without a declared list is UNKNOWN, not "none": it gets its own
        # anchor (content_anchor reads this marker), so the [] anchor's approval cannot release it.
        env = dict(env, attachments_unknown=True)
    if not env.get("to"):
        return done("refuse", "no_recipient", note=prefix)

    standing, standing_note = read_standing(paths["standing"])
    if standing_note:
        prefix = prefix + f"({standing_note})\n"
    out["note"] = prefix
    hit = None if no_standing else standing_match(env, standing)
    template_id = template_miss = None
    if hit:
        # Card 8e800916: the TEXT is checked first, before the address activation. Only a
        # bound template from an owner-approved file keeps the standing route; any other
        # letter leaves it here (hit=None) and the per-letter approval below decides.
        try:
            template_id, template_detail = standing_template_check(env, hit, paths)
        except Exception as exc:  # noqa: BLE001 -- unreachable DB is fail-closed
            out["standing"] = hit
            return done("refuse", "db_unavailable", exc=repr(exc))
        if template_id is None:
            template_miss = template_detail or "nincs illeszkedo allando sablon"
            prefix = prefix + f"(az allando ut {hit} cimre ennel a levelnel zarva: {template_miss})\n"
            out.update(note=prefix, template_miss=template_miss)
            hit = None
    not_live_addr = not_live_detail = None
    if hit:
        out["standing"] = hit
        try:
            live, live_detail = standing_authorized(hit, paths["db"])
        except Exception as exc:  # noqa: BLE001 -- unreachable DB is fail-closed
            return done("refuse", "db_unavailable", exc=repr(exc))
        if not live:
            # Card 998e7461: a listed but not-live address is just an unlisted one for this
            # letter: the per-letter approval below decides. out["standing"] stays None
            # unless the verdict is "none" (the hook's `if hit:` branch reads standing
            # plus any reason it does not name as a standing allow).
            out["standing"] = None
            not_live_addr, not_live_detail = hit, live_detail
            hit = None
    if hit:
        if mode != "consume":
            return done("allow", "standing")
        # The trace is part of the AUTHORISATION: this is the one allow-path with
        # no human deciding on THIS letter, so a send that cannot be recorded
        # does not go out at all.
        try:
            owner_gap = standing_trace(hit, env, paths, template_id)
        except OSError as exc:
            return done("refuse", "trace_unwritable", exc=repr(exc))
        return done("allow", "standing", owner_gap=owner_gap)

    anchor = content_anchor(env)
    out["anchor"] = anchor
    try:
        verdict, detail = find_and_consume(anchor, paths["db"], window_s,
                                           consume=(mode == "consume"), consumer=consumer, ref=ref)
    except Exception as exc:  # noqa: BLE001 -- DB unreachable is fail-closed, not no-right
        return done("refuse", "db_unavailable", exc=repr(exc))
    if verdict == "allowed":
        return done("allow", "approval", approval_id=detail)
    if not_live_addr is not None:
        if verdict == "none":
            return done("refuse", "standing_not_live", standing=not_live_addr,
                        detail=not_live_detail, anchor=anchor)
        return done("refuse", verdict, approval_id=detail)
    if template_miss is not None:
        # A standing address whose letter did not fit: "no approval" gets its own reason
        # (the button request goes out from it); pending/consumed/expired/race keep theirs.
        return done("refuse", "standing_template_mismatch" if verdict == "none" else verdict,
                    approval_id=detail, detail=template_miss)
    return done("refuse", verdict, approval_id=detail)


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


def deny(msg: str):
    sys.stderr.write(f"EMAIL JOVAHAGYASI KAPU: TILTVA.\n{msg}\n")
    sys.exit(2)


def _load_email_extract():
    """The extractor module, loaded where the gate first needs it
    (HOOKDEPLOAD1008). A module-level import of a broken email_extract.py (a
    syntax error, a conflicted merge) raised before the __main__ net: exit 1,
    which PreToolUse treats as NON-blocking, so the letter went out UNCHECKED.
    Here any load failure is a deny with the reason, and a call that is not a
    send never needs the module."""
    try:
        sys.path.insert(0, _HERE)
        import email_extract
        email_extract.collect_email_envelope  # noqa: B018 -- a stub without it is a load failure
        email_extract.classify_mail_tool  # noqa: B018
    except Exception as exc:  # noqa: BLE001 -- SyntaxError, ImportError, anything: fail-closed
        deny(f"A kapu fuggosege (scripts/hooks/email_extract.py) nem toltheto be ({exc!r}) "
             "-- fail-closed: a level nem mehet ki, amig a modul nem javul.")
    return email_extract


def _load_collect_email_envelope():
    return _load_email_extract().collect_email_envelope


_LOCAL_SEND_WORD = re.compile(r"send|reply|forward|fwd", re.I)


def _local_send_name(tool: str) -> bool:
    """A send by the NAME alone, no extractor: ANY tool segment after the server (mcp__<server>__a__b: a and b; a bare
    name: the whole name) holds send / reply / forward / fwd, and a draft segment (create_reply_draft,
    create_forward_draft) counts only when it also says send (send_draft). Every segment, not only the last one, as the
    loaded classifier reads them: mcp__x__send__v2 is a send (card 4407c5bb, BE2-1)."""
    return any(bool(_LOCAL_SEND_WORD.search(seg)) and not ("draft" in seg and "send" not in seg)
               for seg in _tool_name_segments(tool))


def _tool_name_segments(tool: str) -> list:
    """The lower-cased name segments a send word is looked for in: after mcp__<server>__ every __ part, else the name."""
    name = tool.lower()
    if name.startswith("mcp__"):
        parts = name.split("__")[2:]
        return parts or [name]
    return [name]


def _send_classified(tool: str, kind, tool_input: dict) -> bool:
    """The gate's OWN send classification at the call site, which needs no email_extract (R1-E1): a send kind of the
    classifier, a manage_email call that is a send, or -- when the classifier did not load (kind "unclassified") -- a
    send by name (_local_send_name). A draft or an unclassified read is not."""
    if kind in ("send_email", "connector_send", "send_draft"):
        return True
    if kind == "manage_email":
        return manage_email_is_send(tool_input)
    if kind == "unclassified":
        return _local_send_name(tool)
    return False


def _header_injection_or_deny(tool: str, tool_input: dict, send: bool = False) -> None:
    """Deny (exit 2) a mail send / draft call that header_injection_reason refuses (card 4407c5bb). `send`: the caller's
    own send classification (_send_classified). A SEND whose extractor does not load (or predates the check) is denied
    with a reason naming the load failure and a line in the gate's log (R1-E1, Brainy decision 8643): the check that
    would have refused a hidden Bcc did not run, and a level-3 send must not go out on that. A draft or an unclassified
    call stays fail-open (HOOKDEPLOAD1008: level 1 denies, level 3 allows, level 2 meets the extractor's own load deny)."""
    try:
        sys.path.insert(0, _HERE)
        import email_extract
        check = email_extract.header_injection_reason
    except Exception as exc:  # noqa: BLE001 -- the level-2 path names the load failure
        if not send:
            return
        err = repr(exc)
        try:
            _standing_log_append("HEADER-CHECK-LOAD-FAILURE: send denied, the header injection check did not load "
                                 f"(tool={tool[:80]!r}, {err[:200]})")
        except OSError:
            pass  # the deny below must not hinge on the log
        deny("A fejlec-injekcio ellenorzes (scripts/hooks/email_extract.py: header_injection_reason) nem toltheto be "
             f"({err[:300]}) -- fail-closed: a kuldes nem mehet ki, amig a modul nem javul. "
             "A hiba a store/email-standing-sends.log-ban is ott van.")
    why = check(tool, tool_input)
    if why:
        deny("A level fejlec-injekcio / nyers MIME gyanu miatt TILTVA, minden szinten es jovahagyassal is: "
             f"{why}.\n"
             "Fejlec-mezoben (targy, in_reply_to, references, nev, reply_to) nem lehet sortores vagy kodolt "
             "szo (egy sorba, szokozzel elvalasztva); egyedi headers-mezo es nyers MIME (raw, mime, rfc822, eml) "
             "nem megengedett. Kuldd ujra tiszta mezokkel.")


def classify_tool(tool: str):
    """The tool's mail kind (email_extract.classify_mail_tool), or
    "unclassified" when the extractor does not load. Levels 1 and 3 never read
    the letter, so a broken extractor must not change their decision
    (HOOKDEPLOAD1008): such a call is treated as a SEND -- level 1 denies,
    level 3 allows as before, and level 2 meets the extractor's own load deny.
    A manage_email call keeps its operation test, as before the classifier."""
    try:
        sys.path.insert(0, _HERE)
        import email_extract
        return email_extract.classify_mail_tool(tool)
    except Exception:  # noqa: BLE001 -- the level-2 path names the load failure
        return "manage_email" if "manage_email" in tool.lower() else "unclassified"


def scope_kind(tool: str):
    """The kind this gate acts on: the shared classifier, plus the substring
    `manage_email` this gate's scope always matched (a look-alike such as
    manage_emails_bulk stays in scope here, judged by its operation)."""
    kind = classify_tool(tool)
    if kind is None and "manage_email" in tool.lower():
        return "manage_email"
    return kind


# graph-forward (spec B, r3): the graph-mail whitelist holds at EVERY level, so it runs
# FIRST, before is_send_invocation and before the level, the standing list and any
# approval are read. A cheap text test decides whether the extractor is needed at all;
# a command that does not mention graph-mail never loads it here, so every other Bash
# send keeps its old path byte for byte. A mention whose extractor does not load is a
# deny (fail-closed): without it nothing can tell a read from a send.
_GRAPH_MAIL_MENTION = re.compile(r"graph-mail", re.I)


# B4 (Brainy): a script-runner command (tsx node npx bun deno) with a glob, quote or
# expansion character in a script-looking word is refused at every level, whatever the
# script is called (email_extract.script_path_meta_reason, ONE function shared with the
# copy gate). Asked before the grammar and before any level. Fail-closed: when the
# extractor does not load, a script-runner command naming a script file is a deny.
_B4_SCRIPT_EXT = re.compile(r"\.(?:ts|js|mjs|mts|cts|cjs)", re.I)
_B4_RUNNERS = ("tsx", "node", "npx", "bun", "deno")


def _script_path_meta_or_deny(cmd: str) -> None:
    if not _B4_SCRIPT_EXT.search(cmd):
        return
    try:
        sys.path.insert(0, _HERE)
        from email_extract import script_path_meta_reason
    except Exception as exc:  # noqa: BLE001 -- fail-closed, as for the graph-mail mention
        words = [w for w in cmd.split() if not re.match(r"[A-Za-z_][A-Za-z0-9_]*=", w)]
        if words and words[0].rsplit("/", 1)[-1] in _B4_RUNNERS:
            deny(f"A kapu fuggosege (scripts/hooks/email_extract.py) nem toltheto be ({exc!r}) -- fail-closed: "
                 "a parancs scriptet futtat, ezert a modul javitasaig tiltva.")
        return
    reason = script_path_meta_reason(cmd)
    if reason:
        deny("Graph-mail kapu (script-ut): " + reason + ".\n"
             "A szabaly minden szinten all, a szint, az allando cimzett-lista es a jovahagyas elott.")


def _classify_graph_mail_or_deny(cmd: str):
    """(kind, fields): "none", "read", "send" or "forward". A refused command is a deny
    (exit 2) right here, whatever the level, the standing list or an approval would say."""
    if not _GRAPH_MAIL_MENTION.search(cmd):
        return "none", None
    try:
        sys.path.insert(0, _HERE)
        from email_extract import classify_graph_mail, GM_HELP
    except Exception as exc:  # noqa: BLE001 -- SyntaxError, an extractor without the grammar, anything
        deny(f"A kapu fuggosege (scripts/hooks/email_extract.py) nem toltheto be, vagy nem ismeri a "
             f"graph-mail szabalyokat ({exc!r}) -- fail-closed: a parancs a graph-mail-t nevezi meg, ezert "
             "a modul javitasaig tiltva.")
    kind, fields, reason = classify_graph_mail(cmd)
    if kind == "deny":
        deny("Graph-mail kapu (graph-mail parancs): " + str(reason or "a parancs nem egyszeru") + ".\n"
             "A graph-mail szabalyai minden szinten allnak, a szint, az allando cimzett-lista es a "
             "jovahagyas elott: a parancs egyetlen, szigoru alaku parancs lehet.\n" + GM_HELP)
    return kind, fields


# card f2d5627b (N2): the gog Gmail CLI. One strict form is anchorable (email_extract.classify_gog_mail); it takes
# the normal level-2 path with a per-letter approval, never the standing route. Every other gog send is denied with
# this text (Brainy's decision, msg 13048, kept byte-exact) and consumes nothing.
GOG_DENY_TEXT = "szigorú alak: gog gmail send --to --subject --body (literál); minden más alak Gyuri kifejezett jóváhagyásával, a jóváhagyási kapun át nem megy. Céges levél a graph-mail úton."  # noqa: E501


# card a0ce5102 (R1): a send whose program word or verb the reader cannot resolve, or whose sender is not one the
# general extractor may anchor (send_route "unreadable"). Text pending Brainy's approval (K5).
UNRESOLVED_DENY = "email_send level 2: a küldő parancs feje vagy igéje nem szó szerint olvasható (változó, behelyettesítés, glob, kapcsos zárójel vagy $'..' a parancsszóban), vagy nem a kapu által ismert küldő (pl. python3 -c, bash -c, egy szkript), ezért a kapu fail-closed elutasítja, és jóváhagyást nem használ fel. Küldd szó szerinti paranccsal: a küldő program és az ige betűre kiírva, egyetlen parancsban (gog gmail send --to --subject --body, vagy céges levél a graph-mail úton)."  # noqa: E501


def _gog_deny(prefix: str, why: str):
    from email_extract import GOG_FORM
    deny(prefix + "gog-kuldes: " + str(why or "a parancs nem a szigoru alak") + ".\n"
         + GOG_DENY_TEXT + "\nEngedett alak: " + GOG_FORM)


def _classify_gog_mail_or_deny(cmd: str):
    """(kind, fields, reason) of the strict gog reader: "send" or "deny" (never "none"). A load failure is a deny."""
    try:
        sys.path.insert(0, _HERE)
        from email_extract import classify_gog_mail, GOG_FORM  # noqa: F401 -- GOG_FORM: _gog_deny needs it
    except Exception as exc:  # noqa: BLE001 -- SyntaxError, an extractor without the gog reader, anything
        deny(f"A kapu fuggosege (scripts/hooks/email_extract.py) nem toltheto be, vagy nem ismeri a gog "
             f"szabalyait ({exc!r}) -- fail-closed: a parancs a gog-gal kuld, ezert a modul javitasaig tiltva.\n"
             + GOG_DENY_TEXT)
    kind, fields, reason = classify_gog_mail(cmd)
    if kind != "send":
        return "deny", None, reason
    return kind, fields, reason


def _gog_readings_agree(env: dict, fields: dict) -> bool:
    """The strict reading and the general extractor (collect_email_envelope) must name the same letter: the anchor
    is built from the extractor's envelope, so the copy gate and the approval read one byte sequence."""
    if set(env) - {"to", "cc", "bcc", "text", "unreadable_reason", "attach_flag"}:
        return False   # html_sha256, attachments, render, anything else: not part of the strict form
    if env.get("unreadable_reason"):
        return False
    lists = {"to": [fields["to"]], "cc": [fields["cc"]] if fields.get("cc") is not None else [],
             "bcc": [fields["bcc"]] if fields.get("bcc") is not None else []}
    if any(env.get(k) != v for k, v in lists.items()):
        return False
    text = "\n".join(fields[f[2:]] for f in fields["order"] if f in ("--subject", "--body"))
    return env.get("text") == text


_FWD_ATT_SHOWN = 10
_CONTROL_RUN = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


_HIDDEN_RANGES = (  # TWIN: src/graph-send-authorize.ts HIDDEN_RANGES must hold the identical set
    (0x00A0, 0x00A0),
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x1680, 0x1680),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x2000, 0x200F),
    (0x202A, 0x202F),
    (0x205F, 0x206F),
    (0x2800, 0x2800),
    (0x3000, 0x3000),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def _is_hidden(ch: str) -> bool:
    import unicodedata
    cp = ord(ch)
    return (unicodedata.category(ch) in ("Cf", "Zl", "Zp")
            or any(lo <= cp <= hi for lo, hi in _HIDDEN_RANGES))


def _escape_invisible(text: str) -> str:
    """B1/B3: format (Cf), line (Zl), paragraph (Zp) separators, default-ignorable and blank
    look-alike characters and non-ASCII spaces (_HIDDEN_RANGES) are made visible as <U+XXXX>;
    display only, never part of the anchor."""
    return "".join("<U+%04X>" % ord(ch) if _is_hidden(ch) else ch for ch in text)


def _forward_attachments_text(env: dict) -> str:
    """FWDATT1113: what the approval text says about the ORIGINAL's attachments, which Graph's forward
    sends along. `nincs` = a declared empty list, `ismeretlen` = no list (the hook cannot see the original;
    the CLI's read failed). A list names every attachment (name, size, inline flag), the first
    _FWD_ATT_SHOWN of them, then `es meg N`; control characters are out of the names."""
    atts = env.get("attachments")
    if env.get("attachments_unknown") is True or not isinstance(atts, list):
        return "ismeretlen"
    if not atts:
        return "nincs"
    shown = []
    for a in atts[:_FWD_ATT_SHOWN]:
        a = a if isinstance(a, dict) else {}
        name = _escape_invisible(_CONTROL_RUN.sub(" ", str(a.get("name", "?")))).strip()[:80] or "?"
        flag = ", inline" if a.get("isInline") is True else ""
        shown.append(f"{name} ({a.get('size', '?')} B{flag})")
    more = len(atts) - _FWD_ATT_SHOWN
    return ", ".join(shown) + (f" es meg {more}" if more > 0 else "")


def _shown_text(value) -> str:
    # B2: display only (the anchor hashes the raw values): control characters become spaces,
    # hidden / blank characters are made visible
    return _escape_invisible(_CONTROL_RUN.sub(" ", str(value)))


def summarize(env: dict) -> str:
    shown_text = _shown_text

    to = shown_text(", ".join(env["to"])) or "(nincs)"
    cc = shown_text(", ".join(env["cc"])) or "-"
    head = shown_text(env["text"])[:120]
    if env.get("forward"):
        # spec C6 + spec-delta KC4: the forwarded letter, then the comment's
        # facts and its first 120 characters -- never the whole comment, which
        # can be 3-5 thousand characters and would land in the approval's
        # action_description (dashboard tooltip, Telegram text).
        fwd = env["forward"]
        src, sha, chars, lines = _comment_facts(env)
        shown = "fajl " + shown_text(env.get("comment_file") or "?") if src == "file" else "inline"
        return (f"Cimzett: {to} | CC: {cc} | Tovabbitott level: {shown_text(fwd['subject'])} | "
                f"id: {shown_text(fwd['message_id'][:16])}... | Komment: {shown} | sha256: {sha[:16]} | "
                f"{chars} karakter, {lines} sor | Szoveg eleje: {head} | "
                f"Csatolmany: {_forward_attachments_text(env)}")
    extra = ""
    if env.get("html_sha256"):
        extra += f" | HTML sha256: {env['html_sha256'][:16]}"
    if env.get("render"):
        extra += f" | Megjelenites: {shown_text(env['render'])}"
    if env.get("attachments"):
        extra += " | Csatolmany: " + ", ".join(f"{shown_text(a['name'])} ({a['sha256'][:16]})" for a in env["attachments"])
    if env.get("account"):
        extra += f" | Fiok: {shown_text(env['account'])}"
    if env.get("body_format"):
        extra += f" | Formatum: {shown_text(env['body_format'])}"
    if env.get("reply_to"):
        extra += f" | Valasz erre: {shown_text(env['reply_to'][0])} / uid {shown_text(env['reply_to'][1])}"
    if env.get("inline_images"):
        extra += " | Beagyazott kep: " + ", ".join(
            f"cid:{shown_text(i['cid'])} {shown_text(i['name'])} ({i['sha256'][:16]})" for i in env["inline_images"])
    for key, label in (("from", "Felado (from)"), ("mime_type", "mimeType"), ("thread_id", "Szal (threadId)"),
                       ("in_reply_to", "Valasz erre (inReplyTo)")):
        if env.get(key):
            extra += f" | {label}: {shown_text(env[key])}"
    if env.get("mcp_op"):
        extra += f" | Muvelet: {shown_text(env['mcp_op'])}"
    if env.get("sender_tool"):
        extra += f" | Kuldo eszkoz: {shown_text(env['sender_tool'])}"
    if env.get("message_id"):
        extra += f" | Eredeti level (messageId): {shown_text(env['message_id'])}"
    if env.get("reply_all") is not None:
        # Only str(True) is a reply-all; any other value is shown raw (the anchor already tells them apart).
        extra += (" | Valasz MINDENKINEK" if env["reply_all"] == "True"
                  else f" | replyAll mezo: {shown_text(env['reply_all'])}")
    return f"Cimzett: {to} | CC: {cc} | Szoveg eleje: {head}{extra}"


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        # FAIL-CLOSED, deliberately DIVERGING from the copy gate (Marveen's
        # #1149 review): the copy gate AUDITS and chooses session-liveness on
        # a broken harness payload; this gate AUTHORIZES, and an unreadable
        # payload on a send-matched call must not authorize anything. Loud
        # deny beats a silent fail-open on the one hook whose whole job is
        # the deny. (Costs: a systematically broken harness blocks Bash on
        # the main agent -- visible immediately, which is the point.)
        deny("A hook-payload nem ertelmezheto (nem-JSON stdin) -- fail-closed, "
             "mert ez a kapu ENGEDELYEZ: ertelmezhetetlen hivas nem kaphat engedelyt.")
    tool = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input")
    tool_input = tool_input if isinstance(tool_input, dict) else {}

    kind = None
    cmd = ""
    forward_env = None
    graph_mail = False
    gog_kind, gog_fields, gog_why = None, None, None
    unresolved = False
    if tool == "Bash":
        cmd = str(tool_input.get("command") or "")
        # r3: the whitelist FIRST. It denies what it cannot prove simple, lets a read
        # through, and hands a forward over with its envelope already built (its comment
        # file read once). Only a command that does not mention graph-mail reaches the
        # old send classifier, unchanged.
        _script_path_meta_or_deny(cmd)
        gm_kind, gm_fields = _classify_graph_mail_or_deny(cmd)
        # cli-send-enforce: ANY command that mentions graph-mail (any case) is only
        # peeked at below. The Graph CLI authorizes and consumes by itself.
        graph_mail = bool(_GRAPH_MAIL_MENTION.search(cmd))
        if gm_kind == "read":
            sys.exit(0)
        if gm_kind == "forward":
            from email_extract import forward_envelope_from_fields
            forward_env = forward_envelope_from_fields(gm_fields)
        elif gm_kind == "none" and not (_load_is_send_invocation()(cmd)
                                        or _load_script_run_sends()(cmd, payload.get("cwd"))):
            sys.exit(0)
        # card f2d5627b (N2): a gog send, by the recogniser, goes to the strict gog reader and never to the
        # general extractor alone. Its deny is issued after the level (below); the reading is decided here.
        # card a0ce5102 (R1): the route is decided by negative proof (send_route): the general extractor only for a
        # command whose every sending segment names a literal, known sender; a head or verb the reader cannot
        # resolve is refused ("unreadable", after the level, before any pass, anchor, standing or consumption).
        if gm_kind == "none":
            route = _load_send_route()(cmd, payload.get("cwd"))
            if route == "gog":
                gog_kind, gog_fields, gog_why = _classify_gog_mail_or_deny(cmd)
            elif route != "general":
                unresolved = True
        if ledger_enabled():
            ledger_gate("bash", tool_input, cmd)
    else:
        if not _MAYBE_MAIL_TOOL.search(tool):
            # No NAME-based mail kind is possible. A generic gateway tool of a mail server
            # (request, call_api, fetch ...) can still carry a mail-writing API endpoint in
            # its input (card 31d8fc36, Q2): an mcp__ name loads the extractor and leaves
            # only when the input holds none. A load or reading failure is a send
            # (fail-closed), as on the action branch below.
            if tool[:5].lower() != "mcp__":
                sys.exit(0)
            try:
                sys.path.insert(0, _HERE)
                from email_extract import mail_endpoint_call
                endpoint_call = bool(mail_endpoint_call(tool, tool_input))
            except Exception:  # noqa: BLE001 -- cannot read the input = send
                # A local name test, because the classifier is in the module that failed
                # to load: a NAMED reader still passes (mail reading must not be lost), any
                # other name is a send. Accepted residual: a gateway named like a reader
                # verb (a bare "get") passes in this degraded mode only.
                endpoint_call = not _named_reader_tool(tool)
            if not endpoint_call:
                # Card 4407c5bb (BE-B3): a name the prefilter does not match (compose_email, create_message,
                # new_message, create_email, update_email ...) can still be a send or a draft by its ACTION, and the
                # header check below is not reached from here: ask the action reader (guarded, like the neighbours)
                # and run the check when it says send or draft. A read or a label passes as before.
                try:
                    sys.path.insert(0, _HERE)
                    from email_extract import mail_tool_action as _action_reader
                    action = _action_reader(tool, tool_input)
                except Exception:  # noqa: BLE001 -- a load failure was already decided by the name test above
                    action = None
                if action in ("send", "draft"):
                    _header_injection_or_deny(tool, tool_input)
                sys.exit(0)
        kind = scope_kind(tool)
        if kind is None and tool[:5].lower() == "mcp__":
            # graph-forward N1b (G1-G5): a send under a name the classifier does not
            # know (v2_send_draft, replyAll, fwd_message ...), read by its ACTION.
            # It only adds names the name classifier returned None for. The extractor
            # loaded here (classify_tool would have said "unclassified" otherwise);
            # a failure of this extra reading is a send (fail-closed).
            try:
                from email_extract import mail_tool_action
                if mail_tool_action(tool, tool_input) == "send":
                    kind = "send_email"
            except Exception:  # noqa: BLE001 -- cannot classify = send
                kind = "send_email"
        # CONNMAILGATE1224: a raw field holds a letter nobody read, so no level and no approval lets it through,
        # a draft neither. The key is looked for here first: a call without one never needs the extractor.
        if kind is not None and any(str(k).strip().lower() == "raw" for k in tool_input):
            extract = _load_email_extract()
            if extract.raw_letter_call(kind, tool_input, kind == "manage_email" and manage_email_is_send(tool_input, tool)):
                deny(f"A level nem engedheto at: {extract.RAW_LETTER_REASON}.")
        # MAILCCGATE1016: the owner-CC check, before the level (it applies at
        # every level) and for drafts too. MCP tools only: the Bash senders
        # carry their own owner-CC default (scripts/support-mail/send.py,
        # SUPPORT_OWNER_CC).
        is_mcp_draft, is_mcp_send = owner_cc_scope(tool, kind, tool_input)
        if is_mcp_draft or is_mcp_send:
            owner_cc_gate(tool_input, is_mcp_draft and not is_mcp_send, tool)
        if kind is None:
            # A draft the name classifier does not know (mail_tool_action says "draft") is in the header check's
            # scope too; a read or a label is not, and the check returns None for it.
            _header_injection_or_deny(tool, tool_input)
            sys.exit(0)  # reads, labels: nothing goes on the wire
        # The ledger comes first: it applies to drafts and at every level, and
        # it must never run AFTER an approval was consumed.
        if ledger_enabled():
            ledger_gate(kind, tool_input, cmd, tool)
        # Card 4407c5bb (N2): a line break in a single-line header field, a headers-like or raw / MIME key, or a
        # base64 run that decodes to a header line is refused at EVERY level, for sends AND drafts. It sits after the
        # two gates above (they only deny, never allow, so their older reasons stay) and before the draft exit, the
        # level, the standing route and any approval: no allow path comes first.
        # R1-E1: a SEND (the gate's own classification, no extractor needed) whose check cannot load is denied loudly.
        _header_injection_or_deny(tool, tool_input, send=_send_classified(tool, kind, tool_input))
        if kind == "draft":
            sys.exit(0)  # a draft puts nothing on the wire; the level stops SENDS
        # A multiplexer tool is in scope only when the call is a send; a search,
        # a read or a draft is not what email_send levels.
        if kind == "manage_email" and not manage_email_is_send(tool_input, tool):
            sys.exit(0)

    level, note = read_email_level()
    prefix = f"({note})\n" if note else ""
    if level >= 3:
        if kind == "connector_send" and _load_email_extract().connectors_letter_kind(tool):
            # CONNMAILGATE1224: a connectors.hu letter without a recipient, or with a field its schema does not
            # have, is not sent unread at level 3 either. The other senders keep their level-3 pass.
            why = _load_collect_email_envelope()(tool, tool_input)["unreadable_reason"]
            if why:
                deny(prefix + f"A level nem olvashato ki teljesen: {why}.\n"
                     "Fail-closed ezen a szinten is: javitsd a mezot, aztan kuldd ujra.")
        sys.exit(0)
    if tool == "Bash":
        prefix += draft_hint_note(cmd, payload.get("cwd"))
    if level <= 1:
        deny(prefix +
             "Az email_send autonomia-szint 1 (csak jelez): a kuldes tiltott.\n"
             "Jelezd a gazdanak inter-agent uzenettel vagy a dashboardon; a szint "
             "emelese a store/autonomy-config.json-ban a gazda dontese.")
    if gog_kind is not None and (gog_kind != "send" or graph_mail):
        # card f2d5627b (N2): not the strict form -- denied right after the level, before the own-sender pass,
        # any envelope, the standing check or a consumption.
        _gog_deny(prefix, gog_why)
    if unresolved:
        # card a0ce5102 (R1): the same place as the gog deny: before the own-sender pass, any envelope, the standing
        # check or a consumption.
        deny(prefix + UNRESOLVED_DENY)
    # A command that mentions graph-mail is NOT passed through or denied by the two
    # sender tests below: the hook only PEEKS at it (the early, readable refusal with
    # the anchor), and the CLI authorizes and consumes by itself. Skipping the tests
    # for graph-mail only adds the peek; it never lets a send through unchecked.
    if tool == "Bash" and not graph_mail and gog_kind is None and canonical_sender_send(cmd, payload.get("cwd")):
        # This project's own sender, called literally: it enforces level 2
        # itself (sender_check.py) on the envelope it delivers, standing list
        # included, and consumes the approval there. Not consuming here keeps
        # exactly one consumption per send.
        print(pass_with_warning(
            "email-approval-gate: email_send level 2 -- a kuldo maga ellenorzi a jovahagyast "
            "(vagy az allando cimzett-listat), es elutasitaskor kiirja a level horgonyat."))
        sys.exit(0)
    if tool == "Bash" and not graph_mail and names_own_sender(cmd, payload.get("cwd")):
        deny(prefix +
             "email_send level 2: ez a parancs a projekt SAJAT kuldojet futtatja, de nem a "
             "kanonikus alakban. A kuldo maga ellenorzi es hasznalja fel a jovahagyast a sajat "
             "maga altal kezbesitett boritekra, ezert a kapu itt NEM hasznal fel jovahagyast, es "
             "nem ad horgonyt (az ugysem az lenne, amit a kuldo szamol).\n"
             f"Futtasd igy: {canonical_forms_text()}. Level 2-n a kuldo elutasitaskor kiirja a "
             "level horgonyat, azzal kerj jovahagyast.")
    if kind == "send_draft":
        # The call carries only a draftId: the gate sees neither the recipient
        # nor the text, so there is nothing an approval could be anchored to.
        deny(prefix +
             "email_send level 2 (CHECK-BEFORE-SEND): a send_draft nem horgonyozhato. "
             "A hivas csak egy draftId-t visz, a piszkozat cimzettjet es szoveget a kapu "
             "nem latja, igy nincs mihez jovahagyast kotni.\n"
             "Kuldd a levelet send_email-lel, TELJES boritekkal (to + cc + bcc + subject + "
             "body, ugyanaz, ami a piszkozatban van): arra a kapu kiadja a tartalom-horgonyt, "
             "azzal kerj jovahagyast, es a jovahagyas utan ugyanaz a hivas atmegy.")

    # level 2: CHECK-BEFORE-SEND
    if _WINDOW_ERR:
        deny(prefix + f"A kapu beallitasa hibas ({_WINDOW_ERR}) -- fail-closed, "
             "a level nem mehet ki.")
    # A forward's envelope was already built (and its comment file read) above;
    # reading it again here would only open a second window on the file.
    env = forward_env if forward_env is not None else _load_collect_email_envelope()(tool, tool_input)
    if forward_env is None and tool != "Bash":
        # Card 8e800916: an MCP send's standing-template view (subject + LF + body, or
        # None). Not part of the content anchor, which keeps reading env["text"].
        env["template_text"] = standing_template_text(tool_input, env)
    if tool == "Bash":
        # Card 8e800916 R2-2: the command names an attachment flag in ANY form (quoted, glued with =,
        # an abbreviation, upper case): then no template can match, whatever the extractor listed.
        env["attach_flag"] = bash_names_attach(cmd)
    if gog_kind == "send" and not _gog_readings_agree(env, gog_fields):
        _gog_deny(prefix, "a ketfele olvasat elter (a szigoru gog-olvasat es az altalanos kivonat nem ugyanazt a "
                          "levelet latja: zaszlo-szoveg egy ertekben, osszefuzott idezet, vagy egy masik kuldo-alak)")

    # The decision itself (standing list, anchor, consumption) is authorize(): the
    # same function the Graph CLI's authorizer runs. A graph-mail command is only
    # PEEKED at here (cli-send-enforce): the CLI is the one consumer, at the moment
    # of sending, so this hook neither spends the approval nor writes the standing
    # trace -- either would burn the right before the letter can leave.
    mode = "peek" if graph_mail else "consume"
    if tool == "Bash" and graph_mail and mode == "peek" and env.get("attach_flag"):
        # Card eab94ec4: the CLI is the only sender and measures the real files in its own consume call.
        env["attachments_deferred"] = True
    if tool == "Bash" and graph_mail and mode == "peek" and env.get("forward"):
        # FWDATT1107: the hook cannot see the original's attachments; the CLI measures them in its own
        # consume call, and an absent list there is a mismatch (standing_template_check).
        # KNOWN LIMITATION FWDATT1113 (Brainy decision 10636): a button-approval forward whose original has
        # attachments needs TWO approvals: this peek's anchor has no list, the CLI's consume anchor carries
        # the measured one. Fail-closed (stricter than before), no behaviour change here.
        env["attachments_forward_peek"] = True
    # A call that names its original (a connector reply, reply_all or forward) is
    # never a standing-list send, whatever `to` says (PR #2098): decided on the call.
    # card f2d5627b (N2, E10): a gog letter never goes the standing route, only with a per-letter approval.
    # APPROVALPRECHECK1122 (v1.54.0 port): at level 2 the copy audit runs inside authorize() BEFORE the
    # standing trace and before find_and_consume (run_qa), so a letter the parallel copy gate refuses leaves
    # its approval unused. Only for a readable letter with a text: the unreadable / no_text denials below
    # keep their own, more precise messages; level 3 stays with the copy hook (our own condition kept).
    qa_before_consume = level == 2 and not env.get("unreadable_reason") and bool(str(env.get("text") or "").strip())
    res = authorize(env, mode, level_info=(level, note), bare_recipients=graph_mail,
                    # LEVELKAPUGOOGLE1201 (c22d03ff): a reply_all/forward TOOL (mcp_op) and a call with replyAll set
                    # (presence, not truthiness) reach more than the listed `to`: never a standing send.
                    no_standing=(bool(tool_input.get("messageId")) or gog_kind == "send"
                                 or bool(env.get("mcp_op")) or env.get("reply_all") is not None),
                    run_qa=qa_before_consume)
    reason, hit, anchor = res["reason"], res["standing"], res["anchor"]
    prefix = res["note"] or prefix
    detail = res["approval_id"] or res["detail"]

    if reason == "unreadable":
        deny(prefix +
             f"A level nem horgonyozhato: {res['detail']}.\n"
             "Fail-closed: tedd a hivast determinisztikusan olvashatova (inline "
             "--to/--cc/--subject/--body vagy MCP-mezok, shell-valtozo NELKUL), "
             "aztan kuldd ujra.")
    if reason == "no_text":
        deny(prefix + "A hivasbol nem nyerheto ki level-szoveg -- fail-closed.")
    if reason == "qa_failed":
        deny(prefix + "KIMENO-SZOVEG ELLENORZES (masolat-ellenorzes): " + str(res["detail"]) + "\n"
             "A jovahagyas NEM lett felhasznalva: a javitott level uj horgonyt kap, arra kell jovahagyas.")
    if reason == "no_recipient":
        deny(prefix +
             "A hivasbol nem nyerheto ki cimzett (a horgony a cimzettet is fedi).\n"
             "Hasznalj explicit --to flaget vagy MCP to-mezot, aztan kuldd ujra.")

    if hit:
        # The list makes the address a CANDIDATE; only the owner's one-time
        # approval makes it live (checked inside authorize, before the trace).
        if reason == "db_unavailable":
            deny(prefix +
                 f"email_send level 2: {hit} rajta van az allando cimzett-listan, de az "
                 f"elesitese nem ellenorizheto ({res['exc']}) -- nem-eldontheto, ezert "
                 "fail-closed TILTVA. Ha a dashboard/DB helyreallt, kuldd ujra.")
        if reason == "standing_not_live":
            deny(prefix +
                 f"email_send level 2: {hit} szerepel az allando cimzett-listan, DE NINCS "
                 f"ELESITVE -- {res['detail']}.\n"
                 "Egy cim attol valik elese, hogy a gazda EGYSZER jovahagyta, NEM attol, "
                 "hogy felkerult a listara. A felvetel javaslat, az elesites dontes.\n"
                 f"Cim-horgony (sha256): {standing_anchor(hit)}\n"
                 "Elesites KERESE: POST /api/approvals a sajat agent_id-ddal, "
                 f'category="{STANDING_CATEGORY}", content_hash=a fenti cim-horgony, '
                 "action_description=melyik cimet es miert. A dontes a gazdae: a sajat "
                 "keresedet NE hagyd jova.\n"
                 "Addig ez a level csak level-enkenti jovahagyassal mehet.\n"
                 f"Tartalom-horgony (sha256; to+cc+bcc+targy+torzs): {anchor}\n"
                 "Jovahagyas kerese: POST /api/approvals a sajat agent_id-ddal, "
                 'category="email_send", content_hash=a fenti tartalom-horgony. '
                 "Ha a gazda jovahagyja, PONTOSAN ugyanezt a hivast kuldd ujra.")
        if reason == "trace_unwritable":
            deny(prefix +
                 f"email_send level 2: {hit} rajta van az allando cimzett-listan, DE a "
                 f"kuldes nem rogzitheto ({res['exc']}) -- fail-closed TILTVA.\n"
                 "A lista az egyetlen ut, amin emberi dontes nelkul megy ki level, ezert "
                 f"a NYOMA a feltetele: ha a {os.path.basename(STANDING_LOG)} nem irhato, "
                 "a jog sem all. Tedd irhatova, aztan kuldd ujra.")
        if graph_mail:
            # Peek: no trace was written. The CLI records the standing send, once,
            # at the moment it sends.
            what = "a tovabbitas" if env.get("forward") else "a kuldes"
            print(pass_with_warning(
                f"email-approval-gate: {hit} allando cimzett, {what} jovahagyas nelkul "
                "mehet; a nyomot (napi naplo + helyi log) a CLI irja, a tenyleges kuldeskor. "
                "Minden mas cimzett tovabbra is jovahagyas-koteles."))
            sys.exit(0)
        owner_gap = res["owner_gap"]
        note = ("A kuldes a gazda napi naplojaba is bekerult."
                if owner_gap is None else
                f"FIGYELEM: a gazdat NEM sikerult ertesiteni ({owner_gap}). A helyi "
                f"{os.path.basename(STANDING_LOG)} rogzitette a kuldest ES az ertesites "
                "hianyat is, de a gazda ettol meg nem tud rola -- ha a level fontos, "
                "szolj neki a csatornan.")
        if env.get("forward"):
            print(pass_with_warning(
                f"email-approval-gate: {hit} allando cimzett, a tovabbitas jovahagyas nelkul "
                "mehet; hogy tenyleg kiment-e, azt a CLI kimenete mondja meg (exit 0 es a "
                f"forwarded sor). Minden mas cimzett tovabbra is jovahagyas-koteles. {note}"))
            sys.exit(0)
        print(pass_with_warning(
            f"email-approval-gate: {hit} allando cimzett, a kuldes jovahagyas nelkul "
            f"mehet. Minden mas cimzett tovabbra is jovahagyas-koteles. {note}"))
        sys.exit(0)

    if reason == "db_unavailable":
        deny(prefix +
             f"A jovahagyasok nem elerheto(k) ({res['exc']}) -- nem-eldontheto, ezert "
             "fail-closed TILTVA. Ha a dashboard/DB helyreallt, kuldd ujra.")

    copy_note = ""
    if tool == "Bash" and not graph_mail:
        copy_note = ("\nMegjegyzes: ez a Bash-kuldes nem a projekt sajat kuldojet futtatja, ezert a "
                     "kapu maga hasznalja fel a jovahagyast. A projekt kuldoinek alakja: "
                     f"{canonical_forms_text()}.")
    if reason == "approval":
        if graph_mail:
            print(pass_with_warning(
                f"email-approval-gate: jovahagyas {detail} megvan; a CLI egyszer-hasznalatosan "
                "fogyasztja el a kuldes pillanataban, a kuldes mehet."))
        else:
            print(pass_with_warning(
                f"email-approval-gate: jovahagyas {detail} felhasznalva (egyszer-hasznalatos), a kuldes mehet."
                + copy_note))
        sys.exit(0)

    reasons = {
        "pending": f"A(z) {detail} jovahagyas meg FUGGOBEN van -- varj a gazda donteseig, aztan kuldd ujra.",
        "consumed": f"A(z) {detail} jovahagyas MAR FEL LETT HASZNALVA (egyszer-hasznalatos) -- uj jovahagyas kell.",
        "expired": f"A(z) {detail} jovahagyas IDOABLAKA lejart ({WINDOW_S // 60} perc) -- uj jovahagyas kell.",
        "race": "A jovahagyast egy parhuzamos kuldes hasznalta fel -- uj jovahagyas kell.",
        "none": "Ehhez a levelhez NINCS jovahagyas.",
        "config_invalid": f"A kapu beallitasa hibas ({res['detail']}) -- fail-closed, a level nem mehet ki.",
        "standing_template_mismatch": (
            "A cimzett allando cimzett, de ez a level NEM az allando uton megy "
            "(standing_template_mismatch; az ok a fenti zarojeles sorban). Allando uton csak a cimhez kotott, "
            "rogzitett sablonu level mehet, a gazda altal jovahagyott sablon-fajlbol; minden mas "
            "level a szokasos, level-enkenti jovahagyast keri. Ehhez a levelhez NINCS jovahagyas."),
    }
    # cli-send-enforce: a graph-mail letter's approval is spent by the CLI, at the
    # moment of sending, not here. Say so, and say what a Graph failure costs.
    if graph_mail:
        spent = ("A jovahagyast a CLI fogyasztja el, a kuldes pillanataban (egyszer-hasznalatos): "
                 "ha a Graph-hivas utana hibazik, uj jovahagyas kell.\n")
    else:
        spent = ""
    # graph-forward (C6, KC4): a forward's anchor also covers the forwarded
    # message's id and subject. A send's wording stays byte for byte.
    if env.get("forward"):
        covers = "to+cc+komment+a tovabbitott level azonositoja es targya"
    else:
        covers = "to+cc+bcc+targy+torzs"
    # Card 8e800916: a standing address whose letter did not fit is already standing;
    # what the owner could add is a fixed template, not the address.
    if res.get("template_miss"):
        setup = "a gazda felveheti a szoveget rogzitett allando sablonnak"
    else:
        setup = "a gazda beallithatja a cimet allando cimzettnek"
    deny(prefix +
         f"email_send level 2 (CHECK-BEFORE-SEND). {reasons.get(reason, 'Belso hiba: ' + str(reason))}\n"
         f"Tartalom-horgony (sha256; {covers}): {anchor}\n"
         f"{summarize(env)}\n"
         "Jovahagyas kerese: POST /api/approvals a sajat agent_id-ddal, "
         'category="email_send", content_hash=a fenti horgony, action_description='
         "az olvashato osszefoglalo (cimzett + targy + torzs eleje).\n"
         "Jovahagyas UTAN PONTOSAN ugyanezt a hivast kuldd ujra -- a horgony csak "
         "byte-azonos levelre egyezik, es a jovahagyas egyszer hasznalhato, "
         f"{WINDOW_S // 60} percig ervenyes.\n"
         f"{spent}"
         "Ha ez visszatero, EGY cimzettnek szolo level (tipikusan a gazda sajat "
         f"ertesitese), {setup}. KERD TOLE "
         "a csatornan es vard meg a valaszat. A beallitast MAGAD NE vegezd el: ez "
         "a kapu sajat korlatja, es egy korlatot nem a korlatozott old fel." + copy_note)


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
    except Exception as exc:  # noqa: BLE001 -- deliberate fail-closed net
        # Same contract as the copy gate: an unhandled crash would exit 1,
        # which PreToolUse treats as NON-blocking -- the send would run
        # unchecked. On this gate every matched path is a send path, so
        # blocking is always the safe failure mode.
        sys.stderr.write(
            f"EMAIL JOVAHAGYASI KAPU: TILTVA, belso hiba a vizsgalat kozben ({exc!r}).\n"
            "Fail-closed: tedd vizsgalhatova a hivast, aztan kuldd ujra.\n")
        sys.exit(2)
