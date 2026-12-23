# Owner-button GO (`relayed_go`)

The main agent asks for a scope, the owner approves it with a Telegram button, the server writes one message to the recipient and marks it on delivery (`OWNER BUTTON GO`).

## What the marking guarantees

- The owner pressed the approve button for exactly this scope and out-of-scope text (bound by a sha256 content hash).
- The approval was spent once, and the marked message is the one that spend wrote (same transaction).
- It is re-checked at delivery: signed row, `sender_auth = owner_button`, matching approval, matching text, within `valid_minutes` of the spend. A redelivered or superseded row is not marked. Any error means no marking.
- A message any agent sends itself, with the same words, is never marked.

## What it does NOT close

- A holder of the main agent's send key can still write ordinary messages in its name, and is seen as the main agent by signed vault reads.
- Anyone can file a misleading GO request. The owner's eyes are the filter: the whole scope is shown before the button.
- A process of the same OS user that writes the database directly is not stopped.
- The one-time code of the button travels in the Telegram message. Whether a holder of the bot token can read it back has not been measured (the same holds for the merge and letter buttons).

## Filing a request

Payload file (all six keys, no others). `scope` is at most 2000 characters, `out_of_scope` at most 900, `valid_minutes` 1 to 1440; no hidden or control characters except newlines:

```json
{"v": 1, "kind": "relayed_go", "recipient": "fejleszto", "scope": "Merge branch X after green tests.", "out_of_scope": "No deploy, no data changes.", "valid_minutes": 60}
```

```bash
bash scripts/marveen-api.sh approval-request <main-agent> relayed_go <timeout-seconds> <description-file> --payload-file <payload.json>
```

The helper sends the payload in canonical form (sorted keys, no spaces, raw UTF-8) and computes `--content-hash` when it is not given. The approval can be spent for 15 minutes after the press.

## Withdrawing

- Before the press: the owner presses reject, or the request times out.
- After delivery: the main agent sends a STOP, which takes effect immediately. The marking itself only lapses with `valid_minutes`.

## Restart

The spend and the message are written together or not at all, and the check reads only the database. A row put back into the queue as a redelivery is delivered without the marking: file a new request.

## Error codes

- Bad payload: the name of the first bad field (`action_payload`, `size`, `json`, `v`, `kind`, `recipient`, `scope`, `out_of_scope`, `valid_minutes`, `canonical_form`, or an unexpected key).
- Spend refused: `bad_request`, `not_found`, `wrong_category`, `already_consumed`, `not_approved`, `unbound`, `not_owner_verified`, `expired`, `wrong_requester`, `write_failed`.
