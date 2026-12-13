# tvmi_candidate_build consume receipt key (card 06497daa, part 2a)

A successful `POST /api/approvals/:id/consume` for `tvmi_candidate_build` returns `receipt: {alg:'Ed25519', kid, sig}`,
a signature over the bytes `JSON.stringify([approval_id, content_hash])`. The key is `~/Library/Application Support/Marveen/.tvmi-receipt-key`
(PKCS8 PEM, file 0600, dir 0700), outside `store/`. The dashboard creates it at boot (never on the consume path: a missing
key answers 409 `receipt_key_unavailable` and the approval stays unspent). The public half: `GET /api/approvals/tvmi-receipt-key`
returns `{kty:'OKP', crv:'Ed25519', x, kid}`; `kid` = `marveen-tvmi-` + first 16 hex of sha256(raw public key).

Rotation:
1. Stop the dashboard.
2. Move the old key file aside (keep it: it verifies receipts that were already issued).
3. Start the dashboard: boot creates a new key.
4. Read the new `{x, kid}` from the endpoint and re-enroll it on the RAG side. The `kid` tells which key signed a receipt.
