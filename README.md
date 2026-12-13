# Blind conformance task — `tagw.conformance/1`

Implement an independent verifier for the Trust-aware Agent Gateway v1
conformance corpus from the normative text in `RFC.md` and the inputs in
`inputs/`. Do not import or fetch any gateway implementation.

## Inputs

- `RFC.md` — the normative RFC snapshot (one expected-value table is redacted).
- `inputs/*.json` — 13 vectors with every `expected`, `expectedHex` and
  `expected_digest` removed.
- `output.schema.json` — the output contract `tagw.blind-output/1`.
- `snapshot.json` — what this snapshot includes and excludes.

## Rules

- Do not access `agent-federation/trust-aware-agent-gateway` or any copy of its
  source, tests, corpus runner or expected values.
- Choose any language/runtime except TypeScript (to reduce shared-runtime
  assumptions). Record language and runtime version.
- Work only in this repository.

## Deliverable

Write `output.json` at the repository root:

```json
{
  "corpus_version": "tagw.conformance/1",
  "implementation": { "language": "...", "runtime": "...", "commit": "..." },
  "results": { "<flat key>": "<value>" }
}
```

Flat keys and value shapes:

| Vector kind | Key | Value |
|---|---|---|
| `fingerprint-vector` | `<vector id>` | object with `request_digest`, `inputs_manifest_digest`, `temporal_inputs_digest`, `rule_outcome_digests`, `decision_fingerprint`, `evaluation_event_id` |
| `record-digest-vector` | `<vector id>` | `{ "canonical": "...", "digest": "urn:hash:sha256:..." }` |
| `temporal-cases` | `<vector id>.<case id>` | `{ "verdict": "ALLOW|DENY|UNKNOWN", "outcome": "continue|rejected|needs_review" }` |
| `policy-cases` | `<vector id>.<case id>` | `"accepted" | "rejected" | "needs_review"` |
| `profile-validity-cases` | `<vector id>.<case id>` | `{ "valid": true|false }` |
| `canonical-cases` | `<vector id>.<case id>` | `{ "canonical": "..." }` or `{ "error": "<reason>" }` |
| `strict-json-cases` | `<vector id>.<case id>` | `{ "ok": true }` or `{ "error": "<reason>" }` |
| `pae-cases` | `<vector id>.<case id>` | lowercase hex string |
| `binding-attestation-cases` | `<vector id>.<case id>` | `{ "digest": "urn:hash:sha256:...", "status": "verified|unverifiable", "reason": "..."? }` |
| `snapshot-auth-cases` | `<vector id>.<case id>` | `{ "digest": "urn:hash:sha256:...", "status": "<reason>" }` |
| `evidence-ref-cases` | `<vector id>.<case id>` | `{ "errors": [ ... ] }` |
| `decision-record-cases` | `<vector id>.<case id>` | `{ "canonical_sha256": "sha256:...", "validation": { "errors": [ ... ] } }` |
| `correction-witness-cases` | `<vector id>.<case id>` | `{ "ok": true }` or `{ "ok": false, "reason": "..." }` |

Reason-code vocabularies are those used in `RFC.md`. Error reasons in
`canonical-cases` and `strict-json-cases` are the normative rejection names
(`not-nfc`, `unpaired-surrogate`, `unsafe-integer`, `duplicate-key`,
`non-integer-number`, ...).

## Completion

Commit your implementation and `output.json` on a `result` branch. The owner
will compare the output against held-out expected values outside this
environment. A mismatch is a finding against the corpus, the RFC, or the
implementation; it is not resolved by editing the expectations.
