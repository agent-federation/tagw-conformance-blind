# Independent verifier for `tagw.conformance/1`

Python 3 implementation derived only from `RFC.md` and `inputs/*.json`.

Layout:

- `jcs.py` — RFC 8785 JCS with the TAGW v1 pre-validation rules (NFC,
  unpaired surrogates, I-JSON safe integers, integers only), UTF-16 key order.
- `strict_json.py` — JSON text boundary: duplicate members and
  fraction/exponent number tokens are rejected before any rounding.
- `ed25519.py` — minimal pure-Python RFC 8032 verification (no third-party
  runtime dependency).
- `pae.py` — DSSE PAE with UTF-8 byte lengths.
- `verifier.py` — one handler per vector kind.
- `main.py` — reads `inputs/`, writes `output.json`.
- `selftest.py` — checks that do not depend on held-out values (the
  Section 7.5.1 fingerprint/event vector, JCS edge cases, PAE framing, and the
  snapshot digest equal to its recorded chain head).

Run:

    python3 -m impl.main
    python3 -m impl.selftest

Notes on interpretations:

- `decision_fingerprint` and `evaluation_event_id` are `urn:hash:sha256:`
  values; the RFC's `H` renders hex but the DecisionRecord contract and the
  fixture cross-references use the `urn:hash:sha256:` form.
- `canonical_sha256` for DecisionRecords is `sha256:` + SHA-256 of the JCS
  bytes (no domain tag).
- Validation error entries are dotted field paths of the invalid/missing
  field.
- Snapshot status uses the RFC's key-verdict vocabulary (`valid`, `unknown`,
  `expired`, `revoked`) plus the named chain reasons
  (`trust_snapshot_rollback`, `trust_snapshot_equivocation`).
- Binding attestation reasons use the RFC reason codes
  (`correction_unverifiable`, `report_authentication_invalid`).
