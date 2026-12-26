# POC7 Candidate 4 interface

## Input
Call `analyze_email_flooding(emails, *, baseline_profiles=None, history_complete=False)`.

`emails` is the complete list for the analysis call. Each record requires:

| Field | Type | Meaning |
|---|---|---|
| `id` | non-empty unique string or accepted scalar identity | Stable message identity; duplicates are rejected. |
| `sender` | non-empty string | Sender header/address input; sender mailbox is normalized by the shared helper. |
| `subject` | string | Subject text; empty text is accepted by engine validation where the helper allows it. |
| `body` | string | Available visible message content; use an empty string only when content is genuinely unavailable. |
| `timestamp` | timezone-aware datetime or offset-bearing timestamp string | Received time. Naive timestamps are rejected. |

Optional fields:

- `organization_domain`: trusted, pre-established organization-domain metadata. Arbitrary sender hosts must not be promoted to trusted organizations.
- `security_classification`: optional label passed through for context. It does not affect flooding scores.

Do not supply placeholders for retrieval failures. Maintain a separate retrieval status record with counts/identities for requested, successfully retrieved, unavailable and failed messages. Only analyze the successfully retrieved valid records, and make partial coverage visible to consumers.

For paginated backend retrieval, combine all available pages first and invoke the engine once. It sorts chronologically and preserves rolling-window context across the combined input. It has no cross-call batch state.

## Output
Returns a list of result dictionaries, one for each accepted input, sorted by stable ID in the returned list. Main fields:

- `id`, `timestamp`, `sender`, `subject`, `security_classification`
- `score`, `risk_level` (`LOW`, `MEDIUM`, `HIGH`), `reasons`
- `window_counts` for inbox, sender and available organization-domain scopes at 1m, 5m, 10m, 30m and 60m
- `sender_window_count_10m`, `meaningful_similarity_count_10m`
- `score_breakdown`, `score_before_overlap_adjustment`, `overlap_evidence`
- `baseline_confidence`, `baseline_evidence`, `baseline_reporting`
- `high_gate`, `domain_scope_available`, `classification_semantics`

`score_breakdown` reports adjusted scope contributions plus content support. `overlap_evidence` includes the raw and adjusted scope totals, deduction, exact-set groups and a SHA-256 digest of group member identities (not the identities themselves).

`baseline_reporting` separates historical sample availability, the completeness declaration, per-scope/window eligibility, absolute-volume fallback use and organization-domain availability. When history is not declared complete, the status is `Historical baseline unverified; absolute-volume fallback used.` Legacy `baseline_confidence` labels are sample-count tiers; eligibility is separately exposed.

### Current Final Integration behavior

The active backend calls Candidate 4 with `baseline_profiles=None` and `history_complete=False` (`backend_server.py`). Therefore adaptive, deviation-based decisions using historical mailbox activity are inactive. The current runtime uses the engine's absolute-volume fallback and reports the historical baseline as unverified. The engine can accept supplied profiles for other validated callers, but the active application does not currently provide them.

## Backend responsibilities
- Do not interpret `risk_level` as spam/phishing/fraud verdict.
- Expose partial retrieval and errors separately from analyzed-record counts.
- Preserve chronological/rolling context by aggregating retrieval pages before one call.
- Do not silently drop or truncate records. Invalid values and duplicate IDs raise `ValueError`; handle/report them explicitly.
- Apply persistence, alert policy and API authentication in the backend wrapper, not inside this engine.
