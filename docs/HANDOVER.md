# POC7 Candidate 4 backend handover

## Scope
The Final Integration currently uses POC7 Candidate 4 as its active user-facing flooding engine through `backend_server.py`. This document describes the engine interface and the original backend handover package; the package itself is not a deployment artifact.

Flooding severity describes arrival-volume/repetition patterns. It is independent of spam, phishing, fraud, or security classification. The engine does not read an inbox, fetch messages, persist alerts, or call external services.

## Files
- `src/pages/poc7_flooding_candidate4_20261223/candidate_impl.py` — finalized engine, scoring and baseline-reporting fields.
- `src/pages/poc7_flooding_candidate3_20261223/candidate_impl.py` — required helper dependency for input validation and meaningful-content similarity. Candidate 4 imports this by relative path; this helper is not an alternative engine to activate.
- `src/pages/poc7_flooding_candidate4_20261223/scenarios.py` — fixed offline scenario definitions.
- `src/pages/poc7_flooding_candidate4_20261223/independent_validation.py` — independent synthetic scenario runner.
- `src/pages/poc7_flooding_candidate4_20261223/test_candidate4.py` and `test_independent_validation.py` — regression tests.
- `docs/INTERFACE.md` — input/output contract and backend integration notes.
- `SHA256SUMS.json` — hashes for the other packaged files.

## Runtime dependencies
Python 3.10 or later. Runtime and test imports use only the Python standard library. No model artifact, email dataset, saved inbox replay, frontend, database schema or credentials are required.

## Integration outline
1. Keep Candidate 4 as the sole authoritative POC7 source for the integrated flooding displays; do not substitute legacy POC6 flooding results.
2. Preserve the sibling directory layout shown above so the Candidate 3 helper resolves correctly.
3. Have the backend provide the complete successfully retrieved message set to one `analyze_email_flooding()` call. The function sorts timestamps chronologically and computes rolling windows over the supplied records.
4. If retrieval is paged/batched, aggregate all successfully retrieved pages before analysis. Do not call the engine separately per page unless a future stateful cross-batch API is designed and verified; this implementation does not persist rolling state between calls.
5. Keep retrieval accounting outside the engine. Report requested, successfully retrieved, unavailable and failed records separately; pass only records with valid required fields. The engine cannot infer failed retrievals from absent records.
6. Do not truncate records to a fixed inbox size. The engine processes the list supplied by the backend and validates unique IDs.
7. Treat organization-domain values as trusted enrichment only. Missing domain data is reported unavailable, not as zero organizational activity evidence.
8. Preserve the engine's output and baseline-reporting fields described in `INTERFACE.md`.

## Verification
Run tests from the Candidate 4 directory:

```powershell
python -m unittest discover -s . -p "test_*.py" -v
```

The fixed 20 scenarios and separate independent scenarios are preserved in the package. Handover does not claim real-world accuracy from synthetic tests.
