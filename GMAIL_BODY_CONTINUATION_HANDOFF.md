# Gmail body continuation integration contract

This POC5 patch does not change Gmail retrieval or the continuation worker.
It listens for one account-scoped browser event after complete bodies have
been saved to the existing backend body cache:

```ts
window.dispatchEvent(new CustomEvent("smartmail-body-cache-advanced", {
  detail: { userId: activeUserId },
}));
```

The continuation candidate should dispatch this only after its observed
`cached_body_count` increases (or after a successful cache write is confirmed),
and outside any `localStorage.setItem` try/catch. The event must carry no message
IDs, body text, account token, or credentials. `Categories.tsx` checks that the
event user matches the active account, then refreshes through the existing
Safe-only categorization request. The refresh resolves bodies through the
account-scoped cache helper and does not call Gmail.

The existing `smartmail-classification-reanalysis-complete` event remains a
separate trigger for newly completed classifications. If the Categories page
is not mounted when the new body event fires, the persisted per-account
`deferredCount` makes the next Categories mount recheck the body cache. If that
browser cache write fails from quota exhaustion, the missing local category
cache also causes a recheck on mount.

The continuation candidate's copied `backend_server.py`, `gmail_oauth.py`, and
`src/App.tsx` snapshots have different hashes from the current Final Integration
checkout. Rebase its wiring against the current checkout; do not copy those
snapshots over the current Gmail pacing, TLS, pagination, or retry changes.

## Deferred performance improvement: progressive classification

The current `src/App.tsx` awaits every sequential body-batch request before extracting the accumulated bodies and beginning combined security analysis. This creates a confirmed head-of-line delay: usable bodies from an earlier batch cannot be classified or displayed until later body batches finish. The saved 2026-12-27 runtime log shows body requests spanning 65.5 minutes and analyzer requests spanning 21.2 minutes, but those windows include idle gaps and are not active processing durations.

Proposed correction, deferred until after the presentation: after each existing body batch returns, use the existing canonical body extractor, analyze that batch using the existing groups of 10, and persist its results before requesting the next body batch. Keep Gmail request concurrency, batch limits, pacing, retry/cooldown behavior, analyzer, models, thresholds, POC5 and POC8 unchanged. This improves progressive visibility; no full-run speedup has been measured.

Validation should cover first-batch results appearing while later body batches are delayed, later-batch failure, account switching, duplicate prevention, cache persistence and unchanged classifications. This does not include or implement the separate Pending-retry correction.
