# Deferred POC2 recipient-feedback integration

Status: deferred. No feedback behavior or schema change is included in this note.

## Missing verified recipient-feedback capability

The original implementation resolved feedback only for the authenticated owner and exact message, required an existing POC2 correction to Spam, fingerprinted the saved sender/subject/body, and passed a server-created `VerifiedRecipientFeedback` object into analysis. The current combined endpoint does not perform that lookup. Current Helpful/Not Helpful ratings are not equivalent and must not be interpreted as Spam corrections.

The integrated `user_classification_feedback` record stores user ID, message ID, displayed classification, feedback type and comment; it has no POC2 corrected-label field. The current `backend/feedback_repository.py` contains the feedback value type and fingerprint helper but no persistence lookup. A future restoration therefore needs explicit POC2 correction input and compatible account-scoped persistence, followed by ownership and exact-content fingerprint verification before trusted feedback reaches POC2. Gmail message IDs are strings, so the old integer-only lookup contract cannot be copied unchanged.

## Separate obsolete backend test wiring

Preserve the original `RecipientFeedbackApiTrustTests` expectations in `backend/test_security_analysis.py`. Their module import `from backend.app import app`, request path `/api/analyze`, and patches of `backend.app.current_user_id` target the older service layout. Final Integration has no `backend/app.py`; its active app is root-level `backend_server.py` and its combined endpoint is `/api/security/analyze`. When integration is approved, retarget the tests to the active endpoint and names without deleting, skipping or weakening the assertions. The second test represents a capability still missing from the integrated route, not merely an import-path problem.

## Scope guard

Do not change detection models, thresholds, the existing Helpful/Not Helpful feature, or current database schema until a separate implementation is approved.

## Deferred password recovery

Forgot Password and Reset Password remain unavailable in Final Integration. The visible entry point is hidden, and direct access shows an unavailable message. No reset-token flow or reliable application-owned recovery email sender is integrated. Zuha's reviewed candidate is not integrated because its recovery delivery depends on a hardcoded Gmail user ID. Secure recovery remains a pre-deployment task after an application-owned sender is configured.

## Deferred independent server-side classification verification

The POC5 Safe-only eligibility gate still requires independent verification that the authenticated server has an authoritative, account-scoped final classification record matching the email ID and classification version. Client-submitted Safe status must not be treated as that authority. This verification remains a separate integration task; missing or stale server evidence should defer categorization.
