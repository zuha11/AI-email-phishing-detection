# PhishSense POC4 12-category isolated package

This package is an isolated categorization backend derived from POC4 Candidate 3. It is not wired into production. Keep the security pipeline's Safe-email gate and existing authentication/authorization unchanged; invoke categorization only at the existing POC4 stage.

## Approved output taxonomy

The backend emits only these exact canonical names:

1. Business
2. Customer Support
3. Events and Invitations
4. Finance and Bills
5. Job Application
6. Newsletter
7. Personal
8. Promotions
9. Reminders
10. Travel and Bookings
11. Account and Service Notifications
12. Orders and Delivery

Feedback and Surveys and Education and Admissions remain contextual purpose evidence in the rule engine, but are not output categories. If one of those is the only established purpose, the result is `status: "unassigned"`, `all_categories: []`; Model C must not relabel it as an unrelated category. Independently supported approved categories (for example, Events and Invitations or Newsletter) remain available. Academic content is not remapped to Job Application.

## Files and model

- `src/pages/poc4_12_category_candidate_20261225/candidate_impl.py`: copied Candidate 3 detection code with only the approved 12-category policy and excluded-purpose fallback handling.
- `src/pages/poc4_12_category_candidate_20261225/integration_adapter.py`: JSON-ready adapter that constrains categories and represents unassigned as a status, not a category.
- `src/pages/poc4_12_category_candidate_20261225/test_candidate.py`: focused policy and regression tests.
- `src/pages/poc4_categorization.py`: shared text normalization and the original ten-category definitions required by Candidate 3.
- `poc4_model_c_experiment/poc4_experimental_model_c_group_multilabel.joblib`: frozen Model C artifact. The artifact remains a ten-category fallback; Account and Service Notifications and Orders and Delivery are contextual-rule categories.

Preserve this relative layout. `candidate_impl.py` resolves the artifact relative to its repository path at `poc4_model_c_experiment/poc4_experimental_model_c_group_multilabel.joblib`.

## Runtime dependencies

The focused tests and candidate runtime were run with the versions in `requirements-poc4.txt` (joblib 1.5.3, NumPy 2.5.1, SciPy 1.18.0, scikit-learn 1.9.0). Install these in the application's planned environment only after checking compatibility with its other packages. Do not replace or retrain Model C. If the host application's pinned versions differ, validate artifact loading and inference in an isolated environment before changing shared pins.

## Adapter contract

Python call:

```python
from src.pages.poc4_12_category_candidate_20261225.integration_adapter import categorize_email

result = categorize_email(subject, body)
```

Response shape:

```json
{
  "primary_category": "Finance and Bills",
  "secondary_categories": [],
  "all_categories": ["Finance and Bills"],
  "status": "categorized",
  "category_sources": {"Finance and Bills": "RULE"},
  "category_reasons": {},
  "rules_triggered": [],
  "classification_source": "RULE",
  "ml_fallback_used": false,
  "ml_fallback_skipped_reason": null,
  "decision_scores": {},
  "thresholds": {}
}
```

For an unassigned result, `primary_category` is JSON `null`, both category arrays are empty, and `status` is `unassigned`. Do not invent an "Unassigned" category or count it as a thirteenth category. Scores and rules are diagnostics, not categories.

## Integrating into Zuha's two categorization routes

In the current Integrated backend, the two POC4 route contracts are:

- `POST /api/poc4/categorize`: one email; it accepts a JSON object with `subject` and one of `body`, `text`, `content`, or `email`.
- `GET /api/poc4/categorize-inbox`: authenticated inbox categorization; it returns an `emails` array and `count`.

Replace the old bundle call inside each route with the adapter call. Keep the POST validation and response envelope (`success`, `poc`) and merge the adapter result. In the inbox route, keep the existing authenticated user-scoped retrieval, body loading, deduplication, and complete iteration; call the same adapter for every eligible email and merge its result into each item. Do not truncate batches or return one route's old ten-category artifact result alongside the new result. Do not weaken the Safe-email security gate or authentication to expose categorization.

Frontend work for Zuha:

1. Keep the existing `/api/poc4/categorize-inbox` request flow and authentication behavior.
2. Add cards/filters for **Account and Service Notifications** and **Orders and Delivery**.
3. Normalize display aliases to the canonical names above (e.g. `Events & Invitations` → `Events and Invitations`, `Finance & Bills` → `Finance and Bills`). The backend itself should emit canonical names.
4. Build cards, per-category counts, and filters from `all_categories` (or the inbox item's returned category list), not only `primary_category`. Multi-category messages should be counted in each applicable card; document that per-card totals can exceed the unique email total.
5. Treat `status: "unassigned"` plus empty `all_categories` as unassigned state. Exclude it from all 12 category filters and show it separately only if the UI has an unassigned view. Do not map Feedback and Surveys or Education and Admissions to unrelated cards.
6. Use `primary_category` only for a one-label display; use `secondary_categories` for additional supported labels.

No frontend files are included or changed in this package.

## Validation and boundaries

Run the focused tests from the repository root:

```powershell
.\.venv\Scripts\python.exe -m unittest src.pages.poc4_12_category_candidate_20261225.test_candidate -v
```

This package has not been integrated into either Flask application and has not been replayed against historical email datasets. It does not alter security classification, models, Model C thresholds, routing, Gmail, or database behavior. Integrate only after the host application's endpoint and frontend contract are reviewed.
