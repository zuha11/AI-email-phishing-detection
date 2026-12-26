"""Small JSON-ready adapter for the isolated 12-category Candidate 3."""
from __future__ import annotations

from typing import Any

from . import candidate_impl


APPROVED_CATEGORIES = tuple(candidate_impl.POC4_HYBRID_CATEGORIES)


def categorize_email(subject: str, body: str, artifact: dict | None = None) -> dict[str, Any]:
    """Return Candidate 3 results constrained to the approved 12 categories.

    This adapter performs no security routing. Call it only at the POC4 stage
    selected by the host application's security policy.
    """
    result = candidate_impl.classify_model_c_hybrid(subject, body, artifact=artifact)
    categories = [
        category for category in result.get("categories", [])
        if category in APPROVED_CATEGORIES
    ]
    sources = result.get("category_sources", {})
    reasons = result.get("category_reasons", {})
    return {
        "primary_category": categories[0] if categories else None,
        "secondary_categories": categories[1:],
        "all_categories": categories,
        "status": "categorized" if categories else "unassigned",
        "category_sources": {key: value for key, value in sources.items() if key in categories},
        "category_reasons": {key: value for key, value in reasons.items() if key in categories},
        "rules_triggered": result.get("rules_triggered", []),
        "classification_source": result.get("classification_source"),
        "ml_fallback_used": bool(result.get("ml_fallback_used", False)),
        "ml_fallback_skipped_reason": result.get("ml_fallback_skipped_reason"),
        "decision_scores": result.get("decision_scores", {}),
        "thresholds": result.get("thresholds", {}),
    }
