"""Shared, training/prediction-identical text composition for Version 2 baselines."""
from __future__ import annotations


def compose_email(subject: str = "", body: str = "", sender: str = "", receiver: str = "") -> str:
    """Create the sole model input. Provenance, split, labels, and URL flag are excluded."""
    return f"Subject: {subject or ''}\nFrom: {sender or ''}\nTo: {receiver or ''}\n\nBody:\n{body or ''}"


def predict_one(pipeline, *, subject: str = "", body: str = "", sender: str = "", receiver: str = "") -> dict:
    text = compose_email(subject, body, sender, receiver)
    predicted = int(pipeline.predict([text])[0])
    result = {"prediction": predicted}
    if hasattr(pipeline, "predict_proba"):
        result["score"] = float(pipeline.predict_proba([text])[0][1])
        result["score_type"] = "class_1_probability"
    elif hasattr(pipeline, "decision_function"):
        result["score"] = float(pipeline.decision_function([text])[0])
        result["score_type"] = "class_1_decision_score"
    return result
