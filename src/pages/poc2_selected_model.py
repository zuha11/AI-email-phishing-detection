"""POC2 adapter for the frozen expanded Ham/Spam LinearSVC Pipeline.

This module only loads and predicts. It never fits or retrains a model.
"""
from __future__ import annotations

import hashlib
import math
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib

from src.pages.sir_poc_standalone_v2.baseline_common import compose_email


EXPECTED_SHA256 = "cbcf157f32c65a7cbd47f1084bc35b9a235f76a507af9a863aa68c92974de441"
MAX_SUBJECT_CHARS = 1_000
MAX_BODY_CHARS = 250_000
MAX_ADDRESS_CHARS = 500
MODEL_PATH = (
    Path(__file__).resolve().parent
    / "sir_poc_standalone_v2"
    / "poc2_gmail_spam_ham_expansion"
    / "20261110T135403Z"
    / "poc2_expanded_word_char_tfidf_linear_svc.joblib"
)


class POC2ModelError(RuntimeError):
    """The selected POC2 model cannot be safely loaded or used."""


def _text_field(value: Any, name: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text or None")
    return value


@lru_cache(maxsize=1)
def load_selected_model():
    """Load and validate the selected artifact once per process."""
    if not MODEL_PATH.is_file():
        raise POC2ModelError(f"Selected POC2 model is missing: {MODEL_PATH}")

    try:
        digest = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    except OSError as exc:
        raise POC2ModelError(f"Could not read selected POC2 model ({type(exc).__name__})") from exc
    if digest != EXPECTED_SHA256:
        raise POC2ModelError(
            "Selected POC2 model SHA-256 mismatch; refusing to load an unexpected artifact"
        )

    try:
        model = joblib.load(MODEL_PATH)
    except Exception as exc:
        raise POC2ModelError(f"Could not load selected POC2 model ({type(exc).__name__})") from exc

    classes = getattr(model, "classes_", None)
    if classes is None or list(classes) != [0, 1]:
        raise POC2ModelError("Selected POC2 model does not have the expected class order [0, 1]")
    if not getattr(model, "steps", None) or len(model.steps) < 2:
        raise POC2ModelError("Selected POC2 artifact is not a fitted sklearn Pipeline")
    classifier = model.steps[-1][1]
    if not callable(getattr(model[:-1], "transform", None)) or not callable(
        getattr(classifier, "predict", None)
    ) or not callable(getattr(classifier, "decision_function", None)):
        raise POC2ModelError("Selected POC2 artifact is not a prediction-capable LinearSVC Pipeline")
    return model


def unavailable_poc2_result() -> dict[str, Any]:
    """Stable POC2 response shape when the model cannot score an input."""
    return {
        "prediction": "unavailable",
        "raw_prediction": "unavailable",
        "class_id": None,
        "label": "Unavailable",
        "decision_score": None,
        "score_type": "unavailable",
        "confidence": None,
        "confidence_note": "Selected POC2 model is unavailable; no probability was produced.",
        "model_path": str(MODEL_PATH),
        "model_sha256": None,
    }


def predict_poc2_email(
    *, subject: str | None = "", body: str | None = "", sender: str | None = "", receiver: str | None = ""
) -> dict[str, Any]:
    """Return a POC2 Ham/Spam prediction using the exact training text layout.

    Missing fields are represented as empty strings. The returned LinearSVC
    margin is a signed decision score, not a probability or calibrated confidence.
    """
    subject_text = _text_field(subject, "subject")
    body_text = _text_field(body, "body")
    sender_text = _text_field(sender, "sender")
    receiver_text = _text_field(receiver, "receiver")
    subject_text = subject_text[:MAX_SUBJECT_CHARS]
    body_text = body_text[:MAX_BODY_CHARS]
    sender_text = sender_text[:MAX_ADDRESS_CHARS]
    receiver_text = receiver_text[:MAX_ADDRESS_CHARS]
    if not any(value.strip() for value in (subject_text, body_text, sender_text, receiver_text)):
        raise ValueError("Provide at least one non-empty email field for POC2 classification")

    # Keep this identical to training: no extra lowercasing, URL rewriting,
    # sender-token engineering, or subject duplication.
    model_input = compose_email(subject_text, body_text, sender_text, receiver_text)
    model = load_selected_model()
    try:
        features = model[:-1].transform([model_input])
        classifier = model.steps[-1][1]
        class_id = int(classifier.predict(features)[0])
        decision_score = float(classifier.decision_function(features)[0])
    except Exception as exc:
        raise POC2ModelError(f"POC2 inference failed ({type(exc).__name__})") from exc

    if class_id not in (0, 1) or not math.isfinite(decision_score):
        raise POC2ModelError("POC2 model returned an invalid prediction or decision score")

    label = "Spam" if class_id == 1 else "Ham/Legitimate"
    return {
        "prediction": "spam" if class_id == 1 else "non-spam",
        "raw_prediction": "spam" if class_id == 1 else "non-spam",
        "class_id": class_id,
        "label": label,
        "decision_score": decision_score,
        "score_type": "LinearSVC decision_function for class 1 (Spam); threshold 0",
        "confidence": None,
        "confidence_note": "LinearSVC decision score is uncalibrated and is not a probability.",
        "model_path": str(MODEL_PATH),
        "model_sha256": EXPECTED_SHA256,
    }
