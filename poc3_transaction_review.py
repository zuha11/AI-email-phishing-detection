
import re
from urllib.parse import urlparse


def review_transaction_email(
    subject="",
    sender="",
    body="",
    decision_score=None,
    decision_threshold=0.066,
):
    """
    POC3 supplementary security review.

    The ML model remains the primary phishing classifier.
    Strong combinations of suspicious indicators can independently
    request manual Review, even when the model predicts Safe.

    This helper does not independently declare an email confirmed
    Phishing.
    """

    subject = str(subject or "")
    sender = str(sender or "")
    body = str(body or "")

    text = f"{subject} {sender} {body}".lower()
    reasons = []

    # -----------------------------------------------------
    # FINANCIAL CONTEXT
    # -----------------------------------------------------

    transaction_terms = (
        "transaction", "upi", "imps", "neft", "rtgs",
        "payment", "transfer", "debit", "credited",
        "credit", "bank", "account", "invoice",
    )

    financial_context = any(
        term in text for term in transaction_terms
    )

    # -----------------------------------------------------
    # URL AND SENDER DOMAIN CHECKS
    # -----------------------------------------------------

    urls = re.findall(
        r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
        body,
        flags=re.IGNORECASE,
    )

    sender_match = re.search(
        r"@([a-z0-9.-]+\.[a-z]{2,})",
        sender.lower(),
    )

    sender_domain = (
        sender_match.group(1) if sender_match else ""
    )

    for url in urls:
        candidate = (
            url
            if url.lower().startswith(("http://", "https://"))
            else "https://" + url
        )

        try:
            host = (
                urlparse(candidate).hostname or ""
            ).lower()

            if not host:
                reasons.append(
                    "A link has an invalid or unclear domain."
                )

            elif (
                sender_domain
                and host != sender_domain
                and not host.endswith("." + sender_domain)
            ):
                reasons.append(
                    "Link domain differs from the sender domain."
                )

        except Exception:
            reasons.append(
                "A link could not be checked."
            )

    # -----------------------------------------------------
    # URGENCY AND SENSITIVE INFORMATION
    # -----------------------------------------------------

    urgency_terms = (
        "urgent", "immediately", "verify now",
        "account blocked", "suspended", "share otp",
        "one time password", "password", "pin",
        "cvv", "click here",
    )

    urgency_detected = any(
        term in text for term in urgency_terms
    )

    if urgency_detected:
        reasons.append(
            "Urgent wording or a sensitive-information request was detected."
        )

    if financial_context and urls:
        reasons.append(
            "A financial or transaction-related email contains a link."
        )

    if financial_context and not sender_domain:
        reasons.append(
            "Sender domain could not be verified."
        )

    # -----------------------------------------------------
    # UNUSUAL SIGN-IN ALERT CHECK
    # -----------------------------------------------------

    sign_in_anomaly_terms = (
        "unfamiliar device",
        "unknown device",
        "unrecognised location",
        "unrecognized location",
        "unfamiliar location",
        "unusual sign-in",
        "unusual login",
        "suspicious sign-in",
        "suspicious login",
    )

    verification_terms = (
        "review the sign-in",
        "review sign-in",
        "confirm whether you recognise",
        "confirm whether you recognize",
        "verify your account",
        "verify this activity",
        "confirm this activity",
    )

    sign_in_anomaly = any(
        term in text for term in sign_in_anomaly_terms
    )

    verification_request = any(
        term in text for term in verification_terms
    )

    # Require all three indicators:
    # unusual sign-in + verification request + link.
    sign_in_review = bool(
        sign_in_anomaly
        and verification_request
        and urls
    )

    if sign_in_review:
        reasons.append(
            "An unusual sign-in alert requests activity verification through a link."
        )

    # -----------------------------------------------------
    # ORIGINAL POC3 MODEL SCORE CHECK
    # -----------------------------------------------------

    model_positive = False
    model_near_threshold = False

    if decision_score is not None:
        try:
            score = float(decision_score)
            threshold = float(decision_threshold)

            model_positive = score >= threshold

            model_near_threshold = (
                abs(score - threshold) <= 1.25
            )

        except (TypeError, ValueError):
            model_positive = False
            model_near_threshold = False

    if model_near_threshold:
        reasons.append(
            "POC3 model score is close to its decision threshold."
        )

    # -----------------------------------------------------
    # FINAL REVIEW DECISION
    # -----------------------------------------------------

    review_required = bool(
        (model_positive and reasons)
        or sign_in_review
    )

    return {
        "review_required": review_required,
        "label": "Review" if review_required else None,
        "reasons": reasons if review_required else [],
        "financial_context": financial_context,
    }
