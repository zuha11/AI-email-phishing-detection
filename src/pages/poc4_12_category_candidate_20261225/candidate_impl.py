"""Experimental Model C + contextual-rule POC4 classifier.

This module is deliberately separate from production POC4 routing. It uses
Model C's frozen preprocessing, vectorizers and thresholds, then adds only
multi-signal purpose rules and explicit category-level provenance.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import html
import re
import unicodedata
from typing import Iterable

import joblib
import numpy as np
from scipy.sparse import hstack

from src.pages.poc4_categorization import (
    POC4_CATEGORY_MAP,
    POC4_CANONICAL_CATEGORIES,
    _PROMOTION_MARKER_RE,
    _PROMOTION_OBJECT_RE,
    build_poc4_feature_text,
    clean_poc4_text as _base_clean_poc4_text,
    normalize_poc4_categories,
)


MODEL_C_PATH = (
    Path(__file__).resolve().parents[3]
    / "poc4_model_c_experiment"
    / "poc4_experimental_model_c_group_multilabel.joblib"
)


def _normalize_poc4_matching_text(value: object) -> str:
    """Normalize common mojibake and typography before contextual matching.

    This is local to the isolated candidate. It does not change the shared
    POC4, POC2, POC3, or Model C preprocessing functions.
    """
    raw_text = str(value or "")
    # Repair UTF-8 bytes that were decoded as Latin-1 only when the text has
    # strong mojibake markers and the reversible byte round-trip substantially
    # increases the expected script characters.  This is deliberately local
    # to this candidate; ordinary multilingual text is left untouched.
    mojibake_markers = len(re.findall(r"(?:à[²³]|Ã[\x80-\xff]|â(?:€|‚|™|œ))", raw_text))
    if mojibake_markers:
        try:
            # Some exports contain already-correct non-Latin text beside a
            # Latin-1-decoded segment. Decode only byte-representable runs and
            # preserve those valid Unicode characters in place.
            chunks: list[str] = []
            byte_run: list[str] = []
            for char in raw_text:
                if ord(char) <= 0xFF:
                    byte_run.append(char)
                else:
                    if byte_run:
                        chunks.append(bytes(ord(c) for c in byte_run).decode("utf-8", errors="replace"))
                        byte_run.clear()
                    chunks.append(char)
            if byte_run:
                chunks.append(bytes(ord(c) for c in byte_run).decode("utf-8", errors="replace"))
            repaired = "".join(chunks)
            raw = raw_text.encode("utf-8")
            repaired_markers = len(re.findall(r"(?:à[²³]|Ã[\x80-\xff]|â(?:€|‚|™|œ))", repaired))
            replacements = repaired.count("\ufffd")
            script_gain = len(re.findall(r"[\u0900-\u0dff]", repaired)) - len(
                re.findall(r"[\u0900-\u0dff]", raw_text)
            )
            if (
                repaired_markers < mojibake_markers
                and script_gain >= 8
                and replacements <= max(3, len(raw) // 40)
            ):
                raw_text = repaired
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
    text = _base_clean_poc4_text(raw_text)
    for damaged, corrected in (
        ("\u00e2\u0082\u00b9", "₹"),
        ("\u00e2\u201a\u00b9", "₹"),
        ("\u00e2\u0080\u0099", "'"),
        ("\u00e2\u0080\u0098", "'"),
        ("\u00e2\u20ac\u2122", "'"),
        ("\u00e2\u20ac\u02dc", "'"),
        ("\u00e2\u0080\u009c", '"'),
        ("\u00e2\u0080\u009d", '"'),
        ("\u00e2\u20ac\u0153", '"'),
        ("\u00e2\u20ac\u009d", '"'),
        ("\u00e2\u0080\u0093", "-"),
        ("\u00e2\u0080\u0094", "-"),
        ("\u00e2\u20ac\u0093", "-"),
        ("\u00e2\u20ac\u0094", "-"),
    ):
        text = text.replace(damaged, corrected)
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(str.maketrans({
        "\u2018": "'", "\u2019": "'", "\u201b": "'", "\u02bc": "'",
        "\u201c": '"', "\u201d": '"', "\u201e": '"',
        "\u2010": "-", "\u2011": "-", "\u2012": "-",
        "\u2013": "-", "\u2014": "-", "\u2212": "-",
        "\u00a0": " ",
    }))
    return text


# Every candidate rule uses the normalized, POC4-cleaned text. The Model C
# feature builder remains the existing function with its existing artifact.
clean_poc4_text = _normalize_poc4_matching_text

HYBRID_ONLY_CATEGORIES = (
    "Account and Service Notifications",
    "Orders and Delivery",
)
POC4_HYBRID_CATEGORIES = POC4_CANONICAL_CATEGORIES + HYBRID_ONLY_CATEGORIES
# These purpose rules remain useful for diagnostics and for preserving
# independently supported in-taxonomy labels. They are not output categories
# in the approved 12-category taxonomy.
OUT_OF_TAXONOMY_RULE_CATEGORIES = (
    "Feedback and Surveys",
    "Education and Admissions",
)

_AUTH_CODE_NOTICE = re.compile(
    r"\b(?:otp|one[- ]time\s+(?:password|passcode|verification)\s+code|"
    r"verification\s+code|security\s+code|login\s+code|sign[- ]in\s+code)\b", re.I
)
_AUTH_CODE_EVENT = re.compile(
    r"\b(?:code|otp)\b[^.!?\n]{0,65}\b(?:sent|delivered|expires?|valid for|"
    r"requested|sign[- ]?in|log[- ]?in|verification)\b|"
    r"\b(?:sent|delivered|expires?|valid for|requested)\b[^.!?\n]{0,65}"
    r"\b(?:code|otp|sign[- ]?in|log[- ]?in)\b", re.I
)
_NEW_DEVICE_CONTEXT = re.compile(
    r"\b(?:new|unrecognized|unknown)\s+(?:device|browser|location)\b", re.I
)
_LOGIN_ACTIVITY = re.compile(
    r"\b(?:sign(?:ed)?[- ]?in|log(?:ged)?[- ]?in|login attempt|access detected|"
    r"account accessed|activity detected)\b", re.I
)
_ACCOUNT_SECURITY_EVENT = re.compile(
    r"\b(?:new|unusual|suspicious)\s+(?:sign[- ]?in|login)\b[^.!?\n]{0,35}"
    r"\b(?:detected|alert|notification|attempt|activity)\b|"
    r"\b(?:account|profile|security settings?)\b[^.!?\n]{0,75}"
    r"\b(?:security alert|security notification|suspicious|unusual|new sign[- ]?in|"
    r"new login|login attempt|sign[- ]?in attempt|access detected|activity detected|"
    r"verification setting|two[- ]step verification|two[- ]factor authentication)\b|"
    r"\b(?:security alert|security notification|suspicious|unusual|new sign[- ]?in|"
    r"new login|login attempt|sign[- ]?in attempt|access detected|activity detected|"
    r"verification setting|two[- ]step verification|two[- ]factor authentication)\b"
    r"[^.!?\n]{0,75}\b(?:account|profile|security settings?)\b", re.I
)
_EXPLICIT_SECURITY_SIMULATION = re.compile(
    r"\bthis\s+(?:is|was)\s+(?:a\s+)?simulated\s+"
    r"(?:phishing|security(?:\s+awareness)?|account security)\s+"
    r"(?:email|test|exercise|review)\b|"
    r"\bsimulated\s+(?:phishing|security(?:\s+awareness)?|account security)\s+"
    r"(?:email|test|exercise|review)\b|"
    r"\bfor\s+this\s+(?:phishing|security awareness)\s+test\b",
    re.I,
)
_SIMULATED_ACCOUNT_EVENT_CONTEXT = re.compile(
    r"\b(?:account|profile|sign[- ]?in|login|password|verification|security|"
    r"suspension|suspended|bank account|unusual activity)\b", re.I
)
_PASSWORD_RESET_CONTEXT = re.compile(
    r"\bpassword\b[^.!?\n]{0,45}\b(?:reset|recovery)\b|"
    r"\b(?:reset|recovery)\b[^.!?\n]{0,45}\bpassword\b", re.I
)
_PASSWORD_RESET_EVENT = re.compile(
    r"\b(?:reset link (?:was )?sent|reset request (?:was )?(?:received|completed)|"
    r"request to reset|password (?:has been|was) (?:reset|changed)|"
    r"recovery instructions (?:are|were) sent)\b", re.I
)
_ACCOUNT_CONFIRMATION = re.compile(
    r"\b(?:your|the|this|new)\s+(?:(?:customer|user)\s+)?(?:account|profile|membership)\s+"
    r"(?:(?:has|have|is|was|were)\s+(?:been\s+)?|is\s+now\s+|has\s+now\s+been\s+)?"
    r"(?:successfully\s+)?(?:activated|created|registered|verified|confirmed)\b|"
    r"\b(?:we|you)\s+(?:(?:have|has)\s+)?(?:successfully\s+)?"
    r"(?:activated|created|registered|verified|confirmed)\s+"
    r"(?:your|the|this)\s+(?:(?:customer|user)\s+)?(?:account|profile|membership)\b|"
    r"\b(?:(?:customer|user)\s+)?(?:account|profile|membership)\s+"
    r"(?:activation|creation|registration|verification)\s+"
    r"(?:(?:has|have|is|was|were)\s+(?:been\s+)?|is\s+now\s+)?"
    r"(?:successfully\s+)?(?:complete|completed|successful|confirmed)\b|"
    r"\b(?:registration|verification)\s+(?:for|of)\s+(?:your|the)\s+"
    r"(?:(?:customer|user)\s+)?account\s+(?:(?:has|is|was)\s+(?:been\s+)?|is\s+now\s+)?"
    r"(?:successfully\s+)?(?:complete|completed|successful|confirmed)\b", re.I
)
_ACCOUNT_ONBOARDING_EVENT = re.compile(
    r"\b(?:finish|complete|continue|start|begin)\b[^.!?\n]{0,30}"
    r"\b(?:setting\s+up|setup|onboarding)\b[^.!?\n]{0,85}"
    r"\b(?:(?:customer|user)\s+)?account\b|"
    r"\b(?:set\s+up|setting\s+up)\b[^.!?\n]{0,85}"
    r"\b(?:(?:customer|user)\s+)?account\b|"
    r"\b(?:account\s+setup|account\s+onboarding|account\s+creation)\s+"
    r"(?:is\s+)?(?:complete|completed|started|in progress)\b|"
    r"\b(?:customer\s+|user\s+)?account\s+(?:setup|onboarding)\s+"
    r"(?:is\s+)?(?:complete|completed|started|in progress)\b",
    re.I,
)
_ACADEMIC_PORTAL_LOGIN_CREDENTIALS = re.compile(
    r"\b(?:log\s*in|login|sign\s*in)\b[^.!?\n]{0,150}"
    r"\b(?:user\s*name|username|candidate\s+id|user\s+id|login\s+id)\b"
    r"[^.!?\n]{0,150}\bpassword\b|"
    r"\b(?:user\s*name|username|candidate\s+id|user\s+id|login\s+id)\b"
    r"[^.!?\n]{0,150}\bpassword\b[^.!?\n]{0,150}"
    r"\b(?:log\s*in|login|sign\s*in)\b", re.I
)
_SERVICE_WELCOME_FRAME = re.compile(
    r"\b(?:welcome\s+to\b|let'?s\s+get\s+started|getting\s+started\s+with\b|"
    r"welcome\s+(?:aboard|back)\b)", re.I,
)
_SERVICE_ONBOARDING_TASK = re.compile(
    r"\b(?:search\s+for|shelve|add|set|create|choose|complete|download|install|"
    r"sign\s+in|log\s+in|connect|verify|customi[sz]e|track)\b"
    r"[^.!?\n]{0,85}\b(?:book(?:s)?|shel(?:f|ves)|reading\s+goal|goal|app|application|"
    r"profile|preferences|account|settings?|reading\s+challenge|library)\b", re.I,
)
_SINGLE_CONTENT_ACTIVITY_ALERT = re.compile(
    r"\b(?:just\s+posted|posted\s+a\s+new|has\s+posted\s+a\s+new|"
    r"published\s+a\s+new)\s+(?:story|post|chapter)\b|"
    r"\bnew\s+(?:story|post|chapter)\s+from\s+\w+", re.I,
)
_SINGLE_CONTENT_ACTIVITY_DETAIL = re.compile(
    r"\b(?:titled|called|chapter\s+\d+|new\s+post)\b", re.I,
)
_ACCOUNT_ACTIVITY_RECAP = re.compile(
    r"\b(?:your\s+(?:local\s+guides?\s+)?week\s+in\s+review|"
    r"what\s+your\s+(?:week|month)\s+looked\s+like|"
    r"your\s+(?:weekly|monthly)\s+(?:activity|contribution)\s+summary)\b", re.I,
)
_ACCOUNT_ACTIVITY_METRICS = re.compile(
    r"\b(?:performance\s+stats?|contributions?|points?|level\s+\d+|"
    r"\d+\s+(?:points?|contributions?|ratings?))\b", re.I,
)
_SIGNUP_VERIFICATION_CODE_EVENT = re.compile(
    r"\b(?:verification|signup|sign[- ]?up|registration)\s+code\b"
    r"[^.!?\n]{0,100}\b(?:sent|delivered|below|enter|use|expires?|continue|"
    r"verify|verification page)\b|"
    r"\b(?:sent|delivered|enter|use|expires?|continue|verify)\b"
    r"[^.!?\n]{0,100}\b(?:signup|sign[- ]?up|registration|email verification)\s+"
    r"(?:code|page|account)\b|"
    r"\bcode\s+below\b[^.!?\n]{0,100}\b(?:email|account)\s+verification\b",
    re.I,
)
_ACCOUNT_RECOVERY_EVENT = re.compile(
    r"\b(?:account|profile)\b[^.!?\n]{0,65}\b(?:recovered|restored)\b"
    r"(?:[^.!?\n]{0,35}\b(?:successfully|complete|completed)\b)?|"
    r"\b(?:recovered|restored)\b[^.!?\n]{0,65}\b(?:account|profile)\b",
    re.I,
)
_APP_PASSWORD_CREATION_EVENT = re.compile(
    r"\bapp\s+password\b[^.!?\n]{0,55}\b(?:created|generated|set\s+up)\b"
    r"|\b(?:created|generated|set\s+up)\b[^.!?\n]{0,55}\bapp\s+password\b",
    re.I,
)
_TWO_FACTOR_CHANGE_EVENT = re.compile(
    r"\b(?:2[- ]step|two[- ]step|2[- ]factor|two[- ]factor)\s+"
    r"(?:verification|authentication)\b[^.!?\n]{0,65}"
    r"\b(?:turned\s+(?:on|off)|enabled|disabled|activated|deactivated|changed|updated)\b|"
    r"\b(?:turned\s+(?:on|off)|enabled|disabled|activated|deactivated|changed|updated)\b"
    r"[^.!?\n]{0,65}\b(?:2[- ]step|two[- ]step|2[- ]factor|two[- ]factor)\s+"
    r"(?:verification|authentication)\b",
    re.I,
)
_SERVICE_STATUS_CONTEXT = re.compile(
    r"\b(?:service|platform|application|system|website)\b[^.!?\n]{0,70}"
    r"\b(?:maintenance|outage|interruption|availability|status|restored|unavailable|operational)\b|"
    r"\b(?:maintenance|outage|interruption|availability|status|restored|unavailable|operational)\b"
    r"[^.!?\n]{0,70}\b(?:service|platform|application|system|website)\b", re.I
)
_SERVICE_STATUS_EVENT = re.compile(
    r"\b(?:scheduled maintenance|maintenance window|service status|status update|"
    r"service has been restored|service is restored|service is unavailable|"
    r"service interruption|service outage|availability update|systems? are operational)\b", re.I
)
_ACCOUNT_CHANGE_CONTEXT = re.compile(
    r"\b(?:account\s+(?:settings|details|information|email|phone(?:\s+number)?|"
    r"recovery email|security settings)|profile(?:\s+(?:information|details))?|"
    r"primary email|email address|phone number|recovery email|contact details|"
    r"security settings|two[- ]factor settings)\b[^.!?\n]{0,55}"
    r"\b(?:updated|changed|added|removed|modified|linked|unlinked|confirmed)\b|"
    r"\b(?:updated|changed|added|removed|modified|linked|unlinked|confirmed)\b"
    r"[^.!?\n]{0,55}\b(?:account\s+(?:settings|details|information|email|"
    r"phone(?:\s+number)?|recovery email|security settings)|profile(?:\s+"
    r"(?:information|details))?|primary email|email address|phone number|"
    r"recovery email|contact details|security settings|two[- ]factor settings)\b", re.I
)
_PROFILE_ACTIVITY_EVENT = re.compile(
    r"\b(?:liked you|liked your (?:profile|prompt|photo)|expressed (?:an? )?interest|"
    r"showed interest|new match|you matched(?: with)?|matched (?:with )?you|"
    r"recommend(?:ed)? you to each other|most compatible|someone new)\b", re.I
)
_PROFILE_ACTIVITY_CONTEXT = re.compile(
    r"\b(?:profile|prompt|photo|match(?:es|ed|ing)?|compatible|discover|interest)\b", re.I
)
_PROFILE_ACTIVITY_FRAME = re.compile(
    r"\b(?:notification|alert|open (?:the )?(?:app|profile)|log ?in now|"
    r"check out (?:their|your|who)|view (?:your )?(?:profile|match)|"
    r"see who (?:liked|matched)|most compatible|on your discover|"
    r"continue (?:the )?(?:conversation|convo)|respond to (?:their|the) interest|"
    r"view (?:their|the) interest|reply to (?:their|the) interest)\b", re.I
)
_MEMBERSHIP_WELCOME = re.compile(
    r"\b(?:welcome(?: to [\w'-]+){0,4}|thanks for joining|thank you for joining|"
    r"membership details|new member)\b", re.I
)
_MEMBERSHIP_LOGIN_DETAILS = re.compile(
    r"\b(?:your )?(?:login|sign[- ]?in) details\b|"
    r"\b(?:account )?(?:username and password|access details|credentials)\b", re.I
)
_MEMBERSHIP_SETUP_ACTION = re.compile(
    r"\b(?:complete|finish|add|set up|update|verify|activate|upload|start)\b"
    r"[^.!?\n]{0,80}\b(?:profile|account|signup|sign[- ]?up|documents?|email|preferences)\b|"
    r"\b(?:complete|finish) (?:your )?(?:profile|setup|sign[- ]?up)\b", re.I
)
_MEMBERSHIP_UPGRADE_BENEFIT = re.compile(
    r"\b(?:membership|subscription)\s+upgrade\b[^.!?\n]{0,100}"
    r"\b(?:unlimited|premium|paid|enhanced|additional)\b|"
    r"\b(?:unlimited|premium|paid)\s+(?:communications?|messages?|access|"
    r"features?|member benefits?)\b", re.I
)
_MEMBERSHIP_UPGRADE_ACTION = re.compile(
    r"\b(?:upgrade\s+now|upgrade\s+(?:your\s+)?(?:membership|subscription)|"
    r"subscribe\s+now|choose\s+(?:a|your)\s+(?:membership|subscription)\s+plan)\b",
    re.I,
)
_ACCOUNT_ACTIVATION_ACTION = re.compile(
    r"\b(?:activate|verify|complete|finish|continue)\b[^.!?\n]{0,55}"
    r"\b(?:your )?(?:account|signup|sign[- ]?up|registration|service account)\b|"
    r"\b(?:account|service account)\b[^.!?\n]{0,55}"
    r"\b(?:activation is pending|needs? activation|must be activated)\b", re.I
)
_ACCOUNT_CREATION_SETUP_ACTION = re.compile(
    r"\b(?:create|finish|complete)\s+(?:your|an?)\s+account\b", re.I,
)
_ACCOUNT_CREATION_SERVICE_START = re.compile(
    r"\b(?:start|begin|continue)\s+(?:watching|using|enjoying|accessing|"
    r"streaming|reading)\b", re.I,
)
_ACCOUNT_ONBOARDING_TASK = re.compile(
    r"\b(?:signup|sign[- ]?up|registration|onboarding|upload your documents|"
    r"complete your profile|verify your email|start using your account|"
    r"activation status|pending activation)\b", re.I
)
_SERVICE_CONNECTION_ENTITY = re.compile(
    r"\b(?:(?:mobile|postpaid|prepaid|broadband|internet|phone|service)\s+)?"
    r"(?:connection|plan)\b|\b(?:postpaid|prepaid)\s+(?:service|connection)\b", re.I
)
_SERVICE_REQUEST_ACCEPTED = re.compile(
    r"\b(?:request|application)\b[^.!?\n]{0,90}\b(?:registered|received|acknowledged)\b|"
    r"\b(?:registered|received|acknowledged)\b[^.!?\n]{0,90}\b(?:request|application)\b|"
    r"\b(?:acknowledge|acknowledged)\s+(?:your\s+)?(?:request|application)\b", re.I
)
_REQUESTED_ACCOUNT_SERVICE_CHANGE = re.compile(
    r"\b(?:your|my|the)\s+(?:service\s+)?request\s+(?:to|for)\s+"
    r"(?:change|switch|convert|move|upgrade|downgrade|migrate|transfer)\b"
    r"[^.!?\n]{0,140}\b(?:account|plan|service|connection|subscription|number|line|package)\b|"
    r"\b(?:your|my|the)\s+(?:service\s+)?request\s+(?:for|to)\s+"
    r"(?:a\s+)?(?:account|plan|service|connection|subscription)\s+"
    r"(?:change|conversion|switch|upgrade|downgrade|transfer)\b",
    re.I,
)
_REQUESTED_SERVICE_CHANGE_PROGRESS = re.compile(
    r"\b(?:pending|in\s+progress|scheduled|approved|accepted)\b"
    r"[^.!?\n]{0,90}\b(?:activation|conversion|change|switch|upgrade|downgrade)\b|"
    r"\b(?:activation|conversion|change|switch|upgrade|downgrade)\b"
    r"[^.!?\n]{0,90}\b(?:pending|in\s+progress|scheduled|approved|accepted|complete|completed)\b|"
    r"\b(?:takes?|expected|estimated)\b[^.!?\n]{0,90}"
    r"\b(?:hours?|days?)\b[^.!?\n]{0,80}"
    r"\b(?:activated|converted|upgraded|switched|changed|transferred)\b",
    re.I,
)
_SERVICE_ACTIVATION_STATUS = re.compile(
    r"\b(?:activation status|(?:number|connection|service)\s+(?:will be |is )?activated|"
    r"takes? (?:around )?\d+\s*(?:hours?|days?)\s+to (?:get )?(?:the )?(?:number|connection|service)\s+activated)\b", re.I
)
_CONNECTED_APP_AUTH_CONTEXT = re.compile(
    r"\b(?:sign(?:ed)?\s+in\s+with|connected (?:app|application)|"
    r"third[- ]party app|authorized (?:app|application)|account access granted)\b", re.I
)
_ACCOUNT_STORAGE_USAGE_STATUS = re.compile(
    r"\b(?:storage|space|quota)\b[^.!?\n]{0,55}\b(?:\d{1,3}\s*%\s*(?:full|used)?|"
    r"full|almost\s+full|running\s+out|usage|limit|quota)\b|"
    r"\b(?:\d{1,3}\s*%\s*(?:full|used)?|almost\s+full|running\s+out)\b"
    r"[^.!?\n]{0,55}\b(?:storage|space|quota)\b",
    re.I,
)
_ACCOUNT_STORAGE_IMPACT = re.compile(
    r"\b(?:can't|cannot|unable\s+to|won't\s+be\s+able\s+to)\b"
    r"[^.!?\n]{0,60}\b(?:send|receive|upload|save|back\s+up)\b|"
    r"\b(?:clean\s+up\s+(?:your\s+)?space|get\s+more\s+storage|"
    r"storage\s+(?:limit|is\s+full|is\s+running\s+out))\b",
    re.I,
)
_ACCOUNT_FEATURE_ACCESS_STATUS = re.compile(
    r"\b(?:your|the) account\b[^.!?\n]{0,120}"
    r"\b(?:eligible|granted|given|now has|has been given|has access)\b"
    r"[^.!?\n]{0,100}\b(?:access|try|use|feature|tool|capabilit(?:y|ies)|"
    r"paid features?|premium features?)\b|"
    r"\b(?:eligible|granted|given)\b[^.!?\n]{0,100}"
    r"\b(?:account|access to (?:new )?(?:features?|tools?|capabilit(?:y|ies)))\b",
    re.I,
)
_PROFESSIONAL_RANK_ACHIEVEMENT = re.compile(
    r"\b(?:achieved|reached|earned|advanced to|qualified for|promoted to)\b"
    r"[^.!?\n]{0,90}\b(?:level|rank|supervisor|manager|director|team leader|"
    r"representative|wholesale|tier)\b|"
    r"\b(?:level|rank|supervisor|manager|director|team leader|representative|"
    r"wholesale|tier)\b[^.!?\n]{0,90}\b(?:achieved|reached|earned|qualified|"
    r"eligible|advanced|promoted)\b",
    re.I,
)
_PROFESSIONAL_RANK_CONTEXT = re.compile(
    r"\b(?:sales|wholesale|commission|team performance|coach(?:ing)? (?:a |your )?team|"
    r"team(?:'s|’s)? (?:effort|performance|targets?)|business builder|"
    r"personal (?:discount|bonus)|active (?:sales )?qualification|sales manager)\b",
    re.I,
)
_ACCOUNT_DATA_SHARING_EVENT = re.compile(
    r"\b(?:you\s+)?shared\b[^.!?\n]{0,100}\b(?:account|profile)\b"
    r"[^.!?\n]{0,50}\b(?:data|information|details)\b|"
    r"\b(?:account|profile)\b[^.!?\n]{0,50}\b(?:data|information)\b"
    r"[^.!?\n]{0,70}\bshared\b|"
    r"\b(?:received|was given)\b[^.!?\n]{0,60}\b(?:profile|account) info(?:rmation)?\b", re.I
)

# Additional reusable signals for the rule-first experimental classifier.
# These are intentionally purpose/context combinations, not sender or subject
# allowlists. The common footer is removed before they are evaluated.
_FINANCIAL_PRODUCT_CONCRETE_DETAIL = re.compile(
    r"\b(?:under|within|in)\s+\d+\s*(?:minutes?|hours?|days?)\b|"
    r"\b(?:approval|disbursal|processing)\s+(?:within|in|under)\s+\d+\s*"
    r"(?:minutes?|hours?|days?)\b|"
    r"\b(?:emi|installments?)\s+(?:starting|from|as\s+low\s+as)\b|"
    r"\b(?:interest|annual)\s+rate\b|\b\d+(?:\.\d+)?\s*%\s*(?:interest|p\.a\.)\b|"
    r"\b(?:introductory|intro)\s+(?:price|pricing|rate)\b|"
    r"\b(?:pre[- ]approved|instant approval|same[- ]day approval)\b", re.I
)
_SUBSCRIPTION_PLAN_CONTEXT = re.compile(
    r"\b(?:premium|pro|plus|subscription|membership|plan)\b", re.I
)
_SUBSCRIPTION_DURATION_OR_PRICE = re.compile(
    r"\b\d+\s+(?:free\s+)?months?\b|\bfirst\s+month\s+free\b|"
    r"\bfree\s+months?\b|\bintroductory\s+(?:price|pricing|rate)\b|"
    r"\b(?:rs\.?|inr|usd|\$|€|£|₹)\s*\d[\d,]*(?:\.\d{1,2})?\b|"
    r"\b\d[\d,]*(?:\.\d{1,2})?\s*(?:rs\.?|inr|usd|dollars?|euros?)\b|"
    r"\b\d[\d,]*(?:\.\d{1,2})?\s*/\s*(?:month|mo)\b|"
    r"₹\s*\d[\d,]*(?:\.\d{1,2})?", re.I
)
_SUBSCRIPTION_CONCRETE_BENEFIT = re.compile(
    r"\b(?:ad[- ]free|offline listening|listen offline|unlimited skips?|"
    r"higher upload limits?|extra storage|premium features?|exclusive content|"
    r"download (?:music|songs|content)|no interruptions?)\b", re.I
)
_SUBSCRIPTION_COMMERCIAL_ACTION = re.compile(
    r"\b(?:subscribe|upgrade|try|start|activate|unlock|join|get)\b", re.I
)
_DIRECT_SUBSCRIPTION_GET_ACTION = re.compile(
    r"\bget\s+(?:(?:your|a|an)\s+)?(?:\d+\s+months?\s+(?:of\s+)?|"
    r"(?:[a-z0-9&'-]+\s+){0,3})(?:premium|pro|plus|subscription|membership|plan)\b", re.I
)
_NONCOMMERCIAL_GET_CONTEXT = re.compile(r"\bwhat\s+(?:you|we|they)(?:'ll|\s+will)?\s*$", re.I)
_PROMOTIONAL_TUTORIAL_FRAME = re.compile(
    r"\b(?:how\s+to|step[- ]by[- ]step|follow\s+these\s+steps|"
    r"in\s+this\s+(?:guide|tutorial)|help\s+(?:article|center)|"
    r"(?:to\s+)?turn\s+on|open\s+settings\s+and|"
    r"\d+\s+easy\s+steps?)\b", re.I
)
_CONTEST_OR_GIVEAWAY_FRAME = re.compile(
    r"\b(?:contests?|competitions?|giveaways?|sweepstakes)\b", re.I
)
_CONTEST_ENTRY_ACTION = re.compile(
    r"\b(?:enter(?:ed|ing)?|submit\s+(?:your|an?)\s+(?:entry|story|work)|"
    r"submit\s+your\s+own|participate|join\s+the\s+contest|"
    r"complete\s+all\s+(?:the\s+)?steps|you(?:'ll|\s+will)\s+be\s+entered)\b", re.I
)
_ENTRY_TO_WIN_FRAME = re.compile(
    r"\benter\b[^.!?\n]{0,140}\bchance\s+to\s+win\b|"
    r"\b(?:you(?:'ll|\s+will)|entrants?)\s+be\s+entered\s+to\s+win\b", re.I
)
_CONTEST_PRIZE_EVIDENCE = re.compile(
    r"\b(?:prizes?|cash\s+prizes?|swag|gift\s+box|publishing\s+deal|"
    r"chance\s+to\s+win|win\s+(?:a|an|the)|giveaway\s+winners?)\b", re.I
)
_APP_DOWNLOAD_ACTION = re.compile(
    r"\b(?:download|get|install)\b[^.!?\n]{0,55}\b(?:app|application)\b|"
    r"\b(?:download|get)\s+(?:it\s+)?on\s+(?:the\s+)?(?:app\s+store|google\s+play)\b", re.I
)
_APP_PRODUCT_VALUE = re.compile(
    r"\b(?:scan\s+(?:book\s+)?covers?|point\s+your\s+camera|"
    r"track\s+your\s+reading|manage\s+your\s+library|"
    r"organize\s+your\s+(?:books|reading)|read(?:ing)?\s+progress|"
    r"ratings?\s+and\s+reviews|discover\s+books|mobile\s+features?|"
    r"search\s+for\s+(?:books|titles|authors)|shelve\s+books|"
    r"reading\s+challenge|track\s+books)\b", re.I
)
_PRODUCT_FEATURE_LAUNCH = re.compile(
    r"\b(?:introducing|meet|discover)\s+(?:our\s+)?(?:new\s+)?"
    r"[a-z][a-z0-9&'-]{1,40}\b[^.!?\n]{0,180}"
    r"\b(?:lets?\s+you|allows?\s+you\s+to|you\s+can)\b", re.I
)
_PRODUCT_FEATURE_VALUE = re.compile(
    r"\b(?:interactive|feature|tool|service|platform|app|application|"
    r"conversation|create|listen|read|design|organize|manage)\b", re.I
)
_PRODUCT_FEATURE_ADOPTION_ACTION = re.compile(
    r"\b(?:try|explore|discover|start\s+using|use|ask\s+(?:them|it|anything)|"
    r"open|activate|unlock|get\s+started|download|install)\b", re.I
)
_PRODUCT_RELEASE_CONTEXT = re.compile(
    r"\bnew\s+(?:desktop(?:\s+app)?|software|app(?:lication)?|tool|feature|product|platform)\b|"
    r"\b(?:introducing|launch(?:ed|ing)?|now\s+available|just\s+released|"
    r"newly\s+released)\b[^.!?\n]{0,80}"
    r"\b(?:desktop(?:\s+app)?|software|app(?:lication)?|tool|feature|product|"
    r"platform|capabilit(?:y|ies))\b|"
    r"\b(?:desktop(?:\s+app)?|software|app(?:lication)?|tool|feature|product|"
    r"platform|capabilit(?:y|ies))\b[^.!?\n]{0,80}"
    r"\b(?:now\s+available|just\s+released|launch(?:ed|ing)?|comes\s+to|"
    r"is\s+now\s+available)\b",
    re.I,
)
_PRODUCT_CAPABILITY_USE = re.compile(
    r"\b(?:create|design|edit|build|generate|manage|automate|organize)\b"
    r"[^.!?\n]{0,100}\b(?:with|using|through)\b[^.!?\n]{1,70}", re.I
)
_PRODUCT_RELEASE_VALUE = re.compile(
    r"\b(?:build|builds|run|runs|create|creates|edit|edits|design|designs|"
    r"generate|generates|manage|manages|automate|automates|organize|organizes)\b",
    re.I,
)
_ALTERNATIVE_SERVICE_CONTEXT = re.compile(
    r"\b(?:other|another|additional|more)\s+(?:sites?|services?|apps?|"
    r"platforms?|products?|ways\s+to\s+(?:connect|listen|watch|read))\b|"
    r"\b(?:sites?|services?|apps?|platforms?)\s+(?:like|such\s+as)\b", re.I
)
_ALTERNATIVE_SERVICE_PROMO_FRAME = re.compile(
    r"\b(?:try|join|explore|discover|check\s+out)\b[^.!?\n]{0,100}"
    r"\b(?:other|another|additional|more)\s+(?:sites?|services?|apps?|platforms?)\b|"
    r"\b(?:more|another)\s+(?:way|place|service|app|site)\b[^.!?\n]{0,80}"
    r"\b(?:try|join|explore|discover)\b", re.I
)
_CUSTOMER_IDENTIFIER_CREATION = re.compile(
    r"\b(?:customer|user|client)\s+(?:id|identifier|number)\b"
    r"[^.!?\n]{0,75}\b(?:created|generated|assigned|issued|registered)\b|"
    r"\b(?:created|generated|assigned|issued|registered)\b[^.!?\n]{0,75}"
    r"\b(?:customer|user|client)\s+(?:id|identifier|number)\b", re.I
)
_CUSTOMER_ACCOUNT_CONTEXT = re.compile(
    r"\b(?:account|customer|user)\b[^.!?\n]{0,90}"
    r"\b(?:created|opened|registered|details\s+(?:changed|updated)|identifier|id)\b|"
    r"\b(?:account|customer)\s+details\s+(?:change|updated|changed|alert)\b", re.I
)
_CUSTOMER_DETAILS_CHANGE_EVENT = re.compile(
    r"\b(?:customer|client)\s+details?\s+(?:change|changed|changes|updated|update|alert)\b|"
    r"\b(?:change|changed|changes|updated|update|alert)\b[^.!?\n]{0,80}"
    r"\b(?:customer|client)\s+details?\b", re.I
)
_SIGNUP_EMAIL_VERIFICATION = re.compile(
    r"\b(?:verify|confirm)\b[^.!?\n]{0,90}\b(?:email|email\s+address)\b"
    r"[^.!?\n]{0,100}\b(?:sign[- ]?up|registration|new\s+account|account\s+creation)\b|"
    r"\b(?:sign[- ]?up|registration|new\s+account|account\s+creation)\b"
    r"[^.!?\n]{0,120}\b(?:verify|confirm)\b[^.!?\n]{0,50}\bemail\b|"
    r"\b(?:complete|finish)\b[^.!?\n]{0,70}\b(?:sign[- ]?up|registration|account\s+creation)\b", re.I
)
_ACCOUNT_SECURITY_RECOMMENDATION = re.compile(
    r"\b(?:account|profile)\b[^.!?\n]{0,100}"
    r"\b(?:security(?:\s+(?:checkup|check|recommendation))?|protect|secure)\b|"
    r"\b(?:security\s+(?:checkup|recommendation)|protect|secure)\b"
    r"[^.!?\n]{0,100}\b(?:account|profile)\b", re.I
)
_ACCOUNT_SECURITY_CONCRETE_ACTION = re.compile(
    r"\b(?:add\s+(?:another\s+)?way\s+to\s+verify|add|set\s+up|enable|turn\s+on|review|check|update|choose)\b"
    r"[^.!?\n]{0,100}\b(?:recovery\s+(?:phone|email|options?)|"
    r"verification\s+methods?|two[- ]step\s+verification|"
    r"two[- ]factor\s+authentication|security\s+settings?|backup\s+codes?)\b|"
    r"\b(?:recovery\s+(?:phone|email|options?)|verification\s+methods?|"
    r"two[- ]step\s+verification|two[- ]factor\s+authentication|"
    r"security\s+settings?|backup\s+codes?)\b[^.!?\n]{0,100}"
    r"\b(?:add|set\s+up|enable|turn\s+on|review|check|update)\b", re.I
)
_ON_THE_WAY_SHIPMENT = re.compile(
    r"\b(?:order|shipment|package|parcel|delivery|tracking)\b"
    r"[^.!?\n]{0,100}\bon\s+the\s+way\b|"
    r"\bon\s+the\s+way\b[^.!?\n]{0,100}"
    r"\b(?:order|shipment|package|parcel|delivery|tracking)\b", re.I
)
_LIVE_PERFORMANCE_CONTEXT = re.compile(
    r"\b(?:concert|live\s+show|performance|gig|on\s+tour|tour\s+date|"
    r"music\s+festival|theatrical\s+performance|hitting\s+the\s+road|"
    r"show\s+near\s+you)\b", re.I
)
_LIVE_PERFORMANCE_DETAILS = re.compile(
    r"\b(?:tickets?|venue|doors\s+open|show\s+date|performance\s+date|"
    r"event\s+details|get\s+(?:the\s+)?details|attend|book\s+your\s+ticket|ticket\s+information|"
    r"tour\s+dates|on[- ]sale\s+details|event\s+information|"
    r"on\s+\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec))\b", re.I
)
_EDITORIAL_DIGEST_FRAME = re.compile(
    r"\b(?:digest|roundup|edition|issue|newsletter|new\s+updates?\s+you\s+missed|"
    r"this\s+week'?s\s+(?:highlights|stories|edition)|latest\s+updates?)\b", re.I
)
_EDITORIAL_ITEM = re.compile(
    r"\b(?:books?|stories?|chapters?|interviews?|articles?|essays?|documents?|reports?|guides?|"
    r"playlists?|tracks?|editor'?s\s+picks?)\b", re.I
)
_CURATED_PLAYLIST_RECOMMENDATION = re.compile(
    r"\b(?:personalized|curated|recommended|picked|selected)\b"
    r"[^.!?\n]{0,100}\bplaylists?\b|"
    r"\bplaylists?\b[^.!?\n]{0,100}"
    r"\b(?:personalized|curated|recommended|picked|selected)\b", re.I
)
_EDITORIAL_READ_LISTEN_ACTION = re.compile(
    r"\b(?:read|listen|browse|explore|discover|view|open|see)\b", re.I
)
_EDITORIAL_NEW_STORY_CHAPTER = re.compile(
    r"\b(?:new|latest|next|unread)\s+(?:story|chapter|book)\b|"
    r"\b(?:story|chapter|book)\s+(?:is\s+)?(?:ready|available|released|published)\b", re.I
)
_FEEDBACK_PROMPT_WITH_RESPONSE = re.compile(
    r"\bhow\s+would\s+you\s+rate\b[^\n]{0,180}"
    r"\b(?:usefulness|useful|helpful|relevance|quality)\b[^\n]{0,100}"
    r"\b(?:1\s+2\s+3|yes\s+no|not\s+useful|extremely\s+useful)\b|"
    r"\bwas\s+(?:this\s+)?(?:email|content|recommendation)\s+useful\b"
    r"[^\n]{0,80}\b(?:yes[.!?,\s]+no|helpful|useful)\b|"
    r"\bare\s+you\s+interested\s+in\b[^.!?\n]{0,120}"
    r"\byes\s+no\b[^.!?\n]{0,100}\bfeedback\b|"
    r"\bare\s+you\s+interested\s+in\b[^\n]{0,180}\b(?:your\s+)?feedback\b[^\n]{0,100}"
    r"\byes\s*[/,|]?\s*no\b|"
    r"\b(?:your\s+feedback|feedback)\b[^\n]{0,100}"
    r"\b(?:yes[.!?,\s]+no|rate\s+the\s+usefulness|help\s+improve)\b", re.I
)
_CONVERSATIONAL_FEEDBACK_REQUEST = re.compile(
    r"\b(?:would\s+(?:love|appreciate)|please|tell\s+us|let\s+us\s+know|"
    r"reply|comment|share)\b[^.!?\n]{0,140}"
    r"\b(?:your\s+)?(?:thoughts?|feedback|opinion|experience)\b|"
    r"\b(?:thoughts?|feedback|opinion|experience)\b[^.!?\n]{0,140}"
    r"\b(?:reply|comment|share|let\s+us\s+know|tell\s+us)\b", re.I
)
_GENERIC_EMAIL_FEEDBACK_WIDGET = re.compile(
    r"\bwas\s+this\s+(?:email|message|content)\s+useful\b"
    r"[^\n]{0,100}\b(?:useful\s*[/,|]?\s*not\s+useful|yes\s*[/,|]?\s*no|"
    r"no\s*[/,|]?\s*yes)\b", re.I
)
_PERSONALIZED_FEEDBACK_INVITATION = re.compile(
    r"\bare\s+you\s+interested\s+in\b[^\n]{0,180}\b(?:your\s+)?feedback\b"
    r"[^\n]{0,100}\b(?:yes\s*[/,|]?\s*no|no\s*[/,|]?\s*yes)\b", re.I
)
_ACADEMIC_APPOINTMENT_INVITATION = re.compile(
    r"\b(?:you\s+(?:are|have\s+been)\s+invited|invitation|appointment)\b"
    r"[^.!?\n]{0,180}\b(?:document|admission|registration|academic|verification)\b|"
    r"\b(?:document|admission|registration|academic|verification)\b"
    r"[^.!?\n]{0,180}\b(?:invited|invitation|appointment)\b", re.I
)
_ACADEMIC_APPOINTMENT_ATTENDANCE = re.compile(
    r"\b(?:attend|appear|report|visit|come|bring|present)\b"
    r"[^.!?\n]{0,120}\b(?:college|university|campus|office|documents?|appointment|verification)\b|"
    r"\b(?:college|university|campus|office|documents?|appointment|verification)\b"
    r"[^.!?\n]{0,120}\b(?:attend|appear|report|visit|come|bring|present)\b", re.I
)
_ACADEMIC_APPOINTMENT_DETAIL = re.compile(
    r"\b(?:college|university|campus|office|address|venue|appointment\s+(?:date|time|number|token)|"
    r"on\s+\d{1,2}(?:st|nd|rd|th)?\s+[a-z]{3,9}|\d{1,2}:\d{2}\s*(?:a\.?m\.?|p\.?m\.?))\b", re.I
)
_PRIZE_CLAIM_CONTEXT = re.compile(
    r"\b(?:prize|reward|giveaway|sweepstakes|winner|winning)\b", re.I
)
_PRIZE_CLAIM_ACTION = re.compile(
    r"\b(?:claim|collect|receive|redeem|deliver|delivery|ship|shipping)\b", re.I
)
_PRIZE_ELIGIBILITY_FORM = re.compile(
    r"\b(?:survey|questionnaire|eligibility\s+(?:check|form)|identity\s+verification|"
    r"verification\s+form)\b[^.!?\n]{0,130}\b(?:to|before|in\s+order\s+to)\b"
    r"[^.!?\n]{0,80}\b(?:claim|receive|confirm|qualify|slot|prize|delivery)\b|"
    r"\b(?:claim|receive|confirm|qualify|slot|prize|delivery)\b[^.!?\n]{0,130}"
    r"\b(?:survey|questionnaire|eligibility\s+(?:check|form)|identity\s+verification|"
    r"verification\s+form)\b", re.I
)

_HYBRID_PROMOTION_ACTION = re.compile(
    r"\b(?:shop|buy|browse|redeem|apply|subscribe|upgrade|explore|claim|"
    r"start|try|purchase|save|activate|use|get|book|reserve|download|"
    r"get\s+now|get\s+started|start\s+creating)\b", re.I
)
_HYBRID_PROMOTION_OBJECT = re.compile(
    r"\b(?:trial|feature|tool|premium(?:\s+(?:subscription|membership|plan))?|"
    r"pro\s+plan|subscription(?:\s+plan)?|membership|service|product|"
    r"discount\s+code|promo(?:tional)?\s+code|gift\s+card|coupon|voucher|"
    r"flight|hotel|ride|destination|trip)\b", re.I
)
_HYBRID_PROMOTION_OFFER = re.compile(
    r"\b(?:\d+\s+(?:free\s+)?months?\s+(?:of\s+)?(?:premium|pro|"
    r"subscription|membership)|first\s+month\s+free|free\s+month(?:s)?|"
    r"introductory\s+(?:subscription\s+)?(?:pricing|price|rate|offer)|"
    r"intro(?:ductory)?\s+pricing|premium\s+(?:subscription\s+)?upgrade\s+offer|"
    r"upgrade\s+to\s+premium|free\s+trial|limited[- ]time\s+offer|"
    r"special\s+pricing|exclusive\s+offer|discount|coupon|voucher|sale|"
    r"cashback|promotion|promotional\s+offer|new\s+feature|new\s+tool|new\s+product|"
    r"introducing\s+(?:a\s+)?new|meet\s+the\s+new)\b", re.I
)
_FINANCIAL_PRODUCT = re.compile(
    r"\b(?:personal|instant|short[- ]term|business)?\s*(?:loan|credit\s+card|line\s+of\s+credit)\b|"
    r"\b(?:emi|installment)\s+(?:plan|options?|starting|from)\b", re.I
)
_FINANCIAL_PRODUCT_OFFER = re.compile(
    r"\b(?:loan|credit\s+card|line\s+of\s+credit)\b[^.!?\n]{0,90}"
    r"\b(?:offer|available|pre[- ]approved|apply|eligib(?:le|ility)|rate|emi|installment)\b|"
    r"\b(?:offer|available|pre[- ]approved|apply|eligib(?:le|ility)|rate|emi|installment)\b"
    r"[^.!?\n]{0,90}\b(?:loan|credit\s+card|line\s+of\s+credit)\b|"
    r"\bemi(?:s)?\s+(?:starting|from)\b", re.I
)
_FINANCIAL_PRODUCT_ACTION = re.compile(
    r"\b(?:apply|check|view|explore|get|avail|choose|compare)\b"
    r"[^.!?\n]{0,80}\b(?:loan|credit\s+card|eligib(?:le|ility)|offer|emi|rate)\b|"
    r"\b(?:loan|credit\s+card|eligib(?:le|ility)|offer|emi|rate)\b"
    r"[^.!?\n]{0,80}\b(?:apply|check|view|explore|get|avail|choose|compare)\b", re.I
)
_EDITORIAL_RECOMMENDATION = re.compile(
    r"\b(?:recommended?\s+(?:stories|reads|books|playlists|music|tracks|ideas)|"
    r"stories?\s+recommended\s+for\s+you|personalized\s+(?:selection|recommendations?)|"
    r"personalized\s+playlist\s+recommendations?|"
    r"curated\s+(?:for\s+you|stories|articles|reads|playlists)|"
    r"curated\s+for\s+your\s+taste|"
    r"playlists?\s+(?:made|picked|chosen|selected)\s+for\s+you|"
    r"playlists?\s+for\s+your\s+mood|music\s+for\s+any\s+mood|"
    r"ideas?\s+(?:picked|curated|inspired)\s+for\s+you|"
    r"new\s+chapters?\s+(?:available|to\s+read)|latest\s+stories|"
    r"new updates you missed|new story from|these ideas are so you|"
    r"ideas? (?:for|picked for|curated for) you|"
    r"playlists? (?:are|meant to|help|made)\b[^.!?\n]{0,70}\b(?:sleep|mood|you|listen|music)\b)\b", re.I
)
_EDITORIAL_CONTENT_ACTION = re.compile(
    r"\b(?:read|listen|discover|explore|browse|save|open|view|see|try)\b"
    r"[^.!?\n]{0,160}\b(?:stories?|chapters?|books?|playlists?|music|tracks|ideas|articles|recommendations?)\b|"
    r"\b(?:stories?|chapters?|books?|playlists?|music|tracks|ideas|articles|recommendations?)\b"
    r"[^.!?\n]{0,160}\b(?:read|listen|discover|explore|browse|save|open|view|see|try)\b|"
    r"\b(?:read|listen|browse|view|see|try)\s+(?:now|more|them|these|the collection)\b", re.I
)
_EDITORIAL_ITEM_CONTEXT = re.compile(
    r"\b(?:story|stories|chapter|chapters|book|books|interview|interviews|"
    r"article|articles|playlist|playlists|song|songs|music|track|tracks|"
    r"idea|ideas|highlights|latest\s+news)\b", re.I
)
_EDITORIAL_SUBJECT_TOPIC = re.compile(
    r"\b(?:pins?|ideas?|designs?|recipes?|outfits?|wallpapers?|styles?|"
    r"hairstyles?|tattoos?|crafts?|decor|home\s+painting|henna|mehndi|"
    r"mehandi|makeup|gardening|living\s+rooms?)\b", re.I
)
_EDITORIAL_SUBJECT_RECOMMENDATION_FRAME = re.compile(
    r"\b(?:trending|popular|picked|recommended|inspired\s+by|"
    r"ideas?\s+for|ideas?\s+about|more\s+pins|pins?\s+like\s+yours|"
    r"for\s+you|your\s+recent\s+activity)\b", re.I
)
_GENERIC_WEB_VIEW_ACTION = re.compile(
    r"\b(?:to\s+view\s+this\s+content,?\s+open\s+the\s+following\s+url|"
    r"view\s+(?:the\s+)?(?:web|online)\s+version|view\s+in\s+(?:your\s+)?browser|"
    r"open\s+(?:the\s+)?web\s+version)\b", re.I
)
_SAVED_DRAFT_CONTEXT = re.compile(
    r"\b(?:saved|left|unfinished|draft)\b[^.!?\n]{0,70}"
    r"\b(?:draft|design|work|project)\b|"
    r"\b(?:draft|design|work|project)\b[^.!?\n]{0,70}"
    r"\b(?:saved|left|unfinished)\b", re.I
)
_SAVED_WORK_ARTIFACT_STATE = re.compile(
    r"\b(?:saved|unfinished|incomplete|left)\s+(?:your\s+|a\s+|the\s+)?"
    r"(?:draft|design|work|project|creation)\b|"
    r"\b(?:draft|design|work|project|creation)\b[^.!?\n]{0,45}"
    r"\b(?:is|was|has\s+been)\s+(?:saved|unfinished|incomplete|ready|waiting)\b|"
    r"\b(?:you(?:'ve|\s+have)\s+made\s+a\s+start|you\s+started|you\s+began)\b"
    r"[^.!?\n]{0,60}\b(?:draft|design|work|project|creation)\b",
    re.I,
)
_RESUME_ACTION = re.compile(
    r"\b(?:finish|continue|resume|pick\s+up|complete)\b"
    r"[^.!?\n]{0,80}\b(?:draft|design|work|project|creation)\b|"
    r"\b(?:draft|design|work|project|creation)\b"
    r"[^.!?\n]{0,80}\b(?:finish|continue|resume|pick\s+up|complete)\b", re.I
)
_FEEDBACK_PURPOSE = re.compile(
    r"\b(?:feedback|survey|questionnaire|impact\s+assessment|"
    r"customer\s+satisfaction|rate\s+your\s+experience|"
    r"review\s+your\s+purchase|product\s+review|"
    r"tell\s+us\s+what\s+you\s+think|rate\s+the\s+usefulness|"
    r"was\s+(?:this\s+)?(?:email|content)\s+useful|"
    r"are\s+you\s+interested\s+in)\b", re.I
)
_FEEDBACK_INVITATION = re.compile(
    r"\b(?:please|would\s+you|we(?:'d|\s+would)\s+love|"
    r"we(?:'d|\s+would)\s+be\s+grateful|tell\s+us|let\s+us\s+know|"
    r"complete|take|participate|share|rate|submit|answer)\b"
    r"[^.!?\n]{0,150}\b(?:survey|feedback|thoughts|experience|"
    r"questions?|assessment|review|opinion|rating)\b|"
    r"\b(?:survey|feedback|thoughts|experience|questions?|assessment|"
    r"review|opinion|rating)\b[^.!?\n]{0,150}"
    r"\b(?:please|would\s+you|we(?:'d|\s+would)\s+love|"
    r"we(?:'d|\s+would)\s+be\s+grateful|tell\s+us|let\s+us\s+know|"
    r"complete|take|participate|share|rate|submit|answer)\b", re.I
)
_EDUCATION_ADMISSIONS_CONTEXT = re.compile(
    r"\b(?:admission|admissions|college|university|student|candidate\s+registration|"
    r"semester|academic\s+program|academic\s+year|document\s+verification)\b", re.I
)
_INDEPENDENT_ACADEMIC_CONTEXT = re.compile(
    r"\b(?:admission|admissions|college|university|semester|candidate\s+registration|"
    r"academic\s+(?:program|year|records?)|degree\s+program|school\s+enrollment|"
    r"academic\s+institution|course\s+enrollment|student\s+(?:registration|record|portal))\b", re.I
)
_EDUCATION_ADMISSIONS_ACTION = re.compile(
    r"\b(?:application\s+(?:submitted|received|successful)|"
    r"candidate\s+registration|registration\s+(?:completed|successful)|"
    r"document\s+verification|admission\s+(?:successful|confirmed|offer)|"
    r"selected\s+for\s+(?:admission|promotion)|promoted\s+to\s+semester|"
    r"promoted\s+to\s+(?:the\s+)?semester|promotion\s+to\s+(?:the\s+)?semester|"
    r"documents?\s+(?:have\s+been\s+)?verified(?:\s+successfully)?|"
    r"verified\s+successfully\s+(?:by\s+)?(?:the\s+)?college|"
    r"payment\s+(?:for|toward)\s+(?:your\s+)?admission\s+(?:is\s+)?"
    r"(?:successful|confirmed|complete|completed|received)|"
    r"login\s+to\s+(?:complete|continue)|submit\s+(?:your\s+)?documents?)\b", re.I
)
_EDUCATION_LEARNING_CONTEXT = re.compile(
    r"\b(?:course|courses|lesson|lessons|learning\s+program|training\s+program|"
    r"digital\s+credential|certificate|curriculum|data\s+science\s+training|"
    r"ai\s+training|module|skills\s+program)\b", re.I
)
_EDUCATION_LEARNING_ACTION = re.compile(
    r"\b(?:enroll|register|registration|start\s+learning|learn|complete\s+(?:a\s+)?course|"
    r"earn\s+(?:a\s+)?(?:digital\s+)?credential|course\s+(?:starts|completed|available)|"
    r"access\s+the\s+course|course\s+materials|hands[- ]on\s+course)\b", re.I
)
_EDUCATION_COURSE_MARKETING_FRAME = re.compile(
    r"\b(?:free|no\s+experience\s+(?:required|needed)|beginner[- ]friendly|"
    r"courses?\s+designed\s+to|learn(?:ing)?\s+(?:at\s+your\s+own\s+pace|for\s+free)|"
    r"earn\s+(?:an?\s+)?(?:industry[- ]recognized\s+)?(?:digital\s+)?"
    r"(?:credential|certificate)|credential\s+offer(?:ing)?)\b", re.I
)
_EDUCATION_COURSE_SKILL_BENEFIT = re.compile(
    r"\b(?:grow|build|improve|develop|strengthen|advance|sharpen|refine)\s+"
    r"(?:your\s+)?(?:skills?|knowledge|creative\s+confidence|expertise|career|work)\b", re.I
)
_EDUCATION_COURSE_MARKETING_ACTION = re.compile(
    r"\b(?:explore|enroll|register|start\s+learning|take\s+(?:our\s+)?"
    r"(?:free\s+)?(?:\d+[- ](?:minute|hour|week|month)\s+)?"
    r"(?:online\s+)?courses?|access|earn|join|learn|try)\b", re.I
)
_WORK_COLLABORATION_ARTIFACT = re.compile(
    r"\b(?:shared\s+(?:a\s+)?(?:project\s+)?(?:file|folder|document|design)|"
    r"invited\s+you\s+to\s+(?:edit|view|collaborate)|"
    r"request\s+to\s+edit\s+(?:the\s+)?(?:file|document|design)|"
    r"pull\s+request|code\s+review|repository\s+update)\b", re.I
)
_WORK_ARTIFACT_CONTEXT = re.compile(
    r"\b(?:project|prototype|repository|work\s+file|team\s+folder|"
    r"client\s+document|shared\s+workspace|design\s+file|deliverable)\b", re.I
)
_PRODUCT_ADOPTION_TUTORIAL_FRAME = re.compile(
    r"\b(?:learn\s+how\s+to|today'?s\s+challenge|tutorial|step[- ]by[- ]step\s+guide|"
    r"quick\s+guide|getting\s+started|make\s+your\s+first|create\s+your\s+first|"
    r"start\s+your\s+first)\b",
    re.I,
)
_PRODUCT_ADOPTION_WORKFLOW = re.compile(
    r"\b(?:pull\s+requests?|merge\s+requests?|code\s+reviews?|repositories|"
    r"version\s+control|source\s+control|software\s+projects?)\b",
    re.I,
)
_PRODUCT_ADOPTION_WORKFLOW_ACTION = re.compile(
    r"\b(?:make|create|open|start|submit|try|use|install|download)\b"
    r"[^.!?\n]{0,80}\b(?:your\s+first\s+)?(?:pull\s+request|merge\s+request|"
    r"code\s+review|repository|branch|commit)\b|"
    r"\b(?:your\s+first\s+)?(?:pull\s+request|merge\s+request|repository|branch|commit)\b"
    r"[^.!?\n]{0,80}\b(?:make|create|open|start|submit|try|use)\b",
    re.I,
)
_PRODUCT_ADOPTION_DEVELOPER_CONTEXT = re.compile(
    r"\b(?:software\s+projects?|software\s+development|developer|coding|"
    r"programming|contribute\s+to\s+(?:a\s+)?project)\b",
    re.I,
)
_DIRECT_SHARED_WORK_ACTIVITY = re.compile(
    r"\b(?:shared\s+(?:a\s+|the\s+|your\s+)?(?:project\s+)?(?:file|folder|document|design|workspace|repository)\b"
    r"[^.!?\n]{0,65}\bwith\s+you|invited\s+you\s+to\s+(?:edit|view|collaborate)|"
    r"request(?:ed)?\s+you\s+to\s+edit|assigned\s+(?:to\s+you|you\b)|"
    r"commented\s+on\s+your\s+(?:file|document|design|pull\s+request)|"
    r"review\s+requested\s+on\s+your\s+(?:pull\s+request|code)|"
    r"your\s+(?:pull\s+request|merge\s+request|code\s+review)\s+"
    r"(?:was|has\s+been)\s+(?:merged|approved|updated))\b",
    re.I,
)
_NONCOMMERCIAL_RESEARCH_CONTEXT = re.compile(
    r"\b(?:survey|questionnaire|impact\s+assessment|research\s+study|feedback\s+form)\b"
    r"[^.!?\n]{0,180}\b(?:voluntary|participat(?:e|ion)|respondents?|responses?|complete)\b|"
    r"\b(?:voluntary|participat(?:e|ion)|respondents?|responses?|complete)\b"
    r"[^.!?\n]{0,180}\b(?:survey|questionnaire|impact\s+assessment|research\s+study|feedback\s+form)\b",
    re.I,
)
_EXPLICIT_COMMERCIAL_CAMPAIGN = re.compile(
    r"\b(?:discount|coupon|voucher|promo(?:tional)?\s+code|free\s+(?:trial|month)|"
    r"cashback|flash\s+sale|clearance\s+sale|limited[- ]time\s+(?:offer|price)|"
    r"special\s+offer|exclusive\s+offer|price\s+drop|purchase\s+now|buy\s+now|"
    r"shop\s+now|save\s+\d{1,3}%|subscription\s+offer)\b",
    re.I,
)
_SERVICE_POLICY_CHANGE = re.compile(
    r"\b(?:updated|updates?\s+to|updating|changes?\s+to|revised|new\s+version\s+of)\b"
    r"[^.!?\n]{0,100}\b(?:terms\s+(?:of\s+)?service|terms\s+and\s+policies|"
    r"privacy\s+policy|account\s+policy|service\s+policy|usage\s+policy|"
    r"account\s+inactivity\s+(?:period|policy)|inactive\s+account\s+policy|"
    r"data\s+controls?|activity\s+settings?|data\s+handling\s+practices?|"
    r"data\s+retention\s+policy|privacy\s+controls?)\b|"
    r"\b(?:terms\s+(?:of\s+)?service|terms\s+and\s+policies|privacy\s+policy|"
    r"account\s+policy|service\s+policy|usage\s+policy|account\s+inactivity\s+(?:period|policy)|"
    r"inactive\s+account\s+policy|data\s+controls?|activity\s+settings?|"
    r"data\s+handling\s+practices?|data\s+retention\s+policy|privacy\s+controls?)\b"
    r"[^.!?\n]{0,100}\b(?:updated|changes?\s+effective|revised|new\s+version|"
    r"will\s+change|starts?\s+rolling\s+out|introduc(?:e|ing))\b", re.I
)
_ACCOUNT_DATA_POLICY_TOPIC = re.compile(
    r"\b(?:account\s+inactivity|inactive\s+account|data\s+controls?|"
    r"activity\s+settings?|privacy\s+(?:policy|practices|settings?|controls?)|"
    r"data\s+(?:handling|retention|use|storage)\s+(?:policy|practices?|settings?)|"
    r"(?:storage|backup)\s+(?:policy|policies|quota|limit)|"
    r"how\s+(?:we|this\s+service)\s+(?:use|store|retain|handle)\s+(?:your\s+)?data)\b",
    re.I,
)
_ACCOUNT_DATA_POLICY_CHANGE = re.compile(
    r"\b(?:updat(?:e|ed|ing)|revis(?:e|ed)|chang(?:e|ed|es|ing)|introduc(?:e|ed|ing)|"
    r"new\s+(?:setting|control|policy|practice)|rolling\s+out|will\s+apply|take\s+effect)\b",
    re.I,
)
_ACCOUNT_DATA_POLICY_IMPACT = re.compile(
    r"\b(?:your\s+account|your\s+data|account\s+content|privacy|activity|settings?|"
    r"controls?|store|retain|delete|retention|effective|rolling\s+out|will\s+apply|"
    r"manage\s+(?:and\s+)?control|what\s+this\s+means)\b",
    re.I,
)
_SERVICE_POLICY_IMPACT = re.compile(
    r"\b(?:your\s+(?:account|use|subscription|service)|effective\s+(?:on|from)|"
    r"changes?\s+(?:take|will\s+take)\s+effect|review\s+the\s+(?:updated\s+)?terms|"
    r"what\s+is\s+changing|we\s+have\s+changed|please\s+review|learn\s+about\s+the\s+changes|"
    r"changes?\s+to\s+how\s+you\s+use|new\s+policy\s+applies)\b", re.I
)
_SERVICE_TERMS_OR_POLICY = re.compile(
    r"\b(?:terms(?:\s+of\s+service)?|terms\s+and\s+policies|"
    r"community\s+guidelines|privacy\s+policy|account\s+policy|"
    r"service\s+policy|usage\s+policy|platform\s+rules?)\b",
    re.I,
)
_SERVICE_POLICY_USER_OBLIGATION = re.compile(
    r"\b(?:subject\s+to|comply\s+with|adhere\s+to|must\s+comply|"
    r"please\s+adhere|maintain\s+continued\s+use|"
    r"violation(?:s)?\s+of\s+(?:these|the)\s+(?:terms|policies|rules)|"
    r"may\s+result\s+in\s+(?:warnings|loss\s+of\s+access|termination))\b",
    re.I,
)
_SERVICE_POLICY_NOTICE_FRAME = re.compile(
    r"\b(?:annual|quarterly|periodic)\s+(?:reminder|notice|announcement)\b|"
    r"\bmandatory\s+(?:email\s+)?(?:service\s+)?announcement\b|"
    r"\b(?:important\s+)?changes?\s+to\s+(?:your\s+)?(?:product|account|service)\b",
    re.I,
)
_PERIODIC_SERVICE_POLICY_REMINDER = re.compile(
    r"\b(?:annual|quarterly|periodic)\s+reminder\b",
    re.I,
)
_BUSINESS_MEETING_CONTEXT = re.compile(
    r"\b(?:project|team|client|department|workplace)\s+"
    r"(?:(?:team|client|project)\s+)?meeting\b|"
    r"\bmeeting\s+(?:about|for|with)\s+(?:the\s+)?"
    r"(?:project|team|client|department)\b",
    re.I,
)
_BUSINESS_MEETING_COORDINATION = re.compile(
    r"\b(?:agenda|minutes|schedule|calendar|reschedul\w*|discuss|review|"
    r"workstream|remember|reminder|upcoming|attend|join)\b",
    re.I,
)
_SERVICE_INCIDENT_STATUS = re.compile(
    r"\b(?:service|platform|application|system|website)\b[^.!?\n]{0,90}"
    r"\b(?:degraded|disrupted|interrupted|restored|operational|unavailable|outage|incident)\b|"
    r"\b(?:degraded|disrupted|interrupted|restored|operational|unavailable|outage|incident)\b"
    r"[^.!?\n]{0,90}\b(?:service|platform|application|system|website)\b", re.I
)
_NEGATED_PROMOTION_CUE = re.compile(
    r"\b(?:never|no|do\s+not|don'?t|will\s+not|won't)\b"
    r"[^.!?\n]{0,70}\b(?:offers?|discounts?|promotions?|sales?|deals?|free\s+gifts?)\b",
    re.I,
)
_ACADEMIC_PROMOTION_CONTEXT = re.compile(
    r"\b(?:promotion|promoted)\s+to\s+(?:the\s+)?"
    r"(?:semester|grade|class|academic\s+year|year|rank)\b",
    re.I,
)
_PROMOTIONAL_FOOTER_START = re.compile(
    r"\b(?:unsubscribe|manage\s+(?:email\s+)?preferences|email\s+preferences|"
    r"privacy\s+policy|view\s+in\s+browser|stop\s+receiving|mailing\s+preferences)\b", re.I
)
_EXPLICIT_FICTIONAL_PROMOTION = re.compile(
    r"\b(?:fictional|fictitious|mock|synthetic|sample|simulated|simulation)\b[^.!?\n]{0,90}"
    r"\b(?:shopping\s+)?(?:promotion|promotional\s+(?:message|offer)|offer|discount|sale|"
    r"giveaway|prize\s+(?:campaign|notification|claim|offer))\b|"
    r"\b(?:promotion|promotional\s+(?:message|offer)|offer|discount|sale|giveaway|"
    r"prize\s+(?:campaign|notification|claim|offer))\b[^.!?\n]{0,90}"
    r"\b(?:fictional|fictitious|mock|synthetic|sample|simulated|simulation)\b",
    re.I,
)
_EVENT_PROGRAM_DETAIL = re.compile(
    r"\b(?:keynotes?|speakers?|presenters?|sessions?|live\s+demo|agenda|"
    r"program(?:me)?|performances?|crash\s+course|masterclass|panel\s+discussion)\b",
    re.I,
)
_EVENT_REGISTRATION_ACTION = re.compile(
    r"\b(?:register(?:ation)?|rsvp|attend|join\s+(?:us|the\s+session)|"
    r"tune\s+in|book\s+(?:your\s+)?tickets?|reserve\s+(?:your\s+)?place)\b",
    re.I,
)
_SCHEDULED_LEARNING_EVENT = re.compile(
    r"\b(?:live|interactive|instructor[- ]led|hands[- ]on|crash)\b"
    r"[^.!?\n]{0,70}\b(?:course|class|learning\s+session|workshop|demo|masterclass)\b|"
    r"\b(?:course|class|learning\s+session|workshop|demo|masterclass)\b"
    r"[^.!?\n]{0,70}\b(?:live|interactive|instructor[- ]led|hands[- ]on|crash)\b",
    re.I,
)
_SCHEDULED_EVENT_TIME = re.compile(
    r"\b(?:at\s+)?\d{1,2}(?::\d{2})?\s*(?:a\.?m\.?|p\.?m\.?)\b", re.I
)
_JOIN_EVENT_ON_DATE = re.compile(
    r"\b(?:join|attend|watch|register\s+for|tune\s+in\s+to)\b"
    r"[^.!?\n]{0,160}\b(?:on|at)\s+"
    r"(?:\d{1,2}(?:st|nd|rd|th)?\s+)?"
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|"
    r"jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b",
    re.I,
)
_EVENT_LISTING_FRAME = re.compile(
    r"\b(?:live\s*(?:&|and)\s*upcoming|events?\s+calendar|"
    r"upcoming\s+events?)\b", re.I
)
_FORMAL_EVENT_PROGRAM_CONTEXT = re.compile(
    r"\b(?:keynotes?|speakers?|presenters?|performances?|panel\s+discussions?)\b", re.I
)
_EVENT_TICKET_PURCHASE_ACTION = re.compile(
    r"\b(?:get|buy|book|purchase|grab|secure)\s+(?:(?:your|early[- ]bird)\s+)?"
    r"tickets?\b|\btickets?\s+(?:are\s+)?(?:on\s+sale|available\s+now)\b|"
    r"\bget\s+your\s+ticket\b", re.I
)
_EVENT_ATTENDANCE_PROMO_FRAME = re.compile(
    r"\b(?:don['’]?t\s+miss\s+(?:your\s+)?chance\s+to\s+see|"
    r"ticket\s+drops?|early[- ]bird\s+tickets?|tickets?\s+\d{1,3}%\s+off|"
    r"\d{1,3}%\s+off\s+(?:early[- ]bird\s+)?tickets?)\b", re.I
)
_ONLINE_EVENT_PREVIEW = re.compile(
    r"\b(?:online|virtual)\s+is\s+(?:almost\s+here|coming\s+soon)\b|"
    r"\b(?:online|virtual)\s+(?:event|conference|summit|showcase|festival)\b",
    re.I,
)
_ONLINE_EVENT_PROGRAM = re.compile(
    r"\b(?:different\s+)?voices|speakers?|presenters?|sessions?|keynotes?|"
    r"performances?|panels?|live\s+demos?\b", re.I,
)
_EVENT_DATE = re.compile(
    r"\b(?:on\s+|from\s+|between\s+)?(?:\d{1,2}(?:st|nd|rd|th)?\s*[-–—]\s*\d{1,2}(?:st|nd|rd|th)?\s+)?"
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|"
    r"aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
    r"\s+\d{1,2}(?:st|nd|rd|th)?\b|"
    r"\b(?:on\s+|from\s+|between\s+)?\d{1,2}(?:st|nd|rd|th)?\s*[-–—]\s*"
    r"\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b|"
    r"\b\d{1,2}(?:st|nd|rd|th)?\s*[-\u2013\u2014]\s*\d{1,2}(?:st|nd|rd|th)?\s+"
    r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b|"
    r"\b\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b",
    re.I,
)

_ORDER_REFERENCE = re.compile(
    r"\b(?:order|purchase)\s*(?:id|number|no\.?|reference|ref|#)?\s*(?:[:#-]\s*)?"
    r"(?=[a-z0-9-]{4,}\b)(?=[a-z0-9-]*\d)[a-z0-9][a-z0-9-]{3,}\b", re.I
)
_ORDER_PROCESSING_ROLE_SIGNATURE = re.compile(
    r"\b(?:order|purchase)\s+(?:processing|fulfillment|support)\s+"
    r"(?:department|team)\b", re.I
)
_TRACKING_REFERENCE = re.compile(
    r"\b(?:tracking|shipment|consignment|waybill|awb)\s*"
    r"(?:id|number|no\.?|reference|ref|#)?\s*[:#-]?\s*[a-z0-9][a-z0-9-]{4,}\b", re.I
)
_ORDER_STATUS_CONTEXT = re.compile(
    r"\b(?:order|purchase)\b[^.!?\n]{0,100}\b(?:placed|confirmed|confirmation|received|"
    r"accepted|processing|processed|packed|shipped|dispatched|cancelled|canceled|"
    r"returned|delivered|ready for pickup)\b|"
    r"\b(?:placed|confirmed|confirmation|received|accepted|processing|processed|packed|"
    r"shipped|dispatched|cancelled|canceled|returned|delivered)\b[^.!?\n]{0,100}"
    r"\b(?:order|purchase)\b", re.I
)
_ITEMIZED_ORDER_RECEIPT_CONTEXT = re.compile(
    r"\b(?:order\s+(?:details|summary|confirmation)|payment\s+method|"
    r"quantity\s*[:#]?|item\s+total|grand\s+total|shipping\s+charge|"
    r"total\s+(?:paid|amount|items?))\b", re.I
)
_ORDER_TOTAL_PAID_FIELD = re.compile(
    r"\b(?:total\s+paid(?:\s+today)?|paid\s+(?:today|in\s+full))\b", re.I
)
_SERVICE_PLAN_ACTIVATION_CONTEXT = re.compile(
    r"\b(?:thank\s+you\s+for\s+choosing|welcome\s+to\s+your\s+service|"
    r"new\s+customer)\b[\s\S]{0,700}"
    r"\b(?:new\s+)?(?:mobile|phone|service)\s+(?:number|no\.?|line)\b[\s\S]{0,700}"
    r"\b(?:bill\s+plan|monthly\s+rental|plan\s+benefits?)\b", re.I
)
_SERVICE_ACCOUNT_WELCOME_CONTEXT = re.compile(
    r"\b(?:recently|just)\s+(?:created|registered)\s+(?:a\s+)?(?:new\s+)?"
    r"[a-z0-9&'-]+(?:\s+[a-z0-9&'-]+){0,3}\s+account\b|"
    r"\b(?:new\s+)?account\s+(?:is\s+)?(?:ready|created|registered)\b", re.I
)
_UNPAID_COD_ORDER_CONTEXT = re.compile(
    r"\b(?:order|purchase)\b[^.!?\n]{0,180}\b(?:cash\s+on\s+delivery|cod)\b|"
    r"\b(?:cash\s+on\s+delivery|cod)\b[^.!?\n]{0,180}\b(?:order|purchase)\b", re.I
)
_ZERO_PAID_TODAY = re.compile(
    r"\b(?:total\s+)?paid\s+today\s*(?:[:=-]\s*)?"
    r"(?:(?:inr|rs\.?|₹|usd|\$)\s*)?0(?:\.0+)?\b", re.I
)
_COD_PAYMENT_DUE_AT_DELIVERY = re.compile(
    r"\b(?:pay|payment)\b[^.!?\n]{0,50}\b(?:on|upon|at)\s+delivery\b|"
    r"\b(?:payment|amount)\s+(?:is\s+)?due\s+(?:on|upon|at)\s+delivery\b", re.I
)
_WALLET_TRANSACTION_CONTEXT = re.compile(
    r"\b(?:wallet|stored\s+balance)\b[^.!?\n]{0,100}"
    r"\b(?:credited|debited|utili[sz]ed|used|balance)\b|"
    r"\b(?:credited|debited|utili[sz]ed|used)\b[^.!?\n]{0,100}"
    r"\b(?:wallet|stored\s+balance)\b", re.I
)
_COMPLETED_WALLET_CASHBACK = re.compile(
    r"\b(?:cashback|cash\s+back)\b[^.!?\n]{0,70}"
    r"\b(?:added|credited|posted|received)\b[^.!?\n]{0,90}"
    r"\b(?:wallet|pocket|wallet\s+balance)\b|"
    r"\b(?:added|credited|posted|received)\b[^.!?\n]{0,70}"
    r"\b(?:cashback|cash\s+back)\b[^.!?\n]{0,90}"
    r"\b(?:wallet|pocket|wallet\s+balance)\b", re.I,
)
_COMPLETED_EARNED_MONETARY_REWARD = re.compile(
    r"\b(?:you(?:'ve|\s+have)\s+(?:just\s+)?(?:earned|received)|"
    r"(?:cashback|cash\s+back|reward(?:\s+credit)?)\b[^.!?\n]{0,60}"
    r"(?:was\s+|has\s+been\s+|is\s+)?(?:added|credited|posted|received)|"
    r"(?:added|credited|posted|received)\b[^.!?\n]{0,60}"
    r"(?:cashback|cash\s+back|reward(?:\s+credit)?))\b"
    r"[^.!?\n]{0,70}(?:₹|rs\.?|inr|usd|\$|eur|€|gbp|£)\s*"
    r"\d[\d,]*(?:\.\d{1,2})?", re.I,
)
_UPDATED_MONETARY_REWARD_BALANCE = re.compile(
    r"\b(?:(?:total|current|available|new|updated)\s+)?balance\b"
    r"[^.!?\n]{0,45}(?:₹|rs\.?|inr|usd|\$|eur|€|gbp|£)\s*"
    r"\d[\d,]*(?:\.\d{1,2})?", re.I,
)
_REWARD_CREDIT_CONTEXT = re.compile(
    r"\b(?:cashback|cash\s+back|reward(?:s)?|loyalty|store\s+credit|"
    r"shopping\s+credit|for\s+your\s+order|for\s+(?:this|your)\s+purchase)\b", re.I,
)
_WALLET_BALANCE_STATUS = re.compile(
    r"\b(?:current|available|new|updated)?\s*(?:wallet|pocket)\s+balance\b|"
    r"\bbalance\s+(?:is\s+)?(?:now\s+)?(?:increased|updated|available)\b", re.I,
)
_ORDER_ITEM_OR_SHIPMENT_DETAIL = re.compile(
    r"\b(?:products?\s+(?:will\s+be\s+)?(?:packed|dispatched|shipped)|"
    r"shipment\s+(?:tracking|status)|tracking\s+(?:number|reference|status)|"
    r"out\s+for\s+delivery|in\s+transit|delivered\s+to|"
    r"order\s+(?:is\s+)?(?:placed|confirmed|processing|processed|packed|shipped|dispatched|delivered))\b",
    re.I,
)
_STORAGE_UPGRADE_CONTEXT = re.compile(
    r"\b(?:cloud\s+)?storage\b[^.!?\n]{0,100}"
    r"\b(?:upgrade|get\s+more|more|extra|additional|expand|increase)\b|"
    r"\b(?:upgrade|get\s+more|expand|increase)\b[^.!?\n]{0,100}"
    r"\b(?:cloud\s+)?storage\b", re.I
)
_STORAGE_PAID_OFFER_DETAIL = re.compile(
    r"\b(?:paid|premium|pro)\s+(?:cloud\s+)?storage\s+(?:plan|subscription)\b|"
    r"\b(?:storage\s+)?(?:plan|subscription)\b[^.!?\n]{0,100}"
    r"\b(?:per\s+month|monthly\s+(?:fee|price|subscription)|price|pricing|costs?|paid|subscribe)\b|"
    r"\b\d+(?:\.\d+)?\s*(?:gb|tb)\s+of\s+(?:cloud\s+)?storage\b"
    r"[^.!?\n]{0,100}\b(?:basic|personal|family|premium|pro)\b|"
    r"(?:₹|inr|rs\.?|\$|usd|€|£)\s*\d[\d,.]*\b[^.!?\n]{0,60}"
    r"\b(?:storage|gb|tb|plan|subscription)\b", re.I
)
_STORAGE_CAPACITY_OR_PAID_PLAN = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:gb|tb)\b|"
    r"\b(?:paid|premium|personal|basic|pro)\s+(?:storage\s+)?plan\b|"
    r"\b(?:storage\s+)?(?:subscription|plan)\b", re.I
)
_CLEAR_PROMOTIONAL_PURCHASE_ACTION = re.compile(
    r"\b(?:shop|buy|redeem|apply|subscribe|upgrade|claim|purchase|"
    r"book|reserve|start\s+(?:a\s+)?trial)\b", re.I
)
_ORDER_RETURN_STATUS_CONTEXT = re.compile(
    r"\b(?:order|purchase|package|parcel)\b[^.!?\n]{0,100}"
    r"\b(?:cancel(?:led|ed|lation)?|return(?:ed|s|ing)?|refund(?:ed|s|ing)?)\b|"
    r"\b(?:cancel(?:led|ed|lation)?|return(?:ed|s|ing)?|refund(?:ed|s|ing)?)\b"
    r"[^.!?\n]{0,100}\b(?:order|purchase|package|parcel)\b", re.I
)
_SHIPMENT_STATUS_CONTEXT = re.compile(
    r"\b(?:shipment|package|parcel|tracking|delivery)\b[^.!?\n]{0,100}"
    r"\b(?:shipped|dispatched|picked up|in transit|out for delivery|delivered|"
    r"delivery scheduled|expected delivery|ready for pickup|returned|return initiated|"
    r"cancelled|canceled)\b|"
    r"\b(?:shipped|dispatched|picked up|in transit|out for delivery|delivered|"
    r"delivery scheduled|expected delivery|ready for pickup|returned|return initiated|"
    r"cancelled|canceled)\b[^.!?\n]{0,100}"
    r"\b(?:shipment|package|parcel|tracking|delivery)\b", re.I
)
_SHIPMENT_LOCATION_PROGRESS = re.compile(
    r"\b(?:shipment|package|parcel|order|tracking|delivery)\b[^.!?\n]{0,100}"
    r"\b(?:reached|arrived\s+at|received\s+at|departed\s+from)\b[^.!?\n]{0,60}"
    r"\b(?:your\s+)?(?:city|destination|local\s+(?:hub|facility|center)|delivery\s+hub)\b|"
    r"\b(?:reached|arrived\s+at|received\s+at|departed\s+from)\b[^.!?\n]{0,60}"
    r"\b(?:your\s+)?(?:city|destination|local\s+(?:hub|facility|center)|delivery\s+hub)\b"
    r"[^.!?\n]{0,100}\b(?:shipment|package|parcel|order|tracking|delivery)\b", re.I
)
_EMAIL_DELIVERY_FAILURE_NOTICE = re.compile(
    r"\b(?:delivery\s+status\s+notification|undelivered\s+mail|mail\s+delivery\s+subsystem|"
    r"message\s+(?:could\s+not|was\s+not)\s+delivered|delivery\s+(?:has\s+)?failed|"
    r"address\s+not\s+found|recipient\s+address\s+rejected)\b", re.I
)

_FINANCIAL_TOPIC = re.compile(
    r"\b(?:bank|banking|upi|imps|card|account balance|account statement|"
    r"transaction|debit|credit|payment|invoice|receipt|bill|loan installment)\b", re.I
)
_COMPLETED_FINANCIAL_EVENT = re.compile(
    r"\b(?:debited|credited|transferred\s+(?:to|from)|paid successfully|payment (?:received|successful|completed|confirmed)|"
    r"transaction (?:completed|successful|confirmed|alert)|receipt|invoice issued|statement available)\b", re.I
)
_FINANCIAL_DOCUMENT_CONTEXT = re.compile(
    r"\b(?:invoice|receipt|bank\s+statement|account\s+statement|"
    r"billing\s+statement|monthly\s+statement|financial\s+statement)\b", re.I
)
_PENDING_PAYMENT = re.compile(
    r"\b(?:payment|invoice|bill|installment|premium)\b.{0,80}\b(?:due|pending|overdue|pay by)\b|"
    r"\b(?:due|pending|overdue)\b.{0,80}\b(?:payment|invoice|bill|installment|premium)\b", re.I
)
_PROMO_CUE = re.compile(
    r"\b(?:discount|coupon|voucher|flash sale|limited[- ]time offer|special offer|"
    r"promotion|promotional|sale|free trial|cashback|loan offer|product offer|upgrade offer)\b", re.I
)
_PROMO_ACTION = re.compile(
    r"\b(?:shop now|buy now|apply now|redeem now|claim now|subscribe now|"
    r"upgrade now|explore (?:the|our|this)?\s*(?:offer|plan|product)|get (?:the )?(?:offer|discount|trial))\b", re.I
)
_SECURITY_NOTICE = re.compile(
    r"\b(?:two[- ]step verification|2[- ]step verification|two[- ]factor authentication|"
    r"security setting|new sign[- ]in|oauth (?:app|application)|password reset|"
    r"account security alert|security notification|verification setting)\b", re.I
)
_SUPPORT_WORKFLOW = re.compile(
    r"\b(?:support ticket|ticket (?:number|#|id)|case (?:number|#|id)|service request|"
    r"complaint|troubleshoot(?:ing)?|issue (?:reported|resolved|with)|problem (?:reported|resolved)|"
    r"we have (?:registered|received|resolved) your (?:request|complaint|issue)|"
    r"request (?:has been|was) (?:registered|resolved|closed))\b", re.I
)
_ORGANIZED_EVENT = re.compile(
    r"\b(?:conference|seminar|webinar|workshop|graduation ceremony|annual day|"
    r"company gala|charity gala|organized event|community gathering|concert|festival|"
    r"summit|exhibition|company picnic|team[- ]building event)\b", re.I
)
_EVENT_ACTION_OR_DETAIL = re.compile(
    r"\b(?:registration (?:confirmed|confirmation|open|complete)|register (?:now|here)|"
    r"rsvp|attend(?:ance)?|you are invited|invitation|join us|venue|location|"
    r"doors open|check in for the event|event starts|tickets? available)\b", re.I
)
_JOB_CONTEXT = re.compile(
    r"\b(?:job|position|role|recruit(?:er|ment)|candidate|employment|resume|cv|"
    r"hiring|interview|job application|application for the .{0,35} position)\b", re.I
)
_JOB_STATUS = re.compile(
    r"\b(?:application status|application received|shortlisted|interview (?:invite|scheduled|rescheduled)|"
    r"job offer|offer letter|employment offer|application rejected|not selected|"
    r"selected for the role|hiring decision|submit your resume)\b", re.I
)
_NEWSLETTER_CADENCE = re.compile(
    r"\b(?:weekly|monthly|daily|quarterly|week in review|edition|issue\s+\d+|digest|newsletter)\b|"
    r"\bthis\s+week(?:'s|s)\s+(?:highlights|stories|edition|roundup|digest)\b", re.I
)
_NEWSLETTER_CONTENT = re.compile(
    r"\b(?:articles?|stories|chapters|roundup|highlights|curated|recommended reads|"
    r"latest news|this week|updates from across|editor'?s picks|new posts)\b", re.I
)
_BUSINESS_CONTEXT = re.compile(
    r"\b(?:team|colleagues?|client|project|department|workplace|company operations|"
    r"business review|project update|project status|workstream|agenda|deliverable|quarterly review)\b", re.I
)
_BUSINESS_ACTION = re.compile(
    r"\b(?:agenda|project update|status update|review meeting|meeting scheduled|"
    r"meeting confirmed|proposal|deliverable|action items|team discussion|policy update|"
    r"operational update|please review the attached)\b", re.I
)
_WORKPLACE_SPECIFIC_CONTEXT = re.compile(
    r"\b(?:project|client|colleagues?|workplace|workstream|deliverables?|"
    r"team\s+(?:meeting|agenda|discussion|update)|"
    r"department\s+(?:meeting|agenda|discussion|update)|"
    r"quarterly\s+review|business\s+review|internal\s+(?:team|company)\s+"
    r"(?:update|discussion)|meeting\s+minutes)\b", re.I
)
_PERSONAL_RELATION = re.compile(
    r"\b(?:my|your|our)\s+(?:friend|family|mom|mum|dad|sister|brother|cousin|"
    r"grandma|grandpa)\b|"
    r"\b(?:dear|hi|hello)\s+(?:my\s+)?friend\b|"
    r"\b(?:family dinner|with (?:the )?family|our weekend together)\b|"
    r"\b(?:mom|mum|dad|sister|brother|cousin|grandma|grandpa|friend|family)\b",
    re.I,
)
_PERSONAL_DIRECT_SIGNAL = re.compile(
    r"\b(?:how have you been|how are you (?:doing|feeling)|let'?s catch up|"
    r"miss you|thinking of you|wanted to check on you|happy birthday|"
    r"(?:lovely|wonderful|great) birthday|birthday wishes|"
    r"thank you for helping (?:me|us)|hope you(?:'| a)?re doing well|"
    r"would love to see you|see you (?:soon|this weekend)|"
    r"photos? from our (?:trip|weekend|holiday))\b",
    re.I,
)
_PERSONAL_CONVERSATION = re.compile(
    r"\b(?:how have you been|how are you|let'?s catch up|wanted to check on you|"
    r"thinking of you|happy birthday|thank you for helping|hope you can join us|"
    r"photo(?:s)? from our|would love to see you|see you this weekend)\b", re.I
)
_EXPLICIT_REMINDER = re.compile(
    r"\b(?:reminder|reminding\s+you(?:\s+again)?|don'?t forget|please remember|final notice|payment due|"
    r"appointment is (?:tomorrow|today|on)|renewal due)\b", re.I
)
_OBLIGATION = re.compile(
    r"\b(?:payment|invoice|bill|deadline|appointment|renewal|registration|"
    r"submission|meeting|interview|check[- ]in|attendance|task)\b", re.I
)
_UPCOMING = re.compile(
    r"\b(?:upcoming|tomorrow|today|next week|by \w+day|in \d+ days?|"
    r"before \w+day|due|deadline|scheduled for)\b", re.I
)
_TRAVEL_OBJECT = re.compile(
    r"\b(?:flight|airline|boarding pass|hotel|accommodation|train|rail|bus|"
    r"coach|rental car|bnb|booked ride|airport rides?|rideshare|ride service|travel service|travel itinerary|booking reference|pnr|"
    r"reservation|check[- ]in|trip itinerary)\b", re.I
)
_TRAVEL_CONFIRMED = re.compile(
    r"\b(?:booking confirmed|reservation confirmed|ticket issued|itinerary (?:is )?ready|"
    r"booking reference|reservation number|pnr|check[- ]in opens|seat assigned|"
    r"your booking|your reservation|confirmed for your trip)\b", re.I
)
_TRAVEL_MARKETING = re.compile(
    r"\b(?:book now|reserve your ride|travel offer|airport rides|discount on flights|"
    r"explore destinations|save on (?:travel|hotels|flights)|ride with us)\b", re.I
)
_RIDE_SERVICE_CAMPAIGN_CONTEXT = re.compile(
    r"\b(?:ride|rides|rideshare|ride[- ]sharing)\b[^.!?\n]{0,110}"
    r"\b(?:app|options?|service|luggage|legroom|trip)\b|"
    r"\b(?:app|service)\b[^.!?\n]{0,90}\b(?:ride|rides|rideshare|trip)\b",
    re.I,
)
_RIDE_SERVICE_CAMPAIGN_VALUE = re.compile(
    r"\b(?:options?|extra\s+luggage|legroom|affordable|compact|reliable|"
    r"convenient|on[- ]demand|comfortable|luxury|at\s+the\s+tap|"
    r"travel\s+days?|holiday|destinations?)\b",
    re.I,
)
_RIDE_SERVICE_ADOPTION_ACTION = re.compile(
    r"\b(?:request|book|reserve|take|get)\b[^.!?\n]{0,55}"
    r"\b(?:a\s+)?(?:ride|trip)\b|"
    r"\bstart\s+(?:your\s+)?(?:holiday|trip)\b[^.!?\n]{0,50}\bride\b|"
    r"\b(?:ride|travel)\s+with\s+(?:the\s+)?(?:mobile\s+)?app\b",
    re.I,
)
_TRAVEL_CAMPAIGN_FRAME = re.compile(
    r"\b(?:wherever you(?:'| a)?re off to next|take a trip to|"
    r"to and from\s+\d{2,4}\+?\s+airports?|"
    r"(?:over\s+)?\d{2,4}\+?\s+airports?|"
    r"your next trip|rides to (?:and from )?airports?)\b", re.I
)
_TRAVEL_COMMERCIAL_ACTION = re.compile(
    r"\b(?:book|reserve|order|request)\b[^.!?\n]{0,60}\b(?:a |your )?(?:ride|trip|flight|hotel|room|stay|booking)\b|"
    r"\b(?:check in|check-in)\b[^.!?\n]{0,50}\b(?:hotel|bnb|room|stay|accommodation)\b", re.I
)
_SPONSORED_SUBJECT_MARKER = re.compile(r"^\s*(?:\((?:ad|advertisement|sponsored)\)|(?:ad|advertisement|sponsored):)", re.I)
_TRANSACTIONAL_FORMAT = re.compile(
    r"\b(?:receipt|invoice|payment confirmation|transaction alert|statement|"
    r"payment successfully|amount (?:was )?(?:debited|credited|paid)|booking payment)\b", re.I
)
_V2_AMOUNT = re.compile(
    r"(?:\brs\.?|\binr\b|₹|\busd\b|\$|€|£)\s*\d[\d,]*(?:\.\d{1,2})?", re.I
)
_V2_DATE = re.compile(
    r"\b\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?\b|"
    r"\b\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b", re.I
)
_V2_TICKET_NUMBER = re.compile(
    r"\b(?:ticket|case|request)\s*(?:id|no\.?|number|#|:)\s*[a-z0-9-]{4,}\b", re.I
)
_V2_BOOKING_REFERENCE = re.compile(
    r"\b(?:pnr|booking reference|reservation id)\s*[:#-]?\s*[a-z0-9]{5,12}\b", re.I
)
_V2_DISCOUNT = re.compile(
    r"\b\d{1,2}%\s*(?:off|discount|cashback|savings)\b", re.I
)
_V2_FINANCE_STATUS = re.compile(
    r"\b(?:debited|credited|amount deducted|transaction completed|available balance|"
    r"payment received|payment successful|transferred to|paid successfully)\b", re.I
)
_V2_TRANSACTION_SUBJECT = re.compile(
    r"\b(?:transaction alert|payment confirmation|payment receipt|account statement|"
    r"invoice|debit alert|credit alert)\b", re.I
)
_V2_FINANCE_CONTEXT = re.compile(
    r"\b(?:amount|transaction|payment|balance|account|reference)\b", re.I
)
_V2_PAYMENT_RAIL = re.compile(r"\b(?:upi|imps|neft|rtgs)\b", re.I)
_V2_PROMO_OFFER = re.compile(
    r"\b(?:free trial|try premium|upgrade your plan|exclusive access|special pricing|"
    r"introductory offer|limited[- ]time offer|first month free|unlock premium)\b", re.I
)
_V2_PROMO_ACTION = re.compile(
    r"\b(?:subscribe|start|activate|upgrade|enjoy|get|try|buy|shop|purchase|save|"
    r"claim|redeem|apply)\b", re.I
)
_V2_PROMO_SUBJECT = re.compile(
    r"\b(?:exclusive offer|special offer|flash sale|deal of the day|save big|"
    r"new offers|shop now)\b", re.I
)
_V2_PROMO_BODY_ACTION = re.compile(
    r"\b(?:buy|shop|discount|offer|purchase|sale|redeem)\b", re.I
)
_V2_LOAN_OFFER = re.compile(
    r"\b(?:pre-approved loan|personal loan offer|apply for a credit card|"
    r"exclusive loan offer)\b", re.I
)
_V2_LOAN_DETAIL = re.compile(
    r"\b(?:apply now|interest rate|eligibility|limited offer)\b", re.I
)
_V2_SUPPORT_SUBJECT = re.compile(
    r"\b(?:support request|service request|complaint received|ticket update|"
    r"issue resolved|case update)\b", re.I
)
_V2_SUPPORT_BODY = re.compile(
    r"\b(?:request|issue|resolution|support team|investigating)\b", re.I
)
_V2_SUPPORT_PHRASE = re.compile(
    r"\b(?:we received your complaint|your issue has been resolved|"
    r"we are investigating your issue|your request has been escalated|"
    r"your support request has been received)\b", re.I
)
_V2_EVENT_KIND = re.compile(
    r"\b(?:concert|webinar|workshop|conference|seminar|exhibition|festival|live event)\b", re.I
)
_V2_EVENT_DETAIL = re.compile(
    r"\b(?:venue|event tickets|register now|rsvp|event registration|doors open|event starts)\b", re.I
)
_V2_INVITATION = re.compile(
    r"\b(?:you are invited|you're invited|join us for|invitation to attend)\b", re.I
)
_V2_INVITATION_CONTEXT = re.compile(
    r"\b(?:venue|event|ceremony|registration|rsvp|attend)\b", re.I
)
_V2_EVENT_SUBJECT = re.compile(
    r"\b(?:event confirmation|registration confirmed|event invitation)\b", re.I
)
_V2_EVENT_BODY = re.compile(r"\b(?:attend|venue|event|session)\b", re.I)
_ADDITIONAL_EVENT_KIND = re.compile(
    r"\b(?:competition|contest|challenge|concert|showcase|event\s+launch|"
    r"competition\s+launch|challenge\s+launch)\b", re.I
)
_EVENT_PARTICIPATION = re.compile(
    r"\b(?:register|registration|participate|take\s+part|enter\s+(?:the\s+)?"
    r"(?:competition|contest|challenge)|submit\s+(?:an?\s+)?(?:entry|submission|solution|prediction)|"
    r"start\s+competing|join\s+the\s+(?:competition|contest|challenge)|"
    r"tickets?\s+(?:available|on\s+sale)|book\s+your\s+ticket|"
    r"attend|rsvp|event\s+date|submission\s+deadline)\b", re.I
)
_COMPETITION_TASK_ACTION = re.compile(
    r"\bin\s+this\s+(?:competition|challenge|contest)\b[^.!?\n]{0,180}"
    r"\b(?:build|develop|predict|identify|solve|submit|create|compete)\b|"
    r"\b(?:build|develop|predict|identify|solve|submit|create|compete)\b"
    r"[^.!?\n]{0,150}\b(?:competition|challenge|contest)\b", re.I
)
_TIMELINED_CHALLENGE_KIND = re.compile(
    r"\b(?:competition|contest|challenge|hackathon)\b", re.I
)
_TIMELINED_CHALLENGE_SCHEDULE = re.compile(
    r"\b(?:timeline|schedule|kickoff|opening\s+(?:round|event)|"
    r"registration\s+(?:period|window)|event\s+dates?)\b", re.I
)
_TIMELINED_CHALLENGE_PARTICIPATION = re.compile(
    r"\b(?:sign\s+up|register|registration|compete|participate|take\s+part|"
    r"enter|join|submit\s+(?:an?\s+)?(?:entry|submission|solution))\b", re.I
)
_UPCOMING_EVENT_CONTENT = re.compile(
    r"\b(?:upcoming\s+events?\s+near\s+you|tickets?\s+(?:available|on\s+sale)|"
    r"event\s+registration|register\s+for\s+the\s+event|event\s+date|venue\s+details)\b", re.I
)
_EVENT_LAUNCH_ANNOUNCEMENT = re.compile(
    r"\b(?:competition|contest|challenge|concert|showcase|event)\b"
    r"[^.!?\n]{0,55}\b(?:launch(?:ed)?|announc(?:ed|ement)|open(?:ed)?)\b|"
    r"\b(?:launch(?:ed)?|announc(?:ed|ement)|open(?:ed)?)\b"
    r"[^.!?\n]{0,55}\b(?:competition|contest|challenge|concert|showcase|event)\b", re.I
)
_V2_JOB_SUBJECT = re.compile(
    r"\b(?:interview invitation|job application|job offer|application shortlisted|"
    r"recruitment update)\b", re.I
)
_V2_JOB_BODY = re.compile(
    r"\b(?:position|candidate|employment|recruiter|interview|hiring)\b", re.I
)
_V2_JOB_PHRASE = re.compile(
    r"\b(?:your application has been shortlisted|we would like to interview you|"
    r"thank you for applying|your employment offer)\b", re.I
)
_V2_JOB_CONTEXT = re.compile(
    r"\b(?:job|position|recruitment|employment|hiring)\b", re.I
)
_V2_ACADEMIC_ADMISSION = re.compile(
    r"\b(?:college|university|student|course) admission\b", re.I
)
_V2_TRUE_RECRUITMENT = re.compile(r"\b(?:employment|recruitment|job position|hiring)\b", re.I)
_V2_NEWS_SUBJECT = re.compile(
    r"\b(?:weekly digest|daily digest|monthly roundup|newsletter|weekly roundup|this week in)\b", re.I
)
_V2_NEWS_BODY = re.compile(r"\b(?:read more|articles|stories|highlights|edition|latest news)\b", re.I)
_V2_NEWS_PHRASE = re.compile(
    r"\b(?:your weekly recommendations|your monthly digest|this week's highlights|"
    r"stories you may enjoy|curated for you)\b", re.I
)
_V2_NEWS_ACTION = re.compile(
    r"\b(?:discover|explore|read more|latest stories|recommendations)\b", re.I
)
_V2_NEWS_EDITION = re.compile(r"\b(?:latest edition|weekly edition|monthly edition|in this issue)\b", re.I)
_V2_NEWS_CONTENT = re.compile(r"\b(?:articles|news|stories|highlights|read more)\b", re.I)
_V2_BUSINESS_SUBJECT = re.compile(
    r"\b(?:project update|meeting agenda|team meeting|client meeting|project status|quarterly report)\b", re.I
)
_V2_BUSINESS_CONTEXT = re.compile(
    r"\b(?:team|client|project|department|management|deliverables?)\b", re.I
)
_V2_BUSINESS_PHRASE = re.compile(
    r"\b(?:project deliverables|meeting minutes|project milestone|progress report|"
    r"client requirements|team discussion)\b", re.I
)
_V2_BUSINESS_ACTION = re.compile(
    r"\b(?:review|submit|discuss|complete|schedule|deadline)\b", re.I
)
_V2_BUSINESS_CORRESPONDENCE = re.compile(
    r"\b(?:please find attached|as discussed|following our meeting)\b", re.I
)
_V2_BUSINESS_DOCUMENT = re.compile(
    r"\b(?:proposal|project|client|deliverables|business report)\b", re.I
)
_V2_PERSONAL_CUES = re.compile(
    r"\b(?:miss you|thinking of you|how have you been|let's catch up|happy birthday|see you soon)\b", re.I
)
_V2_PERSONAL_CONTEXT = re.compile(
    r"\b(?:take care|family|friend|hope you're well|love|meet up)\b", re.I
)
_V2_PERSONAL_EXCLUSION = re.compile(
    r"\b(?:unsubscribe|special offer|automated notification|shop now|dating profile|"
    r"new match|marketing campaign|do not reply)\b", re.I
)
_V2_REMINDER_SUBJECT = re.compile(r"\breminder\b", re.I)
_V2_REMINDER_BODY = re.compile(
    r"\b(?:due|scheduled|upcoming|appointment|deadline|pending)\b", re.I
)
_V2_PAYMENT_DUE = re.compile(
    r"\b(?:payment is due|payment due|outstanding payment|unpaid invoice|payment overdue)\b", re.I
)
_V2_PAYMENT_ACTION = re.compile(
    r"\b(?:please pay|due date|pending|outstanding|avoid late fees)\b", re.I
)
_V2_REMINDER_PHRASE = re.compile(
    r"\b(?:don't forget|this is to remind you|friendly reminder|gentle reminder)\b", re.I
)
_V2_REMINDER_DETAIL = re.compile(
    r"\b(?:tomorrow|appointment|meeting|deadline|scheduled)\b", re.I
)
_V2_SUBSCRIPTION_EXPIRY = re.compile(
    r"\b(?:subscription expires|renewal is due|membership expires)\b", re.I
)
_V2_RENEWAL_ACTION = re.compile(
    r"\b(?:renew before|action required|renew now|due date)\b", re.I
)
_V2_TRAVEL_OBJECT = re.compile(
    r"\b(?:flight|hotel|train|bus|passenger|departure|check-in)\b", re.I
)
_V2_TRAVEL_SUBJECT = re.compile(
    r"\b(?:booking confirmed|flight confirmation|hotel reservation|ticket confirmation|reservation confirmed)\b", re.I
)
_V2_TRAVEL_BODY = re.compile(
    r"\b(?:departure|arrival|passenger|check-in|check-out|itinerary|seat number|guest name)\b", re.I
)
_V2_TRAVEL_CHANGE = re.compile(
    r"\b(?:your flight has been rescheduled|your reservation has been cancelled|your booking is confirmed)\b", re.I
)
_V2_TRAVEL_CONTEXT = re.compile(r"\b(?:flight|hotel|train|bus|journey|passenger)\b", re.I)

# Supplemental terms from the proposed independent IF rules. Each category
# still requires paired contextual evidence; these are not keyword-only rules.
_IF_TERMS = {
    "finance_status": (
        "debited", "credited", "payment successful", "payment received",
        "transaction successful", "amount paid", "invoice generated",
    ),
    "finance_context": (
        "amount", "account", "transaction", "payment", "invoice",
        "balance", "upi",
    ),
    "promotion_offer": (
        "discount", "special offer", "cashback", "free trial",
        "exclusive offer", "limited time", "upgrade to premium",
        "coupon", "sale",
    ),
    "promotion_action": (
        "shop", "subscribe", "purchase", "save", "claim", "upgrade",
        "offer", "buy", "apply",
    ),
    "support_case": (
        "support ticket", "service request", "your complaint",
        "reported issue", "support request", "case number",
    ),
    "support_status": (
        "resolved", "assistance", "investigating", "acknowledged",
        "response", "status",
    ),
    "event_purpose": (
        "invited", "invitation", "webinar", "conference", "workshop",
        "seminar", "event registration",
    ),
    "event_detail": (
        "venue", "rsvp", "register", "attend", "event date",
        "registration confirmed",
    ),
    "job_context": (
        "job application", "interview", "job opportunity", "employment offer",
        "recruitment", "job opening",
    ),
    "job_detail": (
        "candidate", "position", "resume", "hiring", "recruiter",
        "application status",
    ),
    "newsletter_cadence": (
        "weekly digest", "monthly newsletter", "daily digest",
        "weekly roundup", "newsletter", "this week's edition",
    ),
    "newsletter_content": (
        "articles", "edition", "highlights", "latest news", "stories", "updates",
    ),
    "business_purpose": (
        "project update", "team meeting", "business meeting", "client meeting",
        "quarterly report", "meeting agenda",
    ),
    "business_context": (
        "team", "project", "department", "client", "management", "company",
    ),
    "personal_greeting": (
        "how are you", "miss you", "hope you are doing well", "see you soon",
        "happy birthday",
    ),
    "personal_context": (
        "family", "friend", "catch up", "take care", "thinking of you",
    ),
    "personal_exclusions": (
        "unsubscribe", "special offer", "marketing campaign", "automated message",
    ),
    "reminder_purpose": (
        "friendly reminder", "gentle reminder", "this is a reminder",
        "payment due", "due date", "appointment reminder",
    ),
    "reminder_context": (
        "upcoming", "scheduled", "pending", "deadline", "tomorrow", "due", "attend",
    ),
    "travel_confirmation": (
        "booking confirmed", "reservation confirmed", "booking reference",
        "flight confirmation", "ticket confirmed", "pnr",
    ),
    "travel_detail": (
        "flight", "hotel", "train", "bus", "departure", "arrival",
        "check-in", "passenger", "itinerary",
    ),
}


def _has_confirmed_requested_account_service_change(text: str) -> bool:
    """Require a requested change, its acceptance, and a concrete activation state."""
    for change in _REQUESTED_ACCOUNT_SERVICE_CHANGE.finditer(text):
        window_start = max(0, change.start() - 100)
        window_end = min(len(text), change.end() + 420)
        window = text[window_start:window_end]
        accepted = bool(_SERVICE_REQUEST_ACCEPTED.search(window))
        activation = bool(
            _SERVICE_ACTIVATION_STATUS.search(window)
            or _REQUESTED_SERVICE_CHANGE_PROGRESS.search(window)
        )
        if accepted and activation:
            return True
    return False


def _contains_any(text: str, terms: Iterable[str]) -> bool:
    return any(
        re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", text, re.I)
        for term in terms
    )


def _has_financial_product_marketing(subject: str, body: str) -> bool:
    """Recognize an actionable credit or loan campaign, not a financial event."""
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{clean_subject}\n{clean_body}"
    if not (
        _FINANCIAL_PRODUCT.search(text)
        and (_FINANCIAL_PRODUCT_OFFER.search(text) or _FINANCIAL_PRODUCT_CONCRETE_DETAIL.search(text))
        and _FINANCIAL_PRODUCT_ACTION.search(text)
    ):
        return False
    product_spans = [match.span() for match in _FINANCIAL_PRODUCT.finditer(text)]
    offer_spans = [
        match.span()
        for pattern in (_FINANCIAL_PRODUCT_OFFER, _FINANCIAL_PRODUCT_CONCRETE_DETAIL)
        for match in pattern.finditer(text)
    ]
    action_spans = [match.span() for match in _FINANCIAL_PRODUCT_ACTION.finditer(text)]
    return any(
        max(product[1], offer[1], action[1]) - min(product[0], offer[0], action[0]) <= 360
        for product in product_spans
        for offer in offer_spans
        for action in action_spans
    )


def _has_subscription_campaign(text: str) -> bool:
    """Require a plan, an explicit commercial action, and a concrete benefit/term."""
    if _PROMOTIONAL_TUTORIAL_FRAME.search(text):
        return False
    plan = list(_SUBSCRIPTION_PLAN_CONTEXT.finditer(text))
    actions = []
    for action in _SUBSCRIPTION_COMMERCIAL_ACTION.finditer(text):
        if action.group(0).casefold() == "get":
            left = text[max(0, action.start() - 40):action.start()]
            right = text[action.end():action.end() + 70]
            if (
                _NONCOMMERCIAL_GET_CONTEXT.search(left)
                or not _DIRECT_SUBSCRIPTION_GET_ACTION.match(text, action.start())
                or re.match(r"\s*(?:in|from|with|for)\b", right, re.I)
            ):
                continue
        actions.append(action)
    details = [
        match
        for pattern in (_SUBSCRIPTION_DURATION_OR_PRICE, _SUBSCRIPTION_CONCRETE_BENEFIT)
        for match in pattern.finditer(text)
    ]
    return any(
        max(plan_match.end(), action.end(), detail.end())
        - min(plan_match.start(), action.start(), detail.start()) <= 360
        for plan_match in plan for action in actions for detail in details
    )


def _has_alternative_service_campaign(text: str) -> bool:
    """Identify an explicit cross-promotion without trusting a sender identity."""
    return bool(
        _ALTERNATIVE_SERVICE_CONTEXT.search(text)
        and _ALTERNATIVE_SERVICE_PROMO_FRAME.search(text)
    )


def _has_service_feature_campaign(text: str) -> bool:
    """Require a marketed feature, commercial adoption action, and service context."""
    if _PROMOTIONAL_TUTORIAL_FRAME.search(text):
        return False
    feature_context = bool(
        re.search(r"\b(?:new|popular|premium|exclusive)\s+feature\b|\bfeature\s+update\b", text, re.I)
        or _HYBRID_PROMOTION_OFFER.search(text)
    )
    commercial_action = bool(
        re.search(r"\b(?:try|activate|upgrade|unlock|get|start\s+using|subscribe)\b", text, re.I)
    )
    product_context = bool(
        re.search(r"\b(?:app|application|service|platform|tool|software|plan|product|subscription)\b", text, re.I)
    )
    return feature_context and commercial_action and product_context


def _has_explicit_marketing_cta(subject: str, body: str) -> bool:
    """Require offer, action, and product/service evidence in one content block."""
    for block in (subject, body):
        clauses = [part.strip() for part in re.split(r"[.!?;\n|]+", block) if part.strip()]
        for clause in clauses:
            has_offer = any(pattern.search(clause) for pattern in (
                _PROMOTION_MARKER_RE, _PROMO_CUE, _V2_PROMO_OFFER, _HYBRID_PROMOTION_OFFER,
            ))
            has_object = bool(_PROMOTION_OBJECT_RE.search(clause) or _HYBRID_PROMOTION_OBJECT.search(clause))
            if has_offer and has_object and _CLEAR_PROMOTIONAL_PURCHASE_ACTION.search(clause):
                return True
    return False


def _has_storage_upgrade_campaign(subject: str, body: str) -> bool:
    """Require an explicit paid storage offer, not a policy or quota action."""
    text = f"{subject}\n{body}"
    return bool(
        _STORAGE_UPGRADE_CONTEXT.search(text)
        and _STORAGE_CAPACITY_OR_PAID_PLAN.search(text)
        and re.search(r"\b(?:upgrade|buy|subscribe|get\s+more|expand)\b", text, re.I)
        and _STORAGE_PAID_OFFER_DETAIL.search(text)
    )


def _is_completed_order_payment_receipt(text: str) -> bool:
    """Recognize paid-order totals while excluding unpaid delivery collection."""
    return bool(
        _ORDER_STATUS_CONTEXT.search(text)
        and _ITEMIZED_ORDER_RECEIPT_CONTEXT.search(text)
        and _ORDER_TOTAL_PAID_FIELD.search(text)
        and not _is_unpaid_cash_on_delivery_order(text)
    )


def _has_independent_financial_evidence(text: str) -> bool:
    """Require an actual financial event/document, not just plan prices or totals."""
    if _is_completed_wallet_cashback(text):
        return True
    if _is_completed_order_payment_receipt(text):
        return True
    has_topic = bool(_FINANCIAL_TOPIC.search(text))
    if has_topic and _COMPLETED_FINANCIAL_EVENT.search(text):
        return True
    if _PENDING_PAYMENT.search(text) and re.search(
        r"\b(?:invoice|bill|installment|payment|statement)\b", text, re.I,
    ):
        return True
    has_document = bool(_FINANCIAL_DOCUMENT_CONTEXT.search(text))
    has_document_detail = bool(re.search(
        r"\b(?:number|no\.?|reference|issued|generated|attached|available|"
        r"amount|payment|paid|balance|due)\b", text, re.I,
    ))
    return has_topic and has_document and has_document_detail


def _is_completed_wallet_cashback(text: str) -> bool:
    """Recognize a completed wallet/reward credit with a reported balance."""
    return bool(
        (
            _COMPLETED_WALLET_CASHBACK.search(text)
            and _WALLET_BALANCE_STATUS.search(text)
        )
        or _is_completed_monetary_reward_balance_update(text)
    )


def _is_completed_monetary_reward_balance_update(text: str) -> bool:
    """Require a completed reward earning, monetary balance, and reward context."""
    return bool(
        _COMPLETED_EARNED_MONETARY_REWARD.search(text)
        and _UPDATED_MONETARY_REWARD_BALANCE.search(text)
        and _REWARD_CREDIT_CONTEXT.search(text)
    )


def _has_active_contest_campaign(subject: str, body: str) -> bool:
    """Require an organized contest/giveaway, entry action, and stated prize."""
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    content = f"{html.unescape(clean_poc4_text(subject)).casefold()}\n{clean_body}"
    return bool(
        (_CONTEST_OR_GIVEAWAY_FRAME.search(content) or _ENTRY_TO_WIN_FRAME.search(content))
        and _CONTEST_ENTRY_ACTION.search(content)
        and _CONTEST_PRIZE_EVIDENCE.search(content)
    )


def _has_app_product_campaign(subject: str, body: str) -> bool:
    """Recognize app adoption marketing only when the app has concrete value."""
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{html.unescape(clean_poc4_text(subject)).casefold()}\n{clean_body}"
    return bool(
        _APP_DOWNLOAD_ACTION.search(text)
        and _APP_PRODUCT_VALUE.search(text)
        and re.search(r"\b(?:app|application|mobile)\b", text, re.I)
    )


def _has_product_feature_launch_campaign(subject: str, body: str) -> bool:
    """Recognize a product feature/release campaign with a concrete adoption action."""
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{html.unescape(clean_poc4_text(subject)).casefold()}\n{clean_body}"
    action = bool(_PRODUCT_FEATURE_ADOPTION_ACTION.search(text))
    explicit_feature_launch = bool(
        _PRODUCT_FEATURE_LAUNCH.search(text)
        and _PRODUCT_FEATURE_VALUE.search(text)
        and action
    )
    adoption_action = bool(
        re.search(
            r"\b(?:try|explore|discover|download|install|get\s+started|"
            r"start\s+(?:creating|editing|using)|see\s+what['’]s\s+new)\b", text, re.I
        )
    )
    product_release_adoption = bool(
        _PRODUCT_RELEASE_CONTEXT.search(text)
        and _PRODUCT_RELEASE_VALUE.search(text)
        and adoption_action
    )
    capability_adoption = bool(
        _PRODUCT_CAPABILITY_USE.search(text)
        and adoption_action
        and not _PROMOTIONAL_TUTORIAL_FRAME.search(text)
    )
    return explicit_feature_launch or product_release_adoption or capability_adoption


def _has_education_course_marketing(subject: str, body: str) -> bool:
    """Require a marketed course/credential offer and an action to take it up."""
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{clean_subject}\n{clean_body}"
    if not _EDUCATION_LEARNING_CONTEXT.search(text):
        return False
    # A welcome/onboarding message can link to a course without marketing a
    # course offer. Keep its account purpose unless the content is a distinct
    # course campaign outside the onboarding flow.
    if _ACCOUNT_ONBOARDING_EVENT.search(text):
        return False
    frames = list(_EDUCATION_COURSE_MARKETING_FRAME.finditer(text))
    frames.extend(_EDUCATION_COURSE_SKILL_BENEFIT.finditer(text))
    actions = list(_EDUCATION_COURSE_MARKETING_ACTION.finditer(text))
    return any(
        max(frame.end(), action.end()) - min(frame.start(), action.start()) <= 240
        for frame in frames for action in actions
    )


def _has_substantive_editorial_content(subject: str, body: str) -> bool:
    """Require a digest or actual listed recommendations before Newsletter co-labeling."""
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{html.unescape(clean_poc4_text(subject)).casefold()}\n{clean_body}"
    action = bool(
        _EDITORIAL_CONTENT_ACTION.search(clean_body)
        or _EDITORIAL_READ_LISTEN_ACTION.search(clean_body)
    )
    item_count = len(list(_EDITORIAL_ITEM.finditer(clean_body)))
    digest_frame = bool(
        _EDITORIAL_DIGEST_FRAME.search(text)
        or _NEWSLETTER_CADENCE.search(text)
    )
    if _EDITORIAL_DIGEST_FRAME.search(text) and item_count >= 2:
        return True
    normalized_subject = html.unescape(clean_poc4_text(subject)).casefold()
    topic_count = len(list(_EDITORIAL_SUBJECT_TOPIC.finditer(normalized_subject)))
    if (
        topic_count >= 2
        and re.search(r"[,;]|\band\b", normalized_subject, re.I)
        and _EDITORIAL_SUBJECT_RECOMMENDATION_FRAME.search(normalized_subject)
        and _EDITORIAL_READ_LISTEN_ACTION.search(clean_body)
        and (
            _EDITORIAL_ITEM_CONTEXT.search(clean_body)
            or _EDITORIAL_SUBJECT_TOPIC.search(clean_body)
            or re.search(r"\btop\s+pins?\b", clean_body, re.I)
        )
    ):
        return True
    # A paid feature notice can mention playlists or stories without actually
    # curating them. For a non-digest recommendation email, require repeated,
    # visibly titled entries rather than generic mentions of content types.
    playlist_entry_count = len(list(re.finditer(
        r"\bplaylist\s+(?:cover|\d+)\b", clean_body, re.I,
    )))
    return bool(
        playlist_entry_count >= 2
        and _CURATED_PLAYLIST_RECOMMENDATION.search(text)
        and _EDITORIAL_READ_LISTEN_ACTION.search(clean_body)
    )


def _is_single_post_activity_notice(subject: str, body: str) -> bool:
    """Identify an individual new-post alert, not an editorial digest item."""
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    return bool(
        re.search(r"\b(?:read\s+)?a\s+new\s+(?:story|post|chapter)\s+from\b", clean_subject)
        and _SINGLE_CONTENT_ACTIVITY_ALERT.search(clean_body)
        and _SINGLE_CONTENT_ACTIVITY_DETAIL.search(clean_body)
        and _EDITORIAL_READ_LISTEN_ACTION.search(clean_body)
        and not _EDITORIAL_DIGEST_FRAME.search(clean_body)
    )


def _is_service_welcome_onboarding(subject: str, body: str) -> bool:
    """Require a welcome/get-started frame and multiple concrete setup tasks."""
    text = f"{html.unescape(clean_poc4_text(subject))}\n{html.unescape(clean_poc4_text(body))}"
    setup_tasks = list(_SERVICE_ONBOARDING_TASK.finditer(text))
    return bool(_SERVICE_WELCOME_FRAME.search(text) and len(setup_tasks) >= 2)


def _is_account_activity_recap(subject: str, body: str) -> bool:
    """Identify personalized service activity summaries with actual account metrics."""
    text = f"{html.unescape(clean_poc4_text(subject))}\n{html.unescape(clean_poc4_text(body))}"
    return bool(
        _ACCOUNT_ACTIVITY_RECAP.search(text)
        and _ACCOUNT_ACTIVITY_METRICS.search(text)
        and re.search(r"\b(?:your|you)\b", text, re.I)
    )


def _is_unpaid_cash_on_delivery_order(text: str) -> bool:
    """Identify an order payable on delivery with no payment collected yet."""
    return bool(
        _ORDER_STATUS_CONTEXT.search(text)
        and _ORDER_REFERENCE.search(text)
        and re.search(r"\b(?:cash\s+on\s+delivery|\bcod\b)", text, re.I)
        and (_ZERO_PAID_TODAY.search(text) or _COD_PAYMENT_DUE_AT_DELIVERY.search(text))
    )


def _has_commercial_ride_service_campaign(subject: str, body: str) -> bool:
    """Detect ride-service marketing from service value and a connected CTA."""
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{clean_subject}\n{clean_body}"

    # A structured confirmation belongs to Travel and Bookings, not this
    # campaign rule. A vague subject alone is not sufficient booking evidence.
    has_booking_details = bool(
        _V2_BOOKING_REFERENCE.search(text)
        or (_TRAVEL_CONFIRMED.search(text) and _V2_TRAVEL_BODY.search(clean_body))
    )
    if has_booking_details:
        return False

    contexts = list(_RIDE_SERVICE_CAMPAIGN_CONTEXT.finditer(text))
    values = list(_RIDE_SERVICE_CAMPAIGN_VALUE.finditer(text))
    actions = list(_RIDE_SERVICE_ADOPTION_ACTION.finditer(text))
    return any(
        max(context.end(), value.end(), action.end())
        - min(context.start(), value.start(), action.start()) <= 520
        for context in contexts
        for value in values
        for action in actions
    )


def _has_commercial_travel_campaign(subject: str, body: str) -> bool:
    """Require a travel-service object, explicit booking action, and campaign frame."""
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{clean_subject}\n{clean_body}"
    travel_object = bool(_TRAVEL_OBJECT.search(text) or _V2_TRAVEL_OBJECT.search(text))
    action = bool(_TRAVEL_COMMERCIAL_ACTION.search(text))
    campaign_frame = bool(
        _TRAVEL_CAMPAIGN_FRAME.search(text)
        or (_SPONSORED_SUBJECT_MARKER.search(clean_subject) and action)
    )
    return travel_object and action and campaign_frame


def _has_meaningful_promotional_context(subject: str, body: str) -> bool:
    """Require a connected offer, commercial action, and product/service.

    Common unsubscribe and policy footer sections are excluded from the body
    evidence so boilerplate cannot create a Promotions label on a transaction
    or account notice.
    """
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    if _EXPLICIT_FICTIONAL_PROMOTION.search(f"{clean_subject}\n{clean_body}"):
        return False
    # A "view in browser" link may lead the visible HTML rather than mark a
    # footer. Check this narrow storage upsell before footer trimming.
    if _has_storage_upgrade_campaign(clean_subject, clean_body):
        return True
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    full_text = f"{clean_subject}\n{clean_body}"
    if _has_active_contest_campaign(clean_subject, clean_body):
        return True
    if _has_app_product_campaign(clean_subject, clean_body):
        return True
    if _has_product_feature_launch_campaign(clean_subject, clean_body):
        return True
    if _has_education_course_marketing(clean_subject, clean_body):
        return True
    if _has_event_ticket_promotion(clean_subject, clean_body):
        return True
    if _has_membership_upgrade_promotion(full_text):
        return True
    # Purchase receipts and service-plan activation notices may mention a
    # coupon, plan price, or benefits as transaction details. Do not turn those
    # details into a marketing label without a separate purchase CTA.
    transactional_order = bool(
        _ORDER_REFERENCE.search(full_text)
        and _ORDER_STATUS_CONTEXT.search(full_text)
        and _ITEMIZED_ORDER_RECEIPT_CONTEXT.search(clean_body)
    )
    service_plan_activation = bool(_SERVICE_PLAN_ACTIVATION_CONTEXT.search(full_text))
    if (
        (transactional_order or service_plan_activation)
        and not _has_explicit_marketing_cta(clean_subject, clean_body)
    ):
        return False
    # Research and feedback requests can contain generic verbs such as
    # "offers" or "get" near service descriptions. They are not marketing
    # campaigns unless explicit commercial offer evidence is also present.
    if (
        _NONCOMMERCIAL_RESEARCH_CONTEXT.search(full_text)
        and not _EXPLICIT_COMMERCIAL_CAMPAIGN.search(full_text)
    ):
        return False
    if _has_commercial_ride_service_campaign(clean_subject, clean_body):
        return True
    if _has_commercial_travel_campaign(clean_subject, clean_body):
        return True
    if _has_financial_product_marketing(clean_subject, clean_body):
        return True
    if (
        _has_subscription_campaign(full_text)
        or _has_alternative_service_campaign(full_text)
        or _has_service_feature_campaign(full_text)
    ):
        return True

    cue_patterns = (
        _PROMOTION_MARKER_RE, _PROMO_CUE, _V2_PROMO_OFFER,
        _HYBRID_PROMOTION_OFFER,
    )

    def cue_matches(value: str):
        negated = [match.span() for match in _NEGATED_PROMOTION_CUE.finditer(value)]
        academic = [match.span() for match in _ACADEMIC_PROMOTION_CONTEXT.finditer(value)]
        for pattern in cue_patterns:
            for match in pattern.finditer(value):
                start, end = match.span()
                if any(left <= start and end <= right for left, right in negated):
                    continue
                if (
                    match.group(0).casefold() in {"promotion", "promoted"}
                    and any(start < right and end > left for left, right in academic)
                ):
                    continue
                yield match

    def has_cue(value: str) -> bool:
        return next(cue_matches(value), None) is not None

    def has_object(value: str) -> bool:
        return bool(_PROMOTION_OBJECT_RE.search(value) or _HYBRID_PROMOTION_OBJECT.search(value))

    subject_clauses = [
        part.strip() for part in re.split(r"[.!?;\n]+", clean_subject) if part.strip()
    ]
    body_clauses = [
        part.strip() for part in re.split(r"[.!?;\n]+", clean_body) if part.strip()
    ]
    subject_has_offer_and_object = any(
        has_cue(part) and has_object(part) for part in subject_clauses
    )
    subject_has_cue = any(has_cue(part) for part in subject_clauses)
    subject_has_object = any(has_object(part) for part in subject_clauses)

    for clause in body_clauses:
        action = bool(_HYBRID_PROMOTION_ACTION.search(clause))
        product_or_service = has_object(clause)
        cue = has_cue(clause)
        if cue and action and product_or_service:
            return True
        if action and product_or_service and (cue or subject_has_cue):
            return True
        if action and subject_has_offer_and_object:
            return True
        if cue and action and subject_has_object:
            return True

    # Promotional copy often puts the offer, action, and service in adjacent
    # blocks. Accept connected evidence within a bounded span while keeping
    # the footer excluded above.
    connected_text = f"{clean_subject}\n{clean_body}"
    cue_spans = [match.span() for match in cue_matches(connected_text)]
    action_spans = [
        match.span() for match in _HYBRID_PROMOTION_ACTION.finditer(connected_text)
    ]
    object_spans = [
        match.span()
        for pattern in (_PROMOTION_OBJECT_RE, _HYBRID_PROMOTION_OBJECT)
        for match in pattern.finditer(connected_text)
    ]
    max_evidence_span = 280
    for cue_start, cue_end in cue_spans:
        for action_start, action_end in action_spans:
            for object_start, object_end in object_spans:
                starts = (cue_start, action_start, object_start)
                ends = (cue_end, action_end, object_end)
                if max(ends) - min(starts) <= max_evidence_span:
                    return True
    return False


def _is_genuine_personal_correspondence(subject: str, body: str) -> bool:
    """Require relational context and direct personal communication, excluding campaigns."""
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    has_bulk_footer = bool(footer)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{clean_subject}\n{clean_body}"
    if not (
        _PERSONAL_RELATION.search(text)
        and _PERSONAL_DIRECT_SIGNAL.search(text)
    ):
        return False
    if (
        has_bulk_footer
        or _V2_PERSONAL_EXCLUSION.search(text)
        or _has_meaningful_promotional_context(clean_subject, clean_body)
        or _has_commercial_ride_service_campaign(clean_subject, clean_body)
    ):
        return False
    return True


def _has_independent_commercial_offer(subject: str, body: str) -> bool:
    """Separate a real commercial offer from incidental product/policy wording."""
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{clean_subject}\n{clean_body}"
    if _EXPLICIT_FICTIONAL_PROMOTION.search(text):
        return False
    if (
        _is_account_data_policy_notice(text)
        and _STORAGE_UPGRADE_CONTEXT.search(text)
        and not _STORAGE_PAID_OFFER_DETAIL.search(text)
    ):
        return False
    if not _has_meaningful_promotional_context(clean_subject, clean_body):
        return False
    return bool(
        _EXPLICIT_COMMERCIAL_CAMPAIGN.search(text)
        or _has_financial_product_marketing(clean_subject, clean_body)
        or _has_membership_upgrade_promotion(text)
        or _has_storage_upgrade_campaign(clean_subject, clean_body)
        or _has_app_product_campaign(clean_subject, clean_body)
        or _has_product_feature_launch_campaign(clean_subject, clean_body)
        or re.search(
            r"\b(?:premium|paid|subscription|membership)\b[^.!?\n]{0,90}"
            r"\b(?:upgrade|offer|trial|discount|price|pricing|months? free)\b|"
            r"\b(?:upgrade|offer|trial|discount|price|pricing|months? free)\b"
            r"[^.!?\n]{0,90}\b(?:premium|paid|subscription|membership)\b",
            text, re.I,
        )
    )


def _has_membership_upgrade_promotion(text: str) -> bool:
    """Require membership onboarding, a concrete upgrade benefit, and CTA."""
    welcome = _MEMBERSHIP_WELCOME.search(text)
    offer = _MEMBERSHIP_UPGRADE_BENEFIT.search(text)
    actions = list(_MEMBERSHIP_UPGRADE_ACTION.finditer(text))
    if not (welcome and offer and actions):
        return False
    # Keep the membership benefit and commercial action connected; an unrelated
    # footer or distant plan mention must not turn account onboarding into an ad.
    return any(
        max(action.end(), offer.end()) - min(action.start(), offer.start()) <= 320
        for action in actions
    )


def _is_explicit_simulated_account_event(subject: str, body: str) -> bool:
    """Identify a disclosed simulation of an account/security event for POC4."""
    text = f"{clean_poc4_text(subject)}\n{clean_poc4_text(body)}"
    return bool(
        _EXPLICIT_SECURITY_SIMULATION.search(text)
        and _SIMULATED_ACCOUNT_EVENT_CONTEXT.search(text)
    )


def _order_evidence_text(text: str) -> str:
    """Remove departmental role signatures before matching order lifecycle state."""
    return _ORDER_PROCESSING_ROLE_SIGNATURE.sub(" ", text)


def _is_account_service_notice_without_workplace_context(text: str) -> bool:
    """Spot consumer account/service notices that can contain incidental work terms."""
    storage_notice = bool(
        _ACCOUNT_STORAGE_USAGE_STATUS.search(text)
        and _ACCOUNT_STORAGE_IMPACT.search(text)
    )
    policy_notice = _is_account_data_policy_notice(text)
    return bool(
        (storage_notice or policy_notice)
        and not _WORKPLACE_SPECIFIC_CONTEXT.search(text)
    )


def _is_account_data_policy_notice(text: str) -> bool:
    """Detect an actual account/privacy/data policy change with user impact."""
    footer = _PROMOTIONAL_FOOTER_START.search(text)
    if footer and footer.start() >= max(160, int(len(text) * 0.75)):
        text = text[:footer.start()]
    legacy_policy_notice = bool(
        _SERVICE_POLICY_CHANGE.search(text) and _SERVICE_POLICY_IMPACT.search(text)
    )
    topics = list(_ACCOUNT_DATA_POLICY_TOPIC.finditer(text))
    changes = list(_ACCOUNT_DATA_POLICY_CHANGE.finditer(text))
    impacts = list(_ACCOUNT_DATA_POLICY_IMPACT.finditer(text))
    account_data_policy_notice = any(
        max(topic.end(), change.end(), impact.end())
        - min(topic.start(), change.start(), impact.start()) <= 280
        for topic in topics for change in changes for impact in impacts
    )
    return legacy_policy_notice or account_data_policy_notice


def _is_periodic_service_policy_obligation_notice(text: str) -> bool:
    """Detect a service-policy notice that states terms and user obligations.

    A reminder or policy keyword alone is not enough. Require policy/terms,
    compliance or continued-use language, and a periodic or mandatory service
    notice frame so ordinary personal, payment, and appointment reminders do
    not become account notifications.
    """
    return bool(
        _SERVICE_TERMS_OR_POLICY.search(text)
        and _SERVICE_POLICY_USER_OBLIGATION.search(text)
        and _SERVICE_POLICY_NOTICE_FRAME.search(text)
    )


def _is_product_adoption_tutorial(subject: str, body: str) -> bool:
    """Identify an instructional product workflow with an adoption action.

    The combination distinguishes a service tutorial from workplace messages
    about a real shared artifact. A direct collaboration event is handled
    separately and may still justify Business.
    """
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{clean_subject}\n{clean_body}"
    return bool(
        _PRODUCT_ADOPTION_TUTORIAL_FRAME.search(text)
        and _PRODUCT_ADOPTION_WORKFLOW.search(text)
        and _PRODUCT_ADOPTION_WORKFLOW_ACTION.search(text)
        and _PRODUCT_ADOPTION_DEVELOPER_CONTEXT.search(text)
    )


def _has_direct_shared_work_activity(text: str) -> bool:
    """Require an actual sharing, assignment, review, or comment event."""
    return bool(_DIRECT_SHARED_WORK_ACTIVITY.search(text))


def _product_tutorial_business_is_unsupported(
    subject: str, body: str, business_reasons: Iterable[str]
) -> bool:
    """Return true when Business rests only on tutorial wording as a work artifact."""
    if not _is_product_adoption_tutorial(subject, body):
        return False
    text = f"{html.unescape(clean_poc4_text(subject))}\n{html.unescape(clean_poc4_text(body))}"
    if _has_direct_shared_work_activity(text):
        return False
    reasons = [str(reason) for reason in business_reasons]
    return not reasons or all(
        "RULE_BUSINESS_SHARED_WORK_ARTIFACT_WITH_COLLABORATION_ACTION" in reason
        for reason in reasons
    )


def _has_challenge_timeline_participation(text: str) -> bool:
    """Recognize a competition/hackathon campaign with both a timeline and entry action."""
    kinds = list(_TIMELINED_CHALLENGE_KIND.finditer(text))
    schedules = list(_TIMELINED_CHALLENGE_SCHEDULE.finditer(text))
    actions = list(_TIMELINED_CHALLENGE_PARTICIPATION.finditer(text))
    return any(
        max(kind.end(), schedule.end(), action.end())
        - min(kind.start(), schedule.start(), action.start()) <= 300
        for kind in kinds for schedule in schedules for action in actions
    )


def _has_scheduled_event_evidence(text: str) -> bool:
    """Require independent event context plus program, timing and participation.

    A stray date, course mention, RSVP link, or a product update's generic
    session list is not enough. Scheduled learning qualifies only when the
    copy describes a live or interactive session with a date and participation
    action.
    """
    programs = list(_EVENT_PROGRAM_DETAIL.finditer(text))
    dates = list(_EVENT_DATE.finditer(text))
    actions = list(_EVENT_REGISTRATION_ACTION.finditer(text))
    explicit_event_context = bool(
        _ORGANIZED_EVENT.search(text)
        or _V2_EVENT_KIND.search(text)
        or _ADDITIONAL_EVENT_KIND.search(text)
        or _ONLINE_EVENT_PREVIEW.search(text)
        or _FORMAL_EVENT_PROGRAM_CONTEXT.search(text)
    )
    scheduled_learning_event = bool(
        _EDUCATION_LEARNING_CONTEXT.search(text)
        and _SCHEDULED_LEARNING_EVENT.search(text)
        and dates
        and actions
        and (_SCHEDULED_EVENT_TIME.search(text) or _JOIN_EVENT_ON_DATE.search(text))
    )
    event_listing = bool(
        _EVENT_LISTING_FRAME.search(text)
        and dates
        and actions
        and _EVENT_PROGRAM_DETAIL.search(text)
    )
    dated_schedule = any(
        max(program.end(), date.end(), action.end())
        - min(program.start(), date.start(), action.start()) <= 520
        and abs(program.start() - date.start()) <= 300
        for program in programs for date in dates for action in actions
    )
    online_preview = bool(
        _ONLINE_EVENT_PREVIEW.search(text)
        and _ONLINE_EVENT_PROGRAM.search(text)
        and _EVENT_REGISTRATION_ACTION.search(text)
    )
    return bool(
        (explicit_event_context and (dated_schedule or online_preview))
        or scheduled_learning_event
        or event_listing
    )


def _has_event_ticket_promotion(subject: str, body: str) -> bool:
    """Require a genuine event plus ticket-purchase or commercial attendance copy."""
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    text = f"{clean_subject}\n{clean_body}"
    event_context = bool(
        _LIVE_PERFORMANCE_CONTEXT.search(text)
        or _ORGANIZED_EVENT.search(text)
        or _ADDITIONAL_EVENT_KIND.search(text)
        or _EVENT_LISTING_FRAME.search(text)
    )
    event_details = bool(
        _LIVE_PERFORMANCE_DETAILS.search(text)
        or _UPCOMING_EVENT_CONTENT.search(text)
        or (_EVENT_DATE.search(text) and _EVENT_PROGRAM_DETAIL.search(text))
    )
    direct_ticket_action = bool(_EVENT_TICKET_PURCHASE_ACTION.search(text))
    campaign_copy = bool(
        _EVENT_ATTENDANCE_PROMO_FRAME.search(text)
        and re.search(r"\b(?:get|see|attend|book|buy|register|join)\b", text, re.I)
    )
    return event_context and event_details and (direct_ticket_action or campaign_copy)


def _add_rule_evidence(
    evidence: dict[str, list[str]], category: str, reason: str,
) -> None:
    reasons = evidence.setdefault(category, [])
    if reason not in reasons:
        reasons.append(reason)


def _record_rule(
    evidence: dict[str, list[str]], triggered: list[str], category: str,
    rule_id: str, reason: str,
) -> None:
    """Record a category reason and a stable ID for one independent rule."""
    _add_rule_evidence(evidence, category, f"{rule_id}: {reason}")
    if rule_id not in triggered:
        triggered.append(rule_id)


def _apply_v2_rules(
    subject: str, body: str, text: str,
    evidence: dict[str, list[str]], triggered: list[str],
) -> None:
    """Apply Version 2 contextual rules to already-cleaned text inputs."""
    amount = bool(_V2_AMOUNT.search(text))
    date = bool(_V2_DATE.search(text))
    ticket_number = bool(_V2_TICKET_NUMBER.search(text))
    booking_reference = bool(_V2_BOOKING_REFERENCE.search(text))
    discount = bool(_V2_DISCOUNT.search(text))

    financial_status = bool(_V2_FINANCE_STATUS.search(text))
    financial_context = bool(_V2_FINANCE_CONTEXT.search(text))
    if amount and financial_status:
        _record_rule(
            evidence, triggered, "Finance and Bills",
            "RULE_V2_FINANCE_AMOUNT_WITH_SETTLEMENT_STATUS",
            "Currency amount paired with a completed transaction or payment status",
        )
    if _V2_TRANSACTION_SUBJECT.search(subject) and financial_context:
        _record_rule(
            evidence, triggered, "Finance and Bills",
            "RULE_V2_FINANCE_TRANSACTION_SUBJECT_WITH_BODY_CONTEXT",
            "Financial document or transaction subject supported by matching body context",
        )
    if _V2_PAYMENT_RAIL.search(text) and amount and financial_status:
        _record_rule(
            evidence, triggered, "Finance and Bills",
            "RULE_V2_FINANCE_PAYMENT_RAIL_AMOUNT_AND_STATUS",
            "Payment rail, currency amount, and transaction status appear together",
        )

    # A percentage discount by itself can occur on a receipt. Keep this branch
    # contextual, and do not relabel a completed transaction as marketing.
    meaningful_promotion = _has_meaningful_promotional_context(subject, body)
    substantive_editorial = _has_substantive_editorial_content(subject, body)
    combined_text = f"{subject}\n{body}"
    if _has_storage_upgrade_campaign(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_PROMOTION_STORAGE_UPGRADE_WITH_CAPACITY_DETAIL",
            "A storage upgrade action is connected to paid plan or capacity details",
        )
    if _has_financial_product_marketing(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_PROMOTION_FINANCIAL_PRODUCT_WITH_ACTION_AND_TERMS",
            "Financial product marketing pairs an application/get action with a concrete approval, rate, EMI, or introductory-price detail",
        )
    if _has_subscription_campaign(combined_text):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_PROMOTION_SUBSCRIPTION_PLAN_WITH_TERM_OR_BENEFIT",
            "A subscription or plan has a commercial action and a concrete duration, price, or plan benefit",
        )
    if _has_alternative_service_campaign(combined_text):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_PROMOTION_ALTERNATIVE_SERVICE_INVITATION",
            "A promotional invitation connects an explicit try/join action to another service, app, site, or platform",
        )
    if _has_service_feature_campaign(combined_text):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_PROMOTION_FEATURE_CAMPAIGN_WITH_ADOPTION_ACTION",
            "A promoted product or service feature is paired with a concrete adoption action",
        )
    if discount and meaningful_promotion:
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_V2_PROMOTION_PERCENT_DISCOUNT",
            "Discount is connected to a commercial action and product or service",
        )
    if _V2_PROMO_OFFER.search(text) and meaningful_promotion:
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_V2_PROMOTION_OFFER_WITH_ACTION",
            "Premium, trial, or introductory offer paired with an engagement action",
        )
    if (
        _V2_PROMO_SUBJECT.search(subject)
        and _V2_PROMO_BODY_ACTION.search(body)
        and meaningful_promotion
    ):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_V2_PROMOTION_OFFER_SUBJECT_WITH_BODY_ACTION",
            "Promotional subject supported by a purchase or redemption action in the body",
        )
    if (
        _V2_LOAN_OFFER.search(text)
        and _V2_LOAN_DETAIL.search(text)
        and meaningful_promotion
    ):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_V2_FINANCIAL_PRODUCT_OFFER_WITH_TERMS",
            "Loan or card offer paired with application, rate, or eligibility terms",
        )

    if ticket_number and re.search(
        r"\b(?:support|issue|complaint|resolved|assistance|investigation)\b", text, re.I
    ):
        _record_rule(
            evidence, triggered, "Customer Support",
            "RULE_V2_SUPPORT_TRACKED_CASE_WITH_STATUS",
            "Structured ticket or case identifier paired with a support issue or status",
        )
    if _V2_SUPPORT_SUBJECT.search(subject) and _V2_SUPPORT_BODY.search(body):
        _record_rule(
            evidence, triggered, "Customer Support",
            "RULE_V2_SUPPORT_SUBJECT_WITH_BODY_WORKFLOW",
            "Support-oriented subject paired with issue or resolution details in the body",
        )
    if _V2_SUPPORT_PHRASE.search(text):
        _record_rule(
            evidence, triggered, "Customer Support",
            "RULE_V2_SUPPORT_EXPLICIT_SERVICE_RESPONSE",
            "Explicit complaint, issue-resolution, escalation, or support-response wording",
        )

    event_detail = bool(_V2_EVENT_DETAIL.search(text) or _V2_DATE.search(text))
    if _V2_EVENT_KIND.search(text) and event_detail:
        _record_rule(
            evidence, triggered, "Events and Invitations",
            "RULE_V2_EVENT_TYPE_WITH_DATE_OR_ATTENDANCE_DETAIL",
            "Organized event type paired with a date or attendance/registration detail",
        )
    if _V2_INVITATION.search(text) and _V2_INVITATION_CONTEXT.search(text):
        _record_rule(
            evidence, triggered, "Events and Invitations",
            "RULE_V2_INVITATION_WITH_ORGANIZED_EVENT_CONTEXT",
            "Invitation language paired with an organized-event detail",
        )
    if _V2_EVENT_SUBJECT.search(subject) and _V2_EVENT_BODY.search(body):
        _record_rule(
            evidence, triggered, "Events and Invitations",
            "RULE_V2_EVENT_SUBJECT_WITH_ATTENDANCE_BODY",
            "Event or registration subject supported by attendance information in the body",
        )

    academic_admission = bool(
        _V2_ACADEMIC_ADMISSION.search(text) and not _V2_TRUE_RECRUITMENT.search(text)
    )
    if not academic_admission:
        if _V2_JOB_SUBJECT.search(subject) and _V2_JOB_BODY.search(body):
            _record_rule(
                evidence, triggered, "Job Application",
                "RULE_V2_RECRUITMENT_SUBJECT_WITH_BODY_CONTEXT",
                "Recruitment subject paired with candidate, position, or employment details",
            )
        if _V2_JOB_PHRASE.search(text) and _V2_JOB_CONTEXT.search(text):
            _record_rule(
                evidence, triggered, "Job Application",
                "RULE_V2_APPLICATION_STATUS_WITH_EMPLOYMENT_CONTEXT",
                "Application or interview status paired with job or employment context",
            )
    elif "Job Application" in evidence:
        evidence.pop("Job Application", None)
        triggered.append("CONFLICT_V2_ACADEMIC_ADMISSION_NOT_RECRUITMENT")

    newsletter_promo_conflict = meaningful_promotion
    if not newsletter_promo_conflict:
        if _V2_NEWS_SUBJECT.search(subject) and _V2_NEWS_BODY.search(body):
            _record_rule(
                evidence, triggered, "Newsletter",
                "RULE_V2_NEWSLETTER_SUBJECT_WITH_CURATED_BODY",
                "Recurring publication subject paired with article or digest content",
            )
        if _V2_NEWS_PHRASE.search(text) and _V2_NEWS_ACTION.search(text):
            _record_rule(
                evidence, triggered, "Newsletter",
                "RULE_V2_RECOMMENDATION_DIGEST_WITH_CONTENT_ACTION",
                "Recurring recommendations or digest context paired with content navigation",
            )
        if _V2_NEWS_EDITION.search(text) and _V2_NEWS_CONTENT.search(text):
            _record_rule(
                evidence, triggered, "Newsletter",
                "RULE_V2_EDITION_WITH_INFORMATIONAL_CONTENT",
                "Publication edition paired with articles, news, stories, or highlights",
            )

    if _V2_BUSINESS_SUBJECT.search(subject) and _V2_BUSINESS_CONTEXT.search(body):
        _record_rule(
            evidence, triggered, "Business",
            "RULE_V2_BUSINESS_SUBJECT_WITH_WORK_CONTEXT",
            "Workplace or project subject supported by team or client context in the body",
        )
    if _V2_BUSINESS_PHRASE.search(text) and _V2_BUSINESS_ACTION.search(text):
        _record_rule(
            evidence, triggered, "Business",
            "RULE_V2_WORK_PRODUCT_WITH_ACTION",
            "Work deliverable or progress phrase paired with a professional action",
        )
    if _V2_BUSINESS_CORRESPONDENCE.search(text) and _V2_BUSINESS_DOCUMENT.search(text):
        _record_rule(
            evidence, triggered, "Business",
            "RULE_V2_PROFESSIONAL_CORRESPONDENCE_WITH_ARTIFACT",
            "Professional follow-up phrase paired with a work product or client artifact",
        )

    if (
        _V2_PERSONAL_CUES.search(text)
        and _V2_PERSONAL_CONTEXT.search(text)
        and _is_genuine_personal_correspondence(subject, body)
    ):
        _record_rule(
            evidence, triggered, "Personal",
            "RULE_V2_PERSONAL_MESSAGE_WITH_RELATIONSHIP_CONTEXT",
            "Personal conversation cue paired with friend or family context",
        )

    if _V2_REMINDER_SUBJECT.search(subject) and _V2_REMINDER_BODY.search(body):
        _record_rule(
            evidence, triggered, "Reminders",
            "RULE_V2_REMINDER_SUBJECT_WITH_PENDING_ACTION",
            "Reminder subject paired with a dated or pending obligation in the body",
        )
    if _V2_PAYMENT_DUE.search(text) and _V2_PAYMENT_ACTION.search(text):
        _record_rule(
            evidence, triggered, "Reminders",
            "RULE_V2_PAYMENT_DUE_WITH_REQUIRED_ACTION",
            "Explicit payment due status paired with a payment action or late-fee consequence",
        )
    if _V2_REMINDER_PHRASE.search(text) and (_V2_DATE.search(text) or _V2_REMINDER_DETAIL.search(text)):
        _record_rule(
            evidence, triggered, "Reminders",
            "RULE_V2_REMINDER_PHRASE_WITH_DATE_OR_OBLIGATION",
            "Reminder wording paired with a date or scheduled obligation",
        )
    if _V2_SUBSCRIPTION_EXPIRY.search(text) and _V2_RENEWAL_ACTION.search(text):
        _record_rule(
            evidence, triggered, "Reminders",
            "RULE_V2_SUBSCRIPTION_EXPIRY_WITH_RENEWAL_ACTION",
            "Subscription expiry or renewal status paired with a renewal action",
        )

    travel_object = bool(_V2_TRAVEL_OBJECT.search(text))
    if booking_reference and travel_object:
        _record_rule(
            evidence, triggered, "Travel and Bookings",
            "RULE_V2_BOOKING_REFERENCE_WITH_TRAVEL_CONTEXT",
            "Structured booking reference paired with a travel or passenger detail",
        )
    if _V2_TRAVEL_SUBJECT.search(subject) and _V2_TRAVEL_BODY.search(body):
        _record_rule(
            evidence, triggered, "Travel and Bookings",
            "RULE_V2_TRAVEL_SUBJECT_WITH_ITINERARY_DETAILS",
            "Travel booking subject supported by itinerary, passenger, or check-in details",
        )
    if _V2_TRAVEL_CHANGE.search(text) and _V2_TRAVEL_CONTEXT.search(text):
        _record_rule(
            evidence, triggered, "Travel and Bookings",
            "RULE_V2_TRAVEL_CHANGE_WITH_TRANSPORT_CONTEXT",
            "Travel booking cancellation or change paired with transport details",
        )

@lru_cache(maxsize=1)
def load_model_c_artifact() -> dict:
    """Load the frozen experiment artifact without fitting or changing it."""
    artifact = joblib.load(MODEL_C_PATH)
    required = {"word_vectorizer", "char_vectorizer", "model", "categories", "thresholds"}
    if not isinstance(artifact, dict) or not required.issubset(artifact):
        raise ValueError("Model C artifact is missing required inference fields")
    if artifact.get("uses_forced_best_label_fallback") is not False:
        raise ValueError("Model C artifact must retain its no-fallback behavior")
    return artifact


def _canon(category: object) -> str | None:
    raw = str(category)
    if raw in HYBRID_ONLY_CATEGORIES:
        return raw
    return POC4_CATEGORY_MAP.get(raw)


def _add(evidence: dict[str, list[str]], category: str, reason: str) -> None:
    evidence.setdefault(category, []).append(reason)


_C2_ACCOUNT_PROFILE_VERB = re.compile(
    r"\b(?:liked|likes|viewed|visited|followed|follow|mentioned|tagged|"
    r"matched|match(?:es|ed)?|interested|interest(?:ed)?|recommended|"
    r"connected|endorsed|commented|reacted|invited)\b", re.I
)
_C2_ACCOUNT_PROFILE_EVENT = re.compile(
    r"\b(?:someone|a member|another member|people|users?)\b[^.!?\n]{0,90}"
    r"\b(?:liked|viewed|visited|followed|matched|expressed interest|"
    r"showed interest|sent you a like|recommended you)\b[^.!?\n]{0,70}"
    r"\b(?:you|your profile|your photo|your prompt|your account)\b|"
    r"\b(?:your (?:profile|photo|prompt))\b[^.!?\n]{0,80}"
    r"\b(?:was liked|was viewed|received a like|got a new match|has a new match)\b|"
    r"\b(?:someone|a member|another member)\b[^.!?\n]{0,55}"
    r"\b(?:left|sent)\s+(?:you\s+)?(?:a\s+)?(?:like|interest|match)\b[^.!?\n]{0,60}"
    r"\b(?:your\s+)?(?:profile|photo|prompt|account)\b|"
    r"\b(?:you matched with|you have a new match|new match for you|"
    r"someone is interested in you|people interested in you)\b", re.I
)
_C2_ACCOUNT_PROFILE_OBJECT = re.compile(
    r"\b(?:your\s+)?(?:account|profile|photo|post|prompt|member page|"
    r"activity|preferences|settings?)\b|\byou\b", re.I
)
_C2_ACCOUNT_PROFILE_FRAME = re.compile(
    r"\b(?:activity|notification|alert|someone|people|member|profile|"
    r"new match|your account|your profile|based on your activity|"
    r"see who|view (?:the|your|their)|open (?:the )?app|sign in to view)\b", re.I
)
_C2_ACCOUNT_POLICY_TOPIC = re.compile(
    r"\b(?:privacy policy|data handling|data retention|terms of service|terms of use|"
    r"terms and conditions|community guidelines|service policy|account policy|"
    r"activity settings|personalization settings|purchase verification settings|"
    r"privacy settings|permission settings|storage policy|retention policy|"
    r"inactivity policy|data controls|personal data policy)\b", re.I
)
_C2_POLICY_CHANGE = re.compile(
    r"\b(?:changing|changed|updated|update|new|revised|will (?:be )?(?:changing|removed|limited)|"
    r"no longer|effective (?:on|from)|starting (?:on|from)|beginning (?:on|from)|"
    r"reduced|expires?|retained|retention period|moving to|migrat(?:e|ing|ed))\b", re.I
)
_C2_POLICY_ACCOUNT_IMPACT = re.compile(
    r"\b(?:your|account|profile|service|data|activity|settings?|files?|history|"
    r"content|information|access|permission|storage|deleted items?)\b", re.I
)
_C2_SETUP_SERVICE_CONTEXT = re.compile(
    r"\b(?:welcome(?:\s+aboard)?|getting started|setup|set up|onboard(?:ing)?|"
    r"account created|account is ready|new account|service is ready|"
    r"start using|begin using|workspace created|profile created|"
    r"migration|migrat(?:e|ing|ed)|move your (?:account|data|history)|"
    r"moved your (?:account|data|history|workspace|profile))\b", re.I
)
_C2_SETUP_ACTION_OR_STATE = re.compile(
    r"\b(?:sign\s*in|log\s*in|verify|activate|connect|authorize|complete|"
    r"finish|continue|start|begin|import|transfer|restore|keep|download|"
    r"choose|create|set up|update|confirm|ready|created|activated|pending)\b", re.I
)
_C2_VERIFICATION_AUTH_EVENT = re.compile(
    r"\b(?:verification|authorization|authori[sz]ation|permission|access)\b"
    r"[^.!?\n]{0,100}\b(?:requested|approved|granted|denied|completed|ready|"
    r"sent|required|connected|authorized|authorised|verified)\b|"
    r"\b(?:requested|approved|granted|denied|completed|ready|sent|required|"
    r"connected|authorized|authorised|verified)\b[^.!?\n]{0,100}"
    r"\b(?:verification|authorization|authori[sz]ation|permission|access)\b", re.I
)
_C2_ACCOUNT_STATUS = re.compile(
    r"\b(?:your (?:\w+\s+){0,2}(?:account|profile|data export|account data|"
    r"history|request|settings?)|account|profile|data export|account data)\b"
    r"[^.!?\n]{0,120}\b(?:ready|available|completed|created|changed|updated|"
    r"connected|activated|migrated|restored|inactive|disabled|expiring|expires|"
    r"processed|prepared|download)\b|"
    r"\b(?:ready|available|completed|created|changed|updated|connected|"
    r"activated|migrated|restored|inactive|disabled|expiring|expires|"
    r"processed|prepared)\b[^.!?\n]{0,120}"
    r"\b(?:your account|your profile|your data|your history|data export|account data)\b", re.I
)
_C2_OFFER = re.compile(
    r"\b(?:sale|discount|deal|offer|save|savings|price drop|special pricing|"
    r"limited[- ]time|exclusive|free trial|free month|introductory|"
    r"cashback|early[- ]bird|clearance|reduced price|member benefit|"
    r"premium|upgrade|bonus|reward|exclusive access)\b|\b\d{1,2}\s*%\s*(?:off|discount|less)\b", re.I
)
_C2_CONCRETE_OFFER_DETAIL = re.compile(
    r"\b(?:\d{1,2}\s*%\s*(?:off|discount)|discount\s+code|coupon(?:\s+code)?|promo(?:tional)?\s+code|"
    r"limited[- ]time\s+offer|free\s+(?:trial|month)|introductory\s+(?:price|pricing|offer)|"
    r"special\s+pricing|early[- ]bird\s+(?:price|discount)|reduced\s+price|"
    r"cashback\s+offer|save\s+(?:up\s+to\s+)?(?:\d|[₹$€£])|sale\s+(?:ends|through|until))\b", re.I
)
_C2_COMMERCIAL_ACTION = re.compile(
    r"\b(?:shop|buy|purchase|order|claim|redeem|save|browse|explore|"
    r"try|start|join|subscribe|upgrade|apply|book|reserve|get|grab|"
    r"choose|unlock|install|download|stream|register|enroll|enrol|"
    r"sign up|discover|activate|shop now|view plans?)\b", re.I
)
_C2_PRODUCT_OR_SERVICE = re.compile(
    r"\b(?:product|products|shop|store|collection|beauty|skincare|makeup|"
    r"haircare|fashion|clothing|accessor(?:y|ies)|homeware|electronics|"
    r"device|phone|app|application|software|platform|tool|template|"
    r"service|feature|membership|subscription|plan|premium|loan|credit card|"
    r"card|ticket|concert|show|performance|streaming|course|credential|"
    r"booking|ride|travel|hotel|flight)\b", re.I
)
_C2_SOFTWARE_ADOPTION = re.compile(
    r"\b(?:template|feature|tool|app|application|software|platform|workspace|"
    r"developer service|hosting|deployment|integration|automation)\b", re.I
)
_C2_SOFTWARE_ADOPTION_ACTION = re.compile(
    r"\b(?:browse templates?|try\s+.{1,45}\b(?:templates?|apps?|services?|platforms?|software|tools?)|"
    r"start (?:a|your|with)\s+(?:template|project|service)|"
    r"deploy (?:your|an?)\b|start using|try (?:the|our|a)\b|"
    r"install (?:the|our|this)\b|download (?:the|our|this)\b|"
    r"connect (?:your|the)\b|build (?:your|an?)\b)", re.I
)
_C2_MEMBERSHIP_BENEFIT = re.compile(
    r"\b(?:member(?:ship)?|subscriber|subscription|premium|plan)\b", re.I
)
_C2_MEMBERSHIP_VALUE = re.compile(
    r"\b(?:benefits?|perks?|unlimited|exclusive access|extra features?|"
    r"free month|trial|monthly|annual|per month|per year|discount|early access)\b", re.I
)
_C2_FINANCIAL_PRODUCT = re.compile(
    r"\b(?:loan|credit card|credit line|personal finance|financing|emi|"
    r"interest rate|cash advance|balance transfer)\b", re.I
)
_C2_FINANCIAL_OFFER_DETAIL = re.compile(
    r"\b(?:pre[- ]approved|approval in \d+|approved in \d+|\d+\s*(?:hours?|days?)|"
    r"interest rate|\d+(?:\.\d+)?\s*%|emi|introductory price|starting at|"
    r"from\s+(?:rs\.?|inr|\$|€|£)?\s*\d+|no annual fee|low monthly)\b", re.I
)
_C2_EVENT_PROMO_CONTEXT = re.compile(
    r"\b(?:concert|tour|live show|performance|theatre|theater|festival|"
    r"ticket(?:s|ing)?|event pass|streaming pass|early[- ]bird|presale|"
    r"seat reservation|admission pass|competition|hackathon|tournament|"
    r"challenge|contest)\b", re.I
)
_C2_EVENT_PROMO_ACTION = re.compile(
    r"\b(?:buy|purchase|book|reserve|secure|claim|redeem|register|"
    r"stream|attend|join|passes? available|tickets? (?:are )?on sale|"
    r"purchase period|pass options?)\b", re.I
)
_C2_COMPETITION_PARTICIPATION = re.compile(
    r"\b(?:in this competition|you(?:'ll|\s+will) be (?:asked|tasked)|"
    r"you are tasked|participants? (?:will|can)|submit (?:your|a) (?:entry|solution|work)|"
    r"take part|enter (?:the|this) contest|complete (?:the )?challenge)\b", re.I
)
_C2_CONCERT_SCHEDULE = re.compile(
    r"\b(?:concert|tour|performance|live show|streaming event)\b[^.!?\n]{0,220}"
    r"\b(?:date|time|held on|\d{1,2}[:.]\d{2}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2})\b|"
    r"\b(?:date|time)\b[^.!?\n]{0,160}\b(?:concert|tour|performance|live show)\b", re.I
)
_C2_EDITORIAL_UNIT = re.compile(
    r"\b(?:chapter\s*[:#-]?\s*(?:#|no\.?\s*)?\d+|new chapter|new episode|"
    r"new story|new article|latest article|new post|latest post)\b", re.I
)
_C2_EDITORIAL_ACTION = re.compile(
    r"\b(?:read|continue reading|view post|open chapter|read now|"
    r"buy now|continue the story|see the article)\b", re.I
)
_C2_EDITORIAL_ARTICLE_STRUCTURE = re.compile(
    r"(?:^|\s)(?:[1-9][.)]\s+[a-z][^.!?\n]{2,90}){3,}", re.I
)
_C2_REMINDER_ACTION = re.compile(
    r"\b(?:please|remember to|don't forget to|complete|submit|sign in|log in|"
    r"verify|renew|pay|attend|finish|continue|upload|respond|confirm|"
    r"keep|save|claim|review)\b", re.I
)
_C2_DEADLINE = re.compile(
    r"\b(?:by|before|no later than|deadline(?: is|:)?|due(?: on| by| date)?|"
    r"expires? (?:on|at|by)|until)\s+(?:\d{1,2}(?:st|nd|rd|th)?\s+[a-z]{3,9}(?:\s*,?\s*\d{4})?|"
    r"[a-z]{3,9}\s+\d{1,2}(?:,?\s+\d{4})?|\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?)\b", re.I
)
_C2_FEEDBACK_OBJECT = re.compile(
    r"\b(?:quality|relevance|usefulness|accuracy|helpfulness)\b"
    r"[^.!?\n]{0,70}\b(?:recommendations?|suggestions?|content|results?|experience)\b|"
    r"\b(?:recommendations?|suggestions?|content|results?)\b"
    r"[^.!?\n]{0,70}\b(?:quality|relevance|usefulness|accuracy|helpfulness)\b", re.I
)
_C2_FEEDBACK_ASK = re.compile(
    r"\b(?:how would you rate|rate the|please rate|tell us how|"
    r"share your feedback|give feedback|answer a short survey|"
    r"are you interested in)\b", re.I
)
_C2_FEEDBACK_BENEFIT_STATEMENT = re.compile(
    r"\byour feedback\b[^.!?\n]{0,90}\b(?:helps?|makes?|improves?)\b"
    r"[^.!?\n]{0,70}\b(?:recommendations?|content|experience)\b", re.I
)
_C2_RATING_SCALE = re.compile(
    r"\b(?:very poor|extremely low|not at all|poor|fair|good|very good|"
    r"excellent|extremely high|strongly disagree|strongly agree)\b", re.I
)
_C2_EDU_ASSESSMENT = re.compile(
    r"\b(?:assessment|self[- ]assessment|readiness|skills? quiz|aptitude|"
    r"learning plan|learner profile|learning pathway|study plan|academic plan)\b", re.I
)
_C2_EDU_CONTEXT = re.compile(
    r"\b(?:learn(?:ing|er)?|education|academic|course|skill(?:s)?|student|"
    r"study|training|credential|curriculum|lesson|school|college|university)\b", re.I
)
_C2_EDU_ACTION = re.compile(
    r"\b(?:take|complete|answer|build|receive|get|create|view|start|"
    r"review|follow|enroll|enrol|learn)\b", re.I
)
_C2_EDU_PROMO_FRAME = re.compile(
    r"\b(?:take|complete|answer)\s+(?:a|the|your)\s+(?:short\s+)?"
    r"(?:assessment|quiz|readiness check)\b|"
    r"\b(?:get|receive|build|create)\s+(?:your|a)\s+(?:learner|learning|study)\s+"
    r"(?:profile|plan|pathway)\b", re.I
)
_C2_KANNADA_RECRUITMENT = re.compile(
    r"(?=.*[\u0c80-\u0cff])(?=.*(?:ಚಾಲನೆ|ಡ್ರೈವರ್))"
    r"(?=.*(?:ಸಂಪಾದನೆ|ಆದಾಯ))(?=.*(?:ಸಮಯ|ವಾರಾಂತ್ಯ))", re.I
)

# Candidate 3 additions. These patterns are contextual supplements: every
# classifier below combines them with account/service, commercial, or event
# evidence and visible body content.
_C3_MEMBER_ACTIVITY = re.compile(
    r"\b(?:you have|you've received|you received|there are)\s+\d+\s+new\s+"
    r"(?:matches|likes|messages|profile views|visitors)\b|"
    r"\b(?:new\s+)?matches?\s+(?:for|with)\s+you\b|"
    r"\b(?:someone|a member|another member|\w+)\s+(?:has\s+)?"
    r"(?:sent|left|added)\s+you\s+(?:a\s+)?(?:message|like|match|interest)\b|"
    r"\b(?:someone|a member|another member)\s+(?:has\s+)?"
    r"(?:viewed|visited|liked|followed)\s+your\s+(?:profile|photo|post)\b|"
    r"\byour\s+(?:profile|photo|post)\s+(?:was|has been)\s+"
    r"(?:viewed|visited|liked|followed)\b|"
    r"\b(?:a message|a like|an interest|a match)\s+(?:is|was)\s+waiting\s+for\s+you\b|"
    r"\b(?:thank you for|thanks for)\s+(?:adding|submitting|sharing)\s+(?:your\s+)?"
    r"(?:first\s+)?(?:rating|review|post|contribution)\b|"
    r"\byour first\s+(?:rating|review|post|contribution)\b",
    re.I,
)
_C3_MEMBER_ACTIVITY_CONTEXT = re.compile(
    r"\b(?:profile|member|match|message|like|interest|visitor|activity|account)\b",
    re.I,
)
_C3_ACCOUNT_ENTITY = re.compile(
    r"\b(?:your\s+)?(?:account|profile|workspace|service|membership|"
    r"subscription|connected app|data|history|settings|email address|"
    r"email|phone number|service connection|registration|verification|folder|"
    r"file|contribution|protection service|security settings)\b",
    re.I,
)
_C3_ACCOUNT_STATE = re.compile(
    r"\b(?:ready|available|created|activated|active|inactive|disabled|"
    r"connected|disconnected|shared|approved|denied|completed|processed|"
    r"submitted|received|verified|pending|changed|updated|moved|migrated|"
    r"restored|expired|expires|prepared|downloadable|not active|no longer active|"
    r"hasn't been active|isn't active|terminated|discontinued|suspended|"
    r"interrupted|impacted|affected|reimbursed|protected)\b",
    re.I,
)
_C3_ACCOUNT_POLICY = re.compile(
    r"\b(?:privacy|personal information|personal data|data use|data usage|"
    r"terms(?: of service| of use)?|community guidelines|account policy|"
    r"service policy|activity settings|personalization settings|"
    r"purchase verification settings|retention|permissions?|policy update|"
    r"user[- ]generated content policy|content policy|contribution policy)\b",
    re.I,
)
_C3_PERIODIC_POLICY_FRAME = re.compile(
    r"\b(?:annual|yearly|periodic|regular|monthly)\s+(?:privacy|policy|service|account)\s+"
    r"(?:notice|update|reminder|review)\b|"
    r"\b(?:annual|yearly|periodic|regular|monthly)\s+(?:notice|update|reminder)\b",
    re.I,
)
_C3_ACCOUNT_CHANGE = re.compile(
    r"\b(?:changed|changing|updated|update|revised|new|effective|"
    r"will be|now available|no longer|starting|beginning|removed|limited|"
    r"enabled|disabled|connected|disconnected|created|activated|verified)\b",
    re.I,
)
_C3_PROTECTION_STATUS_WITH_CONSEQUENCE = re.compile(
    r"\b(?:protection|security|blocking|caller id|spam filtering)\b"
    r"[^.!?\n]{0,180}\b(?:hasn[’']t been active|has not been active|isn[’']t active|is not active|not active|turned off|disabled)\b|"
    r"\b(?:hasn[’']t been active|has not been active|isn[’']t active|is not active|not active|turned off|disabled)\b"
    r"[^.!?\n]{0,100}\b(?:protection|security|blocking|caller id|spam filtering)\b",
    re.I,
)
_C3_SERVICE_DISRUPTION = re.compile(
    r"\b(?:service|operations?|branch|platform|application|system|channel)\b"
    r"[^.!?\n]{0,110}\b(?:may be impacted|may be affected|will be interrupted|"
    r"will be unavailable|disrupted|suspended|temporarily unavailable|will be discontinued|"
    r"will be terminated|service termination)\b|"
    r"\b(?:may be impacted|may be affected|will be interrupted|will be unavailable|"
    r"disrupted|suspended|temporarily unavailable|will be discontinued|will be terminated|"
    r"service termination)\b[^.!?\n]{0,110}"
    r"\b(?:service|operations?|branch|platform|application|system|channel)\b",
    re.I,
)
_C3_SERVICE_CONTINUITY = re.compile(
    r"\b(?:alternate|alternative|other|mobile|online|internet|digital)\s+"
    r"(?:banking|service|channel|option)s?\b|\b(?:continue|remain) available\b|"
    r"\b(?:continue enjoying|connect (?:your|a|the) (?:mobile )?device|"
    r"use (?:an )?alternative)\b|"
    r"\bplan (?:your|transactions?|service)\b|\bavoid (?:any )?inconvenience\b",
    re.I,
)
_C3_SERVICE_ID = re.compile(
    r"\b(?:customer|service|subscriber|line|connection|application|request|"
    r"registration|CAF|case|reference)\s*(?:id|no\.?|number|#|reference)?\s*[:#-]?\s*"
    r"[A-Z0-9][A-Z0-9-]{4,}\b|\b(?:phone|mobile|telephone)\s+(?:number|line)\b",
    re.I,
)
_C3_SERVICE_ACTIVATION_WORKFLOW = re.compile(
    r"\b(?:request|requested|application|registration|connection)\b"
    r"[^.!?\n]{0,120}\b(?:activation|activate|activated|processing|processed|"
    r"registered|received|pending|will be active|service start)\b|"
    r"\b(?:activation|activate|activated|processing|processed|registered|received|"
    r"pending|will be active|service start)\b[^.!?\n]{0,120}"
    r"\b(?:request|application|registration|connection|service)\b",
    re.I,
)
_C3_RECOMMENDATION_FRAME = re.compile(
    r"\b\d+\s+other\s+(?:boards?|articles?|stories|items?|recommendations?)\s+like yours\b|"
    r"\b(?:recommendations?|collections?|boards?|stories|articles?)\s+"
    r"(?:selected|chosen|curated|picked|recommended)\s+for\s+you\b|"
    r"\b(?:based on|from) your (?:activity|interests?|reading|listening)\b",
    re.I,
)
_C3_SOFTWARE_CONTEXT = re.compile(
    r"\b(?:app|application|software|platform|browser|assistant|AI|"
    r"design app|creative cloud|creator tools?|design software|template|widget|feature|workspace|digital tool|"
    r"online service|streaming service|mobile experience)\b",
    re.I,
)
_C3_SOFTWARE_VALUE = re.compile(
    r"\b(?:browse smarter|answers faster|work faster|save time|make better decisions|"
    r"turn .{1,35} into .{1,35}|helps? (?:you|teams?)|designed to|built to|"
    r"ready for (?:mobile|android)|available to everyone|new (?:feature|capabilit|option)|"
    r"templates?, widgets?|more ways to|make the most of|free to use|for free|free access|"
    r"more ways to say|"
    r"level up|creator inspiration|supercharge your)\b",
    re.I,
)
_C3_FEATURE_ADOPTION_ACTION = re.compile(
    r"\b(?:get started|try (?:it|now|the app|the feature)?|start using|access for free|free access|download|install|"
    r"explore|browse|use|make the most of|see what .{1,50} can do|get .{1,50} free|"
    r"open the app|rate books|update your ratings|request a trip|take a trip|"
    r"schedule a trip|add a photo|complete your profile|upgrade|unlock|"
    r"get (?:more|the most) from|rate books|fine[- ]tune your rating|"
    r"refine your ratings?)\b",
    re.I,
)
_C3_PROFILE_PROMOTION_VALUE = re.compile(
    r"\b(?:more attention|more responses?|more interest|stand out|profile pop|"
    r"get noticed|live that .{1,25} life|premium benefits?|exclusive features?)\b",
    re.I,
)
_C3_RIDE_SERVICE_CONTEXT = re.compile(
    r"\b(?:ride|trip|pickup|pick-up|commute|car service|travel option|"
    r"on-demand|motorbike trip|scheduled trip|ride service)\b",
    re.I,
)
_C3_RIDE_SERVICE_VALUE = re.compile(
    r"\b(?:affordable|convenient|less stress|available at any time|24/7|"
    r"arrange .{0,25} in advance|trip options?|cancellation fee protection|"
    r"fee (?:will be )?reimbursed|first cancellation|designed for your day)\b",
    re.I,
)
_C3_MEMBERSHIP_PROMO_CONTEXT = re.compile(
    r"\b(?:membership|subscriber|subscription|premium|plus|pro|paid plan|"
    r"upgrade|member benefits?|perks?)\b",
    re.I,
)
_C3_MEMBERSHIP_PROMO_VALUE = re.compile(
    r"\b(?:ad[- ]free|offline|unlimited|exclusive|extra|rewind|passport|"
    r"benefits?|perks?|more control|special access|premium features?)\b",
    re.I,
)
_C3_FINANCIAL_APPLICATION_ACTION = re.compile(
    r"\b(?:apply|check eligibility|request|choose|compare|get|grab|claim|"
    r"unlock|start application|see your offer|start your journey|begin your application)\b",
    re.I,
)
_C3_MEMBER_MESSAGE_NOTIFICATION = re.compile(
    r"\bhas sent you a message\b|\b(?:view|read) (?:your )?message\b",
    re.I,
)
_C3_MEMBER_NOTIFICATION_ACTION = re.compile(
    r"\b(?:read message|view message|view profile|see who|check your activity|"
    r"manage your profile)\b",
    re.I,
)
_C3_ACCOUNT_ACTION = re.compile(
    r"\b(?:sign in|log in|verify|confirm|activate|connect|authorize|"
    r"authorise|review|manage|download|restore|complete|finish|continue|"
    r"set up|update|choose|allow|deny|change|respond|open)\b",
    re.I,
)
_C3_CODE_DELIVERY = re.compile(
    r"\b(?:verification|activation|sign[- ]?in|login|launch|security|"
    r"confirmation)\s+code\b|\bone[- ]time\s+(?:password|code|passcode)\b",
    re.I,
)
_C3_RETAIL_OBJECT = re.compile(
    r"\b(?:product|collection|beauty|skincare|makeup|haircare|fashion|"
    r"clothing|accessor(?:y|ies)|homeware|electronics|device|phone|"
    r"food|snack|cookie|cookies|beverage|drink|cosmetic|sunscreen|"
    r"brush|tool|store|shop)\b",
    re.I,
)
_C3_CAMPAIGN_FRAME = re.compile(
    r"\b(?:sale|discount|deal|offer|save|savings|limited[- ]time|exclusive|"
    r"launch|introducing|new collection|now available|just launched|"
    r"first order|special pricing|free(?:\s+(?:trial|month|for everyone))?|"
    r"upgrade|campaign|see what .{1,40} can do|ready for (?:mobile|android)|"
    r"a better way to|make the most of|new options to|try .{1,40} free)\b|"
    r"^\s*\(ad\)",
    re.I,
)
_C3_COMMERCIAL_ACTION = re.compile(
    r"\b(?:shop|buy|purchase|order|claim|redeem|save|browse|explore|try|"
    r"start|join|subscribe|upgrade|apply|book|reserve|get|grab|choose|"
    r"unlock|install|download|stream|sign up|discover|activate|create|"
    r"make|add|ride|run|check off|find|use|start your journey|try now|"
    r"get started|get .{1,40} free|explore the guide|request a trip|take a trip)\b",
    re.I,
)
_C3_FINANCIAL_SPEED_DETAIL = re.compile(
    r"\b(?:loan|credit|approval|approved|disbursal|disbursed)\b"
    r"[^.!?\n]{0,90}\b(?:in|within|under|less than)\s+\d+\s+"
    r"(?:minutes?|hours?|days?)\b|"
    r"\b(?:in|within|under|less than)\s+\d+\s+(?:minutes?|hours?|days?)\b"
    r"[^.!?\n]{0,90}\b(?:loan|credit|approval|approved|disbursal|disbursed)\b",
    re.I,
)
_C3_FINANCIAL_ACTION = re.compile(
    r"\b(?:apply|check eligibility|request|choose|compare|get|grab|claim|"
    r"unlock|start application|see your offer)\b",
    re.I,
)
_C3_SCHEDULED_TASK = re.compile(
    r"\b(?:scheduled|appointment|meeting|session|due|deadline|pending)\b"
    r"[^.!?\n]{0,120}\b(?:complete|submit|attend|verify|renew|pay|"
    r"upload|respond|confirm|review|activate|sign in|log in)\b|"
    r"\b(?:complete|submit|attend|verify|renew|pay|upload|respond|"
    r"confirm|review|activate|sign in|log in)\b[^.!?\n]{0,120}"
    r"\b(?:scheduled|appointment|meeting|session|due|deadline|pending)\b",
    re.I,
)
_C3_AUTOPAY_EVENT = re.compile(
    r"\b(?:auto[- ]?payment|automatic payment|autopay|automatic renewal)\b"
    r"[^.!?\n]{0,100}\b(?:event|contest|giveaway|prize draw)\b|"
    r"\b(?:event|contest|giveaway|prize draw)\b[^.!?\n]{0,100}"
    r"\b(?:auto[- ]?payment|automatic payment|autopay|automatic renewal)\b",
    re.I,
)
_C3_ORGANIZED_EVENT_EVIDENCE = re.compile(
    r"\b(?:concert|performance|tour|webinar|conference|workshop|seminar|"
    r"hackathon|scheduled challenge|organized competition|venue|doors open|"
    r"event registration|register to attend|attend the event|event starts)\b",
    re.I,
)
_C3_RECOMMENDATION_BOILERPLATE = re.compile(
    r"\b(?:see more|based on your activity|was this email useful|"
    r"yes|no|help cent(?:er|re)|privacy policy|terms(?: and conditions)?|"
    r"unsubscribe|all rights reserved|view in browser|email preferences)\b|"
    r"\b(?:inc|llc|ltd)\b|\b\d{1,5}\s+[a-z]+\s+(?:street|st|road|rd|avenue|ave)\b",
    re.I,
)
_C3_FOOTER_MARKER = re.compile(
    r"\b(?:this email (?:was|is) sent|unsubscribe|terms of use|cookie policy|"
    r"all rights reserved|company name\s*:|business registration number|"
    r"mail order business registration|registered office|hosted by|"
    r"do not reply to this email|you received this email because|"
    r"email preferences|privacy policy)\b",
    re.I,
)


def _candidate3_visible_body(body: str) -> str:
    """Trim a recognizable legal/footer tail while retaining visible content."""
    visible = html.unescape(clean_poc4_text(body or ""))
    promo_footer = _PROMOTIONAL_FOOTER_START.search(visible)
    if promo_footer:
        visible = visible[:promo_footer.start()]
    markers = list(_C3_FOOTER_MARKER.finditer(visible))
    if markers:
        for marker in markers:
            tail = visible[marker.start():]
            other_markers = len(list(_C3_FOOTER_MARKER.finditer(tail)))
            if marker.start() <= 80 or other_markers >= 2 or marker.start() >= len(visible) * 0.55:
                visible = visible[:marker.start()]
                break
    visible = re.sub(r"(?:\[URL\]|\[EMAIL\]|\[PHONE/NUMBER\]|\[IDENTIFIER\])", " ", visible, flags=re.I)
    visible = re.sub(r"\s+", " ", visible).strip()
    return visible


def _has_visible_recommendation_items(body: str) -> bool:
    """Require actual recommendation titles/items, not a teaser plus footer."""
    visible = _candidate3_visible_body(body)
    visible = _C3_RECOMMENDATION_BOILERPLATE.sub(" ", visible)
    visible = re.sub(r"\s+", " ", visible).strip(" |•·-–—")
    # Collections need at least two separately visible, non-boilerplate items.
    parts = re.split(r"\s*(?:\n+|[|•·;]|\d{1,2}[.)])\s*", visible)
    items = [p.strip(" ,:-–—") for p in parts if len(re.findall(r"\b\w+\b", p)) >= 3]
    if len(items) >= 2:
        return True
    # Some HTML extraction flattens cards into one line. Accept two explicit
    # item-like title segments only when separated by commas and each has
    # enough visible words to be content rather than navigation/footer text.
    comma_parts = [p.strip(" ,:-–—") for p in re.split(r",\s+(?=[A-Z0-9'\"“])", visible)
                   if len(re.findall(r"\b\w+\b", p)) >= 3]
    if len(comma_parts) >= 2 and len(visible) >= 85:
        return True
    # Recommendation cards often render as a title plus a visible item count.
    structured_items = re.findall(
        r"\b[a-z][\w'’ -]{2,55}?\s+\d[\d,]*\s+(?:pins?|items?|articles?|stories|results?)\b",
        visible, re.I,
    )
    return len(structured_items) >= 2


def _apply_candidate2_gap_rules(
    subject: str, body: str, text: str,
    evidence: dict[str, list[str]], triggered: list[str],
) -> None:
    """Add high-context rules for audited misses without treating footers as purpose."""
    clean_body = html.unescape(body)
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    # Require visible body evidence for campaign rules; a subject or footer
    # alone cannot qualify. Subject and body are joined only for broad context.
    campaign_text = f"{subject}\n{clean_body}".casefold()
    body_is_substantive = len(re.sub(r"\s+", "", clean_body)) >= 55

    profile_activity = bool(
        _C2_ACCOUNT_PROFILE_EVENT.search(campaign_text)
        and _C2_ACCOUNT_PROFILE_OBJECT.search(campaign_text)
        and _C2_ACCOUNT_PROFILE_FRAME.search(campaign_text)
        and re.search(r"\b(?:your|you|someone|member|people)\b", campaign_text, re.I)
        and not _PERSONAL_CONVERSATION.search(campaign_text)
        and not _has_meaningful_promotional_context(subject, clean_body)
    )
    if profile_activity and body_is_substantive:
        _record_rule(evidence, triggered, "Account and Service Notifications",
                     "RULE_C2_ACCOUNT_PROFILE_OR_MEMBER_ACTIVITY_CONTEXTUAL",
                     "A member-specific profile or account activity event includes a concrete activity verb and notification context")

    policy_notice = bool(
        _C2_ACCOUNT_POLICY_TOPIC.search(campaign_text)
        and _C2_POLICY_CHANGE.search(campaign_text)
        and _C2_POLICY_ACCOUNT_IMPACT.search(campaign_text)
        and re.search(r"\b(?:policy|terms|guidelines|privacy|retention|settings|controls|data handling)\b", campaign_text, re.I)
        and any(
            abs(topic.start() - change.start()) <= 150
            for topic in _C2_ACCOUNT_POLICY_TOPIC.finditer(campaign_text)
            for change in _C2_POLICY_CHANGE.finditer(campaign_text)
        )
        and not _has_meaningful_promotional_context(subject, clean_body)
    )
    if policy_notice and body_is_substantive:
        _record_rule(evidence, triggered, "Account and Service Notifications",
                     "RULE_C2_ACCOUNT_POLICY_PRIVACY_OR_SETTINGS_CHANGE",
                     "A concrete policy, privacy, settings, or service change is tied to an account or user-data impact")

    setup_context = bool(_C2_SETUP_SERVICE_CONTEXT.search(campaign_text))
    setup_action = bool(_C2_SETUP_ACTION_OR_STATE.search(campaign_text))
    service_entity = bool(re.search(r"\b(?:account|profile|service|workspace|history|data|app|membership|device)\b", campaign_text, re.I))
    independent_marketing = bool(
        _C2_OFFER.search(campaign_text)
        and _C2_COMMERCIAL_ACTION.search(campaign_text)
        and _C2_PRODUCT_OR_SERVICE.search(campaign_text)
    )
    independently_marketed_value = bool(_C2_CONCRETE_OFFER_DETAIL.search(campaign_text))
    onboarding_frame = bool(
        _SERVICE_WELCOME_FRAME.search(campaign_text)
        or re.search(r"\b(?:moved|transferred|migrated)\s+your\s+(?:account|data|history|workspace|profile)\b", campaign_text, re.I)
        or re.search(r"\b(?:account|profile|workspace|service)\s+(?:has been\s+)?(?:created|activated|migrated|connected|ready)\b", campaign_text, re.I)
        or re.search(r"\b(?:finish|complete|continue)\s+(?:setting up|setup|onboarding)\b", campaign_text, re.I)
    )
    profile_setup_action = bool(re.search(
        r"\b(?:create|complete|verify|set\s+up|finish|activate|confirm)\s+"
        r"(?:your\s+)?(?:account|profile|member profile|service connection)\b|"
        r"\b(?:account|profile)\s+(?:setup|activation|verification)\s+(?:is\s+)?(?:complete|required|pending)\b",
        campaign_text, re.I
    ))
    if profile_setup_action:
        setup_action = True
    account_setup_signal = bool(
        _ACCOUNT_CONFIRMATION.search(campaign_text)
        or _ACCOUNT_ONBOARDING_EVENT.search(campaign_text)
        or _SIGNUP_EMAIL_VERIFICATION.search(campaign_text)
        or _is_service_welcome_onboarding(subject, clean_body)
        or re.search(r"\b(?:login|sign[- ]?in)\s+(?:details|credentials)|username and password\b", campaign_text, re.I)
        or re.search(r"\b(?:moved|transferred|migrated)\s+your\s+(?:account|data|history|workspace|profile)\b", campaign_text, re.I)
        or profile_setup_action
    )
    if (
        setup_context and setup_action and service_entity and body_is_substantive
        and onboarding_frame and account_setup_signal
        and (not independent_marketing or bool(
            _ACCOUNT_CONFIRMATION.search(campaign_text)
            or _SIGNUP_EMAIL_VERIFICATION.search(campaign_text)
            or profile_setup_action
        ))
    ):
        _record_rule(evidence, triggered, "Account and Service Notifications",
                     "RULE_C2_ACCOUNT_SETUP_ACTIVATION_OR_MIGRATION_STATUS",
                     "Account or service setup, activation, or migration is paired with a concrete recipient action or status")

    auth_entity = bool(re.search(
        r"\b(?:account|profile|email address|sign[- ]?in|login|oauth|password|"
        r"verification code|security code|permission settings|connected app|"
        r"purchase verification settings|two[- ]factor)\b[^.!?\n]{0,85}"
        r"\b(?:verification|authorization|authori[sz]ation|permission|access|code|"
        r"sign[- ]?in|login|password|security|connected)\b|"
        r"\b(?:verification|authorization|authori[sz]ation|permission|access|code|"
        r"sign[- ]?in|login|password|security|connected)\b[^.!?\n]{0,85}"
        r"\b(?:account|profile|email address|oauth|password|connected app|two[- ]factor)\b",
        campaign_text, re.I
    ))
    academic_document_check = bool(
        _C2_EDU_CONTEXT.search(campaign_text)
        and re.search(r"\b(?:document|certificate|transcript|application)\s+verification\b|"
                      r"\bverification\s+(?:of\s+)?(?:documents?|certificates?|transcripts?)\b", campaign_text, re.I)
        and not re.search(r"\b(?:portal account|login credentials|account activated|signup code|"
                          r"password reset|two[- ]factor|sign[- ]?in code)\b", campaign_text, re.I)
    )
    prize_claim_verification = bool(
        _CONTEST_OR_GIVEAWAY_FRAME.search(campaign_text)
        and re.search(r"\b(?:verify|verification|identity|eligibility)\b[^.!?\n]{0,100}"
                      r"\b(?:claim|receive|collect|ship|prize|reward|winner)\b|"
                      r"\b(?:claim|receive|collect|ship|prize|reward|winner)\b[^.!?\n]{0,100}"
                      r"\b(?:verify|verification|identity|eligibility)\b", campaign_text, re.I)
    )
    if (
        _C2_VERIFICATION_AUTH_EVENT.search(campaign_text)
        and auth_entity and body_is_substantive
        and not independent_marketing
        and not academic_document_check
        and not prize_claim_verification
    ):
        _record_rule(evidence, triggered, "Account and Service Notifications",
                     "RULE_C2_ACCOUNT_VERIFICATION_OR_AUTHORIZATION_EVENT",
                     "A verification or authorization action has a concrete account/service event and status")

    concrete_status_event = bool(
        _C2_ACCOUNT_STATUS.search(campaign_text)
        and re.search(
            r"\b(?:your account|account settings|your profile|profile settings|your data|"
            r"data export|connected app|service connection|your history|your workspace)\b"
            r"[^.!?\n]{0,85}\b(?:ready|available|completed|created|changed|updated|connected|"
            r"activated|migrated|restored|inactive|disabled|expiring|expires|processed|prepared|downloaded)\b|"
            r"\b(?:ready|available|completed|created|changed|updated|connected|activated|migrated|"
            r"restored|inactive|disabled|expiring|expires|processed|prepared|downloaded)\b"
            r"[^.!?\n]{0,85}\b(?:your account|account settings|your profile|profile settings|your data|"
            r"data export|connected app|service connection|your history|your workspace)\b",
            campaign_text, re.I
        )
    )
    if (
        concrete_status_event and service_entity and body_is_substantive
        and not independent_marketing
        and not prize_claim_verification
    ):
        _record_rule(evidence, triggered, "Account and Service Notifications",
                     "RULE_C2_CONCRETE_ACCOUNT_OR_SERVICE_STATUS_EVENT",
                     "A specific account, profile, data, or service state is reported as changed, ready, completed, or constrained")

    requested_service_change = bool(
        (
            re.search(r"\b(?:your\s+)?(?:request|requested)\b[^.!?\n]{0,100}\b(?:change|convert|move|switch|upgrade)\b"
                      r"[^.!?\n]{0,80}\b(?:service|plan|connection|account)\b|"
                      r"\b(?:change|convert|move|switch)\s+(?:your\s+)?(?:service|account|plan)\b",
                      campaign_text, re.I)
            or (
                re.search(r"\b(?:request|requested)\b[^.!?\n]{0,130}\b(?:prepaid|postpaid|subscription|service plan)\b", campaign_text, re.I)
                and re.search(r"\b(?:prepaid|postpaid)\s+to\s+(?:prepaid|postpaid)\s+upgrade\b|"
                              r"\b(?:plan|service)\s+(?:upgrade|conversion|change|switch)\b", campaign_text, re.I)
            )
        )
        and re.search(r"\b(?:registered|received|processing|pending|approved|activation|activate|will be active|"
                      r"takes?\s+\d+\s+(?:hours?|days?))\b", campaign_text, re.I)
        and not independently_marketed_value
        and body_is_substantive
    )
    history_migration = bool(
        re.search(r"\b(?:keep|retain|preserve|move|migrate|transfer)\b[^.!?\n]{0,90}"
                  r"\b(?:account\s+)?(?:data|history|files|content|workspace)\b|"
                  r"\b(?:data|history|files|content|workspace)\b[^.!?\n]{0,90}"
                  r"\b(?:migrat(?:e|ed|ion)|transfer|move|retention)\b", campaign_text, re.I)
        and re.search(r"\b(?:account|service|profile|workspace|sign in|login|retention)\b", campaign_text, re.I)
        and body_is_substantive
    )
    if requested_service_change or history_migration:
        _record_rule(evidence, triggered, "Account and Service Notifications",
                     "RULE_C2_REQUESTED_SERVICE_CHANGE_OR_ACCOUNT_DATA_MIGRATION_STATUS",
                     "A requested service change or account-data migration has a concrete processing, activation, or preservation status")

    storage_upsell = bool(
        (
            _ACCOUNT_STORAGE_USAGE_STATUS.search(campaign_text)
            and _ACCOUNT_STORAGE_IMPACT.search(campaign_text)
            or re.search(r"\b(?:\d+\s*gb|\d+\s*tb)\b[^.!?\n]{0,100}\b(?:cloud\s+)?storage\b", campaign_text, re.I)
        )
        and re.search(r"\b(?:get more storage|upgrade (?:your )?storage|buy more space|expand storage|upgrade now)\b", campaign_text, re.I)
        and body_is_substantive
    )
    if storage_upsell:
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_C2_ACCOUNT_STORAGE_CAPACITY_UPSELL_WITH_ACTION",
                     "An account storage notice independently offers more capacity through a concrete upgrade or purchase action")
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_PROMOTION_STORAGE_UPGRADE_WITH_CAPACITY_DETAIL",
                     "Account storage capacity and an upgrade or purchase action are connected in the visible notice")
    elif _has_storage_upgrade_campaign(subject, clean_body):
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_PROMOTION_STORAGE_UPGRADE_WITH_CAPACITY_DETAIL",
                     "A paid storage capacity tier is connected to a direct storage upgrade action")

    # Campaigns need three connected signals (offer, commercial action,
    # product/service) within a bounded span and meaningful visible body.
    offers = list(_C2_OFFER.finditer(campaign_text))
    actions = list(_C2_COMMERCIAL_ACTION.finditer(campaign_text))
    products = list(_C2_PRODUCT_OR_SERVICE.finditer(campaign_text))
    event_context_for_campaign = bool(
        _C2_EVENT_PROMO_CONTEXT.search(campaign_text)
        or _ORGANIZED_EVENT.search(campaign_text)
        or _ADDITIONAL_EVENT_KIND.search(campaign_text)
    )
    paid_event_marketing = bool(
        re.search(r"\b(?:ticket|pass|streaming)\b[^.!?\n]{0,120}\b(?:price|paid|purchase|buy|discount|sale|early[- ]bird)\b|"
                  r"\b(?:price|paid|purchase|buy|discount|sale|early[- ]bird)\b[^.!?\n]{0,120}\b(?:ticket|pass|streaming)\b", campaign_text, re.I)
        or _has_event_ticket_promotion(subject, clean_body)
    )
    transactional_notice = bool(
        "Orders and Delivery" in evidence or _ORDER_STATUS_CONTEXT.search(campaign_text)
    )
    operational_service_change = bool(
        _SERVICE_PLAN_ACTIVATION_CONTEXT.search(campaign_text)
        or requested_service_change
        or ("Customer Support" in evidence and "Account and Service Notifications" in evidence)
    )
    independently_marketed_value = bool(_C2_CONCRETE_OFFER_DETAIL.search(campaign_text))
    connected_campaign = body_is_substantive and any(
        max(o.end(), a.end(), p.end()) - min(o.start(), a.start(), p.start()) <= 420
        for o in offers for a in actions for p in products
    ) and (not event_context_for_campaign or paid_event_marketing) \
        and not transactional_notice \
        and (not operational_service_change or independently_marketed_value)
    if connected_campaign:
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_C2_CONNECTED_OFFER_ACTION_PRODUCT_CAMPAIGN",
                     "Visible campaign content connects an offer, commercial action, and product or service")

    software_adoption = bool(
        body_is_substantive
        and _C2_SOFTWARE_ADOPTION.search(campaign_text)
        and _C2_SOFTWARE_ADOPTION_ACTION.search(campaign_text)
        and (
            _C2_OFFER.search(campaign_text)
            or re.search(r"\b(?:try|explore|deploy|start using)\b[^.!?\n]{0,65}\b(?:templates?|apps?|services?|platforms?|software|tools?)\b", subject, re.I)
        )
        and not _PROMOTIONAL_TUTORIAL_FRAME.search(campaign_text)
        and not re.search(r"\b(?:tips?|safety advice|how to|guide|article)\b", campaign_text, re.I)
        and not _SERVICE_WELCOME_FRAME.search(subject)
        and not transactional_notice
        and (not operational_service_change or independently_marketed_value)
    )
    if software_adoption:
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_C2_SOFTWARE_APP_OR_SERVICE_ADOPTION_CAMPAIGN",
                     "A software or service adoption campaign connects a product capability with a meaningful start, browse, install, or deployment action")

    membership_campaign = bool(
        body_is_substantive
        and _C2_MEMBERSHIP_BENEFIT.search(campaign_text)
        and _C2_MEMBERSHIP_VALUE.search(campaign_text)
        and re.search(r"\b(?:upgrade|subscribe|join|renew|choose|start|try|claim|unlock)\b", campaign_text, re.I)
        and _C2_OFFER.search(campaign_text)
        and not transactional_notice
        and (not operational_service_change or independently_marketed_value)
    )
    if membership_campaign:
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_C2_MEMBERSHIP_SUBSCRIPTION_BENEFIT_CAMPAIGN",
                     "A membership or subscription benefit is marketed with an offer and a connected upgrade, enrollment, or renewal action")

    financial_campaign = bool(
        body_is_substantive and _C2_FINANCIAL_PRODUCT.search(campaign_text)
        and _C2_FINANCIAL_OFFER_DETAIL.search(campaign_text)
        and re.search(r"\b(?:apply|compare|check eligibility|request|choose|get)\b", campaign_text, re.I)
        and not (_COMPLETED_FINANCIAL_EVENT.search(campaign_text) or _PENDING_PAYMENT.search(campaign_text))
    )
    if financial_campaign:
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_C2_FINANCIAL_PRODUCT_OFFER_WITH_ACTION",
                     "A credit or lending product has concrete offer terms and an application-oriented action, without completed transaction evidence")

    organized_event = bool(
        _C2_EVENT_PROMO_CONTEXT.search(campaign_text)
        and body_is_substantive
        and (_EVENT_DATE.search(campaign_text) or _EVENT_PROGRAM_DETAIL.search(campaign_text)
             or _ORGANIZED_EVENT.search(campaign_text) or _ADDITIONAL_EVENT_KIND.search(campaign_text))
    )
    active_contest = bool(
        _CONTEST_OR_GIVEAWAY_FRAME.search(campaign_text)
        and (_CONTEST_ENTRY_ACTION.search(campaign_text) or _COMPETITION_TASK_ACTION.search(campaign_text)
             or _C2_COMPETITION_PARTICIPATION.search(campaign_text))
        and _CONTEST_PRIZE_EVIDENCE.search(campaign_text)
        and body_is_substantive
    )
    if active_contest:
        timeline = bool(_C2_DEADLINE.search(campaign_text) or _TIMELINED_CHALLENGE_SCHEDULE.search(campaign_text))
        organized_competition = bool(
            re.search(r"\b(?:competition|contest|hackathon|challenge|tournament)\b", campaign_text, re.I)
            and timeline and _C2_COMPETITION_PARTICIPATION.search(campaign_text)
        )
        if organized_competition:
            _record_rule(evidence, triggered, "Events and Invitations",
                         "RULE_C2_COMPETITION_WITH_TIMELINE_AND_PARTICIPATION",
                         "A structured competition includes a participation action and a concrete entry deadline or schedule")

    if organized_event and paid_event_marketing:
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_C2_TICKETED_PERFORMANCE_OR_EVENT_CAMPAIGN",
                     "An organized performance or ticketed event has visible attendance, purchase, pass, or booking campaign content")
        # Events and Invitations is only independently added when participation
        # details exist; the payment-contest phrase alone is not an event.
        event_participation = bool(
            _EVENT_DATE.search(campaign_text)
            and (_EVENT_REGISTRATION_ACTION.search(campaign_text) or _EVENT_PARTICIPATION.search(campaign_text))
            and (_EVENT_PROGRAM_DETAIL.search(campaign_text) or _ORGANIZED_EVENT.search(campaign_text)
                 or _ADDITIONAL_EVENT_KIND.search(campaign_text))
        )
        if event_participation:
            _record_rule(evidence, triggered, "Events and Invitations",
                         "RULE_C2_ORGANIZED_EVENT_WITH_DATE_AND_PARTICIPATION",
                         "An organized event has a date or program detail and a separate registration or attendance action")

    if (
        _C2_CONCERT_SCHEDULE.search(campaign_text)
        and _C2_EVENT_PROMO_CONTEXT.search(campaign_text)
        and re.search(r"\b(?:pass|ticket|purchase period|streaming)\b", campaign_text, re.I)
        and body_is_substantive
    ):
        _record_rule(evidence, triggered, "Events and Invitations",
                     "RULE_C2_TICKETED_PERFORMANCE_WITH_SCHEDULE_AND_ACCESS_DETAILS",
                     "A concert or performance has a concrete schedule and ticket, pass, or streaming access details")

    issued_invoice_with_order = bool(
        _ORDER_REFERENCE.search(campaign_text)
        and re.search(r"\b(?:tax|commercial)?\s*invoice\s*(?:number|no\.?|#|reference)?\s*[:#-]?\s*[a-z0-9-]{3,}\b", campaign_text, re.I)
        and re.search(r"\b(?:invoice|tax invoice)\b[^.!?\n]{0,100}\b(?:issued|generated|available|created)\b", campaign_text, re.I)
        and _ORDER_STATUS_CONTEXT.search(campaign_text)
    )
    if issued_invoice_with_order:
        _record_rule(evidence, triggered, "Finance and Bills",
                     "RULE_C2_ISSUED_INVOICE_WITH_ORDER_CONTEXT",
                     "An issued invoice with an identifiable reference is explicitly linked to an order or purchase")

    # The payment-contest notice is a membership campaign, not an organized
    # event. No event category is created from auto-payment wording alone.

    substantive_editorial = body_is_substantive and bool(
        re.search(r"\b(?:chapter|story|article|essay|feature|guide|interview|playlist|digest)\b", campaign_text, re.I)
        and re.search(r"\b(?:read|view post|continue reading|open chapter|listen|browse|see more)\b", campaign_text, re.I)
        and not _PROMOTIONAL_TUTORIAL_FRAME.search(campaign_text)
    )
    serialized = bool(_C2_EDITORIAL_UNIT.search(campaign_text) and _C2_EDITORIAL_ACTION.search(campaign_text))
    editorial_items = len(list(re.finditer(r"\b(?:chapter\s*\d+|article|story|interview|playlist)\b", clean_body, re.I)))
    if (substantive_editorial and (serialized or editorial_items >= 2)) or (
        body_is_substantive and serialized and _C2_EDITORIAL_UNIT.search(subject)
        and re.search(r"\b(?:author|writer|chapter|story|post)\b", clean_body, re.I)
    ) or (
        len(clean_body) >= 400
        and len(re.findall(r"(?:^|\s)\d{1,2}[.)]\s+[a-z][^.!?\n]{3,65}", clean_body, re.I)) >= 3
        and re.search(r"\b(?:tips?|advice|guide|article|feature|editorial|safety)\b", campaign_text, re.I)
        and not _PROMOTIONAL_TUTORIAL_FRAME.search(campaign_text)
    ):
        _record_rule(evidence, triggered, "Newsletter",
                     "RULE_C2_SUBSTANTIVE_EDITORIAL_OR_SERIALIZED_CONTENT",
                     "Visible editorial content includes a read/listen action and either recurring serialized content or a substantive collection")
    if (
        serialized
        and re.search(r"\b(?:buy now|purchase|subscribe to read|unlock chapter)\b", campaign_text, re.I)
        and body_is_substantive
    ):
        _record_rule(evidence, triggered, "Promotions",
                     "RULE_C2_PAID_SERIALIZED_EDITORIAL_CHAPTER_OFFER",
                     "A serialized story update has a direct paid-access action for the identified chapter")

    deadline_task = bool(
        (_EXPLICIT_REMINDER.search(campaign_text)
         or re.search(r"\b(?:sign in|log in|complete|submit|renew|verify|upload|respond|confirm|review|activate)\b[^.!?\n]{0,120}\bby\s+[a-z]{3,9}\s+\d{1,2}(?:,?\s+\d{4})?", campaign_text, re.I)
         or re.search(r"\b(?:by|before|no later than)\s+(?:\d{1,2}(?:st|nd|rd|th)?\s+[a-z]{3,9}(?:\s*,?\s*\d{4})?|[a-z]{3,9}\s+\d{1,2}(?:,?\s+\d{4})?)\b[^.!?\n]{0,100}\b(?:sign in|log in|complete|submit|renew|verify|upload|respond|confirm|review|activate)\b", campaign_text, re.I))
        and _C2_DEADLINE.search(campaign_text)
        and re.search(r"\b(?:account|application|history|submission|appointment|meeting|payment|renewal|policy|document|work|draft|verification|service)\b", campaign_text, re.I)
        and not _C2_OFFER.search(campaign_text)
        and not _ORGANIZED_EVENT.search(campaign_text)
        and not _ADDITIONAL_EVENT_KIND.search(campaign_text)
        and not _ACCOUNT_SECURITY_EVENT.search(campaign_text)
        and not _AUTH_CODE_NOTICE.search(campaign_text)
        and not _COMPLETED_FINANCIAL_EVENT.search(campaign_text)
    )
    if deadline_task:
        _record_rule(evidence, triggered, "Reminders",
                     "RULE_C2_RECIPIENT_ACTION_WITH_CONCRETE_DEADLINE",
                     "A recipient-directed task is tied to a concrete deadline and an account, service, payment, document, or work obligation")

    policy_reminder = bool(
        (_EXPLICIT_REMINDER.search(subject) or _PERIODIC_SERVICE_POLICY_REMINDER.search(campaign_text))
        and _C2_ACCOUNT_POLICY_TOPIC.search(campaign_text)
        and re.search(r"\b(?:must|required|cannot|not allowed|obligation|rules for using)\b", campaign_text, re.I)
    )
    if policy_reminder:
        _record_rule(evidence, triggered, "Account and Service Notifications",
                     "RULE_C2_MANDATORY_SERVICE_POLICY_NOTICE_WITH_USER_OBLIGATION",
                     "A mandatory service-policy notice states applicable user obligations")
        # General policy reminders are account/service notices. A Reminder
        # label requires a separate concrete task and schedule, below.
        if _C3_SCHEDULED_TASK.search(campaign_text) and _C2_DEADLINE.search(campaign_text):
            _record_rule(evidence, triggered, "Reminders",
                         "RULE_C3_POLICY_REMINDER_WITH_DISTINCT_SCHEDULED_TASK",
                         "A policy notice also identifies a separate recipient task and a concrete date or deadline")

    feedback_body = clean_body
    feedback_footer = _PROMOTIONAL_FOOTER_START.search(feedback_body)
    if feedback_footer:
        feedback_body = feedback_body[:feedback_footer.start()].strip()
    feedback_request = bool(
        len(feedback_body) >= 55
        and _C2_FEEDBACK_ASK.search(feedback_body)
        and (
            (
                _C2_FEEDBACK_OBJECT.search(feedback_body)
                and _C2_RATING_SCALE.search(feedback_body)
                and re.search(r"\b(?:recommendations?|content|experience|service|results?)\b", feedback_body, re.I)
            )
            or (
                re.search(r"\b(?:how (?:helpful|relevant|useful)|rate|rating|quality of|improve)\b", feedback_body, re.I)
                and re.search(r"\b(?:recommendations?|suggestions?|content|articles?|stories|results?)\b", feedback_body, re.I)
                and re.search(r"\b(?:yes|no|scale of|stars?|rate|rating|feedback)\b", feedback_body, re.I)
            )
        )
    )
    if feedback_request:
        _record_rule(evidence, triggered, "Feedback and Surveys",
                     "RULE_C2_EXPLICIT_RECOMMENDATION_QUALITY_FEEDBACK_REQUEST",
                     "Visible content explicitly asks the recipient to rate recommendation or content quality and presents response choices")

    personalized_collection = bool(
        (
            re.search(r"\b(?:pins?|boards?|ideas?|recommendations?)\b[^.!?\n]{0,50}\b(?:picked|selected|recommended|chosen) for you\b|"
                      r"\b(?:picked|selected|recommended|chosen) for you\b[^.!?\n]{0,50}\b(?:pins?|boards?|ideas?|recommendations?)\b", campaign_text, re.I)
            or _C3_RECOMMENDATION_FRAME.search(campaign_text)
        )
        and re.search(r"\bbased on your activity\b", feedback_body, re.I)
        and re.search(r"\bsee more|browse|view (?:the )?(?:pins?|boards?|ideas?)\b", feedback_body, re.I)
        and len(re.sub(r"\s+", "", feedback_body)) >= 45
        and _has_visible_recommendation_items(feedback_body)
    )
    if personalized_collection:
        _record_rule(evidence, triggered, "Newsletter",
                     "RULE_C2_PERSONALIZED_CURATED_RECOMMENDATION_COLLECTION",
                     "A personalized collection is visibly presented as activity-based recommendations with a browse or view action")

    educational_assessment = bool(
        _C2_EDU_ASSESSMENT.search(campaign_text)
        and _C2_EDU_CONTEXT.search(campaign_text)
        and _C2_EDU_ACTION.search(campaign_text)
        and body_is_substantive
        and re.search(r"\b(?:your|learner|learning)\s+(?:profile|plan|pathway|results|readiness|skills?)\b|"
                      r"\b(?:get|receive|build|create|view)\s+(?:your\s+)?(?:learner|learning|study)\s+"
                      r"(?:profile|plan|pathway|results)\b", campaign_text, re.I)
        and not re.search(r"\b(?:impact assessment|program(?:me)? evaluation|participant survey|research questionnaire)\b", campaign_text, re.I)
    )
    if educational_assessment:
        _record_rule(evidence, triggered, "Education and Admissions",
                     "RULE_C2_STRUCTURED_EDUCATIONAL_ASSESSMENT_OR_LEARNING_PLAN",
                     "An education or skills assessment has a concrete take/complete action and returns a learner profile, results, or learning plan")

    repaired = _normalize_poc4_matching_text(f"{subject}\n{body}")
    if _C2_KANNADA_RECRUITMENT.search(repaired) and body_is_substantive:
        _record_rule(evidence, triggered, "Job Application",
                     "RULE_C2_LOCALE_AWARE_RECRUITMENT_WITH_WORK_AND_EARNING_CONTEXT",
                     "Locale-repaired recruitment copy pairs a concrete work activity with earning and availability context")


def _apply_candidate3_gap_rules(
    subject: str, body: str, text: str,
    evidence: dict[str, list[str]], triggered: list[str],
) -> None:
    """Contextual Candidate 3 supplements and narrowly scoped policy fixes."""
    clean_body = html.unescape(clean_poc4_text(body or ""))
    footer = _PROMOTIONAL_FOOTER_START.search(clean_body)
    if footer:
        clean_body = clean_body[:footer.start()].strip()
    campaign_text = f"{subject}\n{clean_body}".casefold()
    body_is_substantive = len(re.sub(r"\s+", "", clean_body)) >= 55
    if not body_is_substantive:
        return

    simulated = _is_explicit_simulated_account_event(subject, clean_body)
    direct_personal = bool(_PERSONAL_CONVERSATION.search(campaign_text))
    offer_frame = bool(_C3_CAMPAIGN_FRAME.search(subject) or _C3_CAMPAIGN_FRAME.search(clean_body))
    transactional = bool(
        "Orders and Delivery" in evidence
        or _COMPLETED_FINANCIAL_EVENT.search(campaign_text)
        or _ORDER_STATUS_CONTEXT.search(campaign_text)
    )
    prize_claim = bool(
        _CONTEST_OR_GIVEAWAY_FRAME.search(campaign_text)
        and re.search(r"\b(?:claim|receive|collect|ship|winner)\b", campaign_text, re.I)
    )
    tutorial = bool(_PROMOTIONAL_TUTORIAL_FRAME.search(campaign_text))

    # Member/account activity uses the event itself plus member context; plural
    # and notification-grammar variants are accepted without treating private
    # correspondence or marketing prompts as account activity.
    member_event = bool(
        _C3_MEMBER_ACTIVITY.search(campaign_text)
        and _C3_MEMBER_ACTIVITY_CONTEXT.search(campaign_text)
        and (not direct_personal or (
            _C3_MEMBER_MESSAGE_NOTIFICATION.search(campaign_text)
            and _C3_MEMBER_NOTIFICATION_ACTION.search(campaign_text)
        ))
        and not simulated and not transactional
        and not _has_meaningful_promotional_context(subject, clean_body)
    )
    if member_event:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_CONTEXTUAL_MEMBER_ACTIVITY_NOTIFICATION",
            "A concrete member-specific message, match, like, view, or profile event is reported as account activity",
        )

    account_entity = bool(_C3_ACCOUNT_ENTITY.search(campaign_text))
    account_state = bool(_C3_ACCOUNT_STATE.search(campaign_text))
    account_action = bool(_C3_ACCOUNT_ACTION.search(campaign_text))
    structured_service_plan_details = bool(
        re.search(r"\b(?:your\s+)?(?:postpaid|mobile|wireless|phone)?\s*plan details\b", campaign_text, re.I)
        and re.search(r"\bplan name\s*:", campaign_text, re.I)
        and sum(bool(re.search(rf"\b{field}\s*:?", campaign_text, re.I))
                for field in ("calls", "sms", "data", "validity", "monthly rental")) >= 2
    )
    service_onboarding = bool(
        re.search(r"\b(?:welcome to|nice to have you on board|glad to have you on board)\b", campaign_text, re.I)
        and re.search(r"\b(?:deploy your first service|set up (?:your|an?) (?:environment|workspace|service)|"
                      r"connect a (?:git )?repo(?:sitory)?|create your first service)\b", campaign_text, re.I)
        and re.search(r"\b(?:dashboard|account|workspace|service|environment)\b", campaign_text, re.I)
    )
    explicit_setup_event = bool(
        _ACCOUNT_CONFIRMATION.search(campaign_text)
        or _SIGNUP_EMAIL_VERIFICATION.search(campaign_text)
        or re.search(
            r"\b(?:please\s+)?(?:verify|confirm)\s+(?:your|the|new)\s+email(?:\s+address)?\b"
            r"[^.!?\n]{0,100}\b(?:tap(?:ping)?|click|button|link|complete|confirm)\b|"
            r"\b(?:tap|click|button|link)\b[^.!?\n]{0,100}"
            r"\b(?:verify|confirm)\s+(?:your|the|new)\s+email(?:\s+address)?\b",
            campaign_text, re.I,
        )
        or re.search(r"\b(?:your\s+)?(?:account|profile|service connection|registration)\s+"
                     r"(?:has been\s+)?(?:created|activated|verified|connected|migrated|approved|pending|completed)\b|"
                     r"\b(?:create|activate|verify|complete)\s+(?:your\s+)?(?:account|profile|service connection)\b|"
                     r"\b(?:you|we)\s+(?:recently\s+)?created\s+(?:an?\s+)?(?:user\s+)?(?:account|profile|ID)\b|"
                     r"\b(?:you(?:'re| are) now part of|you have joined)\b[^.!?\n]{0,100}"
                     r"\b(?:community|membership|workspace|account|service)\b", campaign_text, re.I)
        or (re.search(r"\b(?:welcome kit|account details|login credentials|sign[- ]in details)\b", campaign_text, re.I)
            and account_entity)
    )
    account_status_pair = bool(
        re.search(r"\b(?:your\s+)?(?:account|profile|data|history|workspace|folder|file|"
                  r"email address|service connection|social media account|contribution|"
                  r"verification settings)\b[^.!?\n]{0,100}"
                  r"\b(?:ready|created|activated|active|inactive|disabled|connected|disconnected|"
                  r"shared|approved|denied|completed|processed|submitted|received|verified|pending|"
                  r"changed|updated|moved|migrated|restored|expired|prepared|downloadable)\b|"
                  r"\b(?:ready|created|activated|active|inactive|disabled|connected|disconnected|"
                  r"shared|approved|denied|completed|processed|submitted|received|verified|pending|"
                  r"changed|updated|moved|migrated|restored|expired|prepared|downloadable)\b"
                  r"[^.!?\n]{0,100}\b(?:your\s+)?(?:account|profile|data|history|workspace|folder|file|"
                  r"email address|service connection|social media account|contribution|verification settings)\b",
                  campaign_text, re.I)
    )
    account_specific_event = bool(
        account_status_pair
        or re.search(r"\b(?:folder|file|document)\s+shared\s+with\s+you\b", campaign_text, re.I)
        or re.search(r"\b(?:your|a)\s+first\s+(?:post|contribution|rating)\b"
                     r"[^.!?\n]{0,100}\b(?:posted|published|submitted|added|received|approved|made)\b", campaign_text, re.I)
        or re.search(r"\b(?:social media|Google account|connected account)\b[^.!?\n]{0,80}"
                     r"\bconnected\b|\bconnected\b[^.!?\n]{0,80}"
                     r"\b(?:social media|Google account|connected account)\b", campaign_text, re.I)
    )
    account_setup_or_status = bool(
        account_entity and (explicit_setup_event or account_specific_event or service_onboarding
                            or structured_service_plan_details)
        and not simulated and not prize_claim and not transactional
        and (not _has_meaningful_promotional_context(subject, clean_body) or explicit_setup_event)
        and not (offer_frame and not explicit_setup_event and not account_specific_event and not service_onboarding
                 and not structured_service_plan_details)
        and not re.search(r"\b(?:stand out|more attention|more responses|more interest|upgrade your profile)\b", campaign_text, re.I)
        and not (
            (
                _V2_ACADEMIC_ADMISSION.search(campaign_text)
                or (
                    re.search(r"\b(?:admission|student portal|academic application|semester)\b", campaign_text, re.I)
                    and re.search(r"\b(?:college|university|student|academic|application status)\b", campaign_text, re.I)
                )
            )
            and not re.search(
                r"\b(?:account (?:was |has been )?(?:created|activated|opened)|"
                r"portal account|login credentials|sign[- ]in credentials|"
                r"credentials (?:were |have been )?issued|account activation)\b",
                campaign_text, re.I,
            )
        )
    )
    if account_setup_or_status:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_ACCOUNT_SETUP_OR_CONCRETE_SERVICE_STATUS",
            "Visible account or service context reports a concrete setup, activation, authorization, or state change",
        )

    if structured_service_plan_details and not simulated and not transactional and not prize_claim:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_STRUCTURED_RECIPIENT_SERVICE_PLAN_DETAILS",
            "A recipient-specific service plan is presented with structured plan and entitlement fields",
        )

    # Service-specific status alerts may omit the word "account". Require a
    # concrete service state, recipient/device consequence, and an action or
    # continuity path so generic service marketing does not become a notice.
    protection_status = bool(
        (
            _C3_PROTECTION_STATUS_WITH_CONSEQUENCE.search(campaign_text)
            or (
                re.search(r"\b(?:hasn[’']t|has not) been active on (?:your|this) device\b", campaign_text, re.I)
                and re.search(r"\b(?:protection|security|caller id|spam blocking)\b", campaign_text, re.I)
            )
        )
        and re.search(r"\b(?:your|this) device\b|\bon this device\b", campaign_text, re.I)
        and re.search(r"\b(?:unknown calls?|numbers? may reach|spam|scam attempts?|"
                      r"caller id|blocking|protection only works)\b", campaign_text, re.I)
        and re.search(r"\b(?:turn on|enable|activate|stay protected|keep .{1,20} active|"
                      r"protection only works when it is on)\b", campaign_text, re.I)
    )
    if protection_status and not simulated and not transactional:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_DEVICE_PROTECTION_STATUS_WITH_USER_IMPACT",
            "A recipient-device protection status is tied to a concrete security consequence and a service action",
        )

    service_disruption = bool(
        _C3_SERVICE_DISRUPTION.search(campaign_text)
        and _EVENT_DATE.search(campaign_text)
        and _C3_SERVICE_CONTINUITY.search(campaign_text)
        and re.search(r"\b(?:customer|account holder|user|service user|your)\b", campaign_text, re.I)
    )
    if service_disruption and not simulated and not transactional:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_SCHEDULED_SERVICE_DISRUPTION_WITH_ALTERNATIVE_CHANNELS",
            "A dated service-availability change identifies affected users and explains continuity or alternate service options",
        )

    specific_service_change = bool(
        re.search(r"\b(?:activat(?:e|ed|ion)|service connection|new connection|"
                  r"plan (?:change|conversion|switch)|convert(?:ed|ing)? (?:your )?"
                  r"(?:service|plan|line)|port(?:ed|ing)? (?:your )?number)\b", campaign_text, re.I)
    )
    activation_workflow = bool(
        _C3_SERVICE_ACTIVATION_WORKFLOW.search(campaign_text)
        and _C3_SERVICE_ID.search(campaign_text)
        and specific_service_change
        and not (_SUPPORT_WORKFLOW.search(campaign_text) and not specific_service_change)
    )
    if activation_workflow and not simulated and not transactional and not prize_claim:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_IDENTIFIED_SERVICE_REQUEST_OR_ACTIVATION_STATUS",
            "A service request or activation state is connected to a structured customer, connection, or service identifier",
        )

    policy_matches = list(_C3_ACCOUNT_POLICY.finditer(campaign_text)) + list(_C2_ACCOUNT_POLICY_TOPIC.finditer(campaign_text))
    policy_change_matches = list(_C2_POLICY_CHANGE.finditer(campaign_text))
    policy_topic = bool(policy_matches)
    policy_change = any(abs(topic.start() - change.start()) <= 140
                       for topic in policy_matches for change in policy_change_matches)
    user_impact = bool(_C2_POLICY_ACCOUNT_IMPACT.search(campaign_text))
    policy_notice_frame = bool(
        re.search(r"\b(?:notice|notification|advisory)\b", subject, re.I)
        and policy_topic
    )
    periodic_policy_notice = bool(
        _C3_PERIODIC_POLICY_FRAME.search(campaign_text)
        and policy_topic and user_impact
    )
    setting_change_context = bool(
        re.search(r"\b(?:personalization|purchase verification|privacy|activity|account)\s+"
                  r"(?:options?|settings?|preferences?|controls?)\b", campaign_text, re.I)
        and _C3_ACCOUNT_CHANGE.search(campaign_text)
        and _C3_ACCOUNT_ACTION.search(campaign_text)
        and account_entity
    )
    policy_notice = bool(
        policy_topic and (policy_change or policy_notice_frame or periodic_policy_notice) and user_impact
        and (account_entity or re.search(r"\b(?:your|user|member|customer)\b", campaign_text, re.I))
        and not simulated and not prize_claim
        and not _has_meaningful_promotional_context(subject, clean_body)
    ) or bool(
        setting_change_context and not simulated and not prize_claim
        and not _has_meaningful_promotional_context(subject, clean_body)
    )
    if policy_notice:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_ACCOUNT_POLICY_OR_PRIVACY_CHANGE_WITH_USER_IMPACT",
            "A policy, privacy, permission, or settings change is connected to a user or account impact",
        )

    code_delivery = bool(
        _C3_CODE_DELIVERY.search(campaign_text)
        and re.search(r"\b(?:sent|was sent|use|enter|expires|to sign in|to log in|to activate|"
                      r"to verify|to confirm)\b", campaign_text, re.I)
        and account_entity and not prize_claim and not simulated
    )
    verification_request = bool(
        re.search(r"\b(?:verify|verification|confirm|confirmation)\b[^.!?\n]{0,75}"
                  r"\b(?:your )?(?:email address|account|profile|sign[- ]?in|login)\b|"
                  r"\b(?:your )?(?:email address|account|profile)\b[^.!?\n]{0,75}"
                  r"\b(?:verify|verification|confirm|confirmation)\b", campaign_text, re.I)
        and re.search(r"\b(?:please|click|tap|use|enter|complete|confirm|verify|sent|was sent|"
                      r"is required|to activate|to finish)\b", campaign_text, re.I)
        and (account_entity or _C3_CODE_DELIVERY.search(campaign_text))
        and (explicit_setup_event or code_delivery)
        and not prize_claim and not simulated
    )
    if (
        (verification_request or code_delivery) and not transactional
        and (
            not _has_meaningful_promotional_context(subject, clean_body)
            or explicit_setup_event or code_delivery
        )
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_ACCOUNT_VERIFICATION_OR_CODE_DELIVERY_CONTEXT",
            "An account-linked verification request or code delivery is reported with an associated completion or sign-in purpose",
        )

    data_export_ready = bool(
        re.search(r"\b(?:your|requested|account)\b[^.!?\n]{0,55}"
                  r"\b(?:data|archive|export|download)\b[^.!?\n]{0,65}"
                  r"\b(?:ready|available|prepared|complete|download)\b|"
                  r"\b(?:ready|available|prepared|complete)\b[^.!?\n]{0,65}"
                  r"\b(?:your|requested|account)\b[^.!?\n]{0,55}"
                  r"\b(?:data|archive|export)\b", campaign_text, re.I)
        and re.search(r"\b(?:download|view|retrieve|access)\b", campaign_text, re.I)
    )
    if data_export_ready and not simulated and not transactional:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_C3_ACCOUNT_DATA_EXPORT_READY_FOR_RECIPIENT",
            "A recipient-specific account data export is reported ready with a retrieval action",
        )

    # Promotions require an identifiable offering, a commercial/adoption action,
    # and campaign framing in visible body content. Tutorials and completed
    # orders remain excluded; account onboarding can still co-exist when the
    # commercial purpose is independently stated.
    commercial_action = bool(_C3_COMMERCIAL_ACTION.search(campaign_text))
    retail_object = bool(_C3_RETAIL_OBJECT.search(campaign_text))
    connected_signals = bool(
        offer_frame and commercial_action and retail_object
        and not transactional and not tutorial
        and not (structured_service_plan_details and not _has_independent_commercial_offer(subject, clean_body))
        and not _EXPLICIT_FICTIONAL_PROMOTION.search(campaign_text)
    )
    event_campaign_has_independent_offer = bool(
        "Events and Invitations" not in evidence
        or _has_independent_commercial_offer(subject, clean_body)
        or _has_event_ticket_promotion(subject, clean_body)
    )
    if connected_signals and event_campaign_has_independent_offer:
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_C3_RETAIL_CAMPAIGN_WITH_CONNECTED_OFFER_ACTION_AND_PRODUCT",
            "A visible commercial offer or campaign frame connects a purchase/adoption action to an identifiable product",
        )

    # Feature announcements and product adoption campaigns are Promotions only
    # when visible content links a named capability to a recipient action and
    # a practical benefit or explicit offer. A how-to tutorial by itself fails.
    software_context = bool(
        _C3_SOFTWARE_CONTEXT.search(campaign_text)
        or _C2_SOFTWARE_ADOPTION.search(campaign_text)
        or re.search(r"\b(?:book ratings?|rating feature|reading ratings?)\b", campaign_text, re.I)
        or (
            re.search(r"\b(?:book|books|reading|reader|Kindle)\b", campaign_text, re.I)
            and re.search(r"\b(?:half|quarter|whole[- ]star|stars?|ratings?)\b", campaign_text, re.I)
        )
    )
    feature_release = bool(
        re.search(r"\b(?:new|now available|ready for|introducing|launch(?:ed)?|"
                  r"here|available to everyone)\b[^.!?\n]{0,85}"
                  r"\b(?:feature|capabilit(?:y|ies)|app|assistant|tool|option|templates?|"
                  r"widgets?|rating|ratings|mobile|android|browser|service)\b|"
                  r"\b(?:feature|capabilit(?:y|ies)|app|assistant|tool|option|templates?|"
                  r"widgets?|rating|ratings|mobile|android|browser|service)\b"
                  r"[^.!?\n]{0,85}\b(?:new|now available|ready for|introducing|launch(?:ed)?|here)\b",
                  campaign_text, re.I)
        or re.search(r"\b(?:new|additional|more)\s+(?:ways|options?|features?)\b[^.!?\n]{0,100}"
                     r"\b(?:rate|rating|books?|app|service|tool|feature)\b|"
                     r"\b(?:rating|feature|capability|option|stars?)\s+(?:is|are)\s+here\b",
                     campaign_text, re.I)
    )
    adoption_action = bool(
        _C3_FEATURE_ADOPTION_ACTION.search(campaign_text)
        or _C3_COMMERCIAL_ACTION.search(campaign_text)
    )
    feature_value = bool(
        _C3_SOFTWARE_VALUE.search(campaign_text)
        or (feature_release and re.search(r"\b(?:rate|update|use|try|explore|download|"
                                          r"start|open|install)\b", campaign_text, re.I))
    )
    explicit_campaign = bool(
        offer_frame
        or feature_release
        or re.search(r"\b(?:make the most of|see what .{1,45} can do|ready to .{1,35}|"
                     r"for free|free to use|level up|supercharge|new ways to|"
                     r"more ways to say)\b", campaign_text, re.I)
    )
    saved_work = bool(
        _SAVED_DRAFT_CONTEXT.search(campaign_text)
        and _RESUME_ACTION.search(campaign_text)
        and _SAVED_WORK_ARTIFACT_STATE.search(campaign_text)
    )
    explicit_commercial_action = bool(
        _C3_CAMPAIGN_FRAME.search(campaign_text)
        or _C3_PROFILE_PROMOTION_VALUE.search(campaign_text)
        or _C3_RIDE_SERVICE_VALUE.search(campaign_text)
        or _C3_MEMBERSHIP_PROMO_VALUE.search(campaign_text)
        or _has_independent_commercial_offer(subject, clean_body)
    )
    if (software_context and adoption_action and feature_value and explicit_campaign
            and not transactional and not prize_claim and not _EXPLICIT_FICTIONAL_PROMOTION.search(campaign_text)
            and not saved_work
            and not (structured_service_plan_details and not _has_independent_commercial_offer(subject, clean_body))
            and event_campaign_has_independent_offer
            and not ("Events and Invitations" in evidence and not _has_event_ticket_promotion(subject, clean_body))
            and not ("Education and Admissions" in evidence and not _has_education_course_marketing(subject, clean_body))
            and (not tutorial or feature_release or _C3_SOFTWARE_VALUE.search(campaign_text))):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_C3_SOFTWARE_FEATURE_ADOPTION_CAMPAIGN_WITH_BENEFIT",
            "A visible software or service capability is paired with an adoption action and a concrete user benefit or explicit offer",
        )

    free_product_trial = bool(
        re.search(r"\btry\s+(?:(?:the|our|this)\s+)?[a-z][a-z0-9.-]{2,}\b", campaign_text, re.I)
        and re.search(r"\baccess for free\b|\bfree access\b|\bget .{1,35} free\b", campaign_text, re.I)
        and re.search(r"\b(?:work faster|complete tasks? in minutes?|save time|help(?:s|ing)? you)\b", campaign_text, re.I)
        and not transactional and not prize_claim and not tutorial
    )
    if free_product_trial and not saved_work and event_campaign_has_independent_offer and not (
        "Events and Invitations" in evidence and not _has_event_ticket_promotion(subject, clean_body)
    ):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_C3_FREE_PRODUCT_TRIAL_WITH_ACTION_AND_STATED_BENEFIT",
            "A recipient is invited to try an identifiable service with free access and a connected practical benefit",
        )

    profile_commercial_action = bool(
        re.search(r"\b(?:add(?:ing)?|upload(?:ing)?|complete|update|improve)\b[^.!?\n]{0,55}"
                  r"\b(?:photo|picture|bio|profile)\b|"
                  r"\b(?:photo|picture|bio|profile)\b[^.!?\n]{0,55}"
                  r"\b(?:add(?:ing)?|upload(?:ing)?|complete|update|improve)\b", campaign_text, re.I)
    )
    if (profile_commercial_action and _C3_PROFILE_PROMOTION_VALUE.search(campaign_text)
            and re.search(r"\b(?:get|add|upload|try|complete|update)\b", campaign_text, re.I)
            and not simulated and not transactional and not _C3_MEMBER_ACTIVITY.search(campaign_text)):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_C3_PROFILE_FEATURE_ADOPTION_CAMPAIGN_WITH_BENEFIT",
            "A commercial profile-improvement campaign connects a profile action to stated visibility or response benefits",
        )

    ride_campaign = bool(
        _C3_RIDE_SERVICE_CONTEXT.search(campaign_text)
        and _C3_RIDE_SERVICE_VALUE.search(campaign_text)
        and re.search(r"\b(?:request|book|schedule|take|try|reserve|choose|ride|get)\b"
                      r"[^.!?\n]{0,90}\b(?:trip|ride|pickup|pick-up|options?|app|service)?\b|"
                      r"\b(?:trip|ride|pickup|pick-up|options?|app|service)\b"
                      r"[^.!?\n]{0,90}\b(?:request|book|schedule|take|try|reserve|choose)\b",
                      campaign_text, re.I)
        and not transactional and not _ORDER_STATUS_CONTEXT.search(campaign_text)
        and not _TRAVEL_CONFIRMED.search(campaign_text)
    )
    if ride_campaign:
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_C3_RIDE_SERVICE_CAMPAIGN_WITH_CONNECTED_BENEFIT_AND_ACTION",
            "A ride service campaign connects available trip options or benefits to a ride-request or scheduling action without booking confirmation",
        )

    membership_campaign = bool(
        _C3_MEMBERSHIP_PROMO_CONTEXT.search(campaign_text)
        and _C3_MEMBERSHIP_PROMO_VALUE.search(campaign_text)
        and re.search(r"\b(?:get|upgrade|unlock|join|subscribe|try|choose|use)\b"
                      r"[^.!?\n]{0,100}\b(?:plus|pro|premium|membership|subscription|plan|benefits?|perks?)\b|"
                      r"\b(?:plus|pro|premium|membership|subscription|plan)\b"
                      r"[^.!?\n]{0,100}\b(?:get|upgrade|unlock|join|subscribe|try|choose|use)\b",
                      campaign_text, re.I)
        and not transactional and not prize_claim
    )
    if membership_campaign:
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_C3_MEMBERSHIP_CAMPAIGN_WITH_BENEFITS_AND_ADOPTION_ACTION",
            "A membership or paid-plan benefit is paired with an explicit join, upgrade, or adoption action",
        )

    financial_product = bool(_C2_FINANCIAL_PRODUCT.search(campaign_text))
    financial_detail = bool(_C2_FINANCIAL_OFFER_DETAIL.search(campaign_text)
                            or _C3_FINANCIAL_SPEED_DETAIL.search(campaign_text))
    financial_action = bool(
        _C3_FINANCIAL_ACTION.search(campaign_text)
        or _C3_FINANCIAL_APPLICATION_ACTION.search(campaign_text)
    )
    if (financial_product and financial_detail and financial_action and body_is_substantive
            and not transactional and not _COMPLETED_FINANCIAL_EVENT.search(campaign_text)
            and not _PENDING_PAYMENT.search(campaign_text)):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_C3_FINANCIAL_PRODUCT_OFFER_WITH_SPEED_OR_TERMS_AND_APPLICATION_ACTION",
            "A lending or credit product has concrete offer timing or terms and an application-oriented action, without transaction evidence",
        )

    editorial_collection = bool(
        _C3_RECOMMENDATION_FRAME.search(f"{subject}\n{clean_body}")
        and _has_visible_recommendation_items(clean_body)
        and re.search(r"\b(?:browse|view|see|read|explore|discover)\b", campaign_text, re.I)
        and not transactional and not tutorial
    )
    if editorial_collection:
        _record_rule(
            evidence, triggered, "Newsletter",
            "RULE_C3_VISIBLE_PERSONALIZED_EDITORIAL_COLLECTION_WITH_BROWSE_ACTION",
            "A personalized board or content collection is visibly itemized and offers a browse or discovery action",
        )

    # A contest/competition is an Event on its own. Promotions may co-exist
    # only when there is a separate commercial offer and purchase action.
    contest_context = bool(
        _CONTEST_OR_GIVEAWAY_FRAME.search(campaign_text)
        and (_CONTEST_ENTRY_ACTION.search(campaign_text)
             or _COMPETITION_TASK_ACTION.search(campaign_text)
             or _C2_COMPETITION_PARTICIPATION.search(campaign_text))
        and _CONTEST_PRIZE_EVIDENCE.search(campaign_text)
    )
    independent_contest_offer = bool(
        _C2_OFFER.search(campaign_text)
        and re.search(r"\b(?:buy|purchase|shop|ticket|pass|paid entry|entry fee|discount code|coupon)\b", campaign_text, re.I)
        and (_C3_RETAIL_OBJECT.search(campaign_text)
             or re.search(r"\b(?:product|item|ticket|pass|membership|subscription|service|course|entry fee)\b", campaign_text, re.I))
    )
    auto_pay_contest = bool(
        _C3_AUTOPAY_EVENT.search(campaign_text)
        and (_CONTEST_ENTRY_ACTION.search(campaign_text)
             or _COMPETITION_TASK_ACTION.search(campaign_text)
             or _C2_COMPETITION_PARTICIPATION.search(campaign_text))
        and _CONTEST_PRIZE_EVIDENCE.search(campaign_text)
    )
    if auto_pay_contest:
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_C3_AUTO_PAYMENT_CONTEST_PROMOTION_WITH_ENTRY_AND_PRIZE",
            "An auto-payment campaign contains an active contest entry action and a stated prize",
        )
    # A giveaway is not automatically an organized event. Preserve commercial
    # giveaway campaigns unless separate event evidence and a connected
    # purchase offer show that Promotions is a second purpose of that event.
    organized_competition = bool(
        re.search(r"\b(?:competition|contest|hackathon|challenge|tournament)\b", campaign_text, re.I)
        and (_C2_DEADLINE.search(campaign_text) or _TIMELINED_CHALLENGE_SCHEDULE.search(campaign_text))
        and _C2_COMPETITION_PARTICIPATION.search(campaign_text)
    )
    if ("Events and Invitations" in evidence and organized_competition
            and "Promotions" in evidence and not independent_contest_offer
            and not auto_pay_contest):
        evidence.pop("Promotions", None)
        triggered.append("CONFLICT_C3_CONTEST_PRIZE_ALONE_NOT_PROMOTION")

    # "Payment event" language is not an organized event without event details.
    autopay_promo = bool(_C3_AUTOPAY_EVENT.search(campaign_text))
    real_event_details = bool(
        _C3_ORGANIZED_EVENT_EVIDENCE.search(campaign_text)
        and (_EVENT_DATE.search(campaign_text) or _EVENT_PROGRAM_DETAIL.search(campaign_text)
             or _EVENT_REGISTRATION_ACTION.search(campaign_text) or _EVENT_PARTICIPATION.search(campaign_text))
    )
    if autopay_promo and "Events and Invitations" in evidence and not real_event_details:
        evidence.pop("Events and Invitations", None)
        triggered.append("CONFLICT_C3_AUTOPAY_CAMPAIGN_NOT_ORGANIZED_EVENT")


def extract_contextual_rules(subject: str, body: str) -> dict:
    """Return contextual evidence only; this helper does not pick final labels."""
    subject = html.unescape(clean_poc4_text(subject)).casefold()
    body = html.unescape(clean_poc4_text(body)).casefold()
    subject = re.sub(r"\s+", " ", subject).strip()
    body = re.sub(r"\s+", " ", body).strip()
    text = f"{subject}\n{body}"
    meaningful_promotion = _has_meaningful_promotional_context(subject, body)
    substantive_editorial = _has_substantive_editorial_content(subject, body)
    policy_notice = _is_account_data_policy_notice(text)
    independent_commercial_offer = _has_independent_commercial_offer(subject, body)
    single_post_activity_notice = _is_single_post_activity_notice(subject, body)
    service_welcome_onboarding = _is_service_welcome_onboarding(subject, body)
    account_activity_recap = _is_account_activity_recap(subject, body)
    suppress_newsletter = (
        single_post_activity_notice or service_welcome_onboarding or account_activity_recap
    )
    if policy_notice and not independent_commercial_offer:
        meaningful_promotion = False
    evidence: dict[str, list[str]] = {}
    triggered: list[str] = []

    # Reuse the active POC4's existing transactional/promotional context check.
    existing = set(normalize_poc4_categories([], subject, body))
    service_plan_activation = bool(_SERVICE_PLAN_ACTIVATION_CONTEXT.search(text))
    unpaid_cod_order = _is_unpaid_cash_on_delivery_order(text)
    independent_financial_evidence = _has_independent_financial_evidence(text)
    if (service_plan_activation or unpaid_cod_order) and not independent_financial_evidence:
        if "Finance and Bills" in existing:
            existing.discard("Finance and Bills")
            triggered.append(
                "CONFLICT_SERVICE_SETUP_NOT_FINANCIAL_EVENT"
                if service_plan_activation else "CONFLICT_UNPAID_COD_NOT_FINANCIAL_EVENT"
            )
    if "Finance and Bills" in existing:
        _add(evidence, "Finance and Bills", "Existing POC4 financial-event context matched")
        triggered.append("RULE_EXISTING_FINANCIAL_EVENT_CONTEXT")
    if "Promotions" in existing and meaningful_promotion:
        _add(evidence, "Promotions", "Existing POC4 promotion + action + product context matched")
        triggered.append("RULE_EXISTING_PROMOTION_CONTEXT")

    financial_topic = bool(_FINANCIAL_TOPIC.search(text))
    completed_financial = (
        financial_topic and bool(_COMPLETED_FINANCIAL_EVENT.search(text))
    ) or _is_completed_wallet_cashback(text) or _is_completed_order_payment_receipt(text)
    has_financial_document = bool(
        _FINANCIAL_DOCUMENT_CONTEXT.search(text)
        and re.search(r"\b(?:amount|reference|paid|due|balance|issued|available|payment)\b", text, re.I)
        and not unpaid_cod_order
    )
    if completed_financial or has_financial_document:
        _add(evidence, "Finance and Bills", "Financial instrument/document plus transaction or settlement status")
        triggered.append("RULE_FINANCIAL_TRANSACTION_OR_DOCUMENT")
    if _is_completed_monetary_reward_balance_update(text):
        _record_rule(
            evidence, triggered, "Finance and Bills",
            "RULE_COMPLETED_MONETARY_REWARD_CREDIT_WITH_UPDATED_BALANCE",
            "A completed reward earning or credit is paired with a current monetary balance and order, purchase, or reward context",
        )
    elif _is_completed_wallet_cashback(text):
        _record_rule(
            evidence, triggered, "Finance and Bills",
            "RULE_COMPLETED_WALLET_CASHBACK_WITH_BALANCE",
            "Cashback is reported as posted to a wallet and a resulting wallet balance is stated",
        )

    pending_payment = bool(_PENDING_PAYMENT.search(text))
    explicit_reminder = bool(_EXPLICIT_REMINDER.search(text))
    if pending_payment and not unpaid_cod_order:
        _add(evidence, "Finance and Bills", "Payment/invoice obligation is explicitly pending or due")
        triggered.append("RULE_PENDING_FINANCIAL_OBLIGATION")
    if explicit_reminder and _OBLIGATION.search(text) and (
        pending_payment or _UPCOMING.search(text) or re.search(r"\bdeadline\b", text, re.I)
    ):
        _add(evidence, "Reminders", "Explicit reminder plus an upcoming obligation or required action")
        triggered.append("RULE_EXPLICIT_REMINDER_WITH_OBLIGATION")
    if (
        _SAVED_DRAFT_CONTEXT.search(text)
        and _RESUME_ACTION.search(text)
        and _SAVED_WORK_ARTIFACT_STATE.search(text)
    ):
        _record_rule(
            evidence, triggered, "Reminders",
            "RULE_REMINDER_SAVED_DRAFT_WITH_RESUME_ACTION",
            "A specifically saved, unfinished, or ready user-created artifact is paired with an action to resume or complete it",
        )

    coordinated_work_meeting = bool(
        _BUSINESS_MEETING_CONTEXT.search(text)
        and _BUSINESS_MEETING_COORDINATION.search(text)
    )
    if coordinated_work_meeting:
        if explicit_reminder:
            _record_rule(
                evidence, triggered, "Business",
                "RULE_BUSINESS_WORK_MEETING_REMINDER_WITH_CONTEXT",
                "An explicit work-meeting reminder includes project or workplace context and coordination details",
            )
            if "Reminders" not in evidence:
                _record_rule(
                    evidence, triggered, "Reminders",
                    "RULE_EXPLICIT_WORK_MEETING_REMINDER_WITH_COORDINATION",
                    "Explicit reminder wording is tied to a professional meeting and a schedule or coordination action",
                )
        else:
            _record_rule(
                evidence, triggered, "Business",
                "RULE_BUSINESS_WORK_MEETING_WITH_COORDINATION_CONTEXT",
                "A professional project or team meeting includes concrete schedule or coordination details",
            )

    # A loan or card campaign is marketing when it has both an offer and action;
    # it is not a transaction merely because the topic is financial.
    if _has_commercial_ride_service_campaign(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_PROMOTION_RIDE_SERVICE_CAMPAIGN_WITH_ACTION",
            "Ride-service options or benefits are connected to a ride-request or booking action in campaign content",
        )
    if meaningful_promotion:
        _add(evidence, "Promotions", "Offer/marketing context plus an explicit purchase or application action")
        triggered.append("RULE_PROMOTION_WITH_ACTION")
    if _has_active_contest_campaign(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_ACTIVE_CONTEST_OR_GIVEAWAY_WITH_ENTRY_AND_PRIZE",
            "An active contest or giveaway includes a clear entry action and a stated prize or award",
        )
    if _has_app_product_campaign(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_APP_CAMPAIGN_WITH_FEATURE_VALUE_AND_DOWNLOAD_ACTION",
            "A concrete app capability is paired with an app download or installation action",
        )
    if _has_product_feature_launch_campaign(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_PRODUCT_RELEASE_OR_CAPABILITY_ADOPTION_CAMPAIGN",
            "A product release or described capability is paired with a meaningful adoption action",
        )
    if _has_education_course_marketing(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_MARKETED_COURSE_OR_CREDENTIAL_WITH_ACTION",
            "A course or credential offer is actively marketed with a connected enrollment or access action",
        )
    if _has_event_ticket_promotion(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_EVENT_TICKET_OR_ATTENDANCE_CAMPAIGN",
            "An organized event is paired with ticket purchase or clear commercial attendance campaign evidence",
        )

    support_flow = bool(_SUPPORT_WORKFLOW.search(text) or _V2_SUPPORT_PHRASE.search(text))
    if support_flow:
        _add(evidence, "Customer Support", "Customer issue/request/ticket has a support workflow status")
        triggered.append("RULE_CUSTOMER_SUPPORT_WORKFLOW")

    if _ORGANIZED_EVENT.search(text) and _EVENT_ACTION_OR_DETAIL.search(text):
        _add(evidence, "Events and Invitations", "Organized event plus invitation, registration, RSVP, venue or attendance detail")
        triggered.append("RULE_ORGANIZED_EVENT_WITH_ATTENDANCE_EVIDENCE")
    if _LIVE_PERFORMANCE_CONTEXT.search(text) and _LIVE_PERFORMANCE_DETAILS.search(text):
        _record_rule(
            evidence, triggered, "Events and Invitations",
            "RULE_LIVE_PERFORMANCE_WITH_ATTENDANCE_DETAILS",
            "A concert, performance, or tour announcement includes ticket, venue, attendance, or event-detail information",
        )
    if _has_scheduled_event_evidence(text):
        _record_rule(
            evidence, triggered, "Events and Invitations",
            "RULE_ORGANIZED_EVENT_PROGRAM_DATE_AND_REGISTRATION",
            "An organized event program includes dated scheduling or imminent online-program evidence and an explicit registration or attendance action",
        )
    if _has_challenge_timeline_participation(text):
        _record_rule(
            evidence, triggered, "Events and Invitations",
            "RULE_CHALLENGE_TIMELINE_WITH_PARTICIPATION_ACTION",
            "An organized challenge or hackathon includes timeline information and a connected participation action",
        )
    academic_appointment = bool(
        _INDEPENDENT_ACADEMIC_CONTEXT.search(text)
        and _ACADEMIC_APPOINTMENT_INVITATION.search(text)
        and _ACADEMIC_APPOINTMENT_ATTENDANCE.search(text)
        and _ACADEMIC_APPOINTMENT_DETAIL.search(text)
    )
    if academic_appointment:
        _record_rule(
            evidence, triggered, "Events and Invitations",
            "RULE_ACADEMIC_APPOINTMENT_INVITATION_WITH_ATTENDANCE_DETAILS",
            "An academic verification or registration invitation requires in-person attendance and gives concrete appointment or institution details",
        )

    if _JOB_CONTEXT.search(text) and _JOB_STATUS.search(text):
        _add(evidence, "Job Application", "Employment/recruitment context plus application or hiring status")
        triggered.append("RULE_RECRUITMENT_WORKFLOW")

    if single_post_activity_notice:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_SINGLE_POST_ACTIVITY_NOTIFICATION",
            "A specific new story or post is reported as recent service activity with a direct read action",
        )
    if account_activity_recap:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_PERSONALIZED_ACTIVITY_RECAP",
            "A service recap reports the recipient's own contribution or activity metrics",
        )
    if service_welcome_onboarding:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_SERVICE_WELCOME_WITH_CONCRETE_ONBOARDING_TASKS",
            "A first-use welcome includes multiple concrete setup or account-use tasks",
        )
    if (
        _NEWSLETTER_CADENCE.search(text)
        and _NEWSLETTER_CONTENT.search(text)
        and (not independent_commercial_offer or substantive_editorial)
        and not suppress_newsletter
    ):
        _add(evidence, "Newsletter", "Publication cadence plus curated informational content")
        triggered.append("RULE_RECURRING_INFORMATIONAL_PUBLICATION")
    editorial_item_mentions = len(list(_EDITORIAL_ITEM.finditer(body)))
    if (
        _EDITORIAL_DIGEST_FRAME.search(text)
        and editorial_item_mentions >= 2
        and not suppress_newsletter
        and (
            not independent_commercial_offer or substantive_editorial
        )
    ):
        _record_rule(
            evidence, triggered, "Newsletter",
            "RULE_MULTI_ITEM_EDITORIAL_DIGEST",
            "A digest contains multiple visible editorial items; an independent commercial offer does not suppress the editorial purpose",
        )
    if (
        _EDITORIAL_RECOMMENDATION.search(text)
        and _EDITORIAL_CONTENT_ACTION.search(body)
        and _EDITORIAL_ITEM_CONTEXT.search(body)
        and (not independent_commercial_offer or substantive_editorial)
        and not suppress_newsletter
    ):
        _record_rule(
            evidence, triggered, "Newsletter",
            "RULE_EDITORIAL_RECOMMENDATION_WITH_CONTENT_ACTION",
            "Curated stories, editorial recommendations, or playlists are paired with a content action",
        )
    if (
        _EDITORIAL_SUBJECT_TOPIC.search(subject)
        and (
            _EDITORIAL_SUBJECT_RECOMMENDATION_FRAME.search(subject)
            or re.search(r"\b(?:are\s+you\s+interested\s+in|based\s+on\s+your\s+activity|see\s+more\s+like\s+these)\b", body, re.I)
        )
        and (
            _EDITORIAL_CONTENT_ACTION.search(body)
            or (
                _FEEDBACK_PROMPT_WITH_RESPONSE.search(body)
                and substantive_editorial
            )
            or (
                len(list(_EDITORIAL_SUBJECT_TOPIC.finditer(subject))) >= 2
                and _EDITORIAL_SUBJECT_RECOMMENDATION_FRAME.search(subject)
                and _GENERIC_WEB_VIEW_ACTION.search(body)
            )
        )
        and (not independent_commercial_offer or substantive_editorial)
        and (
            substantive_editorial
            or not (
                _FEEDBACK_PROMPT_WITH_RESPONSE.search(body)
                or _PERSONALIZED_FEEDBACK_INVITATION.search(body)
            )
        )
        and not suppress_newsletter
    ):
        _record_rule(
            evidence, triggered, "Newsletter",
            "RULE_NEWSLETTER_TOPIC_SPECIFIC_SUBJECT_WITH_WEB_VIEW_ACTION",
            "A topic-specific subject frames personalized recommendations and the visible body provides a browse or feedback action",
        )
    if (
        _EDITORIAL_NEW_STORY_CHAPTER.search(text)
        and _EDITORIAL_READ_LISTEN_ACTION.search(body)
        and _EDITORIAL_ITEM_CONTEXT.search(body)
        and (not independent_commercial_offer or substantive_editorial)
        and not suppress_newsletter
    ):
        _record_rule(
            evidence, triggered, "Newsletter",
            "RULE_EDITORIAL_NEW_STORY_OR_CHAPTER_WITH_READ_ACTION",
            "A newly available story, chapter, or book is paired with an explicit reading or browsing action",
        )
    playlist_item_mentions = len(list(re.finditer(r"\b(?:playlist|playlists|track|tracks|song|songs|artist|artists)\b", body, re.I)))
    if (
        _CURATED_PLAYLIST_RECOMMENDATION.search(text)
        and playlist_item_mentions >= 2
        and _EDITORIAL_READ_LISTEN_ACTION.search(body)
        and (not independent_commercial_offer or substantive_editorial)
        and not suppress_newsletter
    ):
        _record_rule(
            evidence, triggered, "Newsletter",
            "RULE_CURATED_PLAYLIST_WITH_VISIBLE_ITEMS_AND_ACTION",
            "Curated playlist recommendations include visible music items and a listen or browse action",
        )

    account_service_notice_without_workplace = (
        _is_account_service_notice_without_workplace_context(text)
    )
    broad_business_evidence = bool(
        _BUSINESS_CONTEXT.search(text) and _BUSINESS_ACTION.search(text)
    )
    business_evidence = broad_business_evidence and not account_service_notice_without_workplace
    if broad_business_evidence and account_service_notice_without_workplace:
        triggered.append("CONFLICT_ACCOUNT_SERVICE_NOTICE_NOT_BUSINESS")
    if business_evidence and not support_flow:
        _add(evidence, "Business", "Workplace/project context plus a professional update or meeting purpose")
        triggered.append("RULE_PROFESSIONAL_CORRESPONDENCE")
    if (
        _WORK_COLLABORATION_ARTIFACT.search(text)
        and _WORK_ARTIFACT_CONTEXT.search(text)
        and not support_flow
    ):
        _record_rule(
            evidence, triggered, "Business",
            "RULE_BUSINESS_SHARED_WORK_ARTIFACT_WITH_COLLABORATION_ACTION",
            "A shared or editable project/work artifact is paired with a collaboration or review action",
        )

    if _is_genuine_personal_correspondence(subject, body) and not business_evidence:
        _add(evidence, "Personal", "Personal relationship context plus direct conversational content")
        triggered.append("RULE_DIRECT_PERSONAL_CORRESPONDENCE")

    feedback_footer = _PROMOTIONAL_FOOTER_START.search(body)
    feedback_body = body[:feedback_footer.start()].strip() if feedback_footer else body
    feedback_text = f"{subject}\n{feedback_body}"
    feedback_purpose = bool(_FEEDBACK_PURPOSE.search(feedback_text))
    feedback_invitation = bool(
        _FEEDBACK_INVITATION.search(feedback_text)
        or _CONVERSATIONAL_FEEDBACK_REQUEST.search(feedback_text)
        or _PERSONALIZED_FEEDBACK_INVITATION.search(feedback_text)
        or _FEEDBACK_PROMPT_WITH_RESPONSE.search(feedback_text)
    )
    incidental_email_feedback_widget = bool(
        _GENERIC_EMAIL_FEEDBACK_WIDGET.search(feedback_text)
    )
    prize_claim_eligibility = bool(
        _PRIZE_CLAIM_CONTEXT.search(feedback_text)
        and _PRIZE_CLAIM_ACTION.search(feedback_text)
        and _PRIZE_ELIGIBILITY_FORM.search(feedback_text)
    )
    explicit_feedback_workflow = (
        feedback_purpose and feedback_invitation
        and not prize_claim_eligibility
        and not incidental_email_feedback_widget
    )
    editorial_feedback_request = (
        "Newsletter" in evidence
        and bool(_FEEDBACK_PROMPT_WITH_RESPONSE.search(feedback_text))
        and substantive_editorial
        and not prize_claim_eligibility
        and not incidental_email_feedback_widget
    )
    if explicit_feedback_workflow or editorial_feedback_request:
        _record_rule(
            evidence, triggered, "Feedback and Surveys",
            "RULE_FEEDBACK_SURVEY_REQUEST_WITH_ACTION",
            "A feedback, survey, rating, or assessment purpose includes a direct response or completion request",
        )

    education_footer = _PROMOTIONAL_FOOTER_START.search(body)
    education_body = body[:education_footer.start()].strip() if education_footer else body
    education_text = f"{subject}\n{education_body}"
    admissions_workflow = bool(
        _INDEPENDENT_ACADEMIC_CONTEXT.search(education_text)
        and _EDUCATION_ADMISSIONS_ACTION.search(education_text)
        and not prize_claim_eligibility
    )
    learning_workflow = bool(
        _EDUCATION_LEARNING_CONTEXT.search(education_text)
        and _EDUCATION_LEARNING_ACTION.search(education_text)
    )
    if admissions_workflow or learning_workflow:
        _record_rule(
            evidence, triggered, "Education and Admissions",
            "RULE_EDUCATION_ADMISSIONS_OR_LEARNING_WORKFLOW",
            "An admissions or structured learning context is paired with an application, enrollment, course, or credential action/status",
        )
    if admissions_workflow and re.search(r"\b(?:fees?|tuition)\b", education_text, re.I) and re.search(
        r"\b(?:paid|payment|to\s+be\s+paid|due|successful|approved|received)\b",
        education_text, re.I,
    ):
        _record_rule(
            evidence, triggered, "Finance and Bills",
            "RULE_ADMISSIONS_FEE_PAYMENT_OR_OBLIGATION",
            "A verified admissions or academic-status workflow includes a fee payment, approval, or due obligation",
        )

    travel_object = bool(_TRAVEL_OBJECT.search(text) or _V2_TRAVEL_OBJECT.search(text))
    confirmed_travel = bool(
        travel_object and _TRAVEL_CONFIRMED.search(text)
        or _V2_BOOKING_REFERENCE.search(text) and _V2_TRAVEL_OBJECT.search(text)
        or _V2_TRAVEL_SUBJECT.search(subject) and _V2_TRAVEL_BODY.search(body)
        or _V2_TRAVEL_CHANGE.search(text) and _V2_TRAVEL_CONTEXT.search(text)
    )
    # The paired travel-object + marketing-action pattern is itself contextual
    # evidence (for example, an airport-ride campaign asking the recipient to
    # reserve); an isolated travel word or generic link is not enough.
    travel_marketing = travel_object and meaningful_promotion and bool(
        _TRAVEL_MARKETING.search(text)
        or _V2_PROMO_OFFER.search(text)
        or _V2_PROMO_SUBJECT.search(subject)
        or _has_commercial_travel_campaign(subject, body)
    )
    if travel_marketing:
        _add(evidence, "Promotions", "Travel-service campaign with promotional wording and a booking/engagement action")
        triggered.append("RULE_TRAVEL_SERVICE_PROMOTION")
    if confirmed_travel and not travel_marketing:
        _add(evidence, "Travel and Bookings", "Travel object plus explicit reservation, ticket, itinerary or check-in confirmation")
        triggered.append("RULE_CONFIRMED_TRAVEL_BOOKING")

    # Supplemental independent IF checks. Keep the checks independent so an
    # email can receive multiple supported purposes. Existing evidence remains
    # intact; evidence and trigger IDs are deduplicated below.
    if (
        _contains_any(text, _IF_TERMS["finance_status"])
        and _contains_any(text, _IF_TERMS["finance_context"])
    ):
        _add_rule_evidence(
            evidence, "Finance and Bills",
            "Transaction or invoice status paired with financial account context",
        )
        triggered.append("RULE_IF_FINANCE_STATUS_WITH_CONTEXT")

    promotion_if = meaningful_promotion
    if promotion_if:
        _add_rule_evidence(
            evidence, "Promotions",
            "Promotional offer paired with an engagement or purchase action",
        )
        triggered.append("RULE_IF_PROMOTION_WITH_ACTION")

    if (
        _contains_any(text, _IF_TERMS["support_case"])
        and _contains_any(text, _IF_TERMS["support_status"])
    ):
        _add_rule_evidence(
            evidence, "Customer Support",
            "Customer issue or service case paired with a response/status update",
        )
        triggered.append("RULE_IF_SUPPORT_CASE_WITH_STATUS")

    if (
        _contains_any(text, _IF_TERMS["event_purpose"])
        and _contains_any(text, _IF_TERMS["event_detail"])
    ):
        _add_rule_evidence(
            evidence, "Events and Invitations",
            "Organized-event purpose paired with registration, RSVP or attendance detail",
        )
        triggered.append("RULE_IF_EVENT_WITH_ATTENDANCE_DETAIL")

    if (
        _contains_any(text, _IF_TERMS["job_context"])
        and _contains_any(text, _IF_TERMS["job_detail"])
    ):
        _add_rule_evidence(
            evidence, "Job Application",
            "Recruitment context paired with candidate, position or application detail",
        )
        triggered.append("RULE_IF_RECRUITMENT_WITH_APPLICATION_CONTEXT")

    if (
        _contains_any(text, _IF_TERMS["newsletter_cadence"])
        and _contains_any(text, _IF_TERMS["newsletter_content"])
        and not promotion_if
    ):
        _add_rule_evidence(
            evidence, "Newsletter",
            "Publication cadence paired with informational content",
        )
        triggered.append("RULE_IF_NEWSLETTER_WITH_CONTENT")

    if (
        _contains_any(text, _IF_TERMS["business_purpose"])
        and _contains_any(text, _IF_TERMS["business_context"])
        and not support_flow
    ):
        _add_rule_evidence(
            evidence, "Business",
            "Work or business correspondence paired with professional context",
        )
        triggered.append("RULE_IF_BUSINESS_PURPOSE_WITH_CONTEXT")

    personal_if = (
        _contains_any(text, _IF_TERMS["personal_greeting"])
        and _contains_any(text, _IF_TERMS["personal_context"])
        and _is_genuine_personal_correspondence(subject, body)
    )
    if personal_if:
        _add_rule_evidence(
            evidence, "Personal",
            "Private greeting paired with a personal relationship/context",
        )
        triggered.append("RULE_IF_PERSONAL_MESSAGE_WITH_RELATIONSHIP_CONTEXT")

    if (
        _contains_any(text, _IF_TERMS["reminder_purpose"])
        and _contains_any(text, _IF_TERMS["reminder_context"])
    ):
        _add_rule_evidence(
            evidence, "Reminders",
            "Explicit reminder paired with an upcoming or pending obligation/action",
        )
        triggered.append("RULE_IF_REMINDER_WITH_PENDING_CONTEXT")

    if (
        _contains_any(text, _IF_TERMS["travel_confirmation"])
        and _contains_any(text, _IF_TERMS["travel_detail"])
    ):
        _add_rule_evidence(
            evidence, "Travel and Bookings",
            "Booking confirmation paired with a travel or itinerary detail",
        )
        triggered.append("RULE_IF_TRAVEL_CONFIRMATION_WITH_DETAILS")

    # New rule-only category: account and service notifications. Each branch
    # requires a notification event plus account, authentication, or service
    # context; isolated terms such as "OTP" or "password" are insufficient.
    if _AUTH_CODE_NOTICE.search(text) and _AUTH_CODE_EVENT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_VERIFICATION_CODE_EVENT",
            "Verification or one-time code is paired with delivery, expiry, or sign-in context",
        )
    if _SIGNUP_VERIFICATION_CODE_EVENT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_SIGNUP_OR_EMAIL_VERIFICATION_CODE",
            "A code delivery or entry instruction is tied to signup or account email verification",
        )
    if _NEW_DEVICE_CONTEXT.search(text) and _LOGIN_ACTIVITY.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_NEW_DEVICE_LOGIN_ALERT",
            "New device or browser context is paired with detected sign-in or account activity",
        )
    if _ACCOUNT_SECURITY_EVENT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_SECURITY_ACTIVITY_NOTICE",
            "Account or sign-in context is paired with a security alert, detected activity, or setting change",
        )
    if _PASSWORD_RESET_CONTEXT.search(text) and _PASSWORD_RESET_EVENT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_PASSWORD_RESET_WORKFLOW",
            "Password-reset context is paired with a sent link, received request, or completed change",
        )
    if _ACCOUNT_CONFIRMATION.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_ACTIVATION_OR_REGISTRATION_CONFIRMATION",
            "Account, profile, or registration has an explicit activation or confirmation status",
        )
    if admissions_workflow and _ACADEMIC_PORTAL_LOGIN_CREDENTIALS.search(education_text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACADEMIC_REGISTRATION_WITH_LOGIN_CREDENTIALS",
            "An academic registration confirmation issues a login identifier and password for account access",
        )
    if _ACCOUNT_ONBOARDING_EVENT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_SETUP_OR_ONBOARDING",
            "The message gives an explicit account setup or onboarding action",
        )
    if _ACCOUNT_RECOVERY_EVENT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_RECOVERY_COMPLETED",
            "The account or profile recovery has an explicit completion or restoration status",
        )
    if (
        _APP_PASSWORD_CREATION_EVENT.search(text)
        and re.search(r"\b(?:account|sign[- ]?in|log[- ]?in|access)\b", text, re.I)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_APP_PASSWORD_CREATED",
            "An app-password creation event is tied to account sign-in or access",
        )
    if _TWO_FACTOR_CHANGE_EVENT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_TWO_FACTOR_SETTING_CHANGED",
            "Two-step or two-factor verification has an explicit enabled or disabled state change",
        )
    if _SERVICE_STATUS_CONTEXT.search(text) and _SERVICE_STATUS_EVENT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_SERVICE_MAINTENANCE_OR_STATUS_UPDATE",
            "Service context is paired with a maintenance, availability, outage, or restoration update",
        )
    if _SERVICE_INCIDENT_STATUS.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_SERVICE_STATUS_WITH_INCIDENT_OR_RECOVERY_STATE",
            "A service, platform, or system is reported as disrupted, unavailable, restored, or operational",
        )
    if service_plan_activation:
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_SERVICE_PLAN_ACTIVATION_OR_WELCOME",
            "A service welcome identifies a newly assigned service number and activated plan details",
        )
    if (
        _SERVICE_ACCOUNT_WELCOME_CONTEXT.search(text)
        and re.search(r"\b(?:welcome|ready|setup|set\s+up)\b", text, re.I)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_NEW_ACCOUNT_WELCOME_OR_READY_STATUS",
            "A welcome or ready notice is tied to explicit creation or registration of a new account",
        )
    if _is_account_data_policy_notice(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_SERVICE_POLICY_CHANGE_NOTICE",
            "An account, privacy, inactivity, activity-setting, or data-handling change includes user-impact context",
        )
    if _is_periodic_service_policy_obligation_notice(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_SERVICE_TERMS_REMINDER_WITH_USER_OBLIGATION",
            "Periodic or mandatory service-policy notice states applicable terms and a user compliance or continued-use obligation",
        )
        if _PERIODIC_SERVICE_POLICY_REMINDER.search(text):
            _record_rule(
                evidence, triggered, "Reminders",
                "RULE_PERIODIC_SERVICE_POLICY_REMINDER_WITH_OBLIGATION",
                "An annual or quarterly service-policy reminder states applicable terms and a user compliance obligation",
            )
    if _ACCOUNT_FEATURE_ACCESS_STATUS.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_SPECIFIC_FEATURE_ACCESS_GRANTED_OR_ELIGIBLE",
            "A specific account is reported eligible for or granted access to a named service feature",
        )
    if _ACCOUNT_CHANGE_CONTEXT.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_PROFILE_CHANGE_CONFIRMATION",
            "An account, profile, or contact setting is paired with an explicit change confirmation",
        )
    if (
        _CUSTOMER_DETAILS_CHANGE_EVENT.search(text)
        and _CUSTOMER_ACCOUNT_CONTEXT.search(text)
        or _CUSTOMER_IDENTIFIER_CREATION.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_CUSTOMER_DETAILS_OR_IDENTIFIER_CHANGE",
            "Customer account details changed or a customer identifier was created, assigned, or issued",
        )
    if _SIGNUP_EMAIL_VERIFICATION.search(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_SIGNUP_EMAIL_VERIFICATION_OR_COMPLETION",
            "Email verification or completion is explicitly tied to signup, registration, or account creation",
        )
    if (
        _ACCOUNT_SECURITY_RECOMMENDATION.search(text)
        and _ACCOUNT_SECURITY_CONCRETE_ACTION.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_SECURITY_RECOMMENDATION_WITH_ACTION",
            "An account-specific security recommendation asks for a concrete verification or recovery-setting action",
        )
    if (
        _PROFILE_ACTIVITY_EVENT.search(text)
        and _PROFILE_ACTIVITY_CONTEXT.search(text)
        and _PROFILE_ACTIVITY_FRAME.search(text)
        and not _PERSONAL_CONVERSATION.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_PROFILE_ACTIVITY_NOTIFICATION",
            "A profile-specific like, interest, match, or recommendation is paired with an app notification or profile action",
        )
    if (
        _PROFESSIONAL_RANK_ACHIEVEMENT.search(text)
        and _PROFESSIONAL_RANK_CONTEXT.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_MEMBER_ACCOUNT_RANK_PROGRESSION",
            "A member-specific professional rank or qualification change is reported as an account-level status update",
        )
        _record_rule(
            evidence, triggered, "Business",
            "RULE_PROFESSIONAL_RANK_ACHIEVEMENT",
            "A professional rank or qualification progression is tied to sales, team, or business performance context",
        )
    if (
        _MEMBERSHIP_WELCOME.search(text)
        and _MEMBERSHIP_LOGIN_DETAILS.search(text)
        and _MEMBERSHIP_SETUP_ACTION.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_MEMBERSHIP_ONBOARDING_WITH_LOGIN_AND_SETUP",
            "A membership welcome includes login details and a concrete profile or account setup action",
        )
    if _has_membership_upgrade_promotion(text):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_MEMBERSHIP_ONBOARDING_WITH_UPGRADE_OFFER",
            "Membership onboarding includes a concrete upgrade benefit and a connected upgrade or subscription action",
        )
    if (
        _ACCOUNT_ACTIVATION_ACTION.search(text)
        and _ACCOUNT_ONBOARDING_TASK.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_ACTIVATION_OR_SIGNUP_TASK",
            "Account activation or signup action is paired with a concrete onboarding task or status",
        )
    if (
        _ACCOUNT_CREATION_SETUP_ACTION.search(text)
        and _ACCOUNT_CREATION_SERVICE_START.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_CREATION_WITH_SERVICE_START_ACTION",
            "An account-creation action is paired with a concrete action to begin using the service",
        )
    if (
        _SERVICE_CONNECTION_ENTITY.search(text)
        and _SERVICE_REQUEST_ACCEPTED.search(text)
        and _SERVICE_ACTIVATION_STATUS.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_REGISTERED_SERVICE_CONNECTION_WITH_ACTIVATION_STATUS",
            "A registered service connection request includes a concrete pending or completed activation status",
        )
    if _has_confirmed_requested_account_service_change(text):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_CONFIRMED_REQUESTED_ACCOUNT_SERVICE_CHANGE_WITH_ACTIVATION_STATUS",
            "A specific account or service change was requested, acknowledged, and paired with a concrete activation or completion state",
        )
    if (
        _CONNECTED_APP_AUTH_CONTEXT.search(text)
        and _ACCOUNT_DATA_SHARING_EVENT.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_CONNECTED_APP_ACCOUNT_DATA_SHARING_NOTICE",
            "A connected-app sign-in or authorization notice states what account data was shared",
        )
    if (
        _ACCOUNT_STORAGE_USAGE_STATUS.search(text)
        and _ACCOUNT_STORAGE_IMPACT.search(text)
    ):
        _record_rule(
            evidence, triggered, "Account and Service Notifications",
            "RULE_ACCOUNT_STORAGE_QUOTA_STATUS",
            "Account or service storage usage is paired with a concrete capacity impact or cleanup action",
        )

    # New rule-only category: actual order lifecycle or delivery state. A
    # shopping CTA or product advertisement has no order-state match and cannot
    # qualify by itself. Reference IDs strengthen tracking evidence when present.
    order_text = _order_evidence_text(text)
    order_reference = bool(_ORDER_REFERENCE.search(order_text))
    tracking_reference = bool(_TRACKING_REFERENCE.search(order_text))
    email_delivery_failure = bool(_EMAIL_DELIVERY_FAILURE_NOTICE.search(text))
    order_status = not email_delivery_failure and bool(
        _ORDER_STATUS_CONTEXT.search(order_text) or _ORDER_RETURN_STATUS_CONTEXT.search(order_text)
    )
    shipment_location_progress = not email_delivery_failure and bool(
        _SHIPMENT_LOCATION_PROGRESS.search(order_text)
    )
    shipment_status = not email_delivery_failure and bool(
        _SHIPMENT_STATUS_CONTEXT.search(order_text)
        or _ON_THE_WAY_SHIPMENT.search(order_text)
        or shipment_location_progress
    )
    if order_status:
        rule_id = (
            "RULE_ORDER_STATUS_WITH_REFERENCE"
            if order_reference else "RULE_ORDER_STATUS_WITH_ORDER_CONTEXT"
        )
        _record_rule(
            evidence, triggered, "Orders and Delivery", rule_id,
            "Order or purchase entity is paired with confirmation, processing, shipment, cancellation, return, or delivery status",
        )
    if shipment_status and (tracking_reference or not order_status):
        rule_id = (
            "RULE_DELIVERY_STATUS_WITH_LOCATION_PROGRESS"
            if shipment_location_progress else
            "RULE_DELIVERY_STATUS_WITH_TRACKING_REFERENCE"
            if tracking_reference else "RULE_DELIVERY_STATUS_WITH_PACKAGE_CONTEXT"
        )
        _record_rule(
            evidence, triggered, "Orders and Delivery", rule_id,
            "Package or shipment entity is paired with tracking, movement, delivery, pickup, or location-progress status",
        )

    wallet_notice = bool(_WALLET_TRANSACTION_CONTEXT.search(text))
    independent_physical_order = bool(
        order_reference
        and (order_status or _ORDER_RETURN_STATUS_CONTEXT.search(order_text))
        and (_ITEMIZED_ORDER_RECEIPT_CONTEXT.search(body) or _ORDER_ITEM_OR_SHIPMENT_DETAIL.search(order_text))
        or shipment_status and (order_reference or tracking_reference)
    )
    if wallet_notice and not independent_physical_order:
        if evidence.pop("Orders and Delivery", None) is not None:
            triggered.append("CONFLICT_WALLET_TRANSACTION_NOT_ORDER_DELIVERY")

    event_kind_in_subject = bool(
        _ADDITIONAL_EVENT_KIND.search(subject) or _ORGANIZED_EVENT.search(subject)
    )
    competition_announcement = bool(
        _ADDITIONAL_EVENT_KIND.search(text)
        and _EVENT_LAUNCH_ANNOUNCEMENT.search(text)
        and (_EVENT_PARTICIPATION.search(text) or _COMPETITION_TASK_ACTION.search(text))
    )
    concert_recommendation = bool(
        event_kind_in_subject and _UPCOMING_EVENT_CONTENT.search(body)
    )
    if competition_announcement or concert_recommendation:
        _record_rule(
            evidence, triggered, "Events and Invitations",
            "RULE_EVENT_LAUNCH_OR_COMPETITION_WITH_PARTICIPATION",
            "A competition, concert, showcase, or event launch is paired with participation or attendance information",
        )

    _apply_v2_rules(subject, body, text, evidence, triggered)

    # Second isolated correction candidate: contextual supplements derived
    # from the 158-record gap audit. Existing rules and conflict safeguards
    # remain in place and run after these independent signals are collected.
    _apply_candidate2_gap_rules(subject, body, text, evidence, triggered)
    _apply_candidate3_gap_rules(subject, body, text, evidence, triggered)

    # A statement about how feedback benefits the service is not itself a
    # request. Keep explicit questions, rating prompts and survey actions.
    if (
        "Feedback and Surveys" in evidence
        and _C2_FEEDBACK_BENEFIT_STATEMENT.search(body)
        and not _C2_FEEDBACK_ASK.search(body)
        and not _CONVERSATIONAL_FEEDBACK_REQUEST.search(body)
    ):
        evidence.pop("Feedback and Surveys", None)
        triggered.append("CONFLICT_GENERIC_FEEDBACK_BENEFIT_STATEMENT_NOT_SURVEY")

    # Single-purpose activity notices and onboarding messages are not
    # editorial publications. A paid feature or campaign can co-exist with a
    # Newsletter label only when a substantive digest/recommendation set is
    # independently visible.
    if "Newsletter" in evidence and (
        suppress_newsletter
        or (
            "Promotions" in evidence
            and not _has_substantive_editorial_content(subject, body)
            and "RULE_C2_SUBSTANTIVE_EDITORIAL_OR_SERIALIZED_CONTENT" not in triggered
        )
    ):
        evidence.pop("Newsletter", None)
        triggered.append(
            "CONFLICT_ACCOUNT_ACTIVITY_NOT_NEWSLETTER"
            if suppress_newsletter else
            "CONFLICT_PROMOTION_WITHOUT_SUBSTANTIVE_EDITORIAL_CONTENT_NOT_NEWSLETTER"
        )

    # Rule conflict resolution. Contextual security alerts are not support cases;
    # travel marketing is not a booking; a meeting announcement is not a reminder.
    if (
        _is_explicit_simulated_account_event(subject, body)
        and evidence.pop("Account and Service Notifications", None) is not None
    ):
        triggered.append("CONFLICT_SIMULATED_ACCOUNT_EVENT_NOT_NOTIFICATION")
    if (
        "Account and Service Notifications" in evidence
        and "Business" in evidence
        and account_service_notice_without_workplace
    ):
        evidence.pop("Business", None)
        triggered.append("CONFLICT_ACCOUNT_SERVICE_NOTICE_NOT_BUSINESS")
    if _SECURITY_NOTICE.search(text) and not support_flow:
        triggered.append("CONFLICT_SECURITY_NOTICE_NOT_SUPPORT")
    if travel_marketing and not confirmed_travel:
        evidence.pop("Travel and Bookings", None)
        triggered.append("CONFLICT_TRAVEL_MARKETING_NOT_BOOKING")
    if re.search(r"\b(?:team|project|weekly|quarterly)\s+meeting\b", text, re.I) and not explicit_reminder:
        evidence.pop("Reminders", None)
        triggered.append("CONFLICT_MEETING_ANNOUNCEMENT_NOT_REMINDER")
    if personal_if and "Events and Invitations" in evidence and not _ORGANIZED_EVENT.search(text):
        evidence.pop("Events and Invitations", None)
        triggered.append("CONFLICT_PRIVATE_INVITATION_NOT_ORGANIZED_EVENT")

    if _is_product_adoption_tutorial(subject, body):
        _record_rule(
            evidence, triggered, "Promotions",
            "RULE_PROMOTION_PRODUCT_WORKFLOW_TUTORIAL_WITH_ADOPTION_ACTION",
            "Instructional product content explains a software workflow and invites the recipient to try or start that feature",
        )
        if _product_tutorial_business_is_unsupported(
            subject, body, evidence.get("Business", [])
        ):
            evidence.pop("Business", None)
            triggered.append("CONFLICT_PRODUCT_ADOPTION_TUTORIAL_NOT_BUSINESS")

    # Unsubscribe/list footer text has no rule of its own and cannot establish
    # permission, a recurring publication, or promotional purpose.
    return {"categories": evidence, "triggered_rules": list(dict.fromkeys(triggered))}


def resolve_hybrid_categories(
    ml_categories: Iterable[object], subject: str, body: str,
    rule_result: dict | None = None,
    ml_scores: dict[str, float] | None = None,
    thresholds: dict[str, float] | None = None,
) -> dict:
    """Merge thresholded Model C labels and contextual evidence with provenance."""
    ml = {_canon(x) for x in ml_categories}
    ml.discard(None)
    rules = rule_result or extract_contextual_rules(subject, body)
    triggered_rules = list(rules.get("triggered_rules", []))
    rule_evidence = rules.get("categories", {})
    rule_categories = {c for c in rule_evidence if c in POC4_HYBRID_CATEGORIES}
    final = set(ml) | rule_categories
    clean_subject = html.unescape(clean_poc4_text(subject)).casefold()
    clean_body = html.unescape(clean_poc4_text(body)).casefold()
    text = f"{clean_subject}\n{clean_body}"
    removed: dict[str, str] = {}

    if _EXPLICIT_FICTIONAL_PROMOTION.search(f"{clean_subject}\n{clean_body}"):
        if "Promotions" in final:
            final.discard("Promotions")
            removed["Promotions"] = (
                "The message explicitly discloses the promotion as fictional, mock, synthetic, or a sample"
            )
        triggered_rules.append("CONFLICT_EXPLICIT_FICTIONAL_PROMOTION_NOT_COMMERCIAL")

    if _is_explicit_simulated_account_event(clean_subject, clean_body):
        if "Account and Service Notifications" in final:
            final.discard("Account and Service Notifications")
            removed["Account and Service Notifications"] = (
                "The message explicitly identifies its account/security event as a simulation"
            )
        if "CONFLICT_SIMULATED_ACCOUNT_EVENT_NOT_NOTIFICATION" not in triggered_rules:
            triggered_rules.append("CONFLICT_SIMULATED_ACCOUNT_EVENT_NOT_NOTIFICATION")

    if (
        "Business" in final
        and _product_tutorial_business_is_unsupported(
            clean_subject, clean_body, rule_evidence.get("Business", [])
        )
    ):
        final.discard("Business")
        removed["Business"] = (
            "A software workflow tutorial promotes feature adoption without a direct shared-work event or independent workplace correspondence"
        )
        triggered_rules.append("CONFLICT_PRODUCT_ADOPTION_TUTORIAL_NOT_BUSINESS")

    if (
        "Account and Service Notifications" in final
        and "Business" in final
        and _is_account_service_notice_without_workplace_context(text)
    ):
        final.discard("Business")
        removed["Business"] = (
            "Consumer account/service policy notice has no workplace or professional context"
        )
        triggered_rules.append("CONFLICT_ACCOUNT_SERVICE_NOTICE_NOT_BUSINESS")

    # Strong contextual contradictions can remove a conflicting ML label.
    support_flow = bool(_SUPPORT_WORKFLOW.search(text) or _V2_SUPPORT_PHRASE.search(text))
    if _SECURITY_NOTICE.search(text) and not support_flow and "Customer Support" in final:
        final.discard("Customer Support")
        removed["Customer Support"] = "Account/security notice without a support request or issue workflow"
    candidate2_promotion_evidence = any(
        str(reason).startswith("RULE_C2_")
        for reason in rule_evidence.get("Promotions", [])
    )
    provided_promotion_context = _has_meaningful_promotional_context(
        clean_subject, clean_body,
    ) or candidate2_promotion_evidence
    if (
        "Personal" in final
        and (
            provided_promotion_context
            or _PROMOTIONAL_FOOTER_START.search(clean_body)
        )
    ):
        final.discard("Personal")
        removed["Personal"] = (
            "Commercial campaign context or a bulk-marketing footer conflicts with private correspondence"
        )
        triggered_rules.append("CONFLICT_PERSONAL_NOT_COMMERCIAL_CAMPAIGN")
    account_data_policy_notice = _is_account_data_policy_notice(text)
    independent_commercial_offer = _has_independent_commercial_offer(
        clean_subject, clean_body,
    )
    confirmed_payment = bool(
        (_FINANCIAL_TOPIC.search(text) and _COMPLETED_FINANCIAL_EVENT.search(text))
        or _is_completed_wallet_cashback(text)
        or (
            _contains_any(text, _IF_TERMS["finance_status"])
            and _contains_any(text, _IF_TERMS["finance_context"])
        )
    )
    service_plan_activation = bool(_SERVICE_PLAN_ACTIVATION_CONTEXT.search(text))
    unpaid_cod_order = _is_unpaid_cash_on_delivery_order(text)
    independent_financial_evidence = _has_independent_financial_evidence(text)
    if (
        (service_plan_activation or unpaid_cod_order)
        and not independent_financial_evidence
        and "Finance and Bills" in final
    ):
        final.discard("Finance and Bills")
        removed["Finance and Bills"] = (
            "Service-plan setup or an unpaid Cash on Delivery order is not a financial "
            "transaction, bill, or invoice without independent financial evidence"
        )
        triggered_rules.append(
            "CONFLICT_SERVICE_SETUP_OR_UNPAID_COD_NOT_FINANCIAL_EVENT"
            if service_plan_activation else "CONFLICT_UNPAID_COD_NOT_FINANCIAL_EVENT"
        )

    order_text = _order_evidence_text(text)
    wallet_notice = bool(_WALLET_TRANSACTION_CONTEXT.search(text))
    order_reference = bool(_ORDER_REFERENCE.search(order_text))
    order_status = bool(_ORDER_STATUS_CONTEXT.search(order_text) or _ORDER_RETURN_STATUS_CONTEXT.search(order_text))
    shipment_status = bool(
        _SHIPMENT_STATUS_CONTEXT.search(order_text)
        or _ON_THE_WAY_SHIPMENT.search(order_text)
        or _SHIPMENT_LOCATION_PROGRESS.search(order_text)
    ) and not _EMAIL_DELIVERY_FAILURE_NOTICE.search(text)
    independent_physical_order = bool(
        order_reference and order_status
        and (_ITEMIZED_ORDER_RECEIPT_CONTEXT.search(clean_body) or _ORDER_ITEM_OR_SHIPMENT_DETAIL.search(order_text))
        or shipment_status and (order_reference or _TRACKING_REFERENCE.search(order_text))
    )
    if wallet_notice and not independent_physical_order and "Orders and Delivery" in final:
        final.discard("Orders and Delivery")
        removed["Orders and Delivery"] = (
            "Wallet balance activity has no independent physical order or shipment evidence"
        )
        triggered_rules.append("CONFLICT_WALLET_TRANSACTION_NOT_ORDER_DELIVERY")
    loan_advertisement = _has_financial_product_marketing(clean_subject, clean_body) or bool(
        _V2_LOAN_OFFER.search(text) and _V2_LOAN_DETAIL.search(text)
    )
    if (
        (loan_advertisement or provided_promotion_context)
        and not confirmed_payment
        and "Finance and Bills" in final
    ):
        final.discard("Finance and Bills")
        removed["Finance and Bills"] = (
            "Commercial promotion or loan advertisement without a completed payment or transaction"
        )
        triggered_rules.append("CONFLICT_COMMERCIAL_OFFER_NOT_COMPLETED_FINANCIAL_EVENT")
    if _EMAIL_DELIVERY_FAILURE_NOTICE.search(text) and "Orders and Delivery" in final:
        final.discard("Orders and Delivery")
        removed["Orders and Delivery"] = "Email message delivery failure is not a physical order or package delivery"
    travel_marketing = bool(
        (
            (_TRAVEL_OBJECT.search(text) or _V2_TRAVEL_OBJECT.search(text))
            and provided_promotion_context
            or _has_commercial_ride_service_campaign(clean_subject, clean_body)
        )
        and (
            _TRAVEL_MARKETING.search(text)
            or _V2_PROMO_OFFER.search(text)
            or _V2_PROMO_SUBJECT.search(clean_subject)
            or _has_commercial_ride_service_campaign(clean_subject, clean_body)
        )
    )
    confirmed_travel = bool(
        (
            (_TRAVEL_OBJECT.search(text) or _V2_TRAVEL_OBJECT.search(text))
            and _TRAVEL_CONFIRMED.search(text)
        )
        or (_V2_BOOKING_REFERENCE.search(text) and _V2_TRAVEL_OBJECT.search(text))
        or (_V2_TRAVEL_SUBJECT.search(clean_subject) and _V2_TRAVEL_BODY.search(clean_body))
        or (_V2_TRAVEL_CHANGE.search(text) and _V2_TRAVEL_CONTEXT.search(text))
    )
    if travel_marketing and not confirmed_travel and "Travel and Bookings" in final:
        final.discard("Travel and Bookings")
        removed["Travel and Bookings"] = "Travel-service advertisement without a confirmed reservation"
    if re.search(r"\b(?:team|project|weekly|quarterly)\s+meeting\b", text, re.I) and not _EXPLICIT_REMINDER.search(text) and "Reminders" in final:
        final.discard("Reminders")
        removed["Reminders"] = "Meeting notice lacks explicit reminder or pending-action evidence"
    operational_notice = confirmed_payment or bool(
        final.intersection({
            "Account and Service Notifications",
            "Orders and Delivery",
            "Finance and Bills",
        })
    )
    if operational_notice and not provided_promotion_context and "Promotions" in final:
        final.discard("Promotions")
        removed["Promotions"] = (
            "Transactional, account, or order notice lacked a connected offer, "
            "commercial action, and product/service context outside the footer"
        )
    if (
        account_data_policy_notice
        and not independent_commercial_offer
        and "Promotions" in final
    ):
        final.discard("Promotions")
        removed["Promotions"] = (
            "Policy, privacy, activity-setting, or data-handling update without an independent commercial offer"
        )
        triggered_rules.append("CONFLICT_ACCOUNT_DATA_POLICY_NOT_PROMOTION")

    # Keep the same newsletter safeguards on thresholded Model C labels as on
    # rule labels, so fallback cannot restore a single-story alert or a
    # one-time onboarding notice as Newsletter.
    suppress_newsletter = (
        _is_single_post_activity_notice(clean_subject, clean_body)
        or _is_service_welcome_onboarding(clean_subject, clean_body)
        or _is_account_activity_recap(clean_subject, clean_body)
    )
    if "Newsletter" in final and (
        suppress_newsletter
        or (
            "Promotions" in final
            and not _has_substantive_editorial_content(clean_subject, clean_body)
            and "RULE_C2_SUBSTANTIVE_EDITORIAL_OR_SERIALIZED_CONTENT" not in triggered_rules
        )
    ):
        final.discard("Newsletter")
        removed["Newsletter"] = (
            "The message is a single activity/onboarding notice"
            if suppress_newsletter else
            "The promoted feature lacks substantive curated editorial content"
        )
        triggered_rules.append(
            "CONFLICT_ACCOUNT_ACTIVITY_NOT_NEWSLETTER"
            if suppress_newsletter else
            "CONFLICT_PROMOTION_WITHOUT_SUBSTANTIVE_EDITORIAL_CONTENT_NOT_NEWSLETTER"
        )

    personalized_teaser_only = bool(
        (
            re.search(r"\b(?:pins?|boards?|ideas?|recommendations?)\b[^.!?\n]{0,50}"
                      r"\b(?:picked|selected|recommended|chosen) for you\b|"
                      r"\b(?:picked|selected|recommended|chosen) for you\b[^.!?\n]{0,50}"
                      r"\b(?:pins?|boards?|ideas?|recommendations?)\b", text, re.I)
            or _C3_RECOMMENDATION_FRAME.search(text)
        )
        and not _has_visible_recommendation_items(clean_body)
    )
    if personalized_teaser_only and "Newsletter" in final:
        final.discard("Newsletter")
        removed["Newsletter"] = "The visible body contains a recommendation teaser/footer but no substantive recommendation items"
        triggered_rules.append("CONFLICT_C3_RECOMMENDATION_TEASER_WITHOUT_VISIBLE_ITEMS_NOT_NEWSLETTER")

    generic_policy_reminder = bool(
        (_C2_ACCOUNT_POLICY_TOPIC.search(text) or _C3_ACCOUNT_POLICY.search(text))
        and (
            _C3_PERIODIC_POLICY_FRAME.search(text)
            or (
                _EXPLICIT_REMINDER.search(clean_subject)
                and re.search(r"\b(?:must|required|cannot|not allowed|obligation|rules for using)\b", text, re.I)
            )
        )
        and not (_C3_SCHEDULED_TASK.search(text) and _C2_DEADLINE.search(text))
    )
    if generic_policy_reminder and "Reminders" in final:
        final.discard("Reminders")
        removed["Reminders"] = "General policy obligations have no separate pending task or scheduled action"
        triggered_rules.append("CONFLICT_C3_GENERAL_POLICY_NOTICE_NOT_REMINDER")

    contest_context = bool(
        _CONTEST_OR_GIVEAWAY_FRAME.search(text)
        and (_CONTEST_ENTRY_ACTION.search(text) or _COMPETITION_TASK_ACTION.search(text)
             or _C2_COMPETITION_PARTICIPATION.search(text))
        and _CONTEST_PRIZE_EVIDENCE.search(text)
    )
    independent_contest_offer = bool(
        _C2_OFFER.search(text)
        and re.search(r"\b(?:buy|purchase|shop|ticket|pass|paid entry|entry fee|discount code|coupon)\b", text, re.I)
        and (_C3_RETAIL_OBJECT.search(text)
             or re.search(r"\b(?:product|item|ticket|pass|membership|subscription|service|course|entry fee)\b", text, re.I))
    )
    auto_pay_contest = bool(
        _C3_AUTOPAY_EVENT.search(text)
        and (_CONTEST_ENTRY_ACTION.search(text) or _COMPETITION_TASK_ACTION.search(text)
             or _C2_COMPETITION_PARTICIPATION.search(text))
        and _CONTEST_PRIZE_EVIDENCE.search(text)
    )
    organized_competition = bool(
        re.search(r"\b(?:competition|contest|hackathon|challenge|tournament)\b", text, re.I)
        and (_C2_DEADLINE.search(text) or _TIMELINED_CHALLENGE_SCHEDULE.search(text))
        and _C2_COMPETITION_PARTICIPATION.search(text)
    )
    if (organized_competition and "Events and Invitations" in final
            and "Promotions" in final and not independent_contest_offer
            and not auto_pay_contest):
        final.discard("Promotions")
        removed["Promotions"] = "Competition or prize entry alone is not an independent commercial offer"
        triggered_rules.append("CONFLICT_C3_CONTEST_PRIZE_ALONE_NOT_PROMOTION")

    # Short giveaway announcements and editorial contest roundups do not become
    # Events solely from contest vocabulary; retain an Event only when organized
    # scheduling, registration, attendance, or participation evidence is visible.
    if contest_context and "Events and Invitations" in final and not organized_competition:
        final.discard("Events and Invitations")
        removed["Events and Invitations"] = (
            "A giveaway or prize mention lacks organized competition schedule or participation details"
        )
        triggered_rules.append("CONFLICT_C3_GIVEAWAY_WITHOUT_ORGANIZED_EVENT_DETAILS")

    autopay_event = bool(_C3_AUTOPAY_EVENT.search(text))
    real_event_details = bool(
        _C3_ORGANIZED_EVENT_EVIDENCE.search(text)
        and (_EVENT_DATE.search(text) or _EVENT_PROGRAM_DETAIL.search(text)
             or _EVENT_REGISTRATION_ACTION.search(text) or _EVENT_PARTICIPATION.search(text))
    )
    if autopay_event and "Events and Invitations" in final and not real_event_details:
        final.discard("Events and Invitations")
        removed["Events and Invitations"] = "Auto-payment campaign wording has no organized event schedule or participation details"
        triggered_rules.append("CONFLICT_C3_AUTOPAY_CAMPAIGN_NOT_ORGANIZED_EVENT")

    academic_admission = bool(
        _V2_ACADEMIC_ADMISSION.search(text) and not _V2_TRUE_RECRUITMENT.search(text)
    )
    if academic_admission and "Job Application" in final:
        final.discard("Job Application")
        removed["Job Application"] = "Academic admission context without employment or recruitment evidence"

    sources = {}
    reasons = {}
    for category in POC4_HYBRID_CATEGORIES:
        if category not in final:
            continue
        in_ml = category in ml
        in_rule = category in rule_categories
        sources[category] = "ML_AND_RULE" if in_ml and in_rule else "ML" if in_ml else "RULE"
        why = []
        if in_ml:
            score = (ml_scores or {}).get(category)
            threshold = (thresholds or {}).get(category)
            why.append(
                f"Model C crossed threshold ({score:.4f} >= {threshold:.4f})"
                if score is not None and threshold is not None
                else "Model C category crossed its saved threshold"
            )
        why.extend(rule_evidence.get(category, []))
        reasons[category] = why

    return {
        "categories": [c for c in POC4_HYBRID_CATEGORIES if c in final],
        "category_sources": sources,
        "category_reasons": reasons,
        "ml_categories": [c for c in POC4_CANONICAL_CATEGORIES if c in ml],
        "rule_categories": [c for c in POC4_HYBRID_CATEGORIES if c in rule_categories],
        "rules_triggered": list(dict.fromkeys(triggered_rules)),
        "removed_categories": removed,
        "status": "categorized" if final else "unassigned",
        "decision_scores": ml_scores or {},
        "thresholds": thresholds or {},
    }


def classify_model_c_hybrid(subject: str, body: str, artifact: dict | None = None) -> dict:
    """Run contextual rules first and use frozen Model C only as fallback.

    Rule categories are resolved (including the existing conflict checks)
    before loading or invoking Model C. If that result is empty, Model C is
    evaluated and its predictions pass through the same conflict resolver.
    """
    rules = extract_contextual_rules(subject, body)
    rule_result = resolve_hybrid_categories((), subject, body, rules)
    if rule_result["categories"]:
        rule_result["classification_source"] = "RULE"
        rule_result["ml_fallback_used"] = False
        return rule_result

    # A disclosed security simulation is not a real account event. If no other
    # contextual category is supported, do not let a broad Model C fallback
    # recreate the category that the POC4 rules deliberately rejected.
    if _is_explicit_simulated_account_event(subject, body):
        rule_result["classification_source"] = None
        rule_result["ml_fallback_used"] = False
        rule_result["ml_fallback_skipped_reason"] = "explicit_simulated_account_event"
        return rule_result

    if _EXPLICIT_FICTIONAL_PROMOTION.search(
        f"{clean_poc4_text(subject)}\n{clean_poc4_text(body)}"
    ):
        rule_result["classification_source"] = None
        rule_result["ml_fallback_used"] = False
        rule_result["ml_fallback_skipped_reason"] = "explicit_fictional_promotion"
        return rule_result

    # Feedback and education purposes are intentionally outside the approved
    # taxonomy. When either is the only established rule purpose, do not let
    # the broad 10-category Model C fallback relabel it as an unrelated
    # category. If another approved rule category was supported, it would
    # already have returned above and remains preserved.
    rule_evidence = rules.get("categories") if isinstance(rules, dict) else None
    excluded_purpose_evidence = sorted(
        category for category in OUT_OF_TAXONOMY_RULE_CATEGORIES
        if isinstance(rule_evidence, dict) and rule_evidence.get(category)
    )
    if excluded_purpose_evidence:
        rule_result["classification_source"] = None
        rule_result["ml_fallback_used"] = False
        rule_result["ml_fallback_skipped_reason"] = "only_out_of_taxonomy_purpose_evidence"
        rule_result["unassigned_reason"] = "no_approved_category_independently_supported"
        return rule_result

    artifact = artifact or load_model_c_artifact()
    feature_text = build_poc4_feature_text(subject, body)
    word = artifact["word_vectorizer"].transform([feature_text])
    char = artifact["char_vectorizer"].transform([feature_text])
    features = hstack([word, char], format="csr")
    values = np.asarray(artifact["model"].decision_function(features)).reshape(-1)
    names = list(artifact["categories"])
    thresholds_array = np.asarray(artifact["thresholds"], dtype=float).reshape(-1)
    count = min(len(names), len(values), len(thresholds_array))
    scores = {}
    thresholds = {}
    ml_categories = []
    for i in range(count):
        category = _canon(names[i])
        if category is None:
            continue
        score = float(values[i])
        threshold = float(thresholds_array[i])
        scores[category] = score
        thresholds[category] = threshold
        if score >= threshold:
            ml_categories.append(category)
    result = resolve_hybrid_categories(
        ml_categories, subject, body,
        rule_result=rules,
        ml_scores=scores, thresholds=thresholds,
    )
    # This branch is reached only when conflict-resolved rules assigned no
    # categories. Keep the existing resolver's rules for conflict handling,
    # while clearly marking every resulting category as an ML fallback.
    result["category_sources"] = {
        category: "ML_FALLBACK" for category in result["categories"]
    }
    result["classification_source"] = "ML_FALLBACK" if result["categories"] else None
    result["ml_fallback_used"] = True
    return result

