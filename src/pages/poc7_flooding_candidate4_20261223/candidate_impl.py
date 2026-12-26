"""Isolated, explainable multi-window POC7 flooding architecture experiment.

Flooding severity measures arrival burden, not spam/phishing/fraud intent.
No mailbox or security data is changed. Candidate 3 is reused only for strict
input validation and the existing content-similarity helper.
"""

from __future__ import annotations

import importlib.util
import hashlib
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any


_C3_PATH = Path(__file__).resolve().parents[1] / "poc7_flooding_candidate3_20261223" / "candidate_impl.py"
_SPEC = importlib.util.spec_from_file_location("poc7_candidate3_for_c4", _C3_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("Candidate 4 requires the isolated Candidate 3 helper module.")
_C3 = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_C3)


WINDOW_SECONDS = {"1m": 60, "5m": 300, "10m": 600, "30m": 1800, "60m": 3600}
BASELINE_DAYS = 28
BASELINE_WEEK_SAMPLES = 4
HIGH_CONFIDENCE_MIN_SAMPLES = 3

# Floors are provisional experiment settings. A floor alone is not a normal
# history-based anomaly when reliable baseline samples are present.
INBOX_MEDIUM = {"1m": 8, "5m": 20, "10m": 8, "30m": 90, "60m": 180}
INBOX_HIGH = {"1m": 10, "5m": 50, "10m": 80, "30m": 200, "60m": 400}
SENDER_MEDIUM = {"1m": 5, "5m": 10, "10m": 5, "30m": 20, "60m": 40}
SENDER_HIGH = {"1m": 10, "5m": 40, "10m": 20, "30m": 60, "60m": 120}
DOMAIN_MEDIUM = {"1m": 5, "5m": 10, "10m": 15, "30m": 40, "60m": 75}
DOMAIN_HIGH = {"1m": 10, "5m": 30, "10m": 40, "30m": 100, "60m": 200}

MEDIUM_RATIO = 3.0
HIGH_RATIO = 6.0
CONTENT_SUPPORT_POINTS = 10
LEVEL_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def _percentile(values: list[int], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(percentile * len(ordered)) - 1))
    return float(ordered[index])


def _median(values: list[int]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[middle])
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def _stats(values: list[int]) -> dict[str, Any]:
    median = _median(values)
    mad = _median([abs(value - median) for value in values]) if values else 0.0
    return {
        "samples": len(values),
        "median": median,
        "p95": _percentile(values, 0.95),
        "mad": mad,
        "max": max(values, default=0),
    }


def _normalize_inputs(emails: list[dict[str, Any]]) -> list[dict[str, Any]]:
    prepared = _C3.prepare_emails(emails)
    original_by_id = {str(row.get("id", index + 1)).strip(): row for index, row in enumerate(emails)}
    if len(original_by_id) != len(prepared):
        raise ValueError("Email IDs are not unique after validation.")
    rows = []
    for item in prepared:
        source = original_by_id[item["id"]]
        organization_domain = source.get("organization_domain")
        if organization_domain is not None:
            if not isinstance(organization_domain, str) or not organization_domain.strip():
                raise ValueError(f"Email {item['id']} has invalid organization_domain metadata.")
            domain_key = organization_domain.strip().casefold().rstrip(".")
        else:
            # Exact sender host is retained for diagnostics but is not treated
            # as an organizational domain without explicit trusted enrichment.
            domain_key = None
        security = source.get("security_classification")
        if security is not None and not isinstance(security, str):
            raise ValueError(f"Email {item['id']} security_classification must be text when supplied.")
        rows.append({
            **item,
            "organization_domain": domain_key,
            "security_classification": security,
        })
    return sorted(rows, key=lambda item: (item["timestamp"], item["id"]))


def _window_count(rows: list[dict[str, Any]], current: dict[str, Any], seconds: int,
                  scope: str, key: str | None) -> int:
    start = current["timestamp"] - timedelta(seconds=seconds)
    if scope == "inbox":
        return sum(start <= item["timestamp"] <= current["timestamp"] for item in rows)
    field = "sender_key" if scope == "sender" else "organization_domain"
    if key is None:
        return 0
    return sum(item[field] == key and start <= item["timestamp"] <= current["timestamp"] for item in rows)


def _profile_for(scope: str, key: str | None, window: str,
                 baseline_profiles: dict[str, Any] | None) -> list[int] | None:
    if not baseline_profiles:
        return None
    if scope == "inbox":
        raw = baseline_profiles.get("inbox", {}).get(window)
    elif scope == "sender":
        raw = baseline_profiles.get("senders", {}).get(key, {}).get(window)
    else:
        raw = baseline_profiles.get("domains", {}).get(key, {}).get(window)
    if raw is None:
        return None
    if isinstance(raw, dict):
        raw = raw.get("samples")
    if not isinstance(raw, list) or any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in raw):
        raise ValueError(f"Invalid baseline samples for {scope}/{key}/{window}.")
    return raw


def _historical_samples(rows: list[dict[str, Any]], current: dict[str, Any],
                        seconds: int, scope: str, key: str | None) -> list[int]:
    """Four prior same-weekday/time aligned buckets; current/future excluded."""
    if scope == "domain" and key is None:
        return []
    now_bucket = int(current["timestamp"].timestamp()) // seconds
    week_buckets = (7 * 24 * 60 * 60) // seconds
    oldest_allowed = current["timestamp"] - timedelta(days=BASELINE_DAYS)
    first_observed = min(item["timestamp"] for item in rows)
    samples = []
    for week in range(1, BASELINE_WEEK_SAMPLES + 1):
        bucket = now_bucket - week * week_buckets
        bucket_time = datetime.fromtimestamp(bucket * seconds, tz=current["timestamp"].tzinfo)
        if bucket_time < oldest_allowed or bucket_time < first_observed:
            continue
        start = bucket_time
        end = start + timedelta(seconds=seconds)
        if scope == "inbox":
            count = sum(start <= item["timestamp"] < end for item in rows)
        else:
            field = "sender_key" if scope == "sender" else "organization_domain"
            count = sum(item[field] == key and start <= item["timestamp"] < end for item in rows)
        samples.append(count)
    return samples


def _baseline_for(rows: list[dict[str, Any]], current: dict[str, Any], seconds: int,
                  scope: str, key: str | None, baseline_profiles: dict[str, Any] | None,
                  history_complete: bool) -> dict[str, Any]:
    window = next(name for name, value in WINDOW_SECONDS.items() if value == seconds)
    supplied = _profile_for(scope, key, window, baseline_profiles)
    samples = supplied if supplied is not None else _historical_samples(rows, current, seconds, scope, key)
    available_weeks = len(samples)
    confidence = (
        "HIGH" if history_complete and available_weeks >= HIGH_CONFIDENCE_MIN_SAMPLES
        else "MEDIUM" if available_weeks >= HIGH_CONFIDENCE_MIN_SAMPLES
        else "LOW"
    )
    return {**_stats(samples), "confidence": confidence, "samples": available_weeks,
            "source": "supplied_prelabelled_profile" if supplied is not None else "prior_same_weekday_time_buckets",
            "history_complete_declared": bool(history_complete)}


def _ratio(count: int, baseline: dict[str, Any]) -> float | None:
    if baseline["confidence"] != "HIGH" or baseline["samples"] < HIGH_CONFIDENCE_MIN_SAMPLES:
        return None
    return count / max(1.0, baseline["p95"])


def _scope_signal(counts: dict[str, int], medium_floor: dict[str, int], high_floor: dict[str, int],
                  baselines: dict[str, dict[str, Any]], scope: str) -> dict[str, Any]:
    best = {"level": "LOW", "window": None, "count": 0, "baseline": None,
            "ratio": None, "points": 0, "reason": None}
    for window, count in counts.items():
        baseline = baselines[window]
        ratio = _ratio(count, baseline)
        if ratio is None:
            # Sparse/unverified history uses absolute floors only. Extreme
            # per-window counts can still be High; moderate floors are Medium.
            if count >= high_floor[window]:
                level = "HIGH"
                points = 75
                reason = f"{scope} extreme absolute volume: {count} in {window}; historical baseline confidence {baseline['confidence']}"
            elif count >= medium_floor[window]:
                level = "MEDIUM"
                points = 35
                reason = f"{scope} absolute volume floor: {count} in {window}; baseline insufficient for deviation claim"
            else:
                continue
        elif count >= high_floor[window] and ratio >= HIGH_RATIO:
            level = "HIGH"
            points = 70 if scope != "inbox" else 75
            reason = f"{scope} severe burst: {count} in {window}, {ratio:.1f}x historical P95"
        elif count >= medium_floor[window] and ratio >= MEDIUM_RATIO:
            level = "MEDIUM"
            points = 35 if scope != "inbox" else 40
            reason = f"{scope} unusual burst: {count} in {window}, {ratio:.1f}x historical P95"
        else:
            continue
        candidate = {"level": level, "window": window, "count": count,
                     "baseline": baseline, "ratio": ratio, "points": points, "reason": reason}
        rank = LEVEL_RANK[level]
        if rank > LEVEL_RANK[best["level"]] or (rank == LEVEL_RANK[best["level"]] and points > best["points"]):
            best = candidate
    return best


def _similar_count(rows: list[dict[str, Any]], current: dict[str, Any]) -> int:
    start = current["timestamp"] - timedelta(minutes=_C3.TIME_WINDOW_MINUTES)
    sender_messages = [item for item in rows if item["sender_key"] == current["sender_key"]
                       and start <= item["timestamp"] <= current["timestamp"]]
    return sum(_C3._messages_meaningfully_similar(current, item) for item in sender_messages)


def _arrival_member_ids(rows: list[dict[str, Any]], current: dict[str, Any],
                        seconds: int, scope: str, key: str | None) -> frozenset[str]:
    """Return exact arrival identities behind a scope signal.

    Equal counts or equal window lengths do not establish overlap. Signals are
    deduplicated only when their actual member sets are identical.
    """
    start = current["timestamp"] - timedelta(seconds=seconds)
    if scope == "inbox":
        return frozenset(item["id"] for item in rows
                         if start <= item["timestamp"] <= current["timestamp"])
    field = "sender_key" if scope == "sender" else "organization_domain"
    if key is None:
        return frozenset()
    return frozenset(item["id"] for item in rows
                     if item[field] == key and start <= item["timestamp"] <= current["timestamp"])


def _score_scope_signals(rows: list[dict[str, Any]], current: dict[str, Any],
                         signals: dict[str, dict[str, Any]]) -> tuple[dict[str, int], dict[str, Any]]:
    """Score distinct arrival evidence once; preserve independent scope sets."""
    adjusted = {scope: int(signal["points"]) for scope, signal in signals.items()}
    grouped: dict[frozenset[str], list[tuple[str, int, str | None]]] = defaultdict(list)
    for scope, signal in signals.items():
        if signal["points"] <= 0 or not signal["window"]:
            continue
        key = current["sender_key"] if scope == "sender" else current["organization_domain"] if scope == "domain" else None
        members = _arrival_member_ids(rows, current, WINDOW_SECONDS[signal["window"]], scope, key)
        if members:
            grouped[members].append((scope, int(signal["points"]), signal["window"]))

    # Stable tie order keeps the inbox contribution when equal-point signals
    # describe the same exact arrivals. Score totals do not depend on the tie.
    scope_priority = {"inbox": 0, "sender": 1, "domain": 2}
    groups = []
    raw_total = sum(adjusted.values())
    for members, values in grouped.items():
        if len(values) < 2:
            continue
        winner = max(values, key=lambda value: (value[1], -scope_priority[value[0]]))
        for scope, _points, _window in values:
            adjusted[scope] = 0
        adjusted[winner[0]] = winner[1]
        member_digest = hashlib.sha256("\n".join(sorted(members)).encode("utf-8")).hexdigest()
        groups.append({
            "scopes": [scope for scope, _points, _window in sorted(values, key=lambda value: scope_priority[value[0]])],
            "windows": {scope: window for scope, _points, window in values},
            "identical_arrival_count": len(members),
            "raw_points": sum(points for _scope, points, _window in values),
            "counted_points": winner[1],
            "deduplicated_points": sum(points for _scope, points, _window in values) - winner[1],
            "member_set_sha256": member_digest,
        })
    adjusted_total = sum(adjusted.values())
    return adjusted, {
        "raw_scope_points": raw_total,
        "adjusted_scope_points": adjusted_total,
        "overlap_deduction": raw_total - adjusted_total,
        "identical_arrival_groups": groups,
        "method": "Only exact identical arrival identity sets are deduplicated; count equality alone is not overlap.",
    }


def _baseline_reporting(baselines: dict[str, dict[str, dict[str, Any]]],
                        history_complete: bool, domain_available: bool) -> dict[str, Any]:
    sample_availability: dict[str, dict[str, dict[str, Any]]] = {}
    eligibility: dict[str, dict[str, bool]] = {}
    fallback: dict[str, dict[str, bool]] = {}
    for scope, windows in baselines.items():
        sample_availability[scope] = {}
        eligibility[scope] = {}
        fallback[scope] = {}
        for window, detail in windows.items():
            enough_samples = detail["samples"] >= HIGH_CONFIDENCE_MIN_SAMPLES
            eligible = bool(history_complete and enough_samples)
            sample_availability[scope][window] = {
                "sample_count": detail["samples"],
                "availability": "SUFFICIENT_SAMPLES" if enough_samples else "SPARSE",
                "source": detail["source"],
            }
            eligibility[scope][window] = eligible
            fallback[scope][window] = not eligible
    any_fallback = any(value for windows in fallback.values() for value in windows.values())
    if not history_complete:
        status = "Historical baseline unverified; absolute-volume fallback used."
    elif any_fallback:
        status = "Historical baseline completeness declared; sparse scope/windows use absolute-volume fallback."
    else:
        status = "Historical baseline declared complete and eligible for deviation-based decisions."
    return {
        "historical_sample_availability": sample_availability,
        "history_completeness": "VERIFIED_COMPLETE_DECLARATION" if history_complete else "UNVERIFIED",
        "history_complete_declared": bool(history_complete),
        "legacy_confidence_semantics": (
            "Legacy HIGH/MEDIUM/LOW labels reflect sample-count tier; deviation decisions require HIGH confidence and a complete-history declaration."
        ),
        "baseline_eligibility": eligibility,
        "absolute_volume_fallback_used": fallback,
        "organization_domain_availability": "AVAILABLE" if domain_available else "UNAVAILABLE",
        "status_message": status,
    }


def analyze_email_flooding(emails: list[dict[str, Any]], *,
                           baseline_profiles: dict[str, Any] | None = None,
                           history_complete: bool = False) -> list[dict[str, Any]]:
    """Score inbox-wide, sender, and explicitly enriched organization-domain bursts.

    `history_complete` must be a caller assertion, not inferred from a count.
    If false, baseline deviations are reported but absolute floors govern the
    classification. Security classifications are carried through unchanged.
    """
    rows = _normalize_inputs(emails)
    out = []
    baseline_fields = {}
    for current in rows:
        counts = {
            scope: {window: _window_count(rows, current, seconds, scope,
                                           current["sender_key"] if scope == "sender" else current["organization_domain"] if scope == "domain" else None)
                    for window, seconds in WINDOW_SECONDS.items()}
            for scope in ("inbox", "sender", "domain")
        }
        baselines = {
            scope: {window: _baseline_for(
                rows, current, seconds, scope,
                current["sender_key"] if scope == "sender" else current["organization_domain"] if scope == "domain" else None,
                baseline_profiles, history_complete,
            ) for window, seconds in WINDOW_SECONDS.items()}
            for scope in ("inbox", "sender", "domain")
        }
        signals = {
            "inbox": _scope_signal(counts["inbox"], INBOX_MEDIUM, INBOX_HIGH, baselines["inbox"], "inbox"),
            "sender": _scope_signal(counts["sender"], SENDER_MEDIUM, SENDER_HIGH, baselines["sender"], "sender"),
            "domain": _scope_signal(counts["domain"], DOMAIN_MEDIUM, DOMAIN_HIGH, baselines["domain"], "domain"),
        }
        similar = _similar_count(rows, current)
        content_points = CONTENT_SUPPORT_POINTS if similar >= 3 else 0
        adjusted_scope_points, overlap_evidence = _score_scope_signals(rows, current, signals)
        raw_scope_points = sum(signal["points"] for signal in signals.values())
        raw_points = raw_scope_points + content_points
        severe_scope_count = sum(signal["level"] == "HIGH" for signal in signals.values())
        # Prevent nested inbox/sender/domain views of the same moderate burst
        # from inflating severity. High requires at least one independently
        # severe scope signal; supporting content and duplicate dimensions
        # cannot turn a merely moderate burst into High by stacking points.
        high_gate = severe_scope_count >= 1
        score = min(100, sum(adjusted_scope_points.values()) + content_points)
        if high_gate and score >= 70:
            risk = "HIGH"
        elif score >= 35:
            risk = "MEDIUM"
        else:
            risk = "LOW"
        reasons = [signal["reason"] for signal in signals.values() if signal["reason"]]
        if content_points:
            reasons.append(f"supporting content repetition: {similar} similar messages in sender window (not required for High)")
        if overlap_evidence["overlap_deduction"]:
            reasons.append(
                f"overlapping scope adjustment: {overlap_evidence['overlap_deduction']} points removed for "
                f"{len(overlap_evidence['identical_arrival_groups'])} identical arrival set(s)"
            )
        if not reasons:
            reasons.append("No configured abnormal arrival pattern detected")
        evidence = {
            scope: {
                "level": signal["level"], "window": signal["window"], "count": signal["count"],
                "baseline": signal["baseline"], "ratio_to_p95": signal["ratio"], "points": signal["points"],
            } for scope, signal in signals.items()
        }
        out.append({
            "id": current["id"], "timestamp": current["timestamp"].isoformat(),
            "sender": current["sender"], "subject": current["subject"],
            "security_classification": current["security_classification"],
            "window_counts": counts,
            "sender_window_count_10m": counts["sender"]["10m"],
            "meaningful_similarity_count_10m": similar,
            "score": score, "risk_level": risk, "reasons": reasons,
            "score_before_overlap_adjustment": min(100, raw_points),
            "score_breakdown": {**adjusted_scope_points, "content_support": content_points,
                                "raw_scope_points": raw_scope_points,
                                "adjusted_scope_points": sum(adjusted_scope_points.values()),
                                "overlap_deduction": overlap_evidence["overlap_deduction"]},
            "overlap_evidence": overlap_evidence,
            "baseline_confidence": {scope: {window: detail["confidence"] for window, detail in scopes.items()}
                                    for scope, scopes in baselines.items()},
            "baseline_reporting": _baseline_reporting(
                baselines, history_complete, current["organization_domain"] is not None),
            "baseline_evidence": evidence,
            "high_gate": high_gate,
            "domain_scope_available": current["organization_domain"] is not None,
            "classification_semantics": "Flooding severity only; independent of spam/phishing classification.",
        })
    return sorted(out, key=lambda row: row["id"])

