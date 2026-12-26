import assert from "node:assert/strict";
import test from "node:test";
import { buildPhishingExplanation, sanitizeCachedPhishingExplanation, sanitizePhishingExplanationRecoveryStatus, updateOneCachedPhishingExplanation, updateOneCachedPhishingExplanationStatus } from "../src/utils/phishingExplanation.ts";

test("builds readable explanation and stores only allowlisted rule IDs and boolean evidence", () => {
  const result = buildPhishingExplanation({
    routing_reason_code: "ROUTE_CONFIRMED_PHISHING",
    routing_explanation: "Raw body text with a private code must not be retained.",
    poc3_rules: [
      { id: "POC3_R2", reason: "Private destination and raw URL must not be retained." },
      { id: "POC3_R4", reason: "Private credential text must not be retained." },
      { id: "POC3_UNKNOWN", reason: "Ignore arbitrary rule data." },
    ],
    poc2_security: { rule_applied: true, rule_reason: "Private content must not be retained." },
    sender: { indicators: ["private sender domain must not be retained"] },
    authentication: { spf: "fail", dkim: "pass", dmarc: "pass", alignment: "mismatch" },
  });

  assert.equal(result.routingReasonCode, "ROUTE_CONFIRMED_PHISHING");
  assert.match(result.routingExplanation, /combined security checks/i);
  assert.deepEqual(result.poc3RuleIds, ["POC3_R2", "POC3_R4"]);
  assert.deepEqual(result.securityEvidence, {
    poc2RuleApplied: true,
    senderWarning: true,
    authenticationWarning: true,
    destinationMismatch: true,
    credentialOrOtpConcern: true,
    coerciveContext: false,
  });
  assert.equal(JSON.stringify(result).includes("private"), false);
});

test("cached explanations discard free-form strings and malformed rule IDs", () => {
  const result = sanitizeCachedPhishingExplanation({
    routingReasonCode: "ROUTE_CONFIRMED_PHISHING",
    routingExplanation: "A secret code and raw message content.",
    poc3RuleIds: ["POC3_R3", "https://private.invalid", "POC3_UNKNOWN"],
    securityEvidence: { destinationMismatch: true, sensitiveText: "private content" },
  });

  assert.ok(result);
  assert.match(result.routingExplanation, /combined security checks/i);
  assert.deepEqual(result.poc3RuleIds, ["POC3_R3"]);
  assert.deepEqual(result.securityEvidence, {
    poc2RuleApplied: false,
    senderWarning: false,
    authenticationWarning: false,
    destinationMismatch: true,
    credentialOrOtpConcern: false,
    coerciveContext: false,
  });
  assert.equal(JSON.stringify(result).includes("private"), false);
});

test("returns no cache explanation when no safe evidence fields are present", () => {
  assert.equal(sanitizeCachedPhishingExplanation({ routingExplanation: "body text" }), undefined);
});


test("updates only the selected current-version Phishing record and preserves user state", () => {
  const explanation = buildPhishingExplanation({
    routing_reason_code: "ROUTE_CONFIRMED_PHISHING",
    poc3_rules: [{ id: "POC3_R2" }],
  });
  const first = {
    id: "selected-id",
    classification: "Phishing",
    classificationVersion: "13",
    unread: true,
    starred: true,
    manualFeedback: "kept",
  };
  const second = {
    id: "other-id",
    classification: "Review",
    classificationVersion: "13",
    unread: false,
  };
  const result = updateOneCachedPhishingExplanation([first, second], "selected-id", "13", explanation);

  assert.equal(result.updated, true);
  assert.deepEqual(result.records[0], { ...first, phishingExplanation: explanation });
  assert.deepEqual(result.records[1], second);
});

test("does not update stale, non-Phishing, or manually overridden records", () => {
  const explanation = buildPhishingExplanation({ routing_reason_code: "ROUTE_CONFIRMED_PHISHING" });
  for (const record of [
    { id: "target", classification: "Phishing", classificationVersion: "12" },
    { id: "target", classification: "Safe", classificationVersion: "13" },
    { id: "target", classification: "Phishing", classificationVersion: "13", manualSafeOverride: true },
  ]) {
    const result = updateOneCachedPhishingExplanation([record], "target", "13", explanation);
    assert.equal(result.updated, false);
    assert.deepEqual(result.records, [record]);
  }
});

test("sanitizes recovery outcomes without retaining error text or private content", () => {
  assert.deepEqual(
    sanitizePhishingExplanationRecoveryStatus({ kind: "classification_changed", latestClassification: "Safe", detail: "private content" }),
    { kind: "classification_changed", latestClassification: "Safe" },
  );
  assert.deepEqual(sanitizePhishingExplanationRecoveryStatus({ kind: "unavailable", error: "secret" }), { kind: "unavailable" });
  assert.equal(sanitizePhishingExplanationRecoveryStatus({ kind: "classification_changed", latestClassification: "Unknown" }), undefined);
});

test("stores recovery status only on the selected current-version Phishing record", () => {
  const selected = { id: "selected", classification: "Phishing", classificationVersion: "13", unread: true, feedback: "kept" };
  const unrelated = { id: "other", classification: "Safe", classificationVersion: "13" };
  const result = updateOneCachedPhishingExplanationStatus(
    [selected, unrelated], "selected", "13", { kind: "classification_changed", latestClassification: "Review" },
  );

  assert.equal(result.updated, true);
  assert.deepEqual(result.records[0], {
    ...selected,
    phishingExplanationRecoveryStatus: { kind: "classification_changed", latestClassification: "Review" },
  });
  assert.deepEqual(result.records[1], unrelated);
});
