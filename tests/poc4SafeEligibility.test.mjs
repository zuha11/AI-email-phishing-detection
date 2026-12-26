import test from "node:test";
import assert from "node:assert/strict";
import { buildPOC4SafeSnapshot } from "../src/utils/poc4SafeEligibility.ts";

const safe = (id, classification="Safe", classificationVersion="13", extra={}) => ({
  id, classification, classificationVersion, subject: `subject-${id}`, body: `body-${id}`, ...extra,
});

test("selects only version 13 Safe emails and defers other or missing classifications", () => {
  const snapshot = buildPOC4SafeSnapshot([
    safe("safe"), safe("spam", "Spam"), safe("phishing", "Phishing"),
    safe("review", "Review"), safe("pending", "Pending"),
    { id: "missing" }, safe("old", "Safe", "12"),
  ]);
  assert.deepEqual(snapshot.emails.map((email) => email.id), ["safe"]);
  assert.equal(snapshot.deferredCount, 6);
  assert.equal(snapshot.emails[0].final_classification, "Safe");
});

test("keeps a current Safe snapshot stable across source ordering", () => {
  const first = buildPOC4SafeSnapshot([safe("b"), safe("a")]);
  const second = buildPOC4SafeSnapshot([safe("a"), safe("b")]);
  assert.equal(first.snapshotKey, second.snapshotKey);
});

test("changes the snapshot when a Safe email leaves the folder", () => {
  const before = buildPOC4SafeSnapshot([safe("a"), safe("b")]);
  const after = buildPOC4SafeSnapshot([safe("b"), safe("a", "Spam")]);
  assert.deepEqual(after.emails.map((email) => email.id), ["b"]);
  assert.notEqual(before.snapshotKey, after.snapshotKey);
});

test("defers Safe overrides and older or missing security versions", () => {
  const snapshot = buildPOC4SafeSnapshot([
    safe("override", "Safe", "13", { manualSafeOverride: true }),
    safe("unversioned", "Safe", ""),
  ]);
  assert.deepEqual(snapshot.emails, []);
  assert.equal(snapshot.deferredCount, 2);
});
