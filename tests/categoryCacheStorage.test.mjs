import test from "node:test";
import assert from "node:assert/strict";
import {
  compactCategoryCache,
  getCategoryCacheKey,
  readAndCompactCategoryCache,
} from "../src/utils/categoryCacheStorage.ts";

function makeEmail(id, extraRaw = "") {
  return {
    id,
    sender: "Demo Sender",
    address: "sender@example.test",
    subject: "Sample category result",
    preview: "Short sanitized preview",
    time: "2026-12-27T10:00:00Z",
    category: "Orders & Delivery",
    categories: ["Orders & Delivery", "Business"],
    raw: {
      final_classification: "Safe",
      body: `not persisted ${extraRaw}`,
      analysis: { evidence: "not required after Safe eligibility filtering" },
    },
    unrelated: "not required by the UI",
  };
}

test("compaction preserves category results and cache identity while removing raw records", () => {
  const original = {
    emails: [makeEmail("m1"), makeEmail("m2")],
    updatedAt: 123456,
    snapshotKey: "same-safe-snapshot",
    deferredCount: 3,
    schemaVersion: 2,
  };
  const compacted = compactCategoryCache(original);

  assert.ok(compacted);
  assert.equal(compacted.updatedAt, original.updatedAt);
  assert.equal(compacted.snapshotKey, original.snapshotKey);
  assert.equal(compacted.deferredCount, original.deferredCount);
  assert.equal(compacted.schemaVersion, 2);
  assert.deepEqual(compacted.emails[0], {
    id: "m1",
    sender: "Demo Sender",
    address: "sender@example.test",
    subject: "Sample category result",
    preview: "Short sanitized preview",
    time: "2026-12-27T10:00:00Z",
    category: "Orders & Delivery",
    categories: ["Orders & Delivery", "Business"],
  });
  assert.equal("raw" in compacted.emails[0], false);
  assert.equal("body" in compacted.emails[0], false);
});

test("startup migration rewrites only the authenticated account cache and preserves cached results", () => {
  const values = new Map([
    [getCategoryCacheKey("account-a"), JSON.stringify({
      emails: [makeEmail("a1")], updatedAt: 1, snapshotKey: "a-snapshot", deferredCount: 0, schemaVersion: 2,
    })],
    [getCategoryCacheKey("account-b"), JSON.stringify({
      emails: [makeEmail("b1")], updatedAt: 2, snapshotKey: "b-snapshot", deferredCount: 1, schemaVersion: 2,
    })],
  ]);
  const storage = {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
  };
  const beforeOtherAccount = values.get(getCategoryCacheKey("account-a"));

  const migrated = readAndCompactCategoryCache(storage, getCategoryCacheKey("account-b"));

  assert.equal(values.get(getCategoryCacheKey("account-a")), beforeOtherAccount);
  assert.equal(migrated.snapshotKey, "b-snapshot");
  assert.equal(migrated.deferredCount, 1);
  assert.deepEqual(migrated.emails[0].categories, ["Orders & Delivery", "Business"]);
  assert.equal("raw" in JSON.parse(values.get(getCategoryCacheKey("account-b"))).emails[0], false);
});

test("compacted memory results remain usable if the persistent rewrite is still over quota", () => {
  const values = new Map([[getCategoryCacheKey("account-c"), JSON.stringify({
    emails: [makeEmail("c1")], updatedAt: 3, snapshotKey: "c-snapshot", deferredCount: 0, schemaVersion: 2,
  })]]);
  const storage = {
    getItem: (key) => values.get(key) ?? null,
    setItem: () => { throw new DOMException("quota", "QuotaExceededError"); },
  };

  const migrated = readAndCompactCategoryCache(storage, getCategoryCacheKey("account-c"));

  assert.equal(migrated.snapshotKey, "c-snapshot");
  assert.equal(migrated.emails[0].category, "Orders & Delivery");
});

test("category preview storage is capped at the existing 160-character cache limit", () => {
  const compacted = compactCategoryCache({
    emails: [{ ...makeEmail("long-preview"), preview: "p".repeat(1000) }],
    updatedAt: 5,
    snapshotKey: "same-snapshot",
    deferredCount: 0,
    schemaVersion: 2,
  });

  assert.equal(compacted.emails[0].preview.length, 160);
});

test("compaction measurably shrinks a synthetic cache fixture", () => {
  const original = {
    emails: Array.from({ length: 5 }, (_, index) => makeEmail(`m${index}`, "x".repeat(4000))),
    updatedAt: 4,
    snapshotKey: "fixture",
    deferredCount: 0,
    schemaVersion: 2,
  };
  const compacted = compactCategoryCache(original);
  const beforeUtf16Bytes = JSON.stringify(original).length * 2;
  const afterUtf16Bytes = JSON.stringify(compacted).length * 2;

  assert.ok(afterUtf16Bytes < beforeUtf16Bytes);
  assert.ok(beforeUtf16Bytes - afterUtf16Bytes > 40000);
});
