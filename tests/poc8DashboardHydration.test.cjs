const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");
const ts = require("typescript");

const sourcePath = path.join(__dirname, "..", "src", "utils", "poc8DashboardHydration.ts");
const source = fs.readFileSync(sourcePath, "utf8");
const compiled = ts.transpile(source, {
  module: ts.ModuleKind.CommonJS,
  target: ts.ScriptTarget.ES2022,
});
const moduleObject = { exports: {} };
vm.runInNewContext(compiled, { module: moduleObject, exports: moduleObject.exports });
const {
  applyValidatedInboxOverrides,
  getFinalPhishingCount,
  isActivePhishingEmail,
  preserveCachedInboxOverrideAsUntrustedHint,
} = moduleObject.exports;

const cachedPhishing = Array.from({ length: 5 }, (_, index) => ({
  id: `synthetic-${index + 1}`,
  classification: "Phishing",
  userInboxOverride: index < 3,
}));

test("browser refresh keeps dashboard count pending until backend overrides hydrate", () => {
  const restoredCache = cachedPhishing.map((email) => ({
    ...email,
    ...preserveCachedInboxOverrideAsUntrustedHint(email),
  }));

  assert.equal(getFinalPhishingCount(restoredCache, "pending"), null);
  assert.equal(restoredCache.filter(isActivePhishingEmail).length, 5,
    "unvalidated cache hints must not suppress Phishing warnings");

  const validated = applyValidatedInboxOverrides(restoredCache, new Map([
    ["synthetic-1", { folder_override: "INBOX" }],
    ["synthetic-2", { folder_override: "INBOX" }],
    ["synthetic-3", { folder_override: "INBOX" }],
  ]));

  assert.equal(getFinalPhishingCount(validated, "validated"), 2);
  assert.deepEqual(
    validated.filter(isActivePhishingEmail).map((email) => email.id),
    ["synthetic-4", "synthetic-5"],
    "dashboard, Inbox Phishing filter, and Phishing view must use one validated set",
  );
});

test("failed or incomplete validation never treats cached overrides as authoritative", () => {
  const restoredCache = cachedPhishing.map((email) => ({
    ...email,
    ...preserveCachedInboxOverrideAsUntrustedHint(email),
  }));
  const noValidatedRows = applyValidatedInboxOverrides(restoredCache, new Map());

  assert.equal(getFinalPhishingCount(noValidatedRows, "failed"), null);
  assert.equal(noValidatedRows.filter(isActivePhishingEmail).length, 5);
});
