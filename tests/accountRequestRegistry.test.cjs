const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const ts = require("typescript");

const sourcePath = path.join(__dirname, "..", "src", "utils", "accountRequestRegistry.ts");
const source = fs.readFileSync(sourcePath, "utf8");
const compiled = ts.transpile(source, { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 });
const moduleObject = { exports: {} };
vm.runInNewContext(compiled, {
  module: moduleObject,
  exports: moduleObject.exports,
  AbortController,
  Set,
});

const { AccountRequestRegistry } = moduleObject.exports;
const registry = new AccountRequestRegistry();
const firstAccountRequest = registry.create();
const secondAccountRequest = registry.create();
let firstAborted = false;
let secondAborted = false;
firstAccountRequest.signal.addEventListener("abort", () => { firstAborted = true; });
secondAccountRequest.signal.addEventListener("abort", () => { secondAborted = true; });

registry.release(firstAccountRequest);
registry.cancelAll();

assert.equal(firstAborted, false, "released completed requests must not be cancelled");
assert.equal(secondAborted, true, "account switch/logout must abort outstanding requests");

console.log("account request cancellation test passed");
