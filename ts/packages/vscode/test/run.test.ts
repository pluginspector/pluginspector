import { strict as assert } from "node:assert";
import { test } from "node:test";

import { parseVerdict, scanArgs } from "../src/run";

test("scanArgs asks for SARIF and a JSON report", () => {
  assert.deepEqual(scanArgs("/w/p", "", "/tmp/r.json"), ["scan", "/w/p", "--format", "sarif", "--report", "json=/tmp/r.json"]);
  assert.deepEqual(scanArgs("/w/p", " claude, bob ", "/tmp/r.json").slice(-2), ["--platform", "claude,bob"]);
});

test("parseVerdict picks the worst plugin", () => {
  const report = {
    schema: "pluginspector-report/1",
    plugins: [
      { risk_assessment: { verdict: "CAUTION", score: 30 } },
      { risk_assessment: { verdict: "SAFE", score: 5 } },
    ],
  };
  assert.deepEqual(parseVerdict(JSON.stringify(report)), { verdict: "CAUTION", score: 30 });
});

test("parseVerdict rejects other documents", () => {
  assert.equal(parseVerdict("{}"), null);
  assert.equal(parseVerdict("nope"), null);
  assert.equal(parseVerdict(JSON.stringify({ schema: "pluginspector-report/1", plugins: [] })), null);
});
