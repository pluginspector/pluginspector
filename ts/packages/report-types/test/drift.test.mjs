import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";

import { generate, OUTPUT } from "../scripts/generate.mjs";

test("index.d.ts matches the JSON Schema", async () => {
  assert.ok(existsSync(OUTPUT), "index.d.ts is missing: run npm run generate -w @pluginspector/report-types");
  const want = await generate();
  assert.equal(
    readFileSync(OUTPUT, "utf8"),
    want,
    "index.d.ts is out of date: run npm run generate -w @pluginspector/report-types",
  );
});

test("the main types are exported", () => {
  const text = readFileSync(OUTPUT, "utf8");
  for (const name of ["Report", "PluginReport", "Finding", "CapabilityCard", "RiskAssessment"]) {
    assert.match(text, new RegExp(`export interface ${name} \\{`));
  }
  for (const name of ["Severity", "Verdict"]) {
    assert.match(text, new RegExp(`export type ${name} =`));
  }
});
