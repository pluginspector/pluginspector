import { strict as assert } from "node:assert";
import { join } from "node:path";
import { test } from "node:test";

import { lensesFor } from "../src/codelens";
import type { Problem } from "../src/sarif";

const p = (file: string): Problem => ({ file, line0: 3, severity: "error", message: "m", ruleId: "HK4" });

test("hooks.json gets a count lens at the top", () => {
  const file = join("/w", "hooks", "hooks.json");
  assert.deepEqual(lensesFor(file, [p(file), p(file), p("/w/other.json")]), [{ line0: 0, title: "PluginSpector: 2 findings" }]);
});

test("mcp files with no findings say so; other files get nothing", () => {
  assert.deepEqual(lensesFor(join("/w", ".mcp.json"), []), [{ line0: 0, title: "PluginSpector: no findings" }]);
  assert.deepEqual(lensesFor(join("/w", "mcp.json"), [p(join("/w", "mcp.json"))]), [{ line0: 0, title: "PluginSpector: 1 finding" }]);
  assert.deepEqual(lensesFor(join("/w", "README.md"), []), []);
});
