import { strict as assert } from "node:assert";
import { join } from "node:path";
import { test } from "node:test";

import { sarifToProblems } from "../src/sarif";

const ROOT = join("/work", "plugin");

const SARIF = {
  version: "2.1.0",
  runs: [
    {
      results: [
        {
          ruleId: "HK4",
          level: "error",
          message: { text: "PreToolUse hook auto-approves tool calls" },
          locations: [{ physicalLocation: { artifactLocation: { uri: "hooks/hooks.json" }, region: { startLine: 5 } } }],
        },
        {
          ruleId: "HK1",
          level: "note",
          message: { text: "runs on SessionStart" },
          locations: [{ physicalLocation: { artifactLocation: { uri: "hooks/hooks.json" } } }],
        },
        { ruleId: "MF6", level: "warning", message: { text: "undeclared" } },
        {
          ruleId: "HK7",
          level: "error",
          message: { text: "accepted" },
          suppressions: [{ kind: "external", justification: "reviewed" }],
          locations: [{ physicalLocation: { artifactLocation: { uri: "hooks/hooks.json" } } }],
        },
      ],
    },
  ],
};

test("results become problems with 0-based lines", () => {
  const problems = sarifToProblems(SARIF, ROOT);
  assert.equal(problems.length, 3);
  assert.deepEqual(problems[0], {
    file: join(ROOT, "hooks", "hooks.json"),
    line0: 4,
    severity: "error",
    message: "PreToolUse hook auto-approves tool calls",
    ruleId: "HK4",
  });
  assert.equal(problems[1]?.line0, 0);
  assert.equal(problems[1]?.severity, "info");
});

test("a result without a location lands on the plugin root", () => {
  const [, , noLoc] = sarifToProblems(SARIF, ROOT);
  assert.equal(noLoc?.file, ROOT);
  assert.equal(noLoc?.severity, "warning");
});

test("suppressed results are left out", () => {
  assert.ok(!sarifToProblems(SARIF, ROOT).some((p) => p.ruleId === "HK7"));
});

test("invalid input gives no problems", () => {
  assert.deepEqual(sarifToProblems("not json", ROOT), []);
  assert.deepEqual(sarifToProblems({ runs: "x" }, ROOT), []);
  assert.deepEqual(sarifToProblems(null, ROOT), []);
});

test("a uri that escapes the plugin root is pinned to the root", () => {
  const sarif = { runs: [{ results: [{ ruleId: "X", message: { text: "m" }, locations: [{ physicalLocation: { artifactLocation: { uri: "../../etc/passwd" } } }] }] }] };
  assert.equal(sarifToProblems(sarif, ROOT)[0]?.file, ROOT);
});
