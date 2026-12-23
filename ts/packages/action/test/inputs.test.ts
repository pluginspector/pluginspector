import { strict as assert } from "node:assert";
import { test } from "node:test";

import { buildArgs, command, readInputs } from "../src/inputs.js";

const FILES = { sarif: "out.sarif", json: "out.json", markdown: "out.md" };

test("readInputs applies the defaults", () => {
  const i = readInputs({}, "0.3.0");
  assert.equal(i.target, ".");
  assert.equal(i.failOn, "high");
  assert.equal(i.failOnIncomplete, false);
  assert.equal(i.uploadSarif, true);
  assert.equal(i.comment, true);
  assert.equal(i.version, "0.3.0");
  assert.equal(i.sarif, "pluginspector.sarif");
});

test("buildArgs maps inputs", () => {
  const i = readInputs(
    {
      INPUT_TARGET: "plugins/demo",
      INPUT_PLATFORM: "claude,bob",
      "INPUT_FAIL-ON": "medium",
      "INPUT_FAIL-ON-INCOMPLETE": "true",
      INPUT_BASELINE: ".pluginspector-baseline.yaml",
      INPUT_PREVIOUS: "approved/demo.json",
      INPUT_ARGS: "  --recursive   --jobs 4 ",
    },
    "0.3.0",
  );
  assert.deepEqual(buildArgs(i, FILES), [
    "scan", "plugins/demo",
    "--format", "markdown", "--output", "out.md",
    "--report", "sarif=out.sarif", "--report", "json=out.json",
    "--platform", "claude,bob",
    "--fail-on", "medium",
    "--fail-on-incomplete",
    "--baseline", ".pluginspector-baseline.yaml",
    "--previous", "approved/demo.json",
    "--recursive", "--jobs", "4",
  ]);
});

test("an empty fail-on means no severity gate", () => {
  const args = buildArgs(readInputs({ "INPUT_FAIL-ON": "none" }, "0.3.0"), FILES);
  assert.ok(!args.includes("--fail-on"));
});

test("invalid inputs are rejected", () => {
  assert.throws(() => readInputs({ "INPUT_FAIL-ON": "severe" }, "0.3.0"), /fail-on/);
  assert.throws(() => readInputs({ INPUT_COMMENT: "yes please" }, "0.3.0"), /comment/);
  assert.throws(() => readInputs({ INPUT_VERSION: "latest; rm -rf /" }, "0.3.0"), /version/);
});

test("command uses the binary input, else a pinned npx launcher", () => {
  const i = readInputs({}, "0.3.0");
  assert.deepEqual(command(i, "linux"), ["npx", ["--yes", "pluginspector@0.3.0"]]);
  const b = readInputs({ INPUT_BINARY: "/opt/pluginspector" }, "0.3.0");
  assert.deepEqual(command(b, "win32"), ["/opt/pluginspector", []]);
  assert.throws(() => command(i, "win32"), /binary/);
});
