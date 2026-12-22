import { strict as assert } from "node:assert";
import { test } from "node:test";

import { assetName, assetUrl, RELEASE_REPO } from "../src/platform.js";

test("assetName covers the three release targets", () => {
  assert.equal(assetName("linux", "x64", "0.1.0"), "pluginspector-0.1.0-linux-x64");
  assert.equal(assetName("linux", "arm64", "0.1.0"), "pluginspector-0.1.0-linux-arm64");
  assert.equal(assetName("win32", "x64", "0.1.0"), "pluginspector-0.1.0-windows-x64.exe");
});

test("assetName rejects an unsupported platform/arch pair with a clear error", () => {
  assert.throws(() => assetName("win32", "arm64", "0.1.0"), /no prebuilt binary for win32-arm64/);
  assert.throws(() => assetName("freebsd", "x64", "0.1.0"), /no prebuilt binary for freebsd-x64/);
  assert.throws(() => assetName("darwin", "arm64", "0.1.0"), /no prebuilt binary for darwin-arm64/);
  assert.throws(() => assetName("darwin", "x64", "0.1.0"), /no prebuilt binary for darwin-x64/);
});

test("assetUrl points at the GitHub release of that version", () => {
  assert.equal(
    assetUrl("0.1.0", "pluginspector-0.1.0-linux-x64"),
    `https://github.com/${RELEASE_REPO}/releases/download/v0.1.0/pluginspector-0.1.0-linux-x64`,
  );
});
