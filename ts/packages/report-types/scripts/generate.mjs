// Generate index.d.ts from shared/schema/pluginspector-report.schema.json.
//   node scripts/generate.mjs           print the generated types
//   node scripts/generate.mjs --write   write index.d.ts
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { compile } from "json-schema-to-typescript";

const here = dirname(fileURLToPath(import.meta.url));
export const OUTPUT = join(here, "..", "index.d.ts");
const SCHEMA = join(here, "..", "..", "..", "..", "shared", "schema", "pluginspector-report.schema.json");

const BANNER = `/**
 * Types for PluginSpector's JSON report (schema "pluginspector-report/1").
 * Generated from shared/schema/pluginspector-report.schema.json by scripts/generate.mjs.
 * Do not edit: run \`npm run generate -w @pluginspector/report-types\`.
 */`;

// pydantic gives every property a "title"; json-schema-to-typescript would turn each one into
// its own alias type (Summary, Summary1, ...). Keep titles only on the named definitions.
function dropPropertyTitles(node, named = false) {
  if (Array.isArray(node)) return node.map((n) => dropPropertyTitles(n));
  if (node === null || typeof node !== "object") return node;
  const out = {};
  for (const [key, value] of Object.entries(node)) {
    if (key === "title" && !named) continue;
    if (key === "$defs") {
      out[key] = Object.fromEntries(
        Object.entries(value).map(([name, def]) => [name, dropPropertyTitles(def, true)]),
      );
    } else {
      out[key] = dropPropertyTitles(value);
    }
  }
  return out;
}

export async function generate() {
  const schema = dropPropertyTitles(JSON.parse(readFileSync(SCHEMA, "utf8")), true);
  return compile(schema, "Report", {
    bannerComment: BANNER,
    additionalProperties: false,
    unreachableDefinitions: true,
    style: { singleQuote: false, printWidth: 100 },
  });
}

if (process.argv.includes("--write")) {
  writeFileSync(OUTPUT, await generate());
} else if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.stdout.write(await generate());
}
