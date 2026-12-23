# @pluginspector/report-types

TypeScript types for [PluginSpector](https://github.com/pluginspector/pluginspector)'s JSON
report (`"schema": "pluginspector-report/1"`), generated from the report's JSON Schema
(`shared/schema/pluginspector-report.schema.json`). Types only: no runtime code.

```ts
import type { Report, Finding } from "@pluginspector/report-types";

const report = JSON.parse(text) as Report;
const active: Finding[] = report.plugins.flatMap((p) => p.findings.filter((f) => !f.inert));
```

The types follow the schema exactly; new fields within `pluginspector-report/1` are always
optional. Regenerate after a schema change with `npm run generate -w @pluginspector/report-types`;
`npm test` fails when the file and the schema disagree.
