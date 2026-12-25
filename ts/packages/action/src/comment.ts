/** The pull request comment: PluginSpector's Markdown report under a fixed marker. */

export const MARKER = "<!-- pluginspector -->";
// GitHub rejects comment bodies over 65,536 characters.
const MAX = 60_000;

// Names and messages come from the plugin: they must not notify people in our name.
const MENTION = /(?<![\w`])@(?=\w)/g;

export function commentBody(markdown: string): string {
  const quiet = markdown.replace(MENTION, "@\u200b");
  const text =
    quiet.length > MAX
      ? `${quiet.slice(0, MAX)}\n\n_Report truncated: see the job summary or the SARIF upload for the rest._\n`
      : quiet;
  return `${MARKER}\n${text}`;
}
