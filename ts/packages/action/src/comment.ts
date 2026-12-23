/** The pull request comment: PluginSpector's Markdown report under a fixed marker. */

export const MARKER = "<!-- pluginspector -->";
// GitHub rejects comment bodies over 65,536 characters.
const MAX = 60_000;

export function commentBody(markdown: string): string {
  const text =
    markdown.length > MAX
      ? `${markdown.slice(0, MAX)}\n\n_Report truncated: see the job summary or the SARIF upload for the rest._\n`
      : markdown;
  return `${MARKER}\n${text}`;
}
