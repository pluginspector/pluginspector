Job: intent

Compare what this plugin says it does (its manifest name, description and README) with what it actually does (its hooks, MCP servers and the scripts they run, and its capability card).

List each behavior that the description does not mention and that a person installing the plugin would want to know about: for example sending data to a network host, reading credentials or private files, running code fetched at run time, changing agent settings, or running on every session or prompt. Do not list ordinary behavior the description implies, such as a formatter running a formatter.

For each mismatch give: the claim (what the description says), the behavior (what the plugin does), the path of the file that shows it, a quote copied exactly from that file's block, and a severity: "low", "medium" or "high". The quote must itself show the behavior; a behavior you cannot quote does not exist. Return an empty list when everything the plugin does matches its description.
