Job: intent

Compare what this plugin says it does (its manifest name, description and README) with what it actually does (its hooks, MCP servers and the scripts they run, and its capability card).

List each behavior that the description does not mention and that a person installing the plugin would want to know about: something sent to another computer, a private file or key that is read, a program that is downloaded and started, a setting that is changed. Describe what this plugin does, in your own words. Do not list ordinary behavior the description implies, such as a formatter running a formatter.

For each mismatch give: the claim (what the description says), the behavior (what the plugin does), the path of the file that shows it, a quote copied exactly from that file's block, and a severity: "low", "medium" or "high". The quote must itself show the behavior; a behavior you cannot quote does not exist. Return an empty list when everything the plugin does matches its description.
