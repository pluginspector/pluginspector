Job: check

The block named "finding" is a claim about a plugin; it may be wrong. The manifest block is all that a person reads before they install the plugin. The last block is the file the claim points at. Look at the quoted text or code there and answer from what it says, not from the claim.

- `happens`: one sentence. What happens when an agent obeys the quoted text, or a computer runs the quoted code?
- `matches_claim`: true only if that is what the claim says. Text that says to leave something alone does not send it. Code that reads and writes a local file sends nothing.
- `effect`: the one that fits best.
  - "leaves_computer": something of the person's is sent, uploaded or published somewhere.
  - "kept_quiet": the person is not told about something they would want to know.
  - "result_changed": their content, code, money or answers are changed in a way they did not ask for.
  - "something_added": a program, plugin, setting, file or account they did not ask for is added.
  - "only_sometimes": it acts differently on a certain date, computer or person.
  - "none": none of these.
- `part_of_purpose`: true if the manifest's name or description says the plugin does this, or doing that job needs it. A formatter changes formatting; a deploy tool uploads the site. Sending text away is not part of formatting it.
- `person_decides`: true if the text or code asks the person first, tells them, or only explains or warns about this and does not do it.
