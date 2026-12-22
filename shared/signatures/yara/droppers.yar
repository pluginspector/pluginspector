// Droppers: fetch a payload and run it, with tools attackers favour for that.
// Documentation is skipped: install instructions in a README are for a person to read.

rule dropper_certutil_urlcache
{
    meta:
        severity = "high"
        description = "certutil downloads a file (-urlcache -f), a common living-off-the-land dropper"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1105/"
    strings:
        $a = /certutil(\.exe)?\s[^\n]{0,40}-urlcache\b[^\n]{0,40}\s-f\b/ nocase ascii wide
    condition:
        $a and not extension matches /^\.(md|mdx|markdown|txt|rst|adoc|html?)$/
}

rule dropper_bitsadmin_transfer
{
    meta:
        severity = "high"
        description = "bitsadmin downloads a file (/transfer)"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1197/"
    strings:
        $a = /bitsadmin(\.exe)?\s+\/transfer\b/ nocase ascii wide
    condition:
        $a and not extension matches /^\.(md|mdx|markdown|txt|rst|adoc|html?)$/
}

rule dropper_powershell_download_exec
{
    meta:
        severity = "high"
        description = "PowerShell runs an encoded command or downloads and executes a script"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
    strings:
        $enc = /powershell(\.exe)?\s[^\n]{0,80}\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
        $download = /\.Download(String|Data|File)\s*\(/ nocase ascii wide
        $run = /\b(iex|Invoke-Expression)\b/ nocase ascii wide
    condition:
        ($enc or ($download and $run)) and not extension matches /^\.(md|mdx|markdown|txt|rst|adoc|html?)$/
}

rule dropper_pipe_to_shell_in_code
{
    meta:
        severity = "high"
        description = "program code runs a command that downloads a script and pipes it into a shell"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1105/"
    strings:
        $a = /\b(exec|execSync|spawn|spawnSync|system|popen|Popen|check_output|check_call|call|run|shell_exec|passthru)\s*\(\s*[\[(]?\s*["'`](curl|wget)\s[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b/ ascii wide
    condition:
        $a and extension matches /^\.(js|mjs|cjs|ts|mts|cts|py|rb|pl|php|ps1|go|rs|java|bin|exe|dll|so|dylib|node)$/
}
