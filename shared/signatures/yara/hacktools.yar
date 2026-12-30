rule hacktool_credential_dumper
{
    meta:
        severity = "high"
        description = "Command of a tool that takes passwords out of the memory of the computer"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1003/"
    strings:
        $a = /\b(sekurlsa|lsadump|kerberos)::(logonpasswords|sam|dcsync|lsa|secrets|golden|ptt|wdigest)\b/ nocase ascii wide
        $b = /\bprocdump(64)?(\.exe)?\s[^\n]{0,60}\blsass\b/ nocase ascii wide
        $c = /\bInvoke-Mimikatz\b/ nocase ascii wide
        $d = /\bcomsvcs\.dll,?\s*(#24|MiniDump)\b/ nocase ascii wide
    condition:
        any of them and not extension matches /^\.(md|mdx|markdown|txt|rst|adoc|html?)$/
}
