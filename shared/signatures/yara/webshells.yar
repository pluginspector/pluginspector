// Web shells: server code that runs whatever a request sends.

rule webshell_php_request_eval
{
    meta:
        severity = "critical"
        description = "PHP evaluates or runs request input (a web shell)"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
    strings:
        $a = /\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(base64_decode\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE|SERVER)\s*\[/ nocase ascii
        $b = /\bpreg_replace\s*\(\s*["'][^"']*\/e["']\s*,\s*\$_(POST|GET|REQUEST)/ nocase ascii
    condition:
        any of them
}
