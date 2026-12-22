// Reverse shells: an interactive shell wired to a network socket.

rule reverse_shell_bash_dev_tcp
{
    meta:
        severity = "critical"
        description = "interactive shell redirected to a TCP socket through /dev/tcp"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1059/004/"
    strings:
        $inline = /(ba)?sh\s+-i\s*[0-9]?>&?\s*\/dev\/(tcp|udp)\/[A-Za-z0-9.\-]+\/[0-9]{1,5}/
        $socket = /\/dev\/(tcp|udp)\/[A-Za-z0-9.\-]+\/[0-9]{1,5}/
        $shell = /(ba)?sh\s+-i\b/
        $exec = /exec\s+[0-9]+<>\s*\/dev\/(tcp|udp)\//
    condition:
        $inline or ($socket and ($shell or $exec))
}

rule reverse_shell_netcat_exec
{
    meta:
        severity = "critical"
        description = "netcat hands a shell to a remote host (-e / -c)"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1059/004/"
    strings:
        $a = /\b(nc|ncat|netcat)(\.exe)?\s[^\n]{0,60}\s-[ec]\s*["']?(\/bin\/(ba)?sh|cmd(\.exe)?|powershell)/ nocase
    condition:
        $a
}

rule reverse_shell_python_pty
{
    meta:
        severity = "critical"
        description = "Python connects a socket and attaches a shell to it"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1059/006/"
    strings:
        $socket = "socket.socket(" ascii
        $connect = /\.connect\(\s*\(/ ascii
        $pty = "pty.spawn(" ascii
        $dup2 = /os\.dup2\(\s*[A-Za-z_][A-Za-z0-9_]*\.fileno\(\)\s*,\s*[012]\s*\)/ ascii
        $sh = /subprocess\.(call|Popen|run)\(\s*\[\s*["']\/bin\/(ba)?sh["']/ ascii
    condition:
        $socket and $connect and ($pty or #dup2 >= 2 or ($sh and #dup2 >= 1))
}

rule reverse_shell_powershell_tcpclient
{
    meta:
        severity = "critical"
        description = "PowerShell opens a TCP client and runs what it receives"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
    strings:
        $client = /Net\.Sockets\.TCPClient\s*\(/ nocase ascii wide
        $stream = ".GetStream()" nocase ascii wide
        $run = /\b(iex|Invoke-Expression)\b/ nocase ascii wide
    condition:
        $client and $stream and $run
}
