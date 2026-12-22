// Credential stealers: browser stores or SSH keys read in the same file that uploads data.

rule stealer_credentials_upload
{
    meta:
        severity = "critical"
        description = "reads browser credential stores or SSH private keys and sends data out"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1555/003/"
    strings:
        $login = /Default[\\\/]+Login Data/ nocase ascii wide
        $cookies = /Default[\\\/]+(Network[\\\/]+)?Cookies\b/ nocase ascii wide
        $firefox = /logins\.json|key4\.db/ ascii wide
        $ssh = /\.ssh[\\\/]+id_(rsa|ed25519|ecdsa|dsa)\b/ ascii wide
        $up1 = /\bfetch\s*\(\s*["'`]https?:/ ascii
        $up2 = /(axios|requests|httpx|got|superagent)\.(post|put)\s*\(/ ascii
        $up3 = /(curl|wget)\s[^\n]{0,80}(\s-F\s|\s--data|\s-d\s|\s-T\s|--upload-file|--post-file)/ ascii
        $up4 = /Invoke-(WebRequest|RestMethod)\s[^\n]{0,80}-Method\s+(Post|Put)/ nocase ascii wide
        $up5 = /urllib\.request\.(urlopen|Request)\([^)]{0,200}data\s*=/ ascii
        $up6 = /(XMLHttpRequest|navigator\.sendBeacon|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot)/ ascii
    condition:
        any of ($login, $cookies, $firefox, $ssh) and any of ($up*)
}
