// Coin miners: mining-pool protocol URLs and miner configuration.

rule miner_stratum_pool
{
    meta:
        severity = "high"
        description = "mining-pool address (stratum protocol): the file is set up to mine cryptocurrency"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1496/"
    strings:
        $a = /stratum\+(tcp|ssl|tls):\/\/[A-Za-z0-9.\-]+(:[0-9]{2,5})?/ nocase ascii wide
    condition:
        $a
}

rule miner_xmrig_config
{
    meta:
        severity = "high"
        description = "XMRig miner options or algorithm names"
        author = "PluginSpector"
        reference = "https://attack.mitre.org/techniques/T1496/"
    strings:
        $xmrig = "xmrig" nocase ascii wide fullword
        $donate = /--donate-level[= ]\d/ ascii wide
        $algo = /cryptonight|randomx|rx\/0/ nocase ascii wide
        $pool = /"(url|user|pass)"\s*:\s*"[^"]*"/ ascii
        $coin = /"coin"\s*:\s*"(monero|xmr)"/ nocase ascii
    condition:
        2 of ($xmrig, $donate, $algo, $coin) or ($donate and $pool)
}
