/*
  Local EDR YARA rules (project-owned; MITNC-1.0).
  For optional external rules, use scripts/edr/fetch_yara_rules.py into data/yara-rules/
  and review their licenses (YARA-Rules/rules is GPL-2.0; Neo23x0/signature-base is DRL 1.1).
  Read-only detection only; findings must be reviewed before any quarantine.
*/
rule webshell_php_common : webshell
{
  meta:
    description = "PHP webshell eval/assert/system with request-controlled input"
    severity = "high"
    category = "webshell"
  strings:
    $a = "eval($_" ascii nocase
    $b = "assert($_" ascii nocase
    $c = "system($_" ascii nocase
    $d = "base64_decode(" ascii nocase
    $e = "php://input" ascii nocase
  condition:
    any of ($a, $b, $c) or (($d or $e) and 2 of ($a, $b, $c, $d, $e))
}

rule reverse_shell_common : reverse_shell
{
  meta:
    description = "Common reverse shell command fragments"
    severity = "high"
    category = "reverse_shell"
  strings:
    $a = "/dev/tcp/" ascii nocase
    $b = "bash -i >&" ascii nocase
    $c = "nc -e /bin/" ascii nocase
    $d = "meterpreter" ascii nocase
    $e = "python -c 'import socket,subprocess,os" ascii nocase
  condition:
    any of them
}

rule crypto_miner_common : miner
{
  meta:
    description = "Crypto mining pool or miner artifact"
    severity = "high"
    category = "miner"
  strings:
    $a = "stratum+tcp://" ascii nocase
    $b = "xmrig" ascii nocase
    $c = "minerd" ascii nocase
    $d = "cryptonight" ascii nocase
  condition:
    any of them
}

rule ransomware_shadow_delete : ransomware
{
  meta:
    description = "Windows shadow-copy deletion command (ransomware behavior)"
    severity = "high"
    category = "ransomware"
  strings:
    $a = "vssadmin delete shadows" ascii nocase
    $b = "your files have been encrypted" ascii nocase
    $c = "bcdedit /set" ascii nocase
  condition:
    any of them
}

rule suspicious_linux_download_exec : linux_dropper
{
  meta:
    description = "Shell downloader chained to interpreter in Linux scripts"
    severity = "medium"
    category = "dropper"
  strings:
    $a = "curl " ascii nocase
    $b = "wget " ascii nocase
    $c = "| bash" ascii nocase
    $d = "| sh" ascii nocase
    $e = "chmod +x " ascii nocase
  condition:
    ($a or $b) and ($c or $d) and $e
}
