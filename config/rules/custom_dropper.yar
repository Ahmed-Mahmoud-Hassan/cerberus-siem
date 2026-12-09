/*
  Cerberus SIEM — starter dropper / downloader signatures (yara_x syntax).
  Scanned against raw file bytes only; files are never executed.
*/

rule Win32_Trojan_Downloader
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "CRITICAL"
        category = "Malware (YARA)"
        description = "PE executable importing URL download + process execution APIs (pe_imports_downloader)"

    strings:
        $dl    = "URLDownloadToFileA" ascii wide
        $exec1 = "CreateProcessA" ascii wide
        $exec2 = "WinExec" ascii wide
        $exec3 = "ShellExecuteA" ascii wide

    condition:
        uint16(0) == 0x5A4D and $dl and any of ($exec*)
}

rule Suspicious_PowerShell_Dropper
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "HIGH"
        category = "Malware (YARA)"
        description = "Encoded PowerShell launcher combined with in-memory payload staging"

    strings:
        $enc1 = "-enc " ascii wide nocase
        $enc2 = "-EncodedCommand" ascii wide nocase
        $mem1 = "VirtualAlloc" ascii wide
        $mem2 = "FromBase64String" ascii wide nocase

    condition:
        any of ($enc*) and any of ($mem*)
}

rule EICAR_Test_Signature
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "HIGH"
        category = "Malware (YARA)"
        description = "EICAR anti-malware test file (harmless industry-standard test string)"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii

    condition:
        $eicar
}
