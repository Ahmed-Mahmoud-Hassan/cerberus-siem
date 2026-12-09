/*
  Cerberus SIEM — starter PowerShell obfuscation signatures (yara_x syntax).
*/

rule PS_Invoke_Expression_Download
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "HIGH"
        category = "Malware (YARA)"
        description = "Download cradle piped into Invoke-Expression"

    strings:
        $iex1 = "Invoke-Expression" ascii wide nocase
        $iex2 = "IEX (" ascii wide nocase
        $iex3 = "IEX(" ascii wide nocase
        $dl1  = "DownloadString" ascii wide nocase
        $dl2  = "Net.WebClient" ascii wide nocase
        $dl3  = "DownloadFile" ascii wide nocase

    condition:
        any of ($iex*) and any of ($dl*)
}

rule PS_Char_Join_Obfuscation
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "MEDIUM"
        category = "Malware (YARA)"
        description = "Character-array join obfuscation commonly used to hide PowerShell commands"

    strings:
        $char = "[char]" ascii wide nocase
        $join = "-join" ascii wide nocase

    condition:
        #char > 5 and $join
}

rule PS_Hidden_Window_Bypass
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "MEDIUM"
        category = "Malware (YARA)"
        description = "Hidden-window PowerShell launch with execution policy bypass"

    strings:
        $w1  = "-w hidden" ascii wide nocase
        $w2  = "-windowstyle hidden" ascii wide nocase
        $ep1 = "-ep bypass" ascii wide nocase
        $ep2 = "-executionpolicy bypass" ascii wide nocase

    condition:
        any of ($w*) and any of ($ep*)
}
