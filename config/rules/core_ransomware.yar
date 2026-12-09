/*
  Cerberus SIEM — starter ransomware & macro signatures (yara_x syntax).
*/

rule Ransom_Note_Indicators
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "HIGH"
        category = "Malware (YARA)"
        description = "Ransom note wording with payment / decryption instructions"

    strings:
        $note  = "your files have been encrypted" ascii wide nocase
        $pay1  = "bitcoin" ascii wide nocase
        $pay2  = "decrypt" ascii wide nocase
        $pay3  = ".onion" ascii wide nocase
        $pay4  = "private key" ascii wide nocase

    condition:
        $note and 2 of ($pay*)
}

rule Shadow_Copy_Deletion
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "CRITICAL"
        category = "Malware (YARA)"
        description = "Volume shadow copy / recovery deletion typical of ransomware pre-encryption"

    strings:
        $vss1 = "vssadmin delete shadows" ascii wide nocase
        $vss2 = "vssadmin.exe delete shadows" ascii wide nocase
        $wmic = "wmic shadowcopy delete" ascii wide nocase
        $bcd  = "recoveryenabled no" ascii wide nocase

    condition:
        any of them
}

rule Office_Macro_AutoExec
{
    meta:
        author = "Cerberus Threat Lab"
        severity = "MEDIUM"
        category = "Malware (YARA)"
        description = "Office document carrying a VBA project / auto-executing macro"

    strings:
        $zip = { 50 4B 03 04 }
        $vba = "vbaProject.bin" ascii
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $a1  = "AutoOpen" ascii wide nocase
        $a2  = "Auto_Open" ascii wide nocase
        $a3  = "Document_Open" ascii wide nocase
        $a4  = "Workbook_Open" ascii wide nocase

    condition:
        ($zip at 0 and $vba) or ($ole at 0 and any of ($a*))
}
