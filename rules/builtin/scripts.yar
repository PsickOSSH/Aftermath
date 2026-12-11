// Rules written for this project. The "level" metadata is
// "info", "suspicious" or "malicious".

rule Scanner_Test_Marker
{
    meta:
        level = "suspicious"
        description = "Contains this scanner's harmless test marker."
        description_fr = "Contient le marqueur de test inoffensif de ce scanner."
        description_es = "Contiene el marcador de prueba inofensivo de este escáner."
        description_de = "Enthält die harmlose Testmarke dieses Scanners."
    strings:
        $marker = "AFTERMATH-SCANNER-TEST-MARKER"
    condition:
        // Small files only: the scanner itself contains this text.
        filesize < 4KB and $marker
}

rule PowerShell_Download_And_Execute
{
    meta:
        level = "suspicious"
        description = "PowerShell script that downloads code from the Internet and runs it directly."
        description_fr = "Script PowerShell qui télécharge du code sur Internet puis l'exécute directement."
        description_es = "Script de PowerShell que descarga código de Internet y lo ejecuta directamente."
        description_de = "PowerShell-Skript, das Code aus dem Internet lädt und direkt ausführt."
    strings:
        $t1 = "DownloadString" nocase ascii wide
        $t2 = "DownloadData" nocase ascii wide
        $e1 = "Invoke-Expression" nocase ascii wide
        $e2 = /\bIEX[ \t]*[\(\$]/ nocase ascii wide
    condition:
        filesize < 1MB and any of ($t*) and any of ($e*)
}

rule Browser_Password_Theft_Via_Discord
{
    meta:
        level = "suspicious"
        description = "Mentions both browser passwords and an upload to Discord: typical of a credential stealer."
        description_fr = "Mentionne à la fois les mots de passe des navigateurs et un envoi vers Discord : typique d'un voleur d'identifiants."
        description_es = "Menciona las contraseñas del navegador y un envío a Discord: típico de un ladrón de credenciales."
        description_de = "Erwähnt Browser-Passwörter und einen Versand an Discord: typisch für einen Passwortdieb."
    strings:
        $upload = "discord.com/api/webhooks/" nocase ascii wide
        $theft1 = "\\Google\\Chrome\\User Data" nocase ascii wide
        $theft2 = "\\discord\\Local Storage\\leveldb" nocase ascii wide
        $theft3 = ".ROBLOSECURITY" ascii wide
    condition:
        filesize < 5MB and $upload and any of ($theft*)
}

rule Defender_Tampering
{
    meta:
        level = "suspicious"
        description = "Asks Microsoft Defender to ignore files or to turn itself off."
        description_fr = "Demande à Microsoft Defender d'ignorer des fichiers ou de se désactiver."
        description_es = "Pide a Microsoft Defender que ignore archivos o que se desactive."
        description_de = "Weist Microsoft Defender an, Dateien zu ignorieren oder sich abzuschalten."
    strings:
        $a = /Add-MpPreference\s+-Exclusion(Path|Process|Extension)/ nocase ascii wide
        $b = /Set-MpPreference\s+-DisableRealtimeMonitoring\s+(\$true|1)/ nocase ascii wide
    condition:
        filesize < 1MB and any of them
}

rule Backup_Deletion
{
    meta:
        level = "suspicious"
        description = "Deletes Windows backup copies, as ransomware does."
        description_fr = "Supprime les copies de sauvegarde de Windows, comme le font les rançongiciels."
        description_es = "Elimina las copias de seguridad de Windows, como hace el ransomware."
        description_de = "Löscht Windows-Sicherungskopien, wie es Erpressungstrojaner tun."
    strings:
        $a = /vssadmin(\.exe)?\s+delete\s+shadows/ nocase ascii wide
        $b = /wmic(\.exe)?\s+shadowcopy\s+delete/ nocase ascii wide
    condition:
        filesize < 1MB and any of them
}
