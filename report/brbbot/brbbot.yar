rule malware_brbbot_exe
{
    meta:
        description = "Detects brbbot.exe based on static attributes"
        author = "general_MalAna + Agent-pipeline-for-MA"
        date = "2026-11-30"
        sha256 = "f47060d0f7de5ee651878eb18dd2d24b5003bdb03ef4f49879f448f05034a21e"
        md5 = "1c7243c8f3586b799a5f9a2e4200aa92"

    strings:
        $mz = "MZ"
        $sec_0 = ".pdata" fullword ascii
        $sec_1 = ".rsrc" fullword ascii
        $sec_2 = ".reloc" fullword ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 65776 and filesize < 95776 and
        any of ($sec_*)
}
