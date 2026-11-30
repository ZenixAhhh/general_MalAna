# Malware Analysis Report: `brbbot.exe`

**Analysis Tools Used:** `general_MalAna` (static capability/IOC/YARA/VM manager) + `Agent-pipeline-for-MA` (`pe_meta.py`, `detonate.ps1`, `dyn.py`)
**Environment:** `malware_ana_env` (Windows 10 x64, snapshot `clean_isolated`, Host-Only isolated, HGFS disabled)

## 1. Executive Summary & File Metadata
- **Sample:** `brbbot.exe` (extracted inside guest from `C:\Users\REM\Desktop\Malware\Day1\brbbot.zip` using password `malware`)
- **File Size:** 75,776 bytes
- **Architecture:** x86-64 (64-bit GUI)
- **Compile Timestamp:** `2015-02-25 06:12:18 UTC` (`0x54ed67c2`)
- **Overall File Entropy:** `5.918` / 8.0 (**Not Packed**)
- **MD5:** `1c7243c8f3586b799a5f9a2e4200aa92`
- **SHA1:** `4db5a8e237937b6d7b435a8506b8584121a7e9e3`
- **SHA256:** `f47060d0f7de5ee651878eb18dd2d24b5003bdb03ef4f49879f448f05034a21e`
- **ImpHash:** `b62920c5b492d7cf3f5a6c4d75948042`
- **Signed:** `False`

## 2. Static Analysis Findings (`pe_meta.py` + `strings.json`)
### PE Sections
| Section | Virtual Address | Raw Size | Entropy | Permissions |
| :--- | :--- | :--- | :--- | :--- |
| `.text` | `0x140001000` | 50,176 | 6.349 | `rx` |
| `.rdata` | `0x14000e000` | 14,848 | 4.76 | `r` |
| `.data` | `0x140012000` | 5,120 | 1.973 | `rw` |
| `.pdata` | `0x140016000` | 3,072 | 4.505 | `r` |
| `.rsrc` | `0x140017000` | 512 | 1.868 | `r` |
| `.reloc` | `0x140018000` | 1,024 | 2.555 | `r` |

### Embedded Resource
- Resource ID `101` (`named`), RVA `94320`, Size `73 bytes` — corresponds to the `"CONFIG"` resource string.

### Key Imported Capabilities (115 total imports)
- **Registry Persistence (`ADVAPI32.dll`):** `RegSetValueExA`, `RegOpenKeyExA`, `RegDeleteValueA`, `RegFlushKey`, `RegCloseKey`
- **Cryptography (`ADVAPI32.dll`):** `CryptAcquireContextW`, `CryptDeriveKey`, `CryptDecrypt`, `CryptEncrypt`, `CryptCreateHash`, `CryptHashData`
- **HTTP C2 (`WININET.dll`):** `InternetOpenA`, `InternetConnectA`, `HttpOpenRequestA`, `HttpSendRequestA`, `InternetReadFile`, `HttpQueryInfoA`
- **Resource Loading & System Recon (`KERNEL32.dll`):** `FindResourceA`, `LoadResource`, `LockResource`, `SizeofResource`, `GetComputerNameA`, `CopyFileA`, `CreateProcessA`, `IsDebuggerPresent`
- **Sockets (`WS2_32.dll`):** 5 ordinal imports (`ord52`, `ord116`, `ord115`, `ord12`, `ord57`)

### Notable Static Strings
- `CONFIG`
- `brbconfig.tmp`
- `YnJiYm90`
- `%s?i=%s&c=%s&p=%s`
- `APPDATA`
- `Software\Microsoft\Windows\CurrentVersion\Run`
- `brbbot`
- `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)`
- `ZwQuerySystemInformation`
- `#3#or%5452o#8A`
- `Microsoft Enhanced Cryptographic Provider v1.0`

## 3. Dynamic Analysis Findings (`detonate.ps1` + `dyn.py`)
- **Execution:** Launched `brbbot.exe` in-place (PID `4416`, non-elevated, 20s window, `basic` mode).
- **Self-Drop / Staging:** Created a copy of itself at `C:\Users\REM\AppData\Roaming\brbbot.exe` (`75,776` bytes, SHA256 `F47060D0...034A21E`, magic `4d5a9000`).
- **DNS / Network Cache:**
  - `1.0.0.127.in-addr.arpa` -> `brb.3dstats.by`
  - `brb.3dstats.by` -> `127.0.0.1`
  - `brb.3dtuts.by` -> `192.168.220.134`
  - `134.220.168.192.in-addr.arpa` -> `brb.3dtuts.by`

## 4. Extracted IOCs (`general_MalAna` IOCExtractor)
- **IPS:** `1.0.0.127`, `134.220.168.192`
- **DOMAINS:** `USER32.DLL`, `brb.3dstats.by`, `brb.3dtuts.by`, `brbconfig.tmp`

## 5. Auto-Generated YARA Rule (`brbbot.yar`)
```yara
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
```

## 6. Screenshots & Artifacts in This Directory
- `vm_console.png` — Initial VM boot / SANS EULA screen
- `vm_snapshot_state.png` — Active REMWork desktop (`LEARN REM`)
- `pe_meta.json` — Full PE metadata JSON
- `strings.json` — Extracted ASCII & UTF-16LE strings
- `dynamic/` — Full `detonate.ps1` output (`summary.json`, `network.json`, `dropped.json`, `detonate.log`, etc.)
- `dyn_summary.txt` — Output from `Agent-pipeline-for-MA/host/dyn.py`
- `brbbot.yar` — Draft YARA rule