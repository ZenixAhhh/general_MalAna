# general_MalAna

> **Disclaimer & Attribution:**  
> This project is built in parallel with the integrated components from [`Agent-pipeline-for-MA`](https://github.com/zudangbuon/Agent-pipeline-for-MA) (located under `pipeline/`).  
> For the standalone, actively updated original version, please visit: **https://github.com/zudangbuon/Agent-pipeline-for-MA**


A modular, safety-first Malware Analysis framework designed for both standalone triage and unified interoperability with [`Agent-pipeline-for-MA`](../Agent-pipeline-for-MA).

---

## Architecture Overview

```
                               ┌──────────────────────────────────────────────┐
                               │                 general_MalAna               │
                               │  cli.py                                      │
                               └──────┬───────────────────────────────┬───────┘
                                      │                               │
                       ┌──────────────▼──────────────┐ ┌──────────────▼──────────────┐
                       │       Standalone Mode       │ │      Integrated Bridge      │
                       │                             │ │                             │
                       │ • PE Header & Raw Entropy   │ │ • Interop with              │
                       │ • Packing / Obfuscation     │ │   Agent-pipeline-for-MA     │
                       │ • Automated YARA generation │ │ • vmrun snapshot & isolate  │
                       │ • IOC Extractor             │ │ • Dynamic Snapshot Manager  │
                       │ • Markdown Report Generator │ │ • Safe detonation rail      │
                       │                             │ │ • Procmon/FakeNet ingestion │
                       └─────────────────────────────┘ └─────────────────────────────┘
```

---

## Key Features

1. **Dual-Mode Operation:**
   - **Standalone:** Fast triage of PE binaries without hypervisor dependencies (pure Python standard library). Computes Shannon entropy per section, detects W^X violations, generates draft YARA rules, and formats reports.
   - **Integrated:** Orchestrator and companion to `Agent-pipeline-for-MA`, managing VM snapshot reversions and feeding dynamic behavioral artifacts into threat intelligence outputs.
2. **Dynamic Snapshot Management:**
   - Avoids rigid hardcoding of snapshot timestamps.
   - Dynamically resolves snapshots by **name**, **numeric index** (`0`, `1`, `2`), **substring/regex pattern**, or keyword (`latest`).
   - Create snapshots on the fly before executing samples (`cli.py vm take <name>`).
   - Seamlessly passes dynamic snapshots through to `Agent-pipeline-for-MA` via the bridge (`--snapshot` or `CLEAN_SNAPSHOT` env var).
3. **Safety Containment Rails:**
   - Samples are **never executed on the host**.
   - Verifies VMware isolation parameters (network set to `hostonly`, HGFS shared folders disabled, clipboard/DnD disabled).
   - Artifact pull-filters strictly prevent binaries or dropped payloads from touching the host.

---

## Quick Start

### Static malware analysis with an LLM and VMware

Open a new agent session in this checkout and invoke
`$malware-analysis-ida-bridge`. If your client does not discover repo skills
automatically, ask it to read
[the VMware static-analysis skill](.agents/skills/malware-analysis-ida-bridge/SKILL.md)
and [the reporting skill](.agents/skills/malware-static-report/SKILL.md).
Give it the extracted guest file path and the desired report folder. For example:

> Use $malware-analysis-ida-bridge on `C:\Lab\sample.exe` in my running VMware
> guest. Save a static report draft, screenshots where they can be verified, and
> an `in_depth_findings.txt` figure guide in `out/sample`. I will handle dynamic analysis.

Configure the VMX path and VMware Tools credentials in the environment or the
ignored `config/config.json`. For example, from native PowerShell:

```powershell
$env:VMX_PATH = 'D:\VMs\Analysis\Analysis.vmx'
$env:GUEST_USER = Read-Host 'Guest username'
$env:GUEST_PASS = [System.Net.NetworkCredential]::new('', (Read-Host 'Guest password' -AsSecureString)).Password

python -B cli.py guest-static check
python -B cli.py guest-static metadata 'C:\Lab\sample.exe' --guest-python 'C:\Tools\Python\python.exe' --out 'out\sample\pe-metadata.json'
python -B cli.py guest-static capture --out 'out\sample\01-pestudio.png'
Remove-Item Env:GUEST_PASS
```

Use trusted Python 3.5 or later inside the guest. The metadata command runs the
bundled parser there and exports hashes, PE headers, imports, entropy, and bounded
string results as JSON. For advanced static analysis use guest IDA or an offline
disassembler. Export a listing with `guest-static listing` if your IDA version
supports it. The screenshot command captures the current screen, so bring the
intended evidence into view first.

Start or resume the intended guest yourself. Use a disconnected adapter or a
host-only segment without an external route, with shared folders, clipboard,
and drag-and-drop disabled. The static commands leave VM power, snapshots, and
networking settings as configured. The sample stays inside the guest.

### 1. Dynamic Snapshot Operations
List all snapshots and check which is active or newest:
```bash
python cli.py vm snapshots
```

Resolve any snapshot dynamically (by keyword, index, or date pattern):
```bash
python cli.py vm resolve latest
python cli.py vm resolve 0
python cli.py vm resolve "9-11"
```

Revert the VM dynamically:
```bash
python cli.py vm revert --latest
python cli.py vm revert -s "14-9-2026 16-38"
```

Take a new snapshot before analyzing:
```bash
python cli.py vm take "pre_sample_triage"
```

### 2. Check System & Pipeline Bridge Status
Verify your VM isolation, snapshot state, and bridge connectivity:
```bash
python cli.py status
# Or test bridge with a specific dynamic snapshot:
python cli.py bridge check --snapshot "14-9-2026 16-38"
```

### 3. Static PE Triage (Standalone)
Run instant static analysis on any sample without touching a VM:
```bash
python cli.py scan path/to/sample.exe --report out/sample_report.md
```

### 4. Generate a YARA Rule
Automatically extract static characteristics and generate a YARA rule:
```bash
python cli.py yara path/to/sample.exe --out out/sample.yar
```

---

## Configuration

Settings live in `config/config.json` (copied from `config/config.example.json`). Sensitive credentials and snapshot overrides can be supplied via environment variables without touching configuration files:
```bash
set GUEST_USER=REM
set GUEST_PASS=<password>
set CLEAN_SNAPSHOT=latest
```
