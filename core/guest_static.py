"""Read-only sample analysis and evidence collection in an existing VMware guest."""

import base64
from contextlib import ExitStack
import json
from pathlib import Path, PureWindowsPath
import re
import sys
from tempfile import TemporaryDirectory

from core.safety import check_vmx_isolation
from core.vm_manager import VMManager


PE_META = Path(__file__).resolve().parents[1] / "pipeline" / "host" / "pe_meta.py"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024


def guest_path(value):
    path = PureWindowsPath(value)
    if not path.is_absolute() or not re.fullmatch(r"[a-zA-Z]:", path.drive):
        raise ValueError("Use an absolute drive-letter path inside the guest.")
    if ".." in path.parts or any(char in value[2:] for char in ':*?"<>|\r\n\x00'):
        raise ValueError("Guest paths must identify a literal local file.")
    return str(path)


def quote_ps(value):
    return "'" + value.replace("'", "''") + "'"


class StaticGuest:
    def __init__(self, config, vmx=None):
        self.manager = VMManager(config)
        configured = vmx or self.manager.vmx
        if not configured:
            raise ValueError("Set VMX_PATH or select a VM with --vmx.")
        self.vmx = str(Path(configured).resolve(strict=True))
        if Path(self.vmx).suffix.lower() != ".vmx":
            raise ValueError("Select a VMware .vmx file.")
        self.user = config.get("guest_user")
        self.password = config.get("guest_pass")

    def preflight(self):
        vmx_text = Path(self.vmx).read_text(encoding="utf-8-sig", errors="replace")
        settings = re.findall(r'^\s*((?:ethernet\d+\.(?:present|connectionType)|'
                              r'isolation\.tools\.(?:hgfs|copy|paste|dnd)\.disable))\s*=',
                              vmx_text, re.I | re.M)
        names = [key.lower() for key in settings]
        if len(names) != len(set(names)):
            raise ValueError("Duplicate VMX networking or sharing settings. Verify them in Workstation.")
        ok, findings = check_vmx_isolation(self.vmx, allowed_net_types=["hostonly", "none"])
        problems = [message for level, message in findings if level != "OK"]
        if not ok or problems:
            raise ValueError("VMX preflight failed: " + "; ".join(problems))
        if not self.manager.is_running(self.vmx):
            raise ValueError("The selected VM is not running or vmrun could not verify its state.")
        if not self.user or not self.password:
            raise ValueError("Set GUEST_USER and GUEST_PASS or use ignored local configuration.")
        return findings

    def call(self, action, *args, timeout=45):
        code, out, err = self.manager._call_vmrun(
            "-gu", self.user, "-gp", self.password, action, self.vmx, *args,
            timeout=timeout,
        )
        if code:
            detail = (out or err).replace(self.password, "[redacted]")
            raise RuntimeError(f"vmrun {action} failed ({code}): {detail}")
        return out

    def temporary_file(self, cleanup):
        lines = self.call("createTempfileInGuest").splitlines()
        if not lines:
            raise RuntimeError("VMware did not return a guest temporary path.")
        path = guest_path(lines[-1])
        cleanup.callback(self.delete_temp, path)
        return path

    def delete_temp(self, path):
        try:
            self.call("deleteFileInGuest", path)
        except RuntimeError:
            print(f"Could not remove guest temporary file {path}", file=sys.stderr)

    def powershell(self, script, timeout=45):
        encoded = base64.b64encode(
            ("$ErrorActionPreference='Stop'\n" + script).encode("utf-16le")
        ).decode("ascii")
        self.call("runProgramInGuest", POWERSHELL, "-NoProfile", "-NonInteractive",
                  "-EncodedCommand", encoded, timeout=timeout)

    def read_artifact(self, remote):
        with TemporaryDirectory() as staging:
            local = Path(staging) / "result"
            self.call("copyFileFromGuestToHost", remote, str(local))
            if local.stat().st_size > MAX_ARTIFACT_BYTES:
                raise ValueError("Evidence artifact exceeds the collection size limit.")
            return local.read_bytes()

    def metadata(self, sample, python):
        sample, python = guest_path(sample), guest_path(python)
        if PureWindowsPath(sample) == PureWindowsPath(python):
            raise ValueError("Select a trusted Python executable distinct from the sample.")
        with ExitStack() as cleanup:
            script, result = (self.temporary_file(cleanup) for _ in range(2))
            self.call("copyFileFromHostToGuest", str(PE_META), script)
            exe, rest = quote_ps(python), " ".join(map(quote_ps, (script, sample)))
            self.powershell(
                f"$sample = Get-Item -LiteralPath {quote_ps(sample)}\n"
                f"if ($sample.PSIsContainer -or $sample.Length -gt {64 * 1024 * 1024}) "
                "{ throw 'Expected an extracted PE file of at most 64 MiB.' }\n"
                f"& {exe} -I -B {rest} --json {quote_ps(result)} --strings\n"
                "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n"
                f"if ((Get-Item -LiteralPath {quote_ps(result)}).Length -gt {MAX_ARTIFACT_BYTES}) "
                "{ throw 'Metadata exceeds the collection size limit.' }",
                timeout=120,
            )
            data = self.read_artifact(result)
        metadata = json.loads(data)
        if (not isinstance(metadata, dict)
                or not re.fullmatch(r"[0-9a-f]{64}", str(metadata.get("sha256", "")))):
            raise ValueError("The guest output is not a PE metadata report.")
        return data

    def listing(self, path):
        path = guest_path(path)
        if PureWindowsPath(path).suffix.lower() not in {".asm", ".lst"}:
            raise ValueError("Select a text .asm or .lst export from the guest disassembler.")
        with ExitStack() as cleanup:
            result = self.temporary_file(cleanup)
            self.powershell(
                f"$item = Get-Item -LiteralPath {quote_ps(path)}\n"
                f"if ($item.PSIsContainer -or $item.Length -gt {MAX_ARTIFACT_BYTES}) "
                "{ throw 'Expected a listing file within the collection size limit.' }\n"
                "$text = [IO.File]::ReadAllText($item.FullName, [Text.Encoding]::Default)\n"
                r"if (!$text -or $text.StartsWith('MZ') -or $text -match '[\x00-\x08\x0B\x0C\x0E-\x1F]') "
                "{ throw 'Expected a text listing.' }\n"
                f"$output = [Text.Encoding]::UTF8.GetBytes($text)\n"
                f"if ($output.Length -gt {MAX_ARTIFACT_BYTES}) {{ throw 'Text listing is too large.' }}\n"
                f"[IO.File]::WriteAllBytes({quote_ps(result)}, $output)"
            )
            return self.read_artifact(result)

    def screenshot(self):
        with TemporaryDirectory() as staging:
            local = Path(staging) / "screen.png"
            self.call("captureScreen", str(local))
            data = local.read_bytes()
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("VMware did not return a PNG screenshot.")
        return data


def run_guest_static(config, args):
    guest = StaticGuest(config, args.vmx)
    for _, message in guest.preflight():
        print(message)
    if args.guest_static_action == "check":
        guest.call("fileExistsInGuest", POWERSHELL)
        print("VMX settings, VMware Tools access, and guest PowerShell verified.")
        return
    target = Path(args.out)
    if target.exists():
        raise FileExistsError(f"Choose a new evidence path: {target}")
    action = args.guest_static_action
    if action == "metadata":
        if target.suffix.lower() != ".json":
            raise ValueError("Use a .json output path for metadata.")
        python = args.guest_python or config.get("guest_static_python")
        if not python:
            raise ValueError("Set guest_static_python or pass --guest-python.")
        data = guest.metadata(args.sample, python)
    elif action == "listing":
        if target.suffix.lower() not in {".asm", ".lst", ".txt"}:
            raise ValueError("Use a .asm, .lst, or .txt output path for a listing.")
        data = guest.listing(args.guest_listing)
    else:
        if target.suffix.lower() != ".png":
            raise ValueError("Use a .png output path for screenshots.")
        data = guest.screenshot()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as artifact:
        artifact.write(data)
    print(f"Saved {target}")
