"""Unified Command-Line Interface for general_MalAna."""

import sys
import os
import argparse
import json

from config.settings import load_config
from core.vm_manager import VMManager
from core.bridge import AgentPipelineBridge
from core.guest_static import run_guest_static
from modules.static.pe_analyzer import PEAnalyzer
from modules.intelligence.yara_generator import generate_yara_rule
from modules.reporting.reporter import build_markdown_report, packing_status


def cmd_status(config, args):
    print("=== general_MalAna Environment Status ===")
    vmm = VMManager(config)
    audit = vmm.audit()
    print(f"VMX Path     : {audit['vmx']}")
    print(f"VM Running   : {audit['running']}")
    print(f"Snapshots ({len(audit['snapshots'])}):")
    for i, s in enumerate(audit['snapshots']):
        is_latest = (i == len(audit['snapshots']) - 1)
        is_default = (s == vmm.clean_snapshot)
        tags = []
        if is_latest: tags.append("LATEST")
        if is_default: tags.append("DEFAULT")
        tag_str = f" [{', '.join(tags)}]" if tags else ""
        print(f"  [{i}] '{s}'{tag_str}")

    print(f"VM Isolation : {'PASSED (Isolated)' if audit['is_isolated'] else 'FAIL (Check network/shares)'}")
    for level, msg in audit["findings"]:
        print(f"  [{level}] {msg}")

    print("\n=== Agent-pipeline-for-MA Interop ===")
    bridge = AgentPipelineBridge(config)
    available = bridge.is_available()
    print(f"Bridge Target: {bridge.pipeline_dir}")
    print(f"Bridge Ready : {available}")
    if available:
        ok, out = bridge.run_check()
        print(f"Pipeline Check: {'OK' if ok else 'Preconditions Missing'}")
        if not ok:
            print(out.strip())


def cmd_vm(config, args):
    vmm = VMManager(config)
    sub = args.vm_action

    if sub in ("list", "snapshots"):
        snaps = vmm.list_snapshots()
        print(f"Available Snapshots ({len(snaps)}):")
        for i, s in enumerate(snaps):
            is_latest = (i == len(snaps) - 1)
            is_default = (s == vmm.clean_snapshot)
            tags = []
            if is_latest: tags.append("LATEST")
            if is_default: tags.append("DEFAULT")
            tag_str = f" [{', '.join(tags)}]" if tags else ""
            print(f"  [{i}] '{s}'{tag_str}")

    elif sub == "resolve":
        target = args.target or "latest"
        chosen, msg = vmm.resolve_snapshot(target)
        print(f"Resolution: {msg}")
        if chosen:
            print(f"Resolved name: '{chosen}'")

    elif sub == "revert":
        target = args.snapshot
        if args.latest:
            target = "latest"
        print(f"[*] Reverting VM to: {target or 'configured default'}")
        ok, msg = vmm.revert_snapshot(target)
        print(f"[{'OK' if ok else 'FAIL'}] {msg}")

    elif sub == "take":
        name = args.name
        print(f"[*] Taking snapshot: '{name}'")
        ok, msg = vmm.take_snapshot(name)
        print(f"[{'OK' if ok else 'FAIL'}] {msg}")


def cmd_bridge(config, args):
    bridge = AgentPipelineBridge(config)
    if not bridge.is_available():
        print(f"[!] Bridge target not found at {bridge.pipeline_dir}", file=sys.stderr)
        sys.exit(1)

    sub = args.bridge_action
    if sub == "check":
        ok, out = bridge.run_check(snapshot=args.snapshot)
        print(out.strip())
    elif sub == "detonate":
        if not args.guest_sample and (not args.sample or not os.path.isfile(args.sample)):
            print(f"[!] Sample file not found: {args.sample}", file=sys.stderr)
            sys.exit(1)
        print(f"[*] Delegating detonation of {args.sample} to pipeline...")
        ok, out = bridge.detonate(
            args.sample, mode=args.mode, timeout=args.timeout, snapshot=args.snapshot,
            guest_sample=args.guest_sample, zip_password=args.zip_password, elevated=args.elevated
        )
        print(out)


def print_scan_summary(results):
    print(f"\n--- Triage Summary ---")
    print(f"File: {results['filename']} ({results['filesize']:,} bytes)")
    print(f"Arch: {results['architecture']}")
    print(f"SHA256: {results['sha256']}")
    if results.get("imphash"):
        print(f"ImpHash: {results['imphash']}")
    print(f"Entropy: {results['overall_entropy']} ({packing_status(results)})")
    for warning in results.get("analysis_warnings", []):
        print(f"[!] {warning}")

    if results.get("capabilities"):
        print(f"\n--- Detected Capabilities ---")
        for cat, apis in results["capabilities"].items():
            print(f"  [+] {cat}: {', '.join(apis)}")

    if results.get("suspicious_indicators"):
        print(f"\n--- Suspicious Triage Alerts ---")
        for ind in results["suspicious_indicators"]:
            print(f"  [!] {ind}")


def cmd_scan(config, args):
    if not os.path.isfile(args.sample):
        print(f"[!] Error: File not found: {args.sample}", file=sys.stderr)
        sys.exit(1)

    progress = sys.stderr if args.json else sys.stdout
    print(f"[*] Analyzing static PE metadata for: {args.sample}", file=progress)
    results = PEAnalyzer(args.sample).analyze()
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_scan_summary(results)

    if args.report:
        rep = build_markdown_report(results)
        if args.report == "auto":
            rdir = config.get("report_dir", "report")
            sample_tag = os.path.splitext(results["filename"])[0]
            out_dir = os.path.join(rdir, sample_tag)
            os.makedirs(out_dir, exist_ok=True)
            target = os.path.join(out_dir, f"{sample_tag}_report.md")
            with open(target, "w", encoding="utf-8") as f:
                f.write(rep)
            print(f"[+] Saved Markdown report to: {target}", file=progress)
        else:
            os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
            with open(args.report, "w", encoding="utf-8") as f:
                f.write(rep)
            print(f"[+] Saved Markdown report to: {args.report}", file=progress)


def cmd_yara(config, args):
    if not os.path.isfile(args.sample):
        print(f"[!] Error: File not found: {args.sample}", file=sys.stderr)
        sys.exit(1)

    analyzer = PEAnalyzer(args.sample)
    meta = analyzer.analyze()
    rule = generate_yara_rule(meta, rule_name=args.name)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(rule)
        print(f"[+] Saved YARA rule to: {args.out}")
    else:
        print(rule)


def main():
    parser = argparse.ArgumentParser(description="general_MalAna - Malware Analysis Toolkit")
    subparsers = parser.add_subparsers(dest="command")

    # status
    subparsers.add_parser("status", help="Show environment, VM, and interop status")

    # vm
    vm_p = subparsers.add_parser("vm", help="Dynamic snapshot and VM control")
    vm_subs = vm_p.add_subparsers(dest="vm_action")
    vm_subs.add_parser("list", help="List all snapshots")
    vm_subs.add_parser("snapshots", help="List all snapshots")
    
    resolve_p = vm_subs.add_parser("resolve", help="Test snapshot resolution")
    resolve_p.add_argument("target", nargs="?", default="latest", help="Snapshot name, index, or 'latest'")

    revert_p = vm_subs.add_parser("revert", help="Revert to snapshot")
    revert_p.add_argument("--snapshot", "-s", help="Snapshot name, index, or regex pattern")
    revert_p.add_argument("--latest", action="store_true", help="Automatically revert to the latest snapshot")

    take_p = vm_subs.add_parser("take", help="Take a new snapshot")
    take_p.add_argument("name", help="Snapshot name")

    # bridge
    br_p = subparsers.add_parser("bridge", help="Interact with Agent-pipeline-for-MA")
    br_subs = br_p.add_subparsers(dest="bridge_action")
    chk_p = br_subs.add_parser("check", help="Run mal.py check via bridge")
    chk_p.add_argument("--snapshot", "-s", help="Override snapshot name dynamically")

    det_p = br_subs.add_parser("detonate", help="Run mal.py detonate via bridge")
    det_p.add_argument("sample", help="Path to sample file (host path or guest path if --guest-sample)")
    det_p.add_argument("--guest-sample", action="store_true", help="Sample already lives inside the guest VM")
    det_p.add_argument("--zip-password", help="Password if sample is an encrypted .zip")
    det_p.add_argument("--elevated", action="store_true", help="Run sample elevated inside guest")
    det_p.add_argument("--mode", default="full", choices=["basic", "full"], help="Detonation mode")
    det_p.add_argument("--timeout", type=int, default=120, help="Detonation timeout in seconds")
    det_p.add_argument("--snapshot", "-s", help="Dynamic snapshot to revert before/after detonation")

    # scan
    guest_p = subparsers.add_parser("guest-static", help="Collect static evidence from a running VMware guest")
    guest_p.add_argument("--vmx", help="Override the locally configured VMX path")
    guest_subs = guest_p.add_subparsers(dest="guest_static_action", required=True)
    guest_subs.add_parser("check", help="Check the selected VMX and running state")
    metadata_p = guest_subs.add_parser("metadata", help="Parse an extracted PE inside the guest")
    metadata_p.add_argument("sample", help="Absolute guest path to the extracted PE")
    metadata_p.add_argument("--guest-python", help="Absolute guest path to trusted Python 3.5+")
    metadata_p.add_argument("--out", required=True, help="New host JSON evidence file")
    listing_p = guest_subs.add_parser("listing", help="Collect an existing IDA text export")
    listing_p.add_argument("guest_listing", help="Absolute guest .asm or .lst path")
    listing_p.add_argument("--out", required=True, help="New host listing evidence file")
    screen_p = guest_subs.add_parser("capture", help="Capture the current VMware guest screen")
    screen_p.add_argument("--out", required=True, help="New host PNG evidence file")

    scan_p = subparsers.add_parser("scan", help="Run standalone static PE triage on a sample")
    scan_p.add_argument("sample", help="Path to sample file")
    scan_p.add_argument("--json", action="store_true", help="Print raw JSON results")
    scan_p.add_argument("--report", nargs="?", const="auto", help="Save report to Markdown file (defaults to report/<sample>/<sample>_report.md)")

    # yara
    yara_p = subparsers.add_parser("yara", help="Generate draft YARA rule for a sample")
    yara_p.add_argument("sample", help="Path to sample file")
    yara_p.add_argument("--name", help="Custom rule name")
    yara_p.add_argument("--out", help="Save rule to file")

    args = parser.parse_args()
    config = load_config()

    if args.command == "status":
        cmd_status(config, args)
    elif args.command == "vm":
        if not args.vm_action:
            vm_p.print_help()
            sys.exit(1)
        cmd_vm(config, args)
    elif args.command == "bridge":
        if not args.bridge_action:
            br_p.print_help()
            sys.exit(1)
        cmd_bridge(config, args)
    elif args.command == "scan":
        cmd_scan(config, args)
    elif args.command == "guest-static":
        try:
            run_guest_static(config, args)
        except (ValueError, OSError, RuntimeError) as exc:
            parser.exit(1, f"Guest static collection failed: {exc}\n")
    elif args.command == "yara":
        cmd_yara(config, args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
