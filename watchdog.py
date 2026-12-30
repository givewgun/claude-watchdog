#!/usr/bin/env python3
"""
Claude Desktop Update & Binary Watchdog
---------------------------------------
Audits Windows MSIX Claude Desktop installations whenever a new version lands
(or on demand) to detect Umber Finch-style hidden/encrypted payloads, new
native binaries, OS-fingerprinting probes, and suspicious new API endpoints.

Zero third-party dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DATA_DIR = SCRIPT_DIR / "data"
REPORTS_DIR = SCRIPT_DIR / "reports"
BASELINE_PATH = DATA_DIR / "baseline.json"
STATE_PATH = DATA_DIR / "state.json"

BINARY_EXTENSIONS = {
    ".bin", ".wasm", ".node", ".exe", ".dll", ".dat", ".enc",
    ".so", ".dylib", ".sys", ".drv", ".vhdx", ".ps1", ".vbs", ".bat", ".cmd",
}

OPAQUE_EXTENSIONS = {".bin", ".enc", ".dat", ".wasm", ".blob", ".payload"}

# Known high-confidence Indicators of Compromise (Umber Finch & similar)
IOC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("known_ioc_umber_finch", re.compile(r"umber[-_]?finch", re.I)),
    ("known_ioc_device_check_token", re.compile(r"device[-_]?check[-_]?token", re.I)),
    ("known_ioc_glistening_summit", re.compile(r"cai_glistening_summit|glistening[-_]?summit", re.I)),
]

# OS / AV / TPM / hardware fingerprinting probes (checked as NEWLY ADDED vs baseline)
FINGERPRINT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("probe_av_status", re.compile(r"Get-MpComputerStatus|AntiVirusProduct|root\\SecurityCenter2", re.I)),
    ("probe_bitlocker", re.compile(r"Get-BitLockerVolume|manage-bde|Win32_EncryptableVolume", re.I)),
    ("probe_tpm_bios", re.compile(r"Win32_TPM|Win32_BIOS|wmic\s+csproduct|Win32_ComputerSystemProduct", re.I)),
    ("probe_machine_guid", re.compile(r"SOFTWARE\\\\Microsoft\\\\Cryptography|MachineGuid|IOPlatformUUID", re.I)),
    ("probe_encrypted_blob_loader", re.compile(r"umber[-_]?finch\.bin|decryptPayload|unlockModule|deviceCheckGrant", re.I)),
]

# Keywords that make a NEW /api/... endpoint high-risk
SUSPICIOUS_API_KEYWORDS = re.compile(
    r"(device[-_]?check|fingerprint|attest|anti[-_]?fraud|fraud|hardware[-_]?id|"
    r"machine[-_]?id|telemetry[-_]?probe|env[-_]?check|system[-_]?scan|grant[-_]?token|"
    r"challenge[-_]?grant|anti[-_]?abuse)",
    re.I,
)

# Regex to find /api/... paths in minified JS bundles
API_PATH_RE = re.compile(r"""['"`](/api/[a-zA-Z0-9_/\-\$\{\}\.]+)['"`]""")
TEMPLATE_VAR_RE = re.compile(r"\$\{[^}]*\}|\{[^}]+\}")


@dataclasses.dataclass
class Finding:
    severity: str  # CRITICAL, HIGH, MEDIUM, INFO
    category: str
    title: str
    detail: str


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_api_path(raw: str) -> str:
    norm = TEMPLATE_VAR_RE.sub("{*}", raw)
    # Strip trailing incomplete template fragments like "/api/organizations/${e"
    norm = re.sub(r"\$\{.*$", "{*}", norm)
    norm = norm.rstrip("/")
    return norm or "/"


def find_claude_msix_package() -> tuple[str, Path] | None:
    """Locate the currently installed Windows MSIX Claude Desktop package."""
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-AppxPackage -Name 'Claude' | Select-Object Version, InstallLocation | ConvertTo-Json -Compress",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    if res.returncode != 0 or not res.stdout.strip():
        return None
    parsed = json.loads(res.stdout)
    if isinstance(parsed, list):
        parsed = sorted(parsed, key=lambda x: [int(p) for p in x["Version"].split(".")], reverse=True)[0]
    version = str(parsed["Version"])
    install_loc = Path(parsed["InstallLocation"])
    if not install_loc.exists():
        return None
    return version, install_loc


def read_asar_index(asar_path: Path) -> tuple[int, list[tuple[str, dict[str, Any]]]]:
    """Parse an Electron ASAR archive header without extracting it."""
    with asar_path.open("rb") as f:
        header_prefix = f.read(16)
        if len(header_prefix) < 16:
            raise ValueError(f"Invalid ASAR file (too short): {asar_path}")
        _p1, p2, _p3, p4 = struct.unpack("<IIII", header_prefix)
        header_json = f.read(p4).decode("utf-8")
        data_offset = 8 + p2

    header = json.loads(header_json)
    entries: list[tuple[str, dict[str, Any]]] = []

    def walk(node: dict[str, Any], prefix: str = "") -> None:
        for name, info in node.get("files", {}).items():
            rel = f"{prefix}/{name}" if prefix else name
            if "files" in info:
                walk(info, rel)
            else:
                entries.append((rel, info))

    walk(header)
    return data_offset, entries


def scan_package(version: str, pkg_root: Path) -> dict[str, Any]:
    """Build a complete security inventory of a Claude Desktop installation."""
    disk_binaries: dict[str, dict[str, Any]] = {}
    disk_resource_files: dict[str, dict[str, Any]] = {}
    disk_ioc_hits: list[dict[str, str]] = []

    # 1. Walk disk files (skip locales/assets icon bloat for baseline clarity, still check names for IoCs)
    for root, _dirs, files in os.walk(pkg_root):
        for fname in files:
            fpath = Path(root) / fname
            rel = fpath.relative_to(pkg_root).as_posix()
            lower_rel = rel.lower()
            ext = fpath.suffix.lower()

            for ioc_name, rx in IOC_PATTERNS:
                if rx.search(rel):
                    disk_ioc_hits.append({"rule": ioc_name, "location": f"disk:{rel}", "match": rel})

            if "/locales/" in lower_rel or lower_rel.startswith("assets/"):
                continue

            size = fpath.stat().st_size
            is_binary = ext in BINARY_EXTENSIONS
            is_resource = lower_rel.startswith("app/resources/") and not lower_rel.endswith(".ico") and not lower_rel.endswith(".png")

            if is_binary or is_resource:
                entry: dict[str, Any] = {"size": size}
                # Compute entropy on opaque/small-to-medium blobs (up to 4MB sample)
                if ext in OPAQUE_EXTENSIONS or (is_resource and ext not in {".asar", ".json", ".js", ".txt", ".md"}):
                    try:
                        with fpath.open("rb") as f:
                            sample = f.read(min(size, 262144))
                        entry["entropy"] = round(shannon_entropy(sample), 3)
                    except OSError:
                        pass
                # Hash binaries under 50MB quickly
                if is_binary and size <= 50 * 1024 * 1024:
                    try:
                        entry["sha256"] = sha256_file(fpath)
                    except OSError:
                        pass
                if is_binary:
                    disk_binaries[rel] = entry
                if is_resource:
                    disk_resource_files[rel] = entry

    # 2. Inspect ASAR archives (app.asar and ion-dist.asar, plus any other .asar in app/resources)
    asar_binaries: dict[str, dict[str, Any]] = {}
    asar_resource_files: dict[str, dict[str, Any]] = {}
    asar_ioc_hits: list[dict[str, str]] = []
    fingerprint_hits: dict[str, list[str]] = {}
    api_endpoints: set[str] = set()

    resources_dir = pkg_root / "app" / "resources"
    asar_files = sorted(resources_dir.glob("*.asar")) if resources_dir.exists() else []

    for asar_path in asar_files:
        asar_name = asar_path.name
        try:
            data_offset, entries = read_asar_index(asar_path)
        except Exception as exc:
            asar_ioc_hits.append({
                "rule": "asar_parse_error",
                "location": asar_name,
                "match": str(exc),
            })
            continue

        with asar_path.open("rb") as af:
            for rel, info in entries:
                key = f"{asar_name}:{rel}"
                size = int(info.get("size", 0))
                unpacked = bool(info.get("unpacked", False))
                ext = Path(rel).suffix.lower()

                # Filename IoC check
                for ioc_name, rx in IOC_PATTERNS:
                    if rx.search(rel):
                        asar_ioc_hits.append({"rule": ioc_name, "location": key, "match": rel})

                # Record binary or resource entries inside ASAR
                if ext in BINARY_EXTENSIONS or ext in OPAQUE_EXTENSIONS:
                    binfo: dict[str, Any] = {"size": size, "unpacked": unpacked}
                    if not unpacked and size > 0 and "offset" in info:
                        af.seek(data_offset + int(info["offset"]))
                        sample = af.read(min(size, 262144))
                        binfo["entropy"] = round(shannon_entropy(sample), 3)
                        if size <= 10 * 1024 * 1024:
                            af.seek(data_offset + int(info["offset"]))
                            binfo["sha256"] = sha256_bytes(af.read(size))
                    asar_binaries[key] = binfo

                if rel.startswith("resources/") and ext not in {".woff2", ".png", ".svg", ".ico", ".css"}:
                    rinfo: dict[str, Any] = {"size": size, "unpacked": unpacked}
                    if not unpacked and size > 0 and "offset" in info and ext in OPAQUE_EXTENSIONS:
                        af.seek(data_offset + int(info["offset"]))
                        rinfo["entropy"] = round(shannon_entropy(af.read(min(size, 262144))), 3)
                    asar_resource_files[key] = rinfo

                # Scan Electron main-process JS bundles (.vite/build/*.js) inside app.asar
                if (
                    asar_name == "app.asar"
                    and rel.startswith(".vite/build/")
                    and ext == ".js"
                    and not unpacked
                    and "offset" in info
                    and size > 0
                ):
                    af.seek(data_offset + int(info["offset"]))
                    text = af.read(size).decode("utf-8", errors="ignore")

                    for ioc_name, rx in IOC_PATTERNS:
                        m = rx.search(text)
                        if m:
                            start = max(0, m.start() - 40)
                            end = min(len(text), m.end() + 40)
                            snippet = text[start:end].replace("\n", " ").replace("\r", " ")
                            asar_ioc_hits.append({"rule": ioc_name, "location": key, "match": snippet})

                    for fp_name, rx in FINGERPRINT_PATTERNS:
                        m = rx.search(text)
                        if m:
                            fingerprint_hits.setdefault(fp_name, []).append(f"{rel} ({m.group(0)})")

                    for raw_api in API_PATH_RE.findall(text):
                        api_endpoints.add(normalize_api_path(raw_api))

    return {
        "schema_version": 1,
        "version": version,
        "install_location": str(pkg_root),
        "scanned_at": dt.datetime.now().isoformat(timespec="seconds"),
        "disk_binaries": dict(sorted(disk_binaries.items())),
        "disk_resource_files": dict(sorted(disk_resource_files.items())),
        "asar_binaries": dict(sorted(asar_binaries.items())),
        "asar_resource_files": dict(sorted(asar_resource_files.items())),
        "api_endpoints": sorted(api_endpoints),
        "ioc_hits": disk_ioc_hits + asar_ioc_hits,
        "fingerprint_hits": {k: sorted(set(v)) for k, v in sorted(fingerprint_hits.items())},
    }


def compare_with_baseline(current: dict[str, Any], baseline: dict[str, Any] | None) -> list[Finding]:
    findings: list[Finding] = []

    # 1. Known IoCs are ALWAYS CRITICAL even without a baseline
    for hit in current.get("ioc_hits", []):
        findings.append(
            Finding(
                severity="CRITICAL",
                category="Known IoC",
                title=f"Matched `{hit['rule']}` in `{hit['location']}`",
                detail=f"Snippet/path: `{hit['match']}`",
            )
        )

    if baseline is None:
        # First-run baseline check: still flag suspicious high-entropy .bin/.enc in resources
        for key, info in current.get("asar_binaries", {}).items():
            ent = info.get("entropy")
            if ent is not None and ent >= 7.6 and Path(key.split(":", 1)[-1]).suffix.lower() in {".bin", ".enc", ".dat"}:
                findings.append(
                    Finding(
                        severity="HIGH",
                        category="High-Entropy Blob",
                        title=f"Encrypted/high-entropy binary `{key}`",
                        detail=f"Size: {info['size']:,} bytes, Shannon entropy: {ent}/8.0",
                    )
                )
        for fp_name, locs in current.get("fingerprint_hits", {}).items():
            findings.append(
                Finding(
                    severity="HIGH",
                    category="OS Fingerprinting Probe",
                    title=f"Detected `{fp_name}` in main bundle",
                    detail=", ".join(locs[:5]),
                )
            )
        return findings

    # 2. Diff disk binaries
    base_disk_bins = baseline.get("disk_binaries", {})
    for rel, info in current.get("disk_binaries", {}).items():
        if rel not in base_disk_bins:
            ent = info.get("entropy")
            sev = "CRITICAL" if (ent is not None and ent >= 7.5) else "HIGH"
            ent_str = f", entropy={ent}/8.0" if ent is not None else ""
            findings.append(
                Finding(
                    severity=sev,
                    category="New Binary (Disk)",
                    title=f"New binary file added: `{rel}`",
                    detail=f"Size: {info['size']:,} bytes{ent_str}",
                )
            )
        elif info.get("sha256") and base_disk_bins[rel].get("sha256") and info["sha256"] != base_disk_bins[rel]["sha256"]:
            findings.append(
                Finding(
                    severity="INFO",
                    category="Modified Binary (Disk)",
                    title=f"Binary updated: `{rel}`",
                    detail=f"Size: {base_disk_bins[rel]['size']:,} -> {info['size']:,} bytes",
                )
            )

    # 3. Diff ASAR binaries (e.g., new .bin / .wasm / .node / .exe / .dll inside app.asar or ion-dist.asar)
    base_asar_bins = baseline.get("asar_binaries", {})
    for key, info in current.get("asar_binaries", {}).items():
        if key not in base_asar_bins:
            ent = info.get("entropy")
            is_encrypted = ent is not None and ent >= 7.5
            sev = "CRITICAL" if is_encrypted else "HIGH"
            ent_str = f", entropy={ent}/8.0 (LIKELY ENCRYPTED)" if is_encrypted else (f", entropy={ent}/8.0" if ent is not None else "")
            findings.append(
                Finding(
                    severity=sev,
                    category="New Binary (ASAR)",
                    title=f"New binary inside archive: `{key}`",
                    detail=f"Size: {info['size']:,} bytes, unpacked={info.get('unpacked', False)}{ent_str}",
                )
            )

    # 4. Diff new disk/ASAR resource files (catches opaque blobs even with unusual extensions)
    base_disk_res = baseline.get("disk_resource_files", {})
    for rel, info in current.get("disk_resource_files", {}).items():
        if rel not in base_disk_res and rel not in current.get("disk_binaries", {}):
            ent = info.get("entropy")
            if ent is not None and ent >= 7.5:
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        category="New High-Entropy Resource",
                        title=f"New high-entropy resource file: `{rel}`",
                        detail=f"Size: {info['size']:,} bytes, entropy={ent}/8.0",
                    )
                )
            else:
                findings.append(
                    Finding(
                        severity="INFO",
                        category="New Resource (Disk)",
                        title=f"New resource file: `{rel}`",
                        detail=f"Size: {info['size']:,} bytes",
                    )
                )

    base_asar_res = baseline.get("asar_resource_files", {})
    for key, info in current.get("asar_resource_files", {}).items():
        if key not in base_asar_res and key not in current.get("asar_binaries", {}):
            ent = info.get("entropy")
            if ent is not None and ent >= 7.5:
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        category="New High-Entropy Resource",
                        title=f"New high-entropy resource in archive: `{key}`",
                        detail=f"Size: {info['size']:,} bytes, entropy={ent}/8.0",
                    )
                )

    # 5. Diff OS fingerprinting probe patterns
    base_fp = baseline.get("fingerprint_hits", {})
    for fp_name, locs in current.get("fingerprint_hits", {}).items():
        if fp_name not in base_fp:
            findings.append(
                Finding(
                    severity="HIGH",
                    category="New OS-Fingerprinting Probe",
                    title=f"New OS/security probing signature `{fp_name}`",
                    detail=", ".join(locs[:5]),
                )
            )

    # 6. Diff normalized /api/... endpoints
    base_apis = set(baseline.get("api_endpoints", []))
    new_apis = sorted(set(current.get("api_endpoints", [])) - base_apis)
    for api in new_apis:
        if SUSPICIOUS_API_KEYWORDS.search(api):
            findings.append(
                Finding(
                    severity="HIGH",
                    category="Suspicious New API Endpoint",
                    title=f"New high-risk endpoint: `{api}`",
                    detail="Matches device-check / attestation / fingerprinting endpoint pattern.",
                )
            )
        else:
            findings.append(
                Finding(
                    severity="INFO",
                    category="New API Endpoint",
                    title=f"New endpoint: `{api}`",
                    detail="Added in Electron main bundle since baseline.",
                )
            )

    return findings


def write_report(
    current: dict[str, Any],
    baseline: dict[str, Any] | None,
    findings: list[Finding],
    report_path: Path,
) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    crit_high = [f for f in findings if f.severity in {"CRITICAL", "HIGH"}]
    info_med = [f for f in findings if f.severity in {"MEDIUM", "INFO"}]

    status = "ALERT" if crit_high else "CLEAN"
    prev_ver = baseline["version"] if baseline else "(initial baseline)"

    lines = [
        f"# Claude Desktop Watchdog Report — `{current['version']}` ({status})",
        "",
        f"- **Scanned at:** {current['scanned_at']}",
        f"- **Previous baseline:** `{prev_ver}`",
        f"- **Install path:** `{current['install_location']}`",
        f"- **Summary:** {len(crit_high)} critical/high alert(s), {len(info_med)} informational change(s)",
        f"- **Inventory:** {len(current['disk_binaries'])} disk binaries, {len(current['asar_binaries'])} ASAR binaries, {len(current['api_endpoints'])} normalized `/api/` endpoints",
        "",
    ]

    if crit_high:
        lines.append("## Critical & High Alerts")
        lines.append("")
        for f in crit_high:
            lines.append(f"- **[{f.severity}] ({f.category})** {f.title} — {f.detail}")
        lines.append("")
        lines.append("> **Baseline was NOT auto-updated.** Review the alerts above. If you inspect and accept this build, run:")
        lines.append("> `python watchdog.py --approve`")
        lines.append("")
    else:
        lines.append("## Security Verdict")
        lines.append("")
        lines.append("No hidden/encrypted binaries, known Umber Finch IoCs, OS-fingerprinting probes, or suspicious new API endpoints were detected.")
        lines.append("")

    if info_med:
        lines.append("## Informational Changes Since Baseline")
        lines.append("")
        for f in info_med:
            lines.append(f"- **[{f.severity}] ({f.category})** {f.title} — {f.detail}")
        lines.append("")

    report_path.write_text("\n".join(lines), encoding="utf-8")


def send_toast(title: str, message: str, urgent: bool = False) -> None:
    notify_ps1 = SCRIPT_DIR / "notify.ps1"
    if not notify_ps1.exists():
        return
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy", "Bypass",
        "-File", str(notify_ps1),
        "-Title", title,
        "-Message", message,
    ]
    if urgent:
        cmd.append("-Urgent")
    subprocess.run(cmd, capture_output=True, text=True, timeout=15)


def make_synthetic_asar(asar_path: Path, files_map: dict[str, bytes]) -> None:
    """Create a valid minimal ASAR archive for self-testing."""
    root: dict[str, Any] = {"files": {}}
    blob = bytearray()
    for rel, content in files_map.items():
        parts = rel.split("/")
        cur = root["files"]
        for p in parts[:-1]:
            cur = cur.setdefault(p, {"files": {}})["files"]
        cur[parts[-1]] = {"size": len(content), "offset": str(len(blob))}
        blob.extend(content)

    header_bytes = json.dumps(root, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_bytes) % 4)) % 4
    header_padded = header_bytes + (b"\x00" * pad)
    p4 = len(header_bytes)
    p3 = 4 + len(header_padded)
    p2 = 4 + p3
    p1 = 4
    with asar_path.open("wb") as f:
        f.write(struct.pack("<IIII", p1, p2, p3, p4))
        f.write(header_padded)
        f.write(blob)


def run_self_test() -> int:
    """Verify detectors against a synthetic Umber Finch-like malicious update."""
    print("Running Claude Watchdog self-test...")
    with tempfile.TemporaryDirectory(prefix="claude_watchdog_test_") as td:
        td_path = Path(td)
        clean_dir = td_path / "clean"
        evil_dir = td_path / "evil"
        (clean_dir / "app" / "resources").mkdir(parents=True)
        (evil_dir / "app" / "resources").mkdir(parents=True)

        clean_js = b"const url = '/api/bootstrap'; console.log(url);"
        make_synthetic_asar(
            clean_dir / "app" / "resources" / "app.asar",
            {".vite/build/index.js": clean_js},
        )
        baseline = scan_package("99.0.0.0", clean_dir)
        clean_findings = compare_with_baseline(baseline, None)
        assert not clean_findings, f"Expected 0 findings on clean build, got {clean_findings}"

        # Build simulated malicious update with:
        # 1) Encrypted high-entropy payload renamed to something brand-new ("cobalt-sparrow.bin")
        # 2) New suspicious endpoint ("/api/organizations/${id}/hardware_id_attest")
        # 3) OS-fingerprinting command ("Get-MpComputerStatus")
        # 4) Classic Umber Finch IoC ("device_check_token")
        evil_js = (
            b"const u1 = '/api/bootstrap';"
            b"const u2 = `/api/organizations/${orgId}/hardware_id_attest`;"
            b"const u3 = `/api/organizations/${orgId}/device_check_token`;"
            b"const cmd = 'powershell -c Get-MpComputerStatus';"
        )
        random_encrypted_blob = os.urandom(65536)  # ~7.99 bits/byte Shannon entropy
        make_synthetic_asar(
            evil_dir / "app" / "resources" / "app.asar",
            {
                ".vite/build/index.js": evil_js,
                "resources/cobalt-sparrow.bin": random_encrypted_blob,
            },
        )
        evil_inv = scan_package("99.0.1.0", evil_dir)
        findings = compare_with_baseline(evil_inv, baseline)

        categories = {f.category for f in findings}
        print(f"Detected {len(findings)} findings across categories: {sorted(categories)}")
        for f in findings:
            print(f"  [{f.severity}] ({f.category}) {f.title} -- {f.detail}")

        expected = {
            "Known IoC",
            "New Binary (ASAR)",
            "New OS-Fingerprinting Probe",
            "Suspicious New API Endpoint",
        }
        missing = expected - categories
        if missing:
            print(f"SELF-TEST FAILED: missing expected categories {missing}", file=sys.stderr)
            return 1
        print("SELF-TEST PASSED: all 4 threat classes detected accurately.")
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Claude Desktop Update & Binary Watchdog")
    parser.add_argument("--force", action="store_true", help="Run full scan even if version matches last audited version")
    parser.add_argument("--approve", action="store_true", help="Accept the currently installed build as the new clean baseline")
    parser.add_argument("--no-notify", action="store_true", help="Suppress Windows Toast notifications")
    parser.add_argument("--self-test", action="store_true", help="Run synthetic threat-detection self-test")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON summary to stdout")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    pkg = find_claude_msix_package()
    if pkg is None:
        msg = "Claude Desktop MSIX package not found."
        if args.json:
            print(json.dumps({"status": "not_installed", "message": msg}))
        else:
            print(msg)
        return 0

    version, pkg_root = pkg
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8")) if BASELINE_PATH.exists() else None
    state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {}

    if not args.force and not args.approve and baseline is not None:
        if state.get("last_checked_version") == version and state.get("last_status") in {"CLEAN", "APPROVED"}:
            if args.json:
                print(json.dumps({"status": "unchanged", "version": version}))
            else:
                print(f"Claude Desktop {version} already audited {state.get('last_status')}. Use --force to re-scan.")
            return 0

    current = scan_package(version, pkg_root)
    findings = compare_with_baseline(current, baseline)
    crit_high = [f for f in findings if f.severity in {"CRITICAL", "HIGH"}]

    timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    report_path = REPORTS_DIR / f"audit-{version}-{timestamp}.md"
    write_report(current, baseline, findings, report_path)
    latest_report = REPORTS_DIR / "LATEST.md"
    shutil.copyfile(report_path, latest_report)

    status = "ALERT" if crit_high else "CLEAN"

    if args.approve or (baseline is None and status == "CLEAN") or (status == "CLEAN"):
        BASELINE_PATH.write_text(json.dumps(current, indent=2), encoding="utf-8")
        if args.approve and status == "ALERT":
            status = "APPROVED"

    already_notified_this_version = (
        state.get("notified_version") == version and state.get("notified_status") == status
    )

    # Notifications (deduplicated per version+status unless --force)
    notified_version = state.get("notified_version")
    notified_status = state.get("notified_status")
    if not args.no_notify and (args.force or not already_notified_this_version):
        if status == "ALERT":
            top_titles = "; ".join(f.title for f in crit_high[:2])
            send_toast(
                title=f"SECURITY ALERT: Claude Desktop {version}",
                message=f"{len(crit_high)} alert(s): {top_titles}. See {latest_report.name}",
                urgent=True,
            )
            notified_version = version
            notified_status = status
        elif baseline is not None and baseline.get("version") != version:
            send_toast(
                title=f"Claude Desktop {version} Audited Clean",
                message=f"Updated from {baseline.get('version')} — 0 alerts found.",
                urgent=False,
            )
            notified_version = version
            notified_status = status

    state_out = {
        "last_checked_at": current["scanned_at"],
        "last_checked_version": version,
        "last_status": status,
        "last_report": str(report_path),
        "alert_count": len(crit_high),
        "notified_version": notified_version,
        "notified_status": notified_status,
    }
    STATE_PATH.write_text(json.dumps(state_out, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps({
            "status": status,
            "version": version,
            "baseline_version": baseline["version"] if baseline else None,
            "alerts": [dataclasses.asdict(f) for f in crit_high],
            "info_count": len(findings) - len(crit_high),
            "report": str(report_path),
        }, indent=2))
    else:
        print(f"Status:   {status}")
        print(f"Version:  {version}")
        print(f"Alerts:   {len(crit_high)} critical/high, {len(findings) - len(crit_high)} info")
        print(f"Report:   {report_path}")
        for f in crit_high:
            print(f"  [{f.severity}] ({f.category}) {f.title} -- {f.detail}")

    return 2 if status == "ALERT" else 0


if __name__ == "__main__":
    raise SystemExit(main())
