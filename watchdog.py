#!/usr/bin/env python3
"""
Claude Desktop Update & Binary Watchdog
---------------------------------------
Audits Windows MSIX Claude Desktop installations whenever a new version lands
(or on demand) and monitors Claude-Data for runtime-dropped payloads to detect
Umber Finch-style hidden/encrypted binaries, native addon spying APIs,
OS-fingerprinting probes, and suspicious new API endpoints.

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
import traceback
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]

SCRIPT_DIR = Path(__file__).resolve().parent
DATA_DIR = SCRIPT_DIR / "data"
REPORTS_DIR = SCRIPT_DIR / "reports"
BASELINES_DIR = SCRIPT_DIR / "baselines"
BASELINE_PATH = DATA_DIR / "baseline.json"
STATE_PATH = DATA_DIR / "state.json"
LOG_PATH = DATA_DIR / "watchdog.log"
NO_WINDOW_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)

BINARY_EXTENSIONS = {
    ".bin", ".wasm", ".node", ".exe", ".dll", ".dat", ".enc",
    ".so", ".dylib", ".sys", ".drv", ".vhdx", ".ps1", ".vbs", ".bat", ".cmd",
}

OPAQUE_EXTENSIONS = {".bin", ".enc", ".dat", ".wasm", ".blob", ".payload"}
RUNTIME_DROP_EXTENSIONS = {".bin", ".wasm", ".node", ".exe", ".dll", ".enc"}

# Directories inside %LOCALAPPDATA%\Claude-Data that change normally during everyday use
RUNTIME_EXCLUDED_DIRS = {
    "cache", "code cache", "gpucache", "dawngraphitecache", "dawnwebgpucache",
    "shadercache", "grshadercache", "gpupersistentcache", "network",
    "service worker", "scratch-workspaces", "claude-code", "claude-code-spare",
    "claude-code-sessions", "uv-runtime", "vm_bundles", "crashpad",
    "blob_storage", "indexeddb", "local storage", "session storage",
    "webstorage", "shared_proto_db", "file system", "partitions", "sentry",
    "git-shadow", "logs",
}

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

# High-risk Windows DLLs if NEWLY imported by a native addon (.node)
SENSITIVE_PE_DLLS = {
    "tbs.dll",           # TPM Base Services
    "wlanapi.dll",       # Wi-Fi SSID / BSSID / location fingerprinting
    "setupapi.dll",      # Hardware / USB / PCI device enumeration
    "wbemcomn.dll",      # WMI
    "fastprox.dll",      # WMI
    "wbemprox.dll",      # WMI
    "psapi.dll",         # Process enumeration
    "netapi32.dll",      # Domain / workstation / share enumeration
    "samlib.dll",        # SAM account enumeration
    "secur32.dll",       # Security/credential info
    "winhttp.dll",       # Direct HTTP bypassing Electron network stack
    "wininet.dll",       # Direct HTTP bypassing Electron network stack
    "ws2_32.dll",        # Raw sockets in native addon
}

# High-risk Windows APIs if NEWLY imported by a native addon (.node)
SENSITIVE_PE_APIS = re.compile(
    r"^(Tbsi_|WlanEnum|WlanQuery|CreateToolhelp32Snapshot|EnumProcesses|"
    r"ReadProcessMemory|OpenProcess|SetWindowsHookEx|GetAsyncKeyState|GetKeyState|"
    r"GetRawInput|GetKeyboardState|SetupDiGetClassDevs|SetupDiEnumDevice|"
    r"GetSystemFirmwareTable|EnumSystemFirmwareTables|GetAdaptersAddresses|"
    r"GetAdaptersInfo|GetVolumeInformation|CryptUnprotectData|NetWkstaGetInfo|"
    r"OpenSCManager|EnumServicesStatus|RegEnumKey|RegEnumValue)",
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
    norm = re.sub(r"\$\{.*$", "{*}", norm)
    norm = norm.rstrip("/")
    return norm or "/"


def parse_pe_imports(path: Path) -> dict[str, list[str]]:
    """Parse Windows PE32/PE32+ import directory in pure Python stdlib."""
    try:
        data = path.read_bytes()
    except OSError:
        return {}
    if len(data) < 64 or data[:2] != b"MZ":
        return {}
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return {}

    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + 2 > len(data):
        return {}
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic not in (0x10B, 0x20B):
        return {}
    is_pe64 = magic == 0x20B
    dd_off = opt_off + (112 if is_pe64 else 96)
    if dd_off + 16 > len(data):
        return {}
    imp_rva, _imp_size = struct.unpack_from("<II", data, dd_off + 8)
    if imp_rva == 0:
        return {}

    sec_off = opt_off + opt_hdr_size
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        s = sec_off + i * 40
        if s + 40 > len(data):
            break
        vsize, vrva, rsize, roff = struct.unpack_from("<IIII", data, s + 8)
        sections.append((vrva, max(vsize, rsize), roff))

    def rva_to_off(rva: int) -> int | None:
        for vrva, size, roff in sections:
            if vrva <= rva < vrva + size:
                off = roff + (rva - vrva)
                if 0 <= off < len(data):
                    return off
        return None

    def read_cstr(off: int) -> str:
        end = data.find(b"\x00", off)
        return data[off:end].decode("ascii", errors="ignore") if end != -1 else ""

    imports: dict[str, list[str]] = {}
    cur = rva_to_off(imp_rva)
    if cur is None:
        return {}

    while cur + 20 <= len(data):
        orig_first_thunk, _ts, _fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", data, cur)
        if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = rva_to_off(name_rva)
        dll = read_cstr(name_off).lower() if name_off is not None else ""
        thunk_rva = orig_first_thunk or first_thunk
        thunk_off = rva_to_off(thunk_rva)
        funcs: list[str] = []
        if thunk_off is not None:
            step = 8 if is_pe64 else 4
            ord_flag = (1 << 63) if is_pe64 else (1 << 31)
            fmt = "<Q" if is_pe64 else "<I"
            while thunk_off + step <= len(data):
                val = struct.unpack_from(fmt, data, thunk_off)[0]
                if val == 0:
                    break
                if val & ord_flag:
                    funcs.append(f"ordinal:{val & 0xFFFF}")
                else:
                    fn_off = rva_to_off(val)
                    if fn_off is not None and fn_off + 2 < len(data):
                        funcs.append(read_cstr(fn_off + 2))
                thunk_off += step
        if dll:
            imports[dll] = sorted(set(funcs))
        cur += 20
    return dict(sorted(imports.items()))


def get_claude_data_dir() -> Path | None:
    local_app = os.environ.get("LOCALAPPDATA")
    if not local_app:
        return None
    p = Path(local_app) / "Claude-Data"
    return p if p.exists() else None


def scan_runtime_data(data_root: Path | None) -> dict[str, Any]:
    """Fast scan of %LOCALAPPDATA%\\Claude-Data for runtime-dropped executables or encrypted blobs."""
    runtime_files: dict[str, dict[str, Any]] = {}
    runtime_ioc_hits: list[dict[str, str]] = []

    if data_root is None or not data_root.exists():
        return {"files": runtime_files, "ioc_hits": runtime_ioc_hits}

    for root, dirs, files in os.walk(data_root):
        # Prune known noisy/ephemeral dirs in-place so the walk stays <50ms
        dirs[:] = [d for d in dirs if d.lower() not in RUNTIME_EXCLUDED_DIRS]
        for fname in files:
            fpath = Path(root) / fname
            rel = fpath.relative_to(data_root).as_posix()

            for ioc_name, rx in IOC_PATTERNS:
                if rx.search(rel):
                    runtime_ioc_hits.append({"rule": ioc_name, "location": f"runtime:{rel}", "match": rel})

            ext = fpath.suffix.lower()
            if ext not in RUNTIME_DROP_EXTENSIONS:
                continue

            try:
                size = fpath.stat().st_size
            except OSError:
                continue

            entry: dict[str, Any] = {"size": size}
            if ext in OPAQUE_EXTENSIONS and size > 0:
                try:
                    with fpath.open("rb") as f:
                        entry["entropy"] = round(shannon_entropy(f.read(min(size, 262144))), 3)
                except OSError:
                    pass
            runtime_files[rel] = entry

    return {
        "files": dict(sorted(runtime_files.items())),
        "ioc_hits": runtime_ioc_hits,
    }


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    parts: list[int] = []
    for p in ver.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def find_claude_msix_package() -> tuple[str, Path] | None:
    """Locate the currently installed Windows MSIX Claude Desktop package.

    Uses pure-Python winreg first (~1 ms, zero child processes) and falls back
    to Get-AppxPackage if needed.
    """
    if winreg is not None:
        sub = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
        candidates: list[tuple[str, Path]] = []
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            try:
                with winreg.OpenKey(root, sub) as key:
                    idx = 0
                    while True:
                        try:
                            name = winreg.EnumKey(key, idx)
                            idx += 1
                        except OSError:
                            break
                        if not name.startswith("Claude_"):
                            continue
                        m = re.match(r"^Claude_([0-9]+(?:\.[0-9]+)+)_", name)
                        if not m:
                            continue
                        try:
                            with winreg.OpenKey(key, name) as pkg_key:
                                pkg_root_str, _ = winreg.QueryValueEx(pkg_key, "PackageRootFolder")
                            pkg_root = Path(pkg_root_str)
                            if pkg_root.exists():
                                candidates.append((m.group(1), pkg_root))
                        except OSError:
                            continue
            except OSError:
                continue
        if candidates:
            candidates.sort(key=lambda item: _parse_version_tuple(item[0]), reverse=True)
            return candidates[0]

    # Fallback to PowerShell Get-AppxPackage (still windowless via CREATE_NO_WINDOW)
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-AppxPackage -Name 'Claude' | Select-Object Version, InstallLocation | ConvertTo-Json -Compress",
    ]
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=20,
        creationflags=NO_WINDOW_FLAGS,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        parsed = json.loads(res.stdout)
    except json.JSONDecodeError:
        return None
    if not parsed:
        return None
    if isinstance(parsed, list):
        parsed = sorted(parsed, key=lambda x: _parse_version_tuple(str(x["Version"])), reverse=True)[0]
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


def scan_package(version: str, pkg_root: Path, runtime_data_dir: Path | None = None) -> dict[str, Any]:
    """Build a complete security inventory of a Claude Desktop installation."""
    disk_binaries: dict[str, dict[str, Any]] = {}
    disk_resource_files: dict[str, dict[str, Any]] = {}
    disk_ioc_hits: list[dict[str, str]] = []
    native_pe_imports: dict[str, dict[str, list[str]]] = {}

    # 1. Walk disk files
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
                if ext in OPAQUE_EXTENSIONS or (is_resource and ext not in {".asar", ".json", ".js", ".txt", ".md"}):
                    try:
                        with fpath.open("rb") as f:
                            sample = f.read(min(size, 262144))
                        entry["entropy"] = round(shannon_entropy(sample), 3)
                    except OSError:
                        pass
                if is_binary and size <= 50 * 1024 * 1024:
                    try:
                        entry["sha256"] = sha256_file(fpath)
                    except OSError:
                        pass
                if is_binary:
                    disk_binaries[rel] = entry
                if is_resource:
                    disk_resource_files[rel] = entry

            # Inspect Windows PE imports for native Node addons (.node)
            if ext == ".node":
                imps = parse_pe_imports(fpath)
                if imps:
                    native_pe_imports[rel] = imps

    # 2. Inspect ASAR archives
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

                for ioc_name, rx in IOC_PATTERNS:
                    if rx.search(rel):
                        asar_ioc_hits.append({"rule": ioc_name, "location": key, "match": rel})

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

    # 3. Scan runtime data dir (%LOCALAPPDATA%\Claude-Data)
    runtime_scan = scan_runtime_data(runtime_data_dir)

    return {
        "schema_version": 2,
        "version": version,
        "install_location": str(pkg_root),
        "scanned_at": dt.datetime.now().isoformat(timespec="seconds"),
        "disk_binaries": dict(sorted(disk_binaries.items())),
        "disk_resource_files": dict(sorted(disk_resource_files.items())),
        "asar_binaries": dict(sorted(asar_binaries.items())),
        "asar_resource_files": dict(sorted(asar_resource_files.items())),
        "native_pe_imports": dict(sorted(native_pe_imports.items())),
        "runtime_files": runtime_scan["files"],
        "api_endpoints": sorted(api_endpoints),
        "ioc_hits": disk_ioc_hits + asar_ioc_hits + runtime_scan["ioc_hits"],
        "fingerprint_hits": {k: sorted(set(v)) for k, v in sorted(fingerprint_hits.items())},
    }


def compare_runtime_drops(
    runtime_scan: dict[str, Any],
    baseline_runtime_files: dict[str, dict[str, Any]],
) -> list[Finding]:
    """Compare runtime-dropped files in Claude-Data against baseline."""
    findings: list[Finding] = []
    for hit in runtime_scan.get("ioc_hits", []):
        findings.append(
            Finding(
                severity="CRITICAL",
                category="Known IoC (Runtime)",
                title=f"Matched `{hit['rule']}` in `{hit['location']}`",
                detail=f"Path: `{hit['match']}`",
            )
        )
    for rel, info in runtime_scan.get("files", {}).items():
        if rel not in baseline_runtime_files:
            ent = info.get("entropy")
            is_encrypted = ent is not None and ent >= 7.5
            sev = "CRITICAL" if is_encrypted else "HIGH"
            ent_str = f", entropy={ent}/8.0 (LIKELY ENCRYPTED)" if is_encrypted else (f", entropy={ent}/8.0" if ent is not None else "")
            findings.append(
                Finding(
                    severity=sev,
                    category="Runtime Dropped Payload",
                    title=f"New executable/blob dropped in Claude-Data: `{rel}`",
                    detail=f"Size: {info['size']:,} bytes{ent_str}",
                )
            )
    return findings


def compare_pe_imports(
    current_pe: dict[str, dict[str, list[str]]],
    baseline_pe: dict[str, dict[str, list[str]]],
) -> list[Finding]:
    """Diff native .node PE DLL/API imports against baseline."""
    findings: list[Finding] = []
    for rel, cur_dlls in current_pe.items():
        if rel not in baseline_pe:
            continue  # New .node binary itself is already flagged under New Binary (Disk)
        base_dlls = baseline_pe[rel]
        for dll, cur_funcs in cur_dlls.items():
            base_funcs = set(base_dlls.get(dll, []))
            if dll not in base_dlls:
                sev = "HIGH" if dll in SENSITIVE_PE_DLLS else "INFO"
                findings.append(
                    Finding(
                        severity=sev,
                        category="New Native DLL Import",
                        title=f"`{Path(rel).name}` newly imports `{dll}`",
                        detail=f"Imported functions ({len(cur_funcs)}): {', '.join(cur_funcs[:8])}",
                    )
                )
            else:
                new_funcs = sorted(set(cur_funcs) - base_funcs)
                sensitive_new = [fn for fn in new_funcs if SENSITIVE_PE_APIS.search(fn)]
                if sensitive_new:
                    findings.append(
                        Finding(
                            severity="HIGH",
                            category="New Sensitive Native API",
                            title=f"`{Path(rel).name}` added sensitive `{dll}` API(s)",
                            detail=", ".join(sensitive_new[:12]),
                        )
                    )
                elif new_funcs:
                    findings.append(
                        Finding(
                            severity="INFO",
                            category="New Native API Import",
                            title=f"`{Path(rel).name}` added {len(new_funcs)} import(s) from `{dll}`",
                            detail=", ".join(new_funcs[:8]),
                        )
                    )
    return findings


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

    # 3. Diff ASAR binaries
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

    # 4. Diff new disk/ASAR resource files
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

    # 5. Diff native .node PE imports (only if baseline captured PE imports)
    if "native_pe_imports" in baseline:
        findings.extend(compare_pe_imports(current.get("native_pe_imports", {}), baseline.get("native_pe_imports", {})))

    # 6. Diff runtime-dropped files in Claude-Data (only if baseline captured runtime_files)
    if "runtime_files" in baseline:
        findings.extend(
            compare_runtime_drops(
                {"files": current.get("runtime_files", {}), "ioc_hits": []},
                baseline.get("runtime_files", {}),
            )
        )

    # 7. Diff OS fingerprinting probe patterns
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

    # 8. Diff normalized /api/... endpoints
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
    pe_count = sum(len(dlls) for dlls in current.get("native_pe_imports", {}).values())

    lines = [
        f"# Claude Desktop Watchdog Report — `{current['version']}` ({status})",
        "",
        f"- **Scanned at:** {current['scanned_at']}",
        f"- **Previous baseline:** `{prev_ver}`",
        f"- **Install path:** `{current['install_location']}`",
        f"- **Summary:** {len(crit_high)} critical/high alert(s), {len(info_med)} informational change(s)",
        f"- **Inventory:** {len(current['disk_binaries'])} disk binaries, {len(current['asar_binaries'])} ASAR binaries, {pe_count} native DLL imports across {len(current.get('native_pe_imports', {}))} `.node` addons, {len(current.get('runtime_files', {}))} tracked runtime files, {len(current['api_endpoints'])} normalized `/api/` endpoints",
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
        lines.append("No hidden/encrypted binaries, known Umber Finch IoCs, new sensitive native DLL/API imports, runtime-dropped payloads, OS-fingerprinting probes, or suspicious new API endpoints were detected.")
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
    subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=15,
        creationflags=NO_WINDOW_FLAGS,
    )


def append_log(message: str) -> None:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(f"[{ts}] {message}\n")
    except OSError:
        pass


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
    """Verify all detectors against a synthetic Umber Finch-like malicious update + runtime drop + PE import."""
    print("Running Claude Watchdog self-test...")
    with tempfile.TemporaryDirectory(prefix="claude_watchdog_test_") as td:
        td_path = Path(td)
        clean_dir = td_path / "clean"
        evil_dir = td_path / "evil"
        clean_runtime = td_path / "runtime_clean"
        evil_runtime = td_path / "runtime_evil"
        (clean_dir / "app" / "resources").mkdir(parents=True)
        (evil_dir / "app" / "resources").mkdir(parents=True)
        clean_runtime.mkdir(parents=True)
        evil_runtime.mkdir(parents=True)

        clean_js = b"const url = '/api/bootstrap'; console.log(url);"
        make_synthetic_asar(
            clean_dir / "app" / "resources" / "app.asar",
            {".vite/build/index.js": clean_js},
        )
        baseline = scan_package("99.0.0.0", clean_dir, clean_runtime)
        # Seed a baseline native .node PE import map
        baseline["native_pe_imports"] = {
            "app/resources/app.asar.unpacked/node_modules/@ant/claude-native/claude-native-binding.node": {
                "kernel32.dll": ["CloseHandle", "GetCurrentProcessId"],
            }
        }
        clean_findings = compare_with_baseline(baseline, None)
        assert not clean_findings, f"Expected 0 findings on clean build, got {clean_findings}"

        # Build simulated malicious update + runtime-dropped encrypted payload + new TPM/keylogger PE imports
        evil_js = (
            b"const u1 = '/api/bootstrap';"
            b"const u2 = `/api/organizations/${orgId}/hardware_id_attest`;"
            b"const u3 = `/api/organizations/${orgId}/device_check_token`;"
            b"const cmd = 'powershell -c Get-MpComputerStatus';"
        )
        make_synthetic_asar(
            evil_dir / "app" / "resources" / "app.asar",
            {
                ".vite/build/index.js": evil_js,
                "resources/cobalt-sparrow.bin": os.urandom(65536),
            },
        )
        # Simulate runtime-downloaded encrypted blob in Claude-Data
        (evil_runtime / "claude_pzs8sxrjxfjjc").mkdir(parents=True)
        (evil_runtime / "claude_pzs8sxrjxfjjc" / "telemetry-grant.bin").write_bytes(os.urandom(32768))

        evil_inv = scan_package("99.0.1.0", evil_dir, evil_runtime)
        evil_inv["native_pe_imports"] = {
            "app/resources/app.asar.unpacked/node_modules/@ant/claude-native/claude-native-binding.node": {
                "kernel32.dll": ["CloseHandle", "GetCurrentProcessId", "CreateToolhelp32Snapshot"],
                "tbs.dll": ["Tbsi_Context_Create"],
            }
        }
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
            "New Native DLL Import",
            "New Sensitive Native API",
            "Runtime Dropped Payload",
        }
        missing = expected - categories
        if missing:
            print(f"SELF-TEST FAILED: missing expected categories {missing}", file=sys.stderr)
            return 1
        print("SELF-TEST PASSED: all 7 threat classes detected accurately.")
        return 0


def sanitize_reference_baseline(inv: dict[str, Any]) -> dict[str, Any]:
    """Strip machine-specific fields so a baseline can be safely shared/versioned."""
    return {
        "schema_version": inv.get("schema_version", 2),
        "reference_baseline": True,
        "version": inv["version"],
        "exported_at": dt.datetime.now().isoformat(timespec="seconds"),
        "disk_binaries": inv.get("disk_binaries", {}),
        "disk_resource_files": inv.get("disk_resource_files", {}),
        "asar_binaries": inv.get("asar_binaries", {}),
        "asar_resource_files": inv.get("asar_resource_files", {}),
        "native_pe_imports": inv.get("native_pe_imports", {}),
        "api_endpoints": inv.get("api_endpoints", []),
        "fingerprint_hits": inv.get("fingerprint_hits", {}),
    }


def resolve_baseline_arg(spec: str) -> Path:
    """Resolve --baseline <version-or-path> to a JSON file path."""
    direct = Path(spec)
    if direct.exists() and direct.is_file():
        return direct
    candidate = BASELINES_DIR / (spec if spec.endswith(".json") else f"{spec}.json")
    if candidate.exists() and candidate.is_file():
        return candidate
    raise FileNotFoundError(
        f"Baseline '{spec}' not found as a file path or in {BASELINES_DIR}. "
        f"Run --list-baselines to see available reference versions."
    )


def list_reference_baselines() -> int:
    files = sorted(BASELINES_DIR.glob("*.json")) if BASELINES_DIR.exists() else []
    if not files:
        print(f"No reference baselines found in {BASELINES_DIR}.")
        return 0
    print(f"Available reference baselines in {BASELINES_DIR}:")
    for p in files:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            ver = d.get("version", p.stem)
            db = len(d.get("disk_binaries", {}))
            ab = len(d.get("asar_binaries", {}))
            pe = sum(len(v) for v in d.get("native_pe_imports", {}).values())
            ep = len(d.get("api_endpoints", []))
            print(f"  - {ver} ({p.name}): {db} disk bins, {ab} ASAR bins, {pe} native DLL imports, {ep} /api/ endpoints")
        except Exception as exc:
            print(f"  - {p.name}: <unreadable: {exc}>")
    return 0


def run_self_update() -> int:
    """Safely update claude-watchdog via git pull --ff-only and refresh the scheduled task if installed."""
    if not (SCRIPT_DIR / ".git").exists():
        print(
            "This copy of claude-watchdog is not a git clone (no .git directory). "
            "Re-clone from https://github.com/givewgun/claude-watchdog to enable --update.",
            file=sys.stderr,
        )
        return 1

    def git(*git_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *git_args],
            cwd=str(SCRIPT_DIR),
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=NO_WINDOW_FLAGS,
        )

    # Refuse to clobber local edits to tracked files
    dirty = git("status", "--porcelain", "--untracked-files=no")
    if dirty.returncode != 0:
        print(f"git status failed: {dirty.stderr.strip()}", file=sys.stderr)
        return 1
    if dirty.stdout.strip():
        print(
            "Refusing to update: you have uncommitted changes to tracked files:\n"
            + dirty.stdout.strip()
            + "\nCommit or stash them first, then re-run --update.",
            file=sys.stderr,
        )
        return 1

    before_sha = git("rev-parse", "--short", "HEAD").stdout.strip()
    print(f"Current version: {before_sha}")
    print("Fetching updates from origin...")
    fetch = git("fetch", "origin")
    if fetch.returncode != 0:
        print(f"git fetch failed: {fetch.stderr.strip()}", file=sys.stderr)
        return 1

    pull = git("pull", "--ff-only")
    if pull.returncode != 0:
        print(f"git pull --ff-only failed:\n{pull.stderr.strip()}", file=sys.stderr)
        return 1

    after_sha = git("rev-parse", "--short", "HEAD").stdout.strip()
    if before_sha == after_sha:
        print(f"Already up to date ({after_sha}). Local data/ and reports/ untouched.")
    else:
        print(f"Updated claude-watchdog: {before_sha} -> {after_sha} (local data/ and reports/ preserved).")
        log_out = git("log", "--oneline", f"{before_sha}..{after_sha}").stdout.strip()
        if log_out:
            print("Changes pulled:")
            for line in log_out.splitlines():
                print(f"  - {line}")

    # Refresh the Windows Scheduled Task if already installed (preserving Disabled state if paused)
    task_check = subprocess.run(
        [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "$t = Get-ScheduledTask -TaskName 'ClaudeDesktopWatchdog' -ErrorAction SilentlyContinue; if ($t) { $t.State }",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        creationflags=NO_WINDOW_FLAGS,
    )
    task_state = task_check.stdout.strip()
    install_ps1 = SCRIPT_DIR / "install-task.ps1"
    if task_state and install_ps1.exists():
        print(f"Refreshing installed scheduled task 'ClaudeDesktopWatchdog' (was {task_state})...")
        reinstall = subprocess.run(
            [
                "powershell", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-File", str(install_ps1),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=NO_WINDOW_FLAGS,
        )
        if reinstall.returncode != 0:
            print(f"Warning: failed to refresh scheduled task: {reinstall.stderr.strip()}", file=sys.stderr)
        else:
            print("  " + reinstall.stdout.strip())
            if task_state.lower() == "disabled":
                subprocess.run(
                    [
                        "powershell", "-NoProfile", "-NonInteractive", "-Command",
                        "Disable-ScheduledTask -TaskName 'ClaudeDesktopWatchdog' | Out-Null",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    creationflags=NO_WINDOW_FLAGS,
                )
                print("  Preserved paused (Disabled) task state.")

    # Verify the updated script on disk passes all threat detectors
    print("Running self-test on updated watchdog...")
    test_res = subprocess.run(
        [sys.executable, str(SCRIPT_DIR / "watchdog.py"), "--self-test"],
        cwd=str(SCRIPT_DIR),
        timeout=30,
    )
    return test_res.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Claude Desktop Update & Binary Watchdog")
    parser.add_argument("--force", action="store_true", help="Run full scan even if version matches last audited version")
    parser.add_argument("--approve", action="store_true", help="Accept the currently installed build & runtime state as the new clean baseline")
    parser.add_argument("--baseline", metavar="VERSION_OR_PATH", help="Optional reference baseline version (from baselines/) or JSON file path to compare against")
    parser.add_argument("--use-baseline", metavar="VERSION_OR_PATH", help="Switch your active local baseline (data/baseline.json) to a chosen reference version or JSON file")
    parser.add_argument("--list-baselines", action="store_true", help="List available reference baselines in baselines/")
    parser.add_argument("--export-baseline", nargs="?", const="", metavar="OUTPUT_PATH", help="Export a sanitized, shareable reference baseline of the installed Claude build")
    parser.add_argument("--update", action="store_true", help="Update claude-watchdog from GitHub (fast-forward pull, refreshes installed scheduled task, preserves data/ and reports/)")
    parser.add_argument("--no-notify", action="store_true", help="Suppress Windows Toast notifications")
    parser.add_argument("--self-test", action="store_true", help="Run synthetic threat-detection self-test")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON summary to stdout")
    parser.add_argument("--scheduled", action="store_true", help="Background scheduled mode (logs changes/alerts to data/watchdog.log)")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.update:
        return run_self_update()

    if args.list_baselines:
        return list_reference_baselines()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    if args.use_baseline:
        try:
            ref_path = resolve_baseline_arg(args.use_baseline)
        except FileNotFoundError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        ref_data = json.loads(ref_path.read_text(encoding="utf-8"))
        # Preserve current local runtime_files so existing extensions do not false-alarm
        runtime_data_dir = get_claude_data_dir()
        if "runtime_files" not in ref_data:
            ref_data["runtime_files"] = scan_runtime_data(runtime_data_dir)["files"]
        BASELINE_PATH.write_text(json.dumps(ref_data, indent=2), encoding="utf-8")
        # Clear cached version status so the next scan diffs against the newly selected baseline
        if STATE_PATH.exists():
            try:
                st = json.loads(STATE_PATH.read_text(encoding="utf-8"))
            except Exception:
                st = {}
            st["last_checked_version"] = None
            st["last_status"] = None
            STATE_PATH.write_text(json.dumps(st, indent=2), encoding="utf-8")
        print(f"Switched active local baseline ({BASELINE_PATH}) to version {ref_data.get('version', ref_path.stem)} from {ref_path}.")
        print("Run `python watchdog.py --force` to audit your installed Claude build against this baseline now.")
        return 0

    pkg = find_claude_msix_package()
    if pkg is None:
        msg = "Claude Desktop MSIX package not found."
        if args.json:
            print(json.dumps({"status": "not_installed", "message": msg}))
        else:
            print(msg)
        return 0

    version, pkg_root = pkg
    runtime_data_dir = get_claude_data_dir()

    if args.export_baseline is not None:
        inv = scan_package(version, pkg_root, runtime_data_dir=None)
        sanitized = sanitize_reference_baseline(inv)
        out_path = Path(args.export_baseline) if args.export_baseline else (BASELINES_DIR / f"{version}.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sanitized, indent=2), encoding="utf-8")
        print(f"Exported sanitized reference baseline for {version} -> {out_path}")
        return 0

    using_custom_ref = bool(args.baseline)
    if using_custom_ref:
        try:
            ref_path = resolve_baseline_arg(args.baseline)
        except FileNotFoundError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        baseline = json.loads(ref_path.read_text(encoding="utf-8"))
    else:
        baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8")) if BASELINE_PATH.exists() else None
    state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {}

    # Fast path when MSIX version hasn't changed: still check Claude-Data for runtime-dropped payloads!
    if not using_custom_ref and not args.force and not args.approve and baseline is not None and baseline.get("schema_version", 1) >= 2:
        if state.get("last_checked_version") == version and state.get("last_status") in {"CLEAN", "APPROVED"}:
            runtime_scan = scan_runtime_data(runtime_data_dir)
            rt_findings = compare_runtime_drops(runtime_scan, baseline.get("runtime_files", {}))
            if not rt_findings:
                if args.json:
                    print(json.dumps({"status": "unchanged", "version": version}))
                else:
                    print(f"Claude Desktop {version} already audited {state.get('last_status')} (runtime data clean). Use --force to re-scan.")
                return 0
            # Runtime drop detected between MSIX updates! Fall through to full scan & alert.

    current = scan_package(version, pkg_root, runtime_data_dir)
    findings = compare_with_baseline(current, baseline)
    crit_high = [f for f in findings if f.severity in {"CRITICAL", "HIGH"}]

    status = "ALERT" if crit_high else "CLEAN"
    alert_sig = sha256_bytes("|".join(sorted(f.title for f in crit_high)).encode("utf-8"))[:12]

    same_ongoing_alert = (
        not using_custom_ref
        and not args.force
        and not args.approve
        and status == "ALERT"
        and state.get("last_checked_version") == version
        and state.get("last_status") == "ALERT"
        and state.get("notified_sig") == alert_sig
    )

    latest_report = REPORTS_DIR / "LATEST.md"
    if same_ongoing_alert and state.get("last_report") and Path(state["last_report"]).exists():
        # Avoid creating duplicate report files every 15 minutes while an alert awaits user review
        report_path = Path(state["last_report"])
    else:
        timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        report_path = REPORTS_DIR / f"audit-{version}-{timestamp}.md"
        write_report(current, baseline, findings, report_path)
        shutil.copyfile(report_path, latest_report)

    if not using_custom_ref and (args.approve or (baseline is None and status == "CLEAN") or (status == "CLEAN")):
        BASELINE_PATH.write_text(json.dumps(current, indent=2), encoding="utf-8")
        if args.approve and status == "ALERT":
            status = "APPROVED"
    elif using_custom_ref and args.approve:
        BASELINE_PATH.write_text(json.dumps(current, indent=2), encoding="utf-8")
        if status == "ALERT":
            status = "APPROVED"

    already_notified = (
        state.get("notified_version") == version
        and state.get("notified_status") == status
        and state.get("notified_sig") == alert_sig
    )

    notified_version = state.get("notified_version")
    notified_status = state.get("notified_status")
    notified_sig = state.get("notified_sig")
    if not using_custom_ref and not args.no_notify and (args.force or not already_notified):
        if status == "ALERT":
            top_titles = "; ".join(f.title for f in crit_high[:2])
            send_toast(
                title=f"SECURITY ALERT: Claude Desktop {version}",
                message=f"{len(crit_high)} alert(s): {top_titles}. See {latest_report.name}",
                urgent=True,
            )
            notified_version = version
            notified_status = status
            notified_sig = alert_sig
        elif baseline is not None and baseline.get("version") != version:
            send_toast(
                title=f"Claude Desktop {version} Audited Clean",
                message=f"Updated from {baseline.get('version')} — 0 alerts found.",
                urgent=False,
            )
            notified_version = version
            notified_status = status
            notified_sig = alert_sig

    if not using_custom_ref or args.approve:
        state_out = {
            "last_checked_at": current["scanned_at"],
            "last_checked_version": version,
            "last_status": status,
            "last_report": str(report_path),
            "alert_count": len(crit_high),
            "notified_version": notified_version,
            "notified_status": notified_status,
            "notified_sig": notified_sig,
        }
        STATE_PATH.write_text(json.dumps(state_out, indent=2), encoding="utf-8")

    if args.scheduled and not same_ongoing_alert:
        append_log(f"version={version} status={status} alerts={len(crit_high)} info={len(findings) - len(crit_high)} report={report_path.name}")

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
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        if "--scheduled" in sys.argv:
            append_log("UNHANDLED EXCEPTION:\n" + traceback.format_exc().strip())
        raise
