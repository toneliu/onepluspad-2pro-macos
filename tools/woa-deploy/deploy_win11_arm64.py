#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-side Windows 11 ARM64 preparation, WoA pack fetcher, and ESP verifier
for OPPO Pad 4 Pro (OPD2409) and OnePlus Pad 2 Pro (OPD2413 / erhai).

No proprietary Microsoft images or Qualcomm binaries are bundled or fetched from
anti-bot portals. Users supply their own Windows 11 ARM64 ISO, install.wim, or
install.esd; this tool verifies formats, fetches SHA-256-pinned open-release WoA
UEFI/driver archives, prepares a USB installation directory (ErhaiPack/), and
checks a mounted macos_esp partition before booting Windows.

All outputs are marked hardware_tested=false.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile

WOA_RELEASE_TAG = 'v3-drivers-20261226'
WOA_DISCOVERY_PORT = 18081
WOA_DISCOVERY_PROTO = 'erhai-woa-lan-v1'
WOA_DISCOVERY_QUERY = b'ERHAI-WOA-DISCOVER'
WOA_BASE_URL = f'https://github.com/zlj857857-alt/onepluspad-2pro-woa/releases/download/{WOA_RELEASE_TAG}'
WOA_ASSETS = {
    'uefi': {
        'filename': 'erhai-uefi-20261223-rootdse-universal.zip',
        'url': f'{WOA_BASE_URL}/erhai-uefi-20261223-rootdse-universal.zip',
        'sha256': 'dad075cd5bc478486a519ab3d1019abc32da1882ab76df25f45622f44f5f9045',
    },
    'drivers': {
        'filename': 'Erhai-WoA-Drivers-Standard-1226-1942.zip',
        'url': f'{WOA_BASE_URL}/Erhai-WoA-Drivers-Standard-1226-1942.zip',
        'sha256': 'fc85b90c9026b5240cfd953a800f5dec606b0e31e0d0790a349d9447da41fcb4',
    },
}

WIM_MAGIC = b'MSWIM\x00\x00\x00'
ISO9660_MAGIC = b'CD001'


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def safe_extract_zip(zip_path: Path, dest_dir: Path, *, expected_sha256: str | None = None) -> list[str]:
    """Verify optional SHA-256 and extract ZIP archive while blocking ZipSlip path traversal."""
    actual = sha256_file(zip_path)
    if expected_sha256 and actual != expected_sha256.lower():
        raise ValueError(f'SHA-256 mismatch for {zip_path.name}: got {actual}, expected {expected_sha256.lower()}')
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    with zipfile.ZipFile(zip_path, 'r') as zf:
        for info in zf.infolist():
            name = info.filename.replace('\\', '/')
            if name.startswith('/') or ':' in name.split('/', 1)[0]:
                raise ValueError(f'Unsafe absolute path in zip {zip_path.name}: {info.filename!r}')
            parts = PurePosixPath(name).parts
            if any(p in ('..', '') for p in parts if p != ''):
                if '..' in parts:
                    raise ValueError(f'ZipSlip path traversal detected in {zip_path.name}: {info.filename!r}')
            target = (dest_root / name).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise ValueError(f'Zip entry escapes destination directory: {info.filename!r}')
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, 'r') as src, target.open('wb') as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            extracted.append(name)
    return extracted


def extract_uefi_from_zip(zip_path: Path, dest_img: Path, *, expected_sha256: str | None = None) -> tuple[str, str]:
    actual = sha256_file(zip_path)
    if expected_sha256 and actual != expected_sha256.lower():
        raise ValueError(f'WoA UEFI zip SHA-256 mismatch: got {actual}, expected {expected_sha256.lower()}')
    with zipfile.ZipFile(zip_path, 'r') as zf:
        candidates = [
            info for info in zf.infolist()
            if not info.is_dir() and Path(info.filename).suffix.lower() in ('.img', '.fd')
        ]
        if not candidates:
            raise ValueError(f'{zip_path.name} contains no .img or .fd UEFI image')
        candidates.sort(key=lambda info: (Path(info.filename).suffix.lower() != '.img', -info.file_size))
        chosen = candidates[0]
        data = zf.read(chosen)
    if not data:
        raise ValueError(f'{chosen.filename} inside {zip_path.name} is empty')
    dest_img.parent.mkdir(parents=True, exist_ok=True)
    dest_img.write_bytes(data)
    return hashlib.sha256(data).hexdigest(), chosen.filename


def _run_tool_text(cmd: list[str]) -> str | None:
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def inspect_windows_image(source: Path, *, compute_sha256: bool = True) -> dict:
    """Inspect a user-supplied ISO, install.wim, or install.esd without executing it."""
    if not source.is_file():
        raise FileNotFoundError(f'Image not found: {source}')
    size = source.stat().st_size
    suffix = source.suffix.lower()
    with source.open('rb') as f:
        head = f.read(16)
        pvd_magic = b''
        if size >= 0x8006:
            f.seek(0x8001)
            pvd_magic = f.read(5)

    image_kind = 'unknown'
    install_entries: list[str] = []
    arch_hint = 'unknown'

    if head.startswith(WIM_MAGIC) or suffix in ('.wim', '.esd'):
        if head.startswith(WIM_MAGIC):
            image_kind = 'esd' if suffix == '.esd' else 'wim'
            info_out = _run_tool_text(['wimlib-imagex', 'info', str(source)])
            if info_out:
                if re.search(r'Architecture:\s*ARM64', info_out, re.IGNORECASE):
                    arch_hint = 'arm64'
                elif re.search(r'Architecture:\s*x86_64|x64', info_out, re.IGNORECASE):
                    arch_hint = 'x64'
                elif re.search(r'Architecture:\s*x86\b', info_out, re.IGNORECASE):
                    arch_hint = 'x86'
            else:
                if 'arm64' in source.name.lower() or 'aarch64' in source.name.lower():
                    arch_hint = 'arm64-filename-hint'
        else:
            image_kind = 'invalid-wim-magic'
    elif pvd_magic == ISO9660_MAGIC or suffix == '.iso':
        if pvd_magic == ISO9660_MAGIC:
            image_kind = 'iso9660'
            listing = _run_tool_text(['7z', 'l', str(source)]) or _run_tool_text(['bsdtar', '-tf', str(source)])
            if listing:
                for line in listing.splitlines():
                    low = line.lower().replace('\\', '/')
                    if 'sources/install.wim' in low or 'sources/install.esd' in low:
                        install_entries.append(line.strip())
                    if 'arm64' in low or 'aarch64' in low:
                        arch_hint = 'arm64'
            if arch_hint == 'unknown' and ('arm64' in source.name.lower() or 'aarch64' in source.name.lower()):
                arch_hint = 'arm64-filename-hint'
        else:
            image_kind = 'invalid-iso-magic'

    valid_format = image_kind in ('wim', 'esd', 'iso9660')
    return {
        'path': str(source),
        'filename': source.name,
        'size_bytes': size,
        'sha256': sha256_file(source) if compute_sha256 else None,
        'kind': image_kind,
        'valid_format': valid_format,
        'architecture_hint': arch_hint,
        'install_entries': install_entries,
        'arm64_warning': (
            'Image architecture appears non-ARM64; OPD2409 requires Windows 11 ARM64.'
            if arch_hint in ('x64', 'x86') else None
        ),
        'hardware_tested': False,
    }


def download_verified(url: str, dest: Path, expected_sha256: str, *, attempts: int = 3) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and sha256_file(dest) == expected_sha256.lower():
        return dest
    partial = dest.with_name(dest.name + '.partial')
    last_exc: Exception | None = None
    for _ in range(max(1, attempts)):
        partial.unlink(missing_ok=True)
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'opd2409-woa-deploy'})
            with urllib.request.urlopen(req, timeout=120) as resp, partial.open('wb') as dst:
                shutil.copyfileobj(resp, dst, 1 << 20)
            got = sha256_file(partial)
            if got != expected_sha256.lower():
                partial.unlink(missing_ok=True)
                raise ValueError(f'SHA-256 mismatch for {dest.name}: got {got}, expected {expected_sha256.lower()}')
            partial.replace(dest)
            return dest
        except (OSError, urllib.error.URLError) as exc:
            last_exc = exc
            partial.unlink(missing_ok=True)
    raise last_exc if last_exc is not None else OSError(f'Failed to download {url}')


def write_install_readme(out_dir: Path, image_name: str) -> Path:
    text = f"""OPPO Pad 4 Pro (OPD2409) / OnePlus Pad 2 Pro (OPD2413) — Windows 11 ARM64 USB Notes
hardware_tested=false

SAFETY RULES:
- NEVER run `fastboot flash` on any partition. Only use `fastboot boot installer.img`.
- Always back up GPT + boot_a + init_boot_a + vendor_boot_a + abl_a + abl_b first.
- ALWAYS inspect your tablet's live GPT partition table in WinPE (`diskpart` -> `list disk` /
  `list part`) and verify the exact `windows` NTFS partition number and size BEFORE running
  any apply script. Never copy partition numbers from another tablet!

STAGED FILES:
- ErhaiPack/                  : Extracted driver pack (SM8750 / OPD2409 + OPD2413)
- {image_name}                : User-supplied Windows 11 ARM64 image
- EFI/Erhai/erhai-woa-uefi.*  : (optional) Verified WoA UEFI image + SHA-256 sidecar
- SHA256SUMS.txt              : Digests of staged top-level files

NEXT STEPS:
1. Boot tablet into macOS installer (`fastboot boot installer.img`), select a layout containing
   Windows (recommended: Windows >= 80-128 GiB), and finish macOS + ESP setup.
2. Boot the tablet into the UniXNU touch menu and tap Windows -> WoaChainload.efi jumps to WoA UEFI.
   (Missing \\EFI\\Microsoft\\Boot\\bootmgfw.efi is expected before first WinPE install.)
3. Boot ARM64 WinPE (with UFS driver) from USB via WoA UEFI, verify the empty `windows` partition,
   apply `{image_name}` (via INSTALL_WIN11.cmd or wimlib-imagex / DISM), install ErhaiPack drivers,
   and confirm `\\EFI\\Microsoft\\Boot\\bootmgfw.efi` is created on the ESP.
"""
    p = out_dir / 'README-OPD2409-INSTALL.txt'
    p.write_text(text)
    return p


def _parse_sha256_sidecar(path: Path) -> str | None:
    m = re.search(r'\b([0-9a-fA-F]{64})\b', path.read_text(errors='ignore'))
    return m.group(1).lower() if m else None


def verify_esp(esp_dir: Path) -> dict:
    """Validate a mounted macos_esp directory for 4-OS Windows chainloading readiness."""
    checks: dict[str, dict] = {}
    errors: list[str] = []

    def check_file(rel: str, required: bool = True) -> Path | None:
        p = esp_dir / rel
        ok = p.is_file() and p.stat().st_size > 0
        checks[rel] = {'exists': p.is_file(), 'size_bytes': p.stat().st_size if p.is_file() else 0, 'ok': ok}
        if required and not ok:
            errors.append(f'Missing or empty required ESP file: {rel}')
        return p if ok else None

    check_file('EFI/UniXNU/UniXNU.efi', required=True)
    check_file('EFI/UniXNU/WoaChainload.efi', required=True)
    menu_p = check_file('EFI/UniXNU/unixnu.toml', required=True)
    if menu_p:
        menu_txt = menu_p.read_text(errors='ignore')
        has_win_id = bool(re.search(r'id\s*=\s*"windows"', menu_txt))
        has_chain = 'WoaChainload.efi' in menu_txt
        checks['unixnu.toml:windows_entry'] = {'has_id_windows': has_win_id, 'has_chainloader': has_chain,
                                               'ok': has_win_id and has_chain}
        if not (has_win_id and has_chain):
            errors.append('EFI/UniXNU/unixnu.toml is missing id="windows" or WoaChainload.efi reference')

    uefi_img = check_file('EFI/Erhai/erhai-woa-uefi.img', required=False)
    uefi_fd = check_file('EFI/Erhai/woa-uefi.fd', required=False)
    if not uefi_img and not uefi_fd:
        errors.append('Neither EFI/Erhai/erhai-woa-uefi.img nor EFI/Erhai/woa-uefi.fd is present')
    target_uefi = uefi_img or uefi_fd
    sidecar = check_file('EFI/Erhai/erhai-woa-uefi.sha256', required=False)
    if target_uefi and sidecar:
        want = _parse_sha256_sidecar(sidecar)
        got = sha256_file(target_uefi)
        match = (want is not None and got == want)
        checks['woa_uefi_sha256'] = {'expected': want, 'actual': got, 'ok': match}
        if not match:
            errors.append(f'SHA-256 mismatch for {target_uefi.name}: got {got}, expected {want}')

    bootmgfw = check_file('EFI/Microsoft/Boot/bootmgfw.efi', required=False)
    win_status = 'installed' if bootmgfw else 'pending_winpe_install'

    return {
        'esp_dir': str(esp_dir),
        'ok': len(errors) == 0,
        'windows_boot_status': win_status,
        'errors': errors,
        'checks': checks,
        'hardware_tested': False,
    }


def cmd_inspect_image(args: argparse.Namespace) -> int:
    report = inspect_windows_image(args.source, compute_sha256=not args.no_hash)
    print(json.dumps(report, indent=2))
    return 0 if report['valid_format'] and not report['arm64_warning'] else 2


def cmd_fetch_woa_pack(args: argparse.Namespace) -> int:
    out_dir: Path = args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    results = {}
    for key, info in WOA_ASSETS.items():
        dst = out_dir / info['filename']
        download_verified(info['url'], dst, info['sha256'])
        results[key] = {'path': str(dst), 'sha256': info['sha256'], 'size_bytes': dst.stat().st_size}
    if args.extract_uefi:
        img_out = out_dir / 'erhai-woa-uefi.img'
        img_sha, member = extract_uefi_from_zip(
            out_dir / WOA_ASSETS['uefi']['filename'], img_out, expected_sha256=WOA_ASSETS['uefi']['sha256']
        )
        (out_dir / 'erhai-woa-uefi.sha256').write_text(f'{img_sha}  erhai-woa-uefi.img\n')
        results['extracted_uefi'] = {'path': str(img_out), 'member': member, 'sha256': img_sha}
    print(json.dumps({'release': WOA_RELEASE_TAG, 'assets': results, 'hardware_tested': False}, indent=2))
    return 0


def cmd_prepare_usb(args: argparse.Namespace) -> int:
    img_info = inspect_windows_image(args.image, compute_sha256=not args.dry_run)
    if not img_info['valid_format']:
        raise SystemExit(f"Unsupported or corrupt Windows image: {args.image} ({img_info['kind']})")
    if img_info['arm64_warning']:
        raise SystemExit(img_info['arm64_warning'])

    drv_sha_want = None if args.allow_unverified_drivers else WOA_ASSETS['drivers']['sha256']
    drv_sha_got = sha256_file(args.drivers_zip)
    if drv_sha_want and drv_sha_got != drv_sha_want:
        raise SystemExit(
            f'Drivers zip SHA-256 mismatch: got {drv_sha_got}, expected {drv_sha_want} '
            '(pass --allow-unverified-drivers only if you intentionally use a custom pack)'
        )

    uefi_sha_want = None if args.allow_unverified_uefi else WOA_ASSETS['uefi']['sha256']
    uefi_sha_got = None
    if args.uefi_zip:
        uefi_sha_got = sha256_file(args.uefi_zip)
        if uefi_sha_want and uefi_sha_got != uefi_sha_want:
            raise SystemExit(f'UEFI zip SHA-256 mismatch: got {uefi_sha_got}, expected {uefi_sha_want}')

    out_dir: Path = args.out
    summary = {
        'mode': 'dry-run' if args.dry_run else 'staged',
        'out_dir': str(out_dir),
        'image': img_info,
        'drivers_zip_sha256': drv_sha_got,
        'uefi_zip_sha256': uefi_sha_got,
        'hardware_tested': False,
    }
    if args.dry_run:
        print(json.dumps(summary, indent=2))
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    extracted = safe_extract_zip(args.drivers_zip, out_dir / 'ErhaiPack', expected_sha256=drv_sha_want)
    dst_img = out_dir / args.image.name
    shutil.copy2(args.image, dst_img)

    sums = [f"{img_info['sha256']}  {dst_img.name}"]
    if args.uefi_zip:
        uefi_out = out_dir / 'EFI/Erhai/erhai-woa-uefi.img'
        uefi_img_sha, member = extract_uefi_from_zip(args.uefi_zip, uefi_out, expected_sha256=uefi_sha_want)
        sidecar = out_dir / 'EFI/Erhai/erhai-woa-uefi.sha256'
        sidecar.write_text(f'{uefi_img_sha}  erhai-woa-uefi.img\n')
        summary['extracted_uefi'] = {'member': member, 'sha256': uefi_img_sha}
        sums.append(f'{uefi_img_sha}  EFI/Erhai/erhai-woa-uefi.img')

    readme = write_install_readme(out_dir, dst_img.name)
    (out_dir / 'SHA256SUMS.txt').write_text('\n'.join(sums) + '\n')
    summary['driver_files_extracted'] = len(extracted)
    summary['readme'] = str(readme)
    print(json.dumps(summary, indent=2))
    return 0


FAT32_MAX_FILE_BYTES = (1 << 32) - 1


def check_pe32_arm64(path: Path) -> dict:
    """Validate that PATH is a PE32+ ARM64 (0xaa64) EFI binary."""
    if not path.is_file():
        return {'exists': False, 'ok': False, 'reason': 'missing'}
    raw = path.read_bytes()
    if len(raw) < 0x40 or raw[:2] != b'MZ':
        return {'exists': True, 'ok': False, 'reason': 'missing MZ header'}
    pe_off = struct.unpack_from('<I', raw, 0x3C)[0]
    if pe_off + 24 + 70 > len(raw):
        return {'exists': True, 'ok': False, 'reason': 'truncated PE header'}
    sig = raw[pe_off:pe_off + 4]
    machine = struct.unpack_from('<H', raw, pe_off + 4)[0]
    opt_magic = struct.unpack_from('<H', raw, pe_off + 24)[0]
    subsystem = struct.unpack_from('<H', raw, pe_off + 24 + 68)[0]
    ok = (sig == b'PE\x00\x00' and machine == 0xAA64 and opt_magic == 0x020B)
    return {
        'exists': True,
        'ok': ok,
        'machine': hex(machine),
        'pe_magic': hex(opt_magic),
        'subsystem': subsystem,
        'size_bytes': len(raw),
    }


def extract_iso_winpe(iso_path: Path, out_dir: Path) -> dict:
    """Extract ARM64 UEFI WinPE boot structure (efi/, boot/, sources/boot.wim) from an ISO."""
    out_dir.mkdir(parents=True, exist_ok=True)
    targets = ['efi', 'boot', 'sources/boot.wim', 'EFI', 'BOOT', 'SOURCES/BOOT.WIM']
    tool = None
    if shutil.which('7z'):
        tool = '7z'
        proc = subprocess.run(
            ['7z', 'x', '-y', f'-o{out_dir}', str(iso_path), *targets],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=600,
        )
        if proc.returncode != 0:
            raise RuntimeError(f'7z extract failed (rc={proc.returncode}): {proc.stdout[-800:]}')
    elif shutil.which('bsdtar'):
        tool = 'bsdtar'
        proc = subprocess.run(
            ['bsdtar', '-xf', str(iso_path), '-C', str(out_dir), 'efi', 'boot', 'sources/boot.wim'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=600,
        )
        if proc.returncode != 0:
            raise RuntimeError(f'bsdtar extract failed (rc={proc.returncode}): {proc.stdout[-800:]}')
    else:
        raise RuntimeError('Neither 7z nor bsdtar is available to extract WinPE files from ISO')

    def find_ci(rel: str) -> Path | None:
        cur = out_dir
        for part in rel.split('/'):
            if not cur.is_dir():
                return None
            hit = next((c for c in cur.iterdir() if c.name.lower() == part.lower()), None)
            if hit is None:
                return None
            cur = hit
        return cur if cur.is_file() else None

    bootaa64 = find_ci('efi/boot/bootaa64.efi')
    bcd = find_ci('efi/microsoft/boot/bcd')
    boot_wim = find_ci('sources/boot.wim')
    boot_sdi = find_ci('boot/boot.sdi')
    return {
        'extractor': tool,
        'bootaa64': str(bootaa64.relative_to(out_dir)) if bootaa64 else None,
        'bootaa64_pe': check_pe32_arm64(bootaa64) if bootaa64 else {'exists': False, 'ok': False},
        'bcd': str(bcd.relative_to(out_dir)) if bcd else None,
        'boot_wim': str(boot_wim.relative_to(out_dir)) if boot_wim else None,
        'boot_sdi': str(boot_sdi.relative_to(out_dir)) if boot_sdi else None,
    }


def scan_fat32_limits(out_dir: Path) -> tuple[bool, list[dict]]:
    oversized = []
    for p in sorted(out_dir.rglob('*')):
        if p.is_file():
            sz = p.stat().st_size
            if sz > FAT32_MAX_FILE_BYTES:
                oversized.append({'rel': p.relative_to(out_dir).as_posix(), 'size_bytes': sz})
    return len(oversized) == 0, oversized


def write_usb_readme(out_dir: Path, image_name: str, fat32_ok: bool) -> Path:
    fat_note = (
        'All staged files are < 4 GiB: you can copy everything straight onto a single FAT32 USB drive.'
        if fat32_ok else
        'WARNING: At least one file exceeds 4 GiB. Split install.wim with wimlib-imagex or use a dual-partition USB (FAT32 boot + NTFS data).'
    )
    text = f"""OPPO Pad 4 Pro (OPD2409) / OnePlus Pad 2 Pro (OPD2413) — Ready-to-Copy ARM64 WinPE USB Bundle
hardware_tested=false

SAFETY RULES:
- NEVER run `fastboot flash` on any partition. Only use `fastboot boot installer.img`.
- Always back up main/backup GPT + boot_a + init_boot_a + vendor_boot_a + abl_a + abl_b first.
- In WinPE, ALWAYS run `diskpart` -> `list disk` / `list part` to confirm the exact `windows`
  NTFS partition number and size BEFORE running INSTALL_WIN11.cmd. Never copy partition numbers!

FAT32 COMPATIBILITY:
- {fat_note}

3-STEP USB CREATION:
1. Format a USB flash drive (>= 8 GiB, recommended >= 16 GiB) as GPT + FAT32.
2. Copy ALL contents of this directory directly to the root of the FAT32 USB drive.
   Verify `EFI/BOOT/BOOTAA64.EFI`, `sources/boot.wim`, `ErhaiPack/`, and `{image_name}` sit at root.
3. Boot the tablet into UniXNU menu -> tap Windows -> WoaChainload.efi enters WoA UEFI ->
   boot from the USB drive (EFI/BOOT/BOOTAA64.EFI) into ARM64 WinPE (or Windows Setup).
   Verify your tablet's live GPT partition layout (`diskpart` -> `list disk` / `list part`),
   confirm the exact `windows` NTFS partition (do NOT copy partition numbers from guides!),
   then apply the image and inject the 21-in-1 driver pack (example using WinPE):
     dism /Apply-Image /ImageFile:X:\\sources\\install.wim /Index:1 /ApplyDir:W:\\
       (or install.esd if your ISO uses ESD)
     dism /Image:W:\\ /Add-Driver /Driver:X:\\ErhaiPack\\Erhai-WoA-Drivers-Standard\\Drivers /Recurse
     bcdboot W:\\Windows /s S: /f UEFI
   where X: = USB drive, W: = empty `windows` NTFS partition, S: = `macos_esp` FAT32 partition.
   (If using a custom WinPE bundle with INSTALL_WIN11.cmd, verify target partition size before running it.)
"""
    p = out_dir / 'README-OPD2409-USB.txt'
    p.write_text(text)
    return p


def cmd_build_winpe_usb(args: argparse.Namespace) -> int:
    img_info = inspect_windows_image(args.image, compute_sha256=not args.dry_run)
    if img_info['kind'] != 'iso9660':
        raise SystemExit(f'build-winpe-usb requires an ISO9660 Windows 11 ARM64 image (got {img_info["kind"]})')
    if img_info['arm64_warning']:
        raise SystemExit(img_info['arm64_warning'])

    drv_sha_want = None if args.allow_unverified_drivers else WOA_ASSETS['drivers']['sha256']
    drv_sha_got = sha256_file(args.drivers_zip)
    if drv_sha_want and drv_sha_got != drv_sha_want:
        raise SystemExit(f'Drivers zip SHA-256 mismatch: got {drv_sha_got}, expected {drv_sha_want}')

    uefi_sha_want = None if args.allow_unverified_uefi else WOA_ASSETS['uefi']['sha256']
    uefi_sha_got = None
    if args.uefi_zip:
        uefi_sha_got = sha256_file(args.uefi_zip)
        if uefi_sha_want and uefi_sha_got != uefi_sha_want:
            raise SystemExit(f'UEFI zip SHA-256 mismatch: got {uefi_sha_got}, expected {uefi_sha_want}')

    out_dir: Path = args.out
    summary = {
        'mode': 'dry-run' if args.dry_run else 'staged',
        'out_dir': str(out_dir),
        'image': img_info,
        'drivers_zip_sha256': drv_sha_got,
        'uefi_zip_sha256': uefi_sha_got,
        'hardware_tested': False,
    }
    if args.dry_run:
        print(json.dumps(summary, indent=2))
        return 0

    if out_dir.exists() and args.clean:
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    winpe = extract_iso_winpe(args.image, out_dir)
    extracted = safe_extract_zip(args.drivers_zip, out_dir / 'ErhaiPack', expected_sha256=drv_sha_want)

    dst_iso = out_dir / args.image.name
    if not dst_iso.is_file() or dst_iso.stat().st_size != args.image.stat().st_size:
        shutil.copy2(args.image, dst_iso)

    sums = [f"{img_info['sha256']}  {dst_iso.name}"]
    if winpe['bootaa64']:
        sums.append(f"{sha256_file(out_dir / winpe['bootaa64'])}  {winpe['bootaa64']}")
    if winpe['boot_wim']:
        sums.append(f"{sha256_file(out_dir / winpe['boot_wim'])}  {winpe['boot_wim']}")

    if args.uefi_zip:
        uefi_out = out_dir / 'EFI/Erhai/erhai-woa-uefi.img'
        uefi_img_sha, member = extract_uefi_from_zip(args.uefi_zip, uefi_out, expected_sha256=uefi_sha_want)
        (out_dir / 'EFI/Erhai/erhai-woa-uefi.sha256').write_text(f'{uefi_img_sha}  erhai-woa-uefi.img\n')
        summary['extracted_uefi'] = {'member': member, 'sha256': uefi_img_sha}
        sums.append(f'{uefi_img_sha}  EFI/Erhai/erhai-woa-uefi.img')

    fat32_ok, oversized = scan_fat32_limits(out_dir)
    readme = write_usb_readme(out_dir, dst_iso.name, fat32_ok)
    (out_dir / 'SHA256SUMS.txt').write_text('\n'.join(sums) + '\n')

    summary.update({
        'winpe': winpe,
        'driver_files_extracted': len(extracted),
        'fat32_compatible': fat32_ok,
        'oversized_files': oversized,
        'readme': str(readme),
    })
    print(json.dumps(summary, indent=2))
    return 0 if winpe['bootaa64_pe'].get('ok') else 1


def build_lan_manifest(root_dir: Path) -> dict:
    """Build a read-only JSON manifest (excluding *.iso) for zero-USB LAN staging."""
    files = []
    for p in sorted(root_dir.rglob('*')):
        if not p.is_file() or p.suffix.lower() == '.iso':
            continue
        rel = p.relative_to(root_dir).as_posix()
        files.append({'rel': rel, 'size_bytes': p.stat().st_size, 'sha256': sha256_file(p)})
    return {'files': files, 'hardware_tested': False}


def build_discovery_payload(root_dir: Path, manifest: dict, base_url: str) -> bytes:
    """Build compact JSON beacon payload advertised over UDP for zero-USB installer auto-discovery."""
    rels = [f['rel'] for f in manifest.get('files', [])]
    has_esd = any(r.lower() in ('sources/install.esd', 'sources/install.wim') for r in rels)
    has_winpe = any(r.lower() == 'sources/boot.wim' for r in rels)
    payload = {
        'proto': WOA_DISCOVERY_PROTO,
        'host': socket.gethostname(),
        'url': base_url,
        'files': len(rels),
        'has_esd': has_esd,
        'has_winpe': has_winpe,
    }
    return json.dumps(payload, separators=(',', ':')).encode('utf-8')


def _start_discovery_beacon(payload_bytes: bytes, port: int = WOA_DISCOVERY_PORT) -> tuple[threading.Event, threading.Thread | None]:
    """Start a best-effort UDP responder + periodic LAN broadcast thread."""
    stop = threading.Event()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(('', port))
        sock.settimeout(0.5)
    except OSError as exc:
        print(f'  [WARN] UDP discovery disabled on :{port} ({exc})', flush=True)
        return stop, None

    def loop() -> None:
        next_bcast = 0.0
        try:
            while not stop.is_set():
                now = time.monotonic()
                if now >= next_bcast:
                    try:
                        sock.sendto(payload_bytes, ('255.255.255.255', port))
                    except OSError:
                        pass
                    next_bcast = now + 2.0
                try:
                    data, addr = sock.recvfrom(1024)
                    if data and data.strip().startswith(WOA_DISCOVERY_QUERY):
                        sock.sendto(payload_bytes, addr)
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            sock.close()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    return stop, thread


def cmd_serve_lan(args: argparse.Namespace) -> int:
    root_dir = args.dir.resolve()
    if not root_dir.is_dir():
        raise SystemExit(f'Directory not found: {root_dir}')
    manifest = build_lan_manifest(root_dir)
    manifest_bytes = (json.dumps(manifest, indent=2) + '\n').encode('utf-8')

    # Best-effort LAN IP detection (no outbound packets sent).
    lan_ip = 'YOUR_PC_IP'
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(('10.255.255.255', 1))
            lan_ip = s.getsockname()[0]
    except OSError:
        pass

    base_url = f'http://{lan_ip}:{args.port}'
    beacon_payload = build_discovery_payload(root_dir, manifest, base_url)
    beacon_stop, beacon_thread = _start_discovery_beacon(beacon_payload, WOA_DISCOVERY_PORT)
    print(f'Serving {root_dir} ({len(manifest["files"])} files) at {base_url}/', flush=True)
    print(f'  [UDP Discovery] port {WOA_DISCOVERY_PORT} ({WOA_DISCOVERY_PROTO})', flush=True)
    print('  [Scheme 1] stage-winpe :', f'erhai-woa-deploy stage-winpe --auto-gpt --source {base_url}', flush=True)
    print('  [Scheme 2] direct-apply:', f'erhai-woa-deploy direct-apply --auto-gpt --source {base_url}', flush=True)
    print('  [Hybrid]   install-both:', f'erhai-woa-deploy install-both --auto-gpt --source {base_url}', flush=True)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *hargs, **hkwargs):
            super().__init__(*hargs, directory=str(root_dir), **hkwargs)

        def do_GET(self):
            if self.path.split('?', 1)[0] == '/manifest.json':
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(manifest_bytes)))
                self.end_headers()
                self.wfile.write(manifest_bytes)
                return
            super().do_GET()

    server = http.server.ThreadingHTTPServer(('0.0.0.0', args.port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        beacon_stop.set()
        if beacon_thread is not None:
            beacon_thread.join(timeout=1.0)
        server.server_close()
    return 0


def cmd_verify_esp(args: argparse.Namespace) -> int:
    report = verify_esp(args.esp)
    print(json.dumps(report, indent=2))
    return 0 if report['ok'] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)

    pi = sub.add_parser('inspect-image', help='Inspect user-supplied Windows ISO/WIM/ESD')
    pi.add_argument('--source', type=Path, required=True)
    pi.add_argument('--no-hash', action='store_true')
    pi.set_defaults(func=cmd_inspect_image)

    pf = sub.add_parser('fetch-woa-pack', help='Download SHA-256-verified WoA UEFI and driver zips')
    pf.add_argument('--out', type=Path, required=True)
    pf.add_argument('--extract-uefi', action='store_true')
    pf.set_defaults(func=cmd_fetch_woa_pack)

    pu = sub.add_parser('prepare-usb', help='Stage ErhaiPack + Windows image into USB output dir')
    pu.add_argument('--image', type=Path, required=True)
    pu.add_argument('--drivers-zip', type=Path, required=True)
    pu.add_argument('--uefi-zip', type=Path, default=None)
    pu.add_argument('--out', type=Path, required=True)
    pu.add_argument('--dry-run', action='store_true')
    pu.add_argument('--allow-unverified-drivers', action='store_true')
    pu.add_argument('--allow-unverified-uefi', action='store_true')
    pu.set_defaults(func=cmd_prepare_usb)

    pb = sub.add_parser('build-winpe-usb', help='Extract ARM64 WinPE from ISO and assemble ready-to-copy USB dir')
    pb.add_argument('--image', type=Path, required=True)
    pb.add_argument('--drivers-zip', type=Path, required=True)
    pb.add_argument('--uefi-zip', type=Path, default=None)
    pb.add_argument('--out', type=Path, required=True)
    pb.add_argument('--clean', action='store_true')
    pb.add_argument('--dry-run', action='store_true')
    pb.add_argument('--allow-unverified-drivers', action='store_true')
    pb.add_argument('--allow-unverified-uefi', action='store_true')
    pb.set_defaults(func=cmd_build_winpe_usb)

    pv = sub.add_parser('verify-esp', help='Check mounted macos_esp for Windows chainload readiness')
    pv.add_argument('--esp', type=Path, required=True)
    pv.set_defaults(func=cmd_verify_esp)

    pl = sub.add_parser('serve-lan', help='Serve prepared win11-usb-ready dir over LAN HTTP for zero-USB install')
    pl.add_argument('--dir', type=Path, required=True)
    pl.add_argument('--port', type=int, default=18080)
    pl.set_defaults(func=cmd_serve_lan)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == '__main__':
    raise SystemExit(main())
