#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Dual-mode Zero-USB Windows 11 ARM64 deployment engine for OPPO Pad 4 Pro (OPD2409)
and OnePlus Pad 2 Pro (OPD2413 / erhai).

Supports BOTH zero-USB schemes (and Hybrid both-at-once):
  - stage-winpe   (Scheme 1): Stage ARM64 WinPE + install.esd/wim + ErhaiPack onto an
                              internal FAT32 `winpe` partition (zero USB flash drive needed).
  - direct-apply  (Scheme 2): Format `windows` NTFS (-s 4096), run `wimlib-imagex apply`,
                              extract `bootmgfw.efi`, generate UEFI GPT `BCD` hive via
                              pure-Python `bcd_hive.py`, and stage `SetupComplete.cmd` +
                              21-in-1 driver pack (zero USB drive AND zero WinPE needed).
  - install-both  (Hybrid):   Execute `direct-apply` AND optionally stage `winpe` fallback.

All operations support `--dry-run` and never touch GPT partitions automatically.
All outputs are marked hardware_tested=false.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import bcd_hive  # noqa: E402

SECTOR_BYTES = 4096


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def is_http_url(value: str) -> bool:
    return value.startswith('http://') or value.startswith('https://')


def download_url(url: str, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + '.partial')
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'opd2409-woa-zero-usb'})
        with urllib.request.urlopen(req, timeout=300) as resp, partial.open('wb') as dst:
            shutil.copyfileobj(resp, dst, 1 << 20)
        partial.replace(dest)
        return dest
    except Exception:
        partial.unlink(missing_ok=True)
        raise


def build_interactive_winpe_cmd(install_rel: str = r'sources\install.esd') -> str:
    """Generate a safe interactive WinPE script that always asks the user to verify disk/partition letters."""
    return (
        "@echo off\r\n"
        "echo ============================================================\r\n"
        "echo  OPPO Pad 4 Pro / OnePlus Pad 2 Pro - Zero-USB WinPE Apply\r\n"
        "echo ============================================================\r\n"
        "echo list disk > %TEMP%\\dp_list.txt\r\n"
        "echo list vol >> %TEMP%\\dp_list.txt\r\n"
        "diskpart /s %TEMP%\\dp_list.txt\r\n"
        "echo.\r\n"
        "echo Verify the empty `windows` NTFS volume letter and `macos_esp` FAT32 volume letter above!\r\n"
        "set /p WINVOL=Enter target Windows drive letter (e.g. W): \r\n"
        "set /p ESPVOL=Enter macos_esp FAT32 drive letter (e.g. S): \r\n"
        "set /p CONFIRM=Type YES to apply Windows 11 ARM64 to %WINVOL%: and BCD to %ESPVOL%: : \r\n"
        "if /I not \"%CONFIRM%\"==\"YES\" exit /b 1\r\n"
        f"dism /Apply-Image /ImageFile:%~dp0..\\{install_rel} /Index:1 /ApplyDir:%WINVOL%:\\\r\n"
        "if errorlevel 1 exit /b 1\r\n"
        "dism /Image:%WINVOL%:\\ /Add-Driver /Driver:%~dp0Erhai-WoA-Drivers-Standard\\Drivers /Recurse\r\n"
        "bcdboot %WINVOL%:\\Windows /s %ESPVOL%: /f UEFI\r\n"
        "echo DONE. Reboot back into UniXNU menu and select Windows.\r\n"
        "pause\r\n"
    )


def build_setup_complete_cmd() -> str:
    """Generate SetupComplete.cmd for Scheme 2 direct-apply first boot (cert import + 21-in-1 pnputil)."""
    return (
        "@echo off\r\n"
        "set LOG=C:\\ErhaiPack\\setup-complete.log\r\n"
        "echo [%DATE% %TIME%] Starting Erhai WoA driver setup >> \"%LOG%\"\r\n"
        "if exist C:\\ErhaiPack\\Erhai-WoA-Drivers-Standard\\certs\\ErhaiWoA-RootCA.cer (\r\n"
        "  certutil -addstore -f Root C:\\ErhaiPack\\Erhai-WoA-Drivers-Standard\\certs\\ErhaiWoA-RootCA.cer >> \"%LOG%\" 2>&1\r\n"
        ")\r\n"
        "if exist C:\\ErhaiPack\\Erhai-WoA-Drivers-Standard\\certs\\ErhaiWoA-CodeSign-Prod.cer (\r\n"
        "  certutil -addstore -f TrustedPublisher C:\\ErhaiPack\\Erhai-WoA-Drivers-Standard\\certs\\ErhaiWoA-CodeSign-Prod.cer >> \"%LOG%\" 2>&1\r\n"
        ")\r\n"
        "if exist C:\\ErhaiPack\\Erhai-WoA-Drivers-Standard\\Drivers (\r\n"
        "  pnputil /add-driver \"C:\\ErhaiPack\\Erhai-WoA-Drivers-Standard\\Drivers\\*.inf\" /subdirs /install >> \"%LOG%\" 2>&1\r\n"
        ")\r\n"
        "echo [%DATE% %TIME%] Finished Erhai WoA driver setup >> \"%LOG%\"\r\n"
    )


def _run(cmd: list[str], *, dry_run: bool = False, runner=subprocess.run) -> None:
    if dry_run:
        return
    runner(cmd, check=True)


def stage_winpe(
    *,
    source: str,
    winpe_dev: str,
    first_lba: int | None = None,
    mount_dir: Path | None = None,
    dry_run: bool = False,
    runner=subprocess.run,
) -> dict:
    """Scheme 1: Format internal `winpe` FAT32 partition and populate ARM64 WinPE + install.esd + ErhaiPack."""
    mkfs_cmd = ['mkfs.fat', '-F', '32', '-S', str(SECTOR_BYTES), '-s', '1', '-g', '1/1']
    if first_lba is not None:
        mkfs_cmd += ['-h', str(first_lba)]
    mkfs_cmd += ['-n', 'WINPE', winpe_dev]

    plan_cmds = [mkfs_cmd]
    summary = {
        'scheme': 'stage-winpe',
        'source': source,
        'winpe_dev': winpe_dev,
        'first_lba': first_lba,
        'commands': plan_cmds,
        'dry_run': dry_run,
        'hardware_tested': False,
    }
    if dry_run:
        return summary

    _run(mkfs_cmd, runner=runner)
    with tempfile.TemporaryDirectory(prefix='winpe-mnt-') as tmp_mnt, tempfile.TemporaryDirectory(prefix='winpe-dl-') as tmp_dl:
        mnt = mount_dir or Path(tmp_mnt)
        mnt.mkdir(parents=True, exist_ok=True)
        _run(['mount', '-t', 'vfat', '-w', winpe_dev, str(mnt)], runner=runner)
        try:
            if is_http_url(source):
                base = source.rstrip('/')
                manifest = json.loads(urllib.request.urlopen(f'{base}/manifest.json', timeout=30).read())
                for entry in manifest['files']:
                    rel = entry['rel']
                    dst = mnt / rel
                    download_url(f'{base}/{rel}', dst)
                    if entry.get('sha256'):
                        got = sha256_file(dst)
                        if got != entry['sha256'].lower():
                            raise ValueError(f'SHA-256 mismatch on {rel}: got {got}, want {entry["sha256"]}')
            else:
                src_dir = Path(source)
                if not src_dir.is_dir():
                    raise FileNotFoundError(f'WinPE source directory not found: {src_dir}')
                for item in src_dir.iterdir():
                    if item.suffix.lower() == '.iso':
                        continue  # Avoid duplicating full ISO alongside extracted sources/install.esd
                    dst = mnt / item.name
                    if item.is_dir():
                        shutil.copytree(item, dst, dirs_exist_ok=True)
                    else:
                        shutil.copy2(item, dst)

            install_rel = r'sources\install.wim' if (mnt / 'sources/install.wim').is_file() else r'sources\install.esd'
            script_path = mnt / 'ErhaiPack/APPLY_WIN11_INTERACTIVE.cmd'
            script_path.parent.mkdir(parents=True, exist_ok=True)
            script_path.write_text(build_interactive_winpe_cmd(install_rel), encoding='utf-8')
            summary['install_rel'] = install_rel
            summary['interactive_script'] = 'ErhaiPack/APPLY_WIN11_INTERACTIVE.cmd'
        finally:
            _run(['sync'], runner=runner)
            _run(['umount', str(mnt)], runner=runner)
    return summary


def direct_apply(
    *,
    wim: str,
    win_dev: str,
    esp_mount: Path,
    disk_guid: str,
    esp_part_guid: str,
    win_part_guid: str,
    drivers_dir: str | None = None,
    index: int = 1,
    locale: str = 'zh-CN',
    testsigning: bool = False,
    winpe_part_guid: str | None = None,
    dry_run: bool = False,
    runner=subprocess.run,
) -> dict:
    """Scheme 2: Format `windows` NTFS (-s 4096), wimlib-apply image, generate UEFI BCD hive, stage drivers."""
    mkntfs_cmd = ['mkntfs', '-Q', '-L', 'Windows', '-s', str(SECTOR_BYTES), win_dev]
    apply_cmd = ['wimlib-imagex', 'apply', '<wim>', str(index), win_dev]
    esp_boot = esp_mount / 'EFI/Microsoft/Boot'
    extract_cmd = [
        'wimlib-imagex', 'extract', '<wim>', str(index),
        '/Windows/Boot/EFI/bootmgfw.efi', f'--dest-dir={esp_boot}', '--no-acls',
    ]

    # Build and independently verify BCD hive even during dry-run!
    bcd_bytes = bcd_hive.build_uefi_bcd_hive(
        disk_guid, esp_part_guid, disk_guid, win_part_guid,
        locale=locale, testsigning=testsigning, winpe_part_guid=winpe_part_guid,
    )
    bcd_info = bcd_hive.verify_bcd_hive(bcd_bytes)

    summary = {
        'scheme': 'direct-apply',
        'wim': wim,
        'index': index,
        'win_dev': win_dev,
        'esp_mount': str(esp_mount),
        'drivers_dir': drivers_dir,
        'testsigning': testsigning,
        'commands': [mkntfs_cmd, apply_cmd, extract_cmd],
        'bcd_verified': bcd_info,
        'dry_run': dry_run,
        'hardware_tested': False,
    }
    if dry_run:
        return summary

    with tempfile.TemporaryDirectory(prefix='woa-direct-') as td:
        tmp = Path(td)
        wim_path = download_url(wim, tmp / Path(wim).name) if is_http_url(wim) else Path(wim)
        if not wim_path.is_file():
            raise FileNotFoundError(f'WIM/ESD not found: {wim_path}')

        real_apply = ['wimlib-imagex', 'apply', str(wim_path), str(index), win_dev]
        real_extract = [
            'wimlib-imagex', 'extract', str(wim_path), str(index),
            '/Windows/Boot/EFI/bootmgfw.efi', f'--dest-dir={esp_boot}', '--no-acls',
        ]
        _run(mkntfs_cmd, runner=runner)
        _run(real_apply, runner=runner)

        esp_boot.mkdir(parents=True, exist_ok=True)
        _run(real_extract, runner=runner)
        (esp_boot / 'BCD').write_bytes(bcd_bytes)

        # Stage SetupComplete.cmd (+ optional drivers) via ntfs-3g mount; fallback to ntfscp if FUSE unavailable.
        setup_cmd_file = tmp / 'SetupComplete.cmd'
        setup_cmd_file.write_text(build_setup_complete_cmd(), encoding='utf-8')
        mnt = tmp / 'win-mnt'
        mnt.mkdir()
        try:
            _run(['ntfs-3g', '-o', 'rw', win_dev, str(mnt)], runner=runner)
            try:
                scripts_dir = mnt / 'Windows/Setup/Scripts'
                scripts_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(setup_cmd_file, scripts_dir / 'SetupComplete.cmd')
                if drivers_dir and Path(drivers_dir).is_dir():
                    dst_drv = mnt / 'ErhaiPack/Erhai-WoA-Drivers-Standard'
                    shutil.copytree(Path(drivers_dir), dst_drv, dirs_exist_ok=True)
                summary['driver_stage_method'] = 'ntfs-3g'
            finally:
                _run(['sync'], runner=runner)
                _run(['umount', str(mnt)], runner=runner)
        except Exception:
            _run(['ntfscp', win_dev, str(setup_cmd_file), '/Windows/Setup/Scripts/SetupComplete.cmd'], runner=runner)
            summary['driver_stage_method'] = 'ntfscp-fallback'

    return summary


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)

    ps = sub.add_parser('stage-winpe', help='Scheme 1: Stage internal FAT32 WinPE partition (zero USB)')
    ps.add_argument('--source', required=True, help='Prepared local dir or LAN HTTP server URL')
    ps.add_argument('--winpe-dev', required=True, help='Target FAT32 winpe block device')
    ps.add_argument('--first-lba', type=int, default=None)
    ps.add_argument('--dry-run', action='store_true')

    pd = sub.add_parser('direct-apply', help='Scheme 2: Apply install.esd/wim directly to NTFS + write BCD (zero USB & WinPE)')
    pd.add_argument('--wim', required=True, help='Local path or LAN HTTP URL to install.esd/install.wim')
    pd.add_argument('--index', type=int, default=1)
    pd.add_argument('--drivers-dir', default=None, help='Path to Erhai-WoA-Drivers-Standard directory')
    pd.add_argument('--win-dev', required=True, help='Target NTFS windows block device')
    pd.add_argument('--esp-mount', type=Path, required=True, help='Mounted macos_esp FAT32 directory')
    pd.add_argument('--disk-guid', required=True)
    pd.add_argument('--esp-part-guid', required=True)
    pd.add_argument('--win-part-guid', required=True)
    pd.add_argument('--winpe-part-guid', default=None)
    pd.add_argument('--locale', default='zh-CN')
    pd.add_argument('--testsigning', action='store_true')
    pd.add_argument('--dry-run', action='store_true')

    pb = sub.add_parser('install-both', help='Hybrid: Scheme 2 direct apply + Scheme 1 internal WinPE fallback')
    pb.add_argument('--source', required=True, help='Prepared local dir or LAN HTTP server URL (for WinPE)')
    pb.add_argument('--wim', required=True, help='Local path or LAN HTTP URL to install.esd/install.wim')
    pb.add_argument('--index', type=int, default=1)
    pb.add_argument('--drivers-dir', default=None)
    pb.add_argument('--win-dev', required=True)
    pb.add_argument('--winpe-dev', required=True)
    pb.add_argument('--first-lba', type=int, default=None)
    pb.add_argument('--esp-mount', type=Path, required=True)
    pb.add_argument('--disk-guid', required=True)
    pb.add_argument('--esp-part-guid', required=True)
    pb.add_argument('--win-part-guid', required=True)
    pb.add_argument('--winpe-part-guid', required=True)
    pb.add_argument('--locale', default='zh-CN')
    pb.add_argument('--testsigning', action='store_true')
    pb.add_argument('--dry-run', action='store_true')
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == 'stage-winpe':
        res = stage_winpe(source=args.source, winpe_dev=args.winpe_dev, first_lba=args.first_lba, dry_run=args.dry_run)
    elif args.cmd == 'direct-apply':
        res = direct_apply(
            wim=args.wim, win_dev=args.win_dev, esp_mount=args.esp_mount,
            disk_guid=args.disk_guid, esp_part_guid=args.esp_part_guid, win_part_guid=args.win_part_guid,
            drivers_dir=args.drivers_dir, index=args.index, locale=args.locale,
            testsigning=args.testsigning, winpe_part_guid=args.winpe_part_guid, dry_run=args.dry_run,
        )
    else:
        r_win = direct_apply(
            wim=args.wim, win_dev=args.win_dev, esp_mount=args.esp_mount,
            disk_guid=args.disk_guid, esp_part_guid=args.esp_part_guid, win_part_guid=args.win_part_guid,
            drivers_dir=args.drivers_dir, index=args.index, locale=args.locale,
            testsigning=args.testsigning, winpe_part_guid=args.winpe_part_guid, dry_run=args.dry_run,
        )
        r_pe = stage_winpe(
            source=args.source, winpe_dev=args.winpe_dev, first_lba=args.first_lba, dry_run=args.dry_run,
        )
        res = {'scheme': 'install-both', 'direct_apply': r_win, 'stage_winpe': r_pe, 'hardware_tested': False}
    print(json.dumps(res, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
