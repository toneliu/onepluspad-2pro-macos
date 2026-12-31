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
import os
from pathlib import Path, PurePosixPath
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(REPO / 'tools/installer') not in sys.path:
    sys.path.insert(0, str(REPO / 'tools/installer'))
import bcd_hive  # noqa: E402
import layout as erhai_layout  # noqa: E402

SECTOR_BYTES = 4096
WOA_DISCOVERY_PORT = 18081
WOA_DISCOVERY_PROTO = 'erhai-woa-lan-v1'
WOA_DISCOVERY_QUERY = b'ERHAI-WOA-DISCOVER'

WOA_ONLINE_PRESETS = (
    {
        'id': 'tiny11-25h2-arm64',
        'host': 'Tiny11 25H2 ARM64 (archive.org · 免电脑直下)',
        'url': 'https://archive.org/download/tiny11_25H2/tiny11core_25H2_Oct25_arm64.iso',
        'sha256': 'dbc533be2e3a679c548eb9e11b7827d0be9b7aea8d9fea8288fceba4965139e1',
        'size_bytes': 3307509760,
        'files': 1,
        'has_esd': True,
        'has_winpe': True,
        'online': True,
    },
)
WOA_DRIVERS_ZIP_URL = (
    'https://github.com/zlj857857-alt/onepluspad-2pro-woa/releases/download/'
    'v3-drivers-20261226/Erhai-WoA-Drivers-Standard-1226-1942.zip'
)
WOA_DRIVERS_ZIP_SHA256 = 'fc85b90c9026b5240cfd953a800f5dec606b0e31e0d0790a349d9447da41fcb4'
_IMAGE_SUFFIXES = ('.iso', '.esd', '.wim')


def online_server_entries() -> list[dict]:
    """Return UI-ready preset entries for direct on-tablet download (no PC needed)."""
    return [dict(item) for item in WOA_ONLINE_PRESETS]


def is_direct_image_url(value: str | None) -> bool:
    """Return True when VALUE is an HTTP/HTTPS URL pointing directly at an ISO/ESD/WIM file."""
    if not value or not is_http_url(value):
        return False
    path = urllib.parse.urlparse(value).path.lower()
    return path.endswith(_IMAGE_SUFFIXES)


def preset_sha256_for_url(url: str) -> str | None:
    norm = url.strip().rstrip('/')
    for item in WOA_ONLINE_PRESETS:
        if item['url'].rstrip('/') == norm:
            return item['sha256']
    return None


def emit_progress(stage: str, done: int, total: int) -> None:
    print(f'WOA_PROGRESS stage={stage} done={int(done)} total={int(total)}', flush=True)


def safe_extract_zip_to(zip_path: Path, dest_dir: Path, expected_sha256: str | None = None) -> list[str]:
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


def download_resumable(
    url: str,
    dest: Path,
    *,
    expected_sha256: str | None = None,
    attempts: int = 4,
    progress_cb=None,
    opener=urllib.request.urlopen,
) -> Path:
    """Download URL to DEST with HTTP Range 206 resume, bounded retries, and SHA-256 check."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        if not expected_sha256 or sha256_file(dest) == expected_sha256.lower():
            sz = dest.stat().st_size
            if progress_cb:
                progress_cb(sz, sz)
            return dest
        dest.unlink(missing_ok=True)

    partial = dest.with_name(dest.name + '.partial')
    last_exc: Exception | None = None
    for attempt in range(max(1, attempts)):
        existing = partial.stat().st_size if partial.is_file() else 0
        headers = {'User-Agent': 'opd2409-woa-zero-usb'}
        if existing > 0:
            headers['Range'] = f'bytes={existing}-'
        req = urllib.request.Request(url, headers=headers)
        try:
            with opener(req, timeout=300) as resp:
                status = getattr(resp, 'status', None)
                if status is None and hasattr(resp, 'getcode'):
                    status = resp.getcode()
                resp_headers = getattr(resp, 'headers', None) or {}
                resuming = (existing > 0 and status == 206)
                mode = 'ab' if resuming else 'wb'
                done = existing if resuming else 0
                raw_len = resp_headers.get('Content-Length') if hasattr(resp_headers, 'get') else None
                total = (done + int(raw_len)) if (raw_len and str(raw_len).isdigit()) else 0
                with partial.open(mode) as out_f:
                    last_emit = 0.0
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        out_f.write(chunk)
                        done += len(chunk)
                        now = time.monotonic()
                        if progress_cb and (now - last_emit >= 0.5):
                            last_emit = now
                            progress_cb(done, total or done)
                if progress_cb:
                    progress_cb(done, total or done)
            if expected_sha256:
                got = sha256_file(partial)
                if got != expected_sha256.lower():
                    partial.unlink(missing_ok=True)
                    raise ValueError(f'SHA-256 mismatch for {dest.name}: got {got}, expected {expected_sha256.lower()}')
            partial.replace(dest)
            return dest
        except ValueError:
            partial.unlink(missing_ok=True)
            raise
        except (OSError, urllib.error.URLError) as exc:
            last_exc = exc
            if attempt + 1 < max(1, attempts):
                time.sleep(min(2.0 ** attempt, 4.0))
    raise last_exc if last_exc is not None else OSError(f'Failed to download {url}')


def _find_ci_path(root: Path, rel: str) -> Path | None:
    cur = root
    for part in rel.split('/'):
        if not cur.is_dir():
            return None
        hit = next((c for c in cur.iterdir() if c.name.lower() == part.lower()), None)
        if hit is None:
            return None
        cur = hit
    return cur


def _normalize_extracted_dirs(root: Path) -> None:
    """Normalize uppercase EFI/BOOT/SOURCES folders produced by ISO extraction to lowercase."""
    for target in ('efi', 'boot', 'sources'):
        hit = next((c for c in root.iterdir() if c.is_dir() and c.name.lower() == target and c.name != target), None)
        if hit is not None:
            tmp = root / f'.{target}.norm'
            hit.rename(tmp)
            tmp.rename(root / target)
    sources = root / 'sources'
    if sources.is_dir():
        for name in ('install.esd', 'install.wim', 'boot.wim'):
            hit = next((c for c in sources.iterdir() if c.is_file() and c.name.lower() == name and c.name != name), None)
            if hit is not None:
                hit.rename(sources / name)


def prepare_online_source(
    url: str,
    work_dir: Path,
    *,
    need_winpe: bool = False,
    expected_sha256: str | None = None,
    drivers_url: str | None = None,
    progress_cb=None,
    runner=subprocess.run,
    opener=urllib.request.urlopen,
) -> Path:
    """Download a direct ISO/ESD/WIM URL + verified 21-in-1 driver pack into WORK_DIR."""
    work_dir.mkdir(parents=True, exist_ok=True)
    parsed_name = Path(urllib.parse.urlparse(url).path).name or 'windows_image.iso'
    suffix = Path(parsed_name).suffix.lower()
    want_sha = (expected_sha256 or preset_sha256_for_url(url) or '').strip() or None

    emit_progress('download', 0, 1)
    dl_file = work_dir / parsed_name
    cb = progress_cb or (lambda d, t: emit_progress('download', d, t))
    download_resumable(url, dl_file, expected_sha256=want_sha, progress_cb=cb, opener=opener)

    drv_url = (drivers_url or os.environ.get('ERHAI_WOA_DRIVERS_URL') or WOA_DRIVERS_ZIP_URL).strip()
    drv_zip = work_dir / 'Erhai-WoA-Drivers-Standard.zip'
    download_resumable(drv_url, drv_zip, expected_sha256=WOA_DRIVERS_ZIP_SHA256, opener=opener)

    pack_root = work_dir / 'staged'
    pack_root.mkdir(parents=True, exist_ok=True)
    emit_progress('assemble', 0, 3)
    safe_extract_zip_to(drv_zip, pack_root / 'ErhaiPack', expected_sha256=WOA_DRIVERS_ZIP_SHA256)
    drv_zip.unlink(missing_ok=True)

    emit_progress('assemble', 1, 3)
    if suffix == '.iso':
        sevenzip = shutil.which('7zz') or shutil.which('7z')
        if not sevenzip:
            raise RuntimeError('Neither 7zz nor 7z is installed to extract the downloaded ISO')
        targets = [
            'sources/install.esd', 'sources/install.wim',
            'SOURCES/INSTALL.ESD', 'SOURCES/INSTALL.WIM',
        ]
        if need_winpe:
            targets += ['efi', 'EFI', 'boot', 'BOOT', 'sources/boot.wim', 'SOURCES/BOOT.WIM']
        runner([sevenzip, 'x', '-y', f'-o{pack_root}', str(dl_file), *targets], check=True)
        _normalize_extracted_dirs(pack_root)
        # Immediately remove the full ISO to reclaim tmpfs/RAM space.
        dl_file.unlink(missing_ok=True)
    else:
        src_dir = pack_root / 'sources'
        src_dir.mkdir(parents=True, exist_ok=True)
        dst_name = 'install.wim' if suffix == '.wim' else 'install.esd'
        shutil.move(str(dl_file), str(src_dir / dst_name))

    has_install = (pack_root / 'sources/install.esd').is_file() or (pack_root / 'sources/install.wim').is_file()
    if not has_install:
        raise FileNotFoundError(f'No sources/install.esd or sources/install.wim extracted from {parsed_name}')
    if need_winpe and not (_find_ci_path(pack_root, 'sources/boot.wim') or (pack_root / 'sources/boot.wim').is_file()):
        raise FileNotFoundError(f'No sources/boot.wim extracted from {parsed_name} for WinPE staging')
    emit_progress('assemble', 2, 3)
    return pack_root


def parse_discovery_packet(raw: bytes) -> dict | None:
    """Validate and normalize a UDP LAN beacon packet from `deploy_win11_arm64.py serve-lan`."""
    try:
        data = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get('proto') != WOA_DISCOVERY_PROTO:
        return None
    url = data.get('url')
    if not isinstance(url, str) or not is_http_url(url):
        return None
    return {
        'host': str(data.get('host') or url),
        'url': url.rstrip('/'),
        'files': int(data.get('files') or 0),
        'has_esd': bool(data.get('has_esd')),
        'has_winpe': bool(data.get('has_winpe')),
    }


def discover_lan_servers(timeout: float = 1.2, port: int = WOA_DISCOVERY_PORT) -> list[dict]:
    """Broadcast a discovery probe on UDP PORT and collect unique `serve-lan` PCs."""
    found: dict[str, dict] = {}
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(('', port))
        sock.settimeout(0.25)
        try:
            sock.sendto(WOA_DISCOVERY_QUERY, ('255.255.255.255', port))
        except OSError:
            pass
        deadline = time.monotonic() + max(0.1, timeout)
        while time.monotonic() < deadline:
            try:
                raw, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if raw.startswith(WOA_DISCOVERY_QUERY):
                continue
            item = parse_discovery_packet(raw)
            if item is None:
                continue
            # Prefer beacon URL, falling back to sender IP only when URL contains placeholder.
            if 'YOUR_PC_IP' in item['url'] and addr and addr[0]:
                item['url'] = item['url'].replace('YOUR_PC_IP', addr[0])
            found[item['url']] = item
    except OSError:
        return []
    finally:
        if sock is not None:
            sock.close()
    return sorted(found.values(), key=lambda x: (x['host'].lower(), x['url']))


def discover_gpt_targets(disk: str = '/dev/sda', *, runner=subprocess.check_output) -> dict:
    """Read live GPT via sgdisk, validate via layout.py, and return partition devices & GUIDs."""
    pr = runner(['sgdisk', '--print', disk], text=True)
    nums = []
    for line in pr.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0].isdigit():
            nums.append(int(parts[0]))
    if not nums:
        raise ValueError(f'No GPT partitions reported on {disk}')
    info_chunks = [runner(['sgdisk', f'--info={n}', disk], text=True) for n in nums]
    table = erhai_layout.parse(pr + '\n' + '\n'.join(info_chunks))
    kind = erhai_layout.validate(table)
    if 'windows' not in kind:
        raise ValueError(f'Disk {disk} layout {kind!r} has no Windows partition')

    def dev_path(num: int) -> str:
        return f'{disk}p{num}' if disk[-1].isdigit() else f'{disk}{num}'

    win_p = table.part(erhai_layout.WINDOWS_NAME)
    esp_p = table.part(erhai_layout.ESP_NAME)
    out = {
        'disk': disk,
        'layout_kind': kind,
        'disk_guid': table.guid,
        'esp_dev': dev_path(esp_p.number),
        'esp_part_guid': esp_p.guid,
        'win_dev': dev_path(win_p.number),
        'win_part_guid': win_p.guid,
        'winpe_dev': None,
        'winpe_part_guid': None,
        'winpe_first_lba': None,
    }
    if any(p.name == erhai_layout.WINPE_NAME for p in table.parts):
        pe_p = table.part(erhai_layout.WINPE_NAME)
        out.update({
            'winpe_dev': dev_path(pe_p.number),
            'winpe_part_guid': pe_p.guid,
            'winpe_first_lba': pe_p.first,
        })
    return out


def fetch_lan_entries(
    source_url: str,
    dest_root: Path,
    *,
    prefix: str | None = None,
    exact_rels: tuple[str, ...] | None = None,
    opener=urllib.request.urlopen,
) -> list[str]:
    """Fetch selected files from a serve-lan HTTP manifest.json with strict SHA-256 verification."""
    base = source_url.rstrip('/')
    manifest = json.loads(opener(f'{base}/manifest.json', timeout=30).read())
    fetched: list[str] = []
    for entry in manifest.get('files', []):
        rel = entry['rel']
        if prefix is not None and not rel.startswith(prefix):
            continue
        if exact_rels is not None and rel not in exact_rels:
            continue
        dst = dest_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        partial = dst.with_name(dst.name + '.partial')
        try:
            req = urllib.request.Request(f'{base}/{rel}', headers={'User-Agent': 'opd2409-woa-zero-usb'})
            with opener(req, timeout=300) as resp, partial.open('wb') as out_f:
                shutil.copyfileobj(resp, out_f, 1 << 20)
            if entry.get('sha256'):
                got = sha256_file(partial)
                if got != entry['sha256'].lower():
                    raise ValueError(f'SHA-256 mismatch on {rel}: got {got}, want {entry["sha256"]}')
            partial.replace(dst)
        except Exception:
            partial.unlink(missing_ok=True)
            raise
        fetched.append(rel)
    return fetched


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
    wim: str | None = None,
    source: str | None = None,
    win_dev: str,
    esp_mount: Path | None,
    esp_dev: str | None = None,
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
    opener=urllib.request.urlopen,
) -> dict:
    """Scheme 2: Format `windows` NTFS (-s 4096), wimlib-apply image, generate UEFI BCD hive, stage drivers."""
    if not wim and not source:
        raise ValueError('direct-apply requires either --wim or --source')
    if not wim and source:
        if is_http_url(source):
            wim = f"{source.rstrip('/')}/sources/install.esd"
        else:
            s_path = Path(source)
            wim = str(s_path / ('sources/install.wim' if (s_path / 'sources/install.wim').is_file() else 'sources/install.esd'))

    esp_target_label = str(esp_mount) if esp_mount is not None else f'<mount:{esp_dev}>'
    mkntfs_cmd = ['mkntfs', '-Q', '-L', 'Windows', '-s', str(SECTOR_BYTES), win_dev]
    apply_cmd = ['wimlib-imagex', 'apply', '<wim>', str(index), win_dev]
    esp_boot_label = Path(esp_target_label) / 'EFI/Microsoft/Boot'
    extract_cmd = [
        'wimlib-imagex', 'extract', '<wim>', str(index),
        '/Windows/Boot/EFI/bootmgfw.efi', f'--dest-dir={esp_boot_label}', '--no-acls',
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
        'source': source,
        'index': index,
        'win_dev': win_dev,
        'esp_mount': esp_target_label,
        'esp_dev': esp_dev,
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
        mounted_temp_esp = False
        real_esp_mount = esp_mount
        if real_esp_mount is None:
            if not esp_dev:
                raise ValueError('Either --esp-mount or --esp-dev (via --auto-gpt) is required')
            real_esp_mount = tmp / 'esp-mnt'
            real_esp_mount.mkdir()
            _run(['mount', '-t', 'vfat', '-w', esp_dev, str(real_esp_mount)], runner=runner)
            mounted_temp_esp = True

        try:
            esp_boot = real_esp_mount / 'EFI/Microsoft/Boot'
            staged_drv_dir: Path | None = Path(drivers_dir) if drivers_dir else None

            if source and is_http_url(source):
                dl_root = tmp / 'lan'
                # Pull install image (prefer install.esd, fallback install.wim) + all 21-in-1 drivers with SHA-256 check.
                got_wim = fetch_lan_entries(
                    source, dl_root, exact_rels=('sources/install.esd', 'sources/install.wim'), opener=opener,
                )
                if not got_wim:
                    raise FileNotFoundError(f'No sources/install.esd or sources/install.wim in {source}/manifest.json')
                wim_path = dl_root / got_wim[0]
                got_drv = fetch_lan_entries(
                    source, dl_root, prefix='ErhaiPack/Erhai-WoA-Drivers-Standard/', opener=opener,
                )
                if got_drv and staged_drv_dir is None:
                    staged_drv_dir = dl_root / 'ErhaiPack/Erhai-WoA-Drivers-Standard'
                summary['lan_wim_fetched'] = got_wim[0]
                summary['lan_driver_files_fetched'] = len(got_drv)
            else:
                wim_path = download_url(wim, tmp / Path(wim).name) if is_http_url(wim) else Path(wim)
                if source and staged_drv_dir is None:
                    cand = Path(source) / 'ErhaiPack/Erhai-WoA-Drivers-Standard'
                    if cand.is_dir():
                        staged_drv_dir = cand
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
                    if staged_drv_dir and staged_drv_dir.is_dir():
                        dst_drv = mnt / 'ErhaiPack/Erhai-WoA-Drivers-Standard'
                        shutil.copytree(staged_drv_dir, dst_drv, dirs_exist_ok=True)
                    summary['driver_stage_method'] = 'ntfs-3g'
                finally:
                    _run(['sync'], runner=runner)
                    _run(['umount', str(mnt)], runner=runner)
            except Exception:
                _run(['ntfscp', win_dev, str(setup_cmd_file), '/Windows/Setup/Scripts/SetupComplete.cmd'], runner=runner)
                summary['driver_stage_method'] = 'ntfscp-fallback'
        finally:
            if mounted_temp_esp:
                _run(['sync'], runner=runner)
                _run(['umount', str(real_esp_mount)], runner=runner)

    return summary


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)

    ps = sub.add_parser('stage-winpe', help='Scheme 1: Stage internal FAT32 WinPE partition (zero USB)')
    ps.add_argument('--source', required=True, help='Prepared local dir or LAN HTTP server URL')
    ps.add_argument('--winpe-dev', default=None, help='Target FAT32 winpe block device (optional with --auto-gpt)')
    ps.add_argument('--first-lba', type=int, default=None)
    ps.add_argument('--auto-gpt', action='store_true', help='Discover partition devices & GUIDs from live GPT')
    ps.add_argument('--disk', default='/dev/sda')
    ps.add_argument('--sha256', default=None, help='Optional expected SHA-256 for direct ISO/ESD URL')
    ps.add_argument('--work-dir', default=None, help='Optional staging directory for online download/extraction')
    ps.add_argument('--dry-run', action='store_true')

    pd = sub.add_parser('direct-apply', help='Scheme 2: Apply install.esd/wim directly to NTFS + write BCD (zero USB & WinPE)')
    pd.add_argument('--source', default=None, help='Prepared local dir or LAN HTTP server URL (auto-fetches ESD + drivers)')
    pd.add_argument('--wim', default=None, help='Local path or LAN HTTP URL to install.esd/install.wim')
    pd.add_argument('--index', type=int, default=1)
    pd.add_argument('--drivers-dir', default=None, help='Path to Erhai-WoA-Drivers-Standard directory')
    pd.add_argument('--win-dev', default=None, help='Target NTFS windows block device (optional with --auto-gpt)')
    pd.add_argument('--esp-mount', type=Path, default=None, help='Mounted macos_esp FAT32 dir (auto-mounted with --auto-gpt)')
    pd.add_argument('--disk-guid', default=None)
    pd.add_argument('--esp-part-guid', default=None)
    pd.add_argument('--win-part-guid', default=None)
    pd.add_argument('--winpe-part-guid', default=None)
    pd.add_argument('--auto-gpt', action='store_true', help='Discover partition devices & GUIDs from live GPT')
    pd.add_argument('--disk', default='/dev/sda')
    pd.add_argument('--sha256', default=None, help='Optional expected SHA-256 for direct ISO/ESD URL')
    pd.add_argument('--work-dir', default=None, help='Optional staging directory for online download/extraction')
    pd.add_argument('--locale', default='zh-CN')
    pd.add_argument('--testsigning', action='store_true')
    pd.add_argument('--dry-run', action='store_true')

    pb = sub.add_parser('install-both', help='Hybrid: Scheme 2 direct apply + Scheme 1 internal WinPE fallback')
    pb.add_argument('--source', required=True, help='Prepared local dir or LAN HTTP server URL')
    pb.add_argument('--wim', default=None, help='Optional override path/URL to install.esd/install.wim')
    pb.add_argument('--index', type=int, default=1)
    pb.add_argument('--drivers-dir', default=None)
    pb.add_argument('--win-dev', default=None)
    pb.add_argument('--winpe-dev', default=None)
    pb.add_argument('--first-lba', type=int, default=None)
    pb.add_argument('--esp-mount', type=Path, default=None)
    pb.add_argument('--disk-guid', default=None)
    pb.add_argument('--esp-part-guid', default=None)
    pb.add_argument('--win-part-guid', default=None)
    pb.add_argument('--winpe-part-guid', default=None)
    pb.add_argument('--auto-gpt', action='store_true', help='Discover partition devices & GUIDs from live GPT')
    pb.add_argument('--disk', default='/dev/sda')
    pb.add_argument('--sha256', default=None, help='Optional expected SHA-256 for direct ISO/ESD URL')
    pb.add_argument('--work-dir', default=None, help='Optional staging directory for online download/extraction')
    pb.add_argument('--locale', default='zh-CN')
    pb.add_argument('--testsigning', action='store_true')
    pb.add_argument('--dry-run', action='store_true')
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    gpt = discover_gpt_targets(args.disk) if getattr(args, 'auto_gpt', False) else None
    source_arg = getattr(args, 'source', None)
    sha_arg = getattr(args, 'sha256', None)
    work_dir_arg = getattr(args, 'work_dir', None)

    def _run_with_source(resolved_source: str, resolved_wim: str | None) -> dict:
        if args.cmd == 'stage-winpe':
            winpe_dev = args.winpe_dev or (gpt['winpe_dev'] if gpt else None)
            first_lba = args.first_lba if args.first_lba is not None else (gpt['winpe_first_lba'] if gpt else None)
            if not winpe_dev:
                raise SystemExit('stage-winpe requires --winpe-dev or --auto-gpt with a winpe partition')
            emit_progress('boot', 0, 1)
            out = stage_winpe(source=resolved_source, winpe_dev=winpe_dev, first_lba=first_lba, dry_run=args.dry_run)
            emit_progress('boot', 1, 1)
            return out
        elif args.cmd == 'direct-apply':
            win_dev = args.win_dev or (gpt['win_dev'] if gpt else None)
            esp_dev = gpt['esp_dev'] if gpt else None
            disk_guid = args.disk_guid or (gpt['disk_guid'] if gpt else None)
            esp_guid = args.esp_part_guid or (gpt['esp_part_guid'] if gpt else None)
            win_guid = args.win_part_guid or (gpt['win_part_guid'] if gpt else None)
            winpe_guid = args.winpe_part_guid or (gpt['winpe_part_guid'] if gpt else None)
            if not all((win_dev, disk_guid, esp_guid, win_guid)):
                raise SystemExit('direct-apply requires --win-dev/--disk-guid/--esp-part-guid/--win-part-guid or --auto-gpt')
            if args.esp_mount is None and not esp_dev:
                raise SystemExit('direct-apply requires --esp-mount or --auto-gpt')
            emit_progress('boot', 0, 1)
            out = direct_apply(
                wim=resolved_wim, source=resolved_source, win_dev=win_dev, esp_mount=args.esp_mount, esp_dev=esp_dev,
                disk_guid=disk_guid, esp_part_guid=esp_guid, win_part_guid=win_guid,
                drivers_dir=args.drivers_dir, index=args.index, locale=args.locale,
                testsigning=args.testsigning, winpe_part_guid=winpe_guid, dry_run=args.dry_run,
            )
            emit_progress('boot', 1, 1)
            return out
        else:
            win_dev = args.win_dev or (gpt['win_dev'] if gpt else None)
            winpe_dev = args.winpe_dev or (gpt['winpe_dev'] if gpt else None)
            first_lba = args.first_lba if args.first_lba is not None else (gpt['winpe_first_lba'] if gpt else None)
            esp_dev = gpt['esp_dev'] if gpt else None
            disk_guid = args.disk_guid or (gpt['disk_guid'] if gpt else None)
            esp_guid = args.esp_part_guid or (gpt['esp_part_guid'] if gpt else None)
            win_guid = args.win_part_guid or (gpt['win_part_guid'] if gpt else None)
            winpe_guid = args.winpe_part_guid or (gpt['winpe_part_guid'] if gpt else None)
            if not all((win_dev, winpe_dev, disk_guid, esp_guid, win_guid, winpe_guid)):
                raise SystemExit('install-both requires all devices/GUIDs or --auto-gpt with a winpe partition')
            if args.esp_mount is None and not esp_dev:
                raise SystemExit('install-both requires --esp-mount or --auto-gpt')
            emit_progress('boot', 0, 2)
            r_win = direct_apply(
                wim=resolved_wim, source=resolved_source, win_dev=win_dev, esp_mount=args.esp_mount, esp_dev=esp_dev,
                disk_guid=disk_guid, esp_part_guid=esp_guid, win_part_guid=win_guid,
                drivers_dir=args.drivers_dir, index=args.index, locale=args.locale,
                testsigning=args.testsigning, winpe_part_guid=winpe_guid, dry_run=args.dry_run,
            )
            emit_progress('boot', 1, 2)
            r_pe = stage_winpe(
                source=resolved_source, winpe_dev=winpe_dev, first_lba=first_lba, dry_run=args.dry_run,
            )
            emit_progress('boot', 2, 2)
            return {'scheme': 'install-both', 'direct_apply': r_win, 'stage_winpe': r_pe, 'hardware_tested': False}

    emit_progress('check', 1, 1)
    if source_arg and is_direct_image_url(source_arg) and not args.dry_run:
        need_winpe = args.cmd in ('stage-winpe', 'install-both')
        if work_dir_arg:
            staged = prepare_online_source(
                source_arg, Path(work_dir_arg), need_winpe=need_winpe, expected_sha256=sha_arg,
            )
            res = _run_with_source(str(staged), None)
        else:
            with tempfile.TemporaryDirectory(prefix='woa-online-') as td:
                staged = prepare_online_source(
                    source_arg, Path(td), need_winpe=need_winpe, expected_sha256=sha_arg,
                )
                res = _run_with_source(str(staged), None)
    else:
        res = _run_with_source(source_arg, getattr(args, 'wim', None))
    print(json.dumps(res, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
