#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build freestanding AArch64 PE32+ WoaChainload.efi using clang + lld-link."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def verify_pe32_plus_arm64_efi(path: Path) -> dict:
    data = path.read_bytes()
    if data[:2] != b'MZ':
        raise ValueError(f'{path}: missing MZ signature')
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b'PE\0\0':
        raise ValueError(f'{path}: missing PE signature')
    machine, num_sec = struct.unpack_from('<HH', data, pe_off + 4)
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from('<H', data, opt_off)[0]
    subsystem = struct.unpack_from('<H', data, opt_off + 68)[0]
    if machine != 0xAA64:
        raise ValueError(f'{path}: expected ARM64 machine 0xAA64, got 0x{machine:04x}')
    if opt_magic != 0x20B:
        raise ValueError(f'{path}: expected PE32+ magic 0x20B, got 0x{opt_magic:04x}')
    if subsystem != 10:
        raise ValueError(f'{path}: expected EFI_APPLICATION subsystem 10, got {subsystem}')
    return {
        'path': str(path),
        'bytes': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'machine': f'0x{machine:04x}',
        'pe_magic': f'0x{opt_magic:04x}',
        'subsystem': subsystem,
        'sections': num_sec,
        'hardware_tested': False,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('-o', '--output', type=Path, default=HERE / 'build/WoaChainload.efi')
    ap.add_argument('--manifest', type=Path)
    args = ap.parse_args()

    clang = shutil.which('clang')
    lld_link = shutil.which('lld-link')
    if not clang or not lld_link:
        raise SystemExit('clang and lld-link are required to build WoaChainload.efi')

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='woa-chainload-') as tmp:
        td = Path(tmp)
        c_obj = td / 'WoaChainload.obj'
        s_obj = td / 'WoaTrampoline.obj'
        subprocess.run([
            clang, '--target=aarch64-unknown-windows', '-ffreestanding', '-fno-builtin',
            '-fno-stack-protector', '-fshort-wchar', '-mno-outline-atomics', '-O2',
            '-Wall', '-Wextra', '-Werror', '-I', str(HERE),
            '-c', str(HERE / 'WoaChainload.c'), '-o', str(c_obj),
        ], check=True)
        subprocess.run([
            clang, '--target=aarch64-unknown-windows', '-c',
            str(HERE / 'WoaTrampoline.S'), '-o', str(s_obj),
        ], check=True)
        subprocess.run([
            lld_link, '/subsystem:efi_application', '/entry:EfiMain', '/machine:arm64',
            '/nodefaultlib', '/opt:ref', '/opt:icf',
            f'/out:{args.output}', str(c_obj), str(s_obj),
        ], check=True)

    info = verify_pe32_plus_arm64_efi(args.output)
    if args.manifest:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(json.dumps(info, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(info, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
