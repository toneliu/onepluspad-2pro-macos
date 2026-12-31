# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Unit tests for tools/woa-deploy/deploy_win11_arm64.py and tablet.py WoA download helpers."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import zipfile

REPO = Path(__file__).resolve().parents[2]
DEPLOY_PATH = REPO / 'tools/woa-deploy/deploy_win11_arm64.py'
_SPEC = importlib.util.spec_from_file_location('deploy_win11_arm64', DEPLOY_PATH)
DEPLOY = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
_SPEC.loader.exec_module(DEPLOY)

sys.path.insert(0, str(REPO / 'tools/installer'))
import tablet  # noqa: E402


def _make_fake_iso(path: Path) -> None:
    data = bytearray(0x9000)
    data[0x8001:0x8006] = b'CD001'
    path.write_bytes(data)


def _make_fake_wim(path: Path) -> None:
    path.write_bytes(b'MSWIM\x00\x00\x00' + b'\x00' * 128)


def _make_zip(path: Path, members: dict[str, bytes]) -> str:
    with zipfile.ZipFile(path, 'w') as zf:
        for name, content in members.items():
            zf.writestr(name, content)
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestWoaDeploy(unittest.TestCase):
    def test_inspect_image_wim_esd_iso_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wim = root / 'install.wim'
            _make_fake_wim(wim)
            r_wim = DEPLOY.inspect_windows_image(wim)
            self.assertTrue(r_wim['valid_format'])
            self.assertEqual(r_wim['kind'], 'wim')
            self.assertFalse(r_wim['hardware_tested'])

            esd = root / 'Win11_ARM64.esd'
            _make_fake_wim(esd)
            r_esd = DEPLOY.inspect_windows_image(esd)
            self.assertTrue(r_esd['valid_format'])
            self.assertEqual(r_esd['kind'], 'esd')
            self.assertEqual(r_esd['architecture_hint'], 'arm64-filename-hint')

            iso = root / 'win11_arm64.iso'
            _make_fake_iso(iso)
            r_iso = DEPLOY.inspect_windows_image(iso)
            self.assertTrue(r_iso['valid_format'])
            self.assertEqual(r_iso['kind'], 'iso9660')

            bad = root / 'bad.wim'
            bad.write_bytes(b'NOPE')
            r_bad = DEPLOY.inspect_windows_image(bad)
            self.assertFalse(r_bad['valid_format'])
            self.assertEqual(r_bad['kind'], 'invalid-wim-magic')

    def test_zip_slip_and_sha_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evil = root / 'evil.zip'
            _make_zip(evil, {'../escape.txt': b'bad'})
            with self.assertRaises(ValueError):
                DEPLOY.safe_extract_zip(evil, root / 'out')

            abs_zip = root / 'abs.zip'
            _make_zip(abs_zip, {'/etc/passwd': b'bad'})
            with self.assertRaises(ValueError):
                DEPLOY.safe_extract_zip(abs_zip, root / 'out2')

            good = root / 'good.zip'
            _make_zip(good, {'a/b.txt': b'ok'})
            with self.assertRaises(ValueError):
                DEPLOY.safe_extract_zip(good, root / 'out3', expected_sha256='0' * 64)

    def test_prepare_usb_dry_run_and_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            iso = root / 'win11_arm64.iso'
            _make_fake_iso(iso)
            drv = root / 'drivers.zip'
            _make_zip(drv, {'INSTALL_WIN11.cmd': b'@echo off\n', 'inf/a.inf': b';inf\n'})
            uefi = root / 'uefi.zip'
            _make_zip(uefi, {'erhai-uefi.img': b'FAKE_UEFI_IMG'})

            # Rejects unverified drivers by default.
            with self.assertRaises(SystemExit):
                DEPLOY.main([
                    'prepare-usb', '--image', str(iso), '--drivers-zip', str(drv),
                    '--out', str(root / 'usb-fail'), '--dry-run',
                ])

            # Dry-run succeeds with explicit opt-out flag and creates no output directory.
            dry_out = root / 'usb-dry'
            rc = DEPLOY.main([
                'prepare-usb', '--image', str(iso), '--drivers-zip', str(drv),
                '--uefi-zip', str(uefi), '--out', str(dry_out),
                '--dry-run', '--allow-unverified-drivers', '--allow-unverified-uefi',
            ])
            self.assertEqual(rc, 0)
            self.assertFalse(dry_out.exists())

            # Full stage writes ErhaiPack, ISO, EFI/Erhai/erhai-woa-uefi.img + .sha256, README, SHA256SUMS.
            out = root / 'usb-ok'
            rc = DEPLOY.main([
                'prepare-usb', '--image', str(iso), '--drivers-zip', str(drv),
                '--uefi-zip', str(uefi), '--out', str(out),
                '--allow-unverified-drivers', '--allow-unverified-uefi',
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((out / 'ErhaiPack/INSTALL_WIN11.cmd').is_file())
            self.assertTrue((out / 'win11_arm64.iso').is_file())
            self.assertTrue((out / 'EFI/Erhai/erhai-woa-uefi.img').is_file())
            self.assertTrue((out / 'EFI/Erhai/erhai-woa-uefi.sha256').is_file())
            self.assertTrue((out / 'README-OPD2409-INSTALL.txt').is_file())
            self.assertTrue((out / 'SHA256SUMS.txt').is_file())

    def test_verify_esp_pending_installed_and_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            esp = Path(tmp) / 'esp'
            (esp / 'EFI/UniXNU').mkdir(parents=True)
            (esp / 'EFI/Erhai').mkdir(parents=True)
            (esp / 'EFI/UniXNU/UniXNU.efi').write_bytes(b'MZ')
            (esp / 'EFI/UniXNU/WoaChainload.efi').write_bytes(b'MZ')
            (esp / 'EFI/UniXNU/unixnu.toml').write_text(
                '[[entry]]\nid = "windows"\ntype = "efi"\npath = "/EFI/UniXNU/WoaChainload.efi"\n'
            )
            uefi_bytes = b'WOA-UEFI-TEST'
            (esp / 'EFI/Erhai/erhai-woa-uefi.img').write_bytes(uefi_bytes)
            good_sha = hashlib.sha256(uefi_bytes).hexdigest()
            (esp / 'EFI/Erhai/erhai-woa-uefi.sha256').write_text(f'{good_sha}  erhai-woa-uefi.img\n')

            rep = DEPLOY.verify_esp(esp)
            self.assertTrue(rep['ok'])
            self.assertEqual(rep['windows_boot_status'], 'pending_winpe_install')

            bootmgfw = esp / 'EFI/Microsoft/Boot/bootmgfw.efi'
            bootmgfw.parent.mkdir(parents=True)
            bootmgfw.write_bytes(b'MZ-WIN')
            rep2 = DEPLOY.verify_esp(esp)
            self.assertTrue(rep2['ok'])
            self.assertEqual(rep2['windows_boot_status'], 'installed')

            # Corrupt sidecar causes failure.
            (esp / 'EFI/Erhai/erhai-woa-uefi.sha256').write_text('f' * 64 + '  erhai-woa-uefi.img\n')
            rep3 = DEPLOY.verify_esp(esp)
            self.assertFalse(rep3['ok'])

    def test_tablet_mirror_url_and_retry(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(tablet.resolve_woa_uefi_url(None), tablet.WOA_UEFI_ZIP_URL)
        with mock.patch.dict(os.environ, {'ERHAI_WOA_UEFI_URL': 'https://mirror.example/woa.zip'}):
            self.assertEqual(tablet.resolve_woa_uefi_url(None), 'https://mirror.example/woa.zip')

        calls = []
        sleeps = []

        def fake_opener(req, timeout=60):
            calls.append(req.full_url)
            if len(calls) < 3:
                raise urllib.error.URLError('transient network error')
            return io.BytesIO(b'FINAL-PAYLOAD')

        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / 'erhai-uefi.zip'
            tablet.download_with_retry(
                'https://example.test/uefi.zip', dst,
                attempts=3, backoff=(0.1, 0.2), opener=fake_opener, sleeper=sleeps.append,
            )
            self.assertEqual(dst.read_bytes(), b'FINAL-PAYLOAD')
            self.assertEqual(len(calls), 3)
            self.assertEqual(sleeps, [0.1, 0.2])
            self.assertFalse(dst.with_name(dst.name + '.partial').exists())

    def test_build_winpe_usb_and_pe_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Build minimal synthetic PE32+ ARM64 image (MZ + PE\0\0 + 0xaa64 + 0x020b + subsys 10).
            pe = bytearray(0x200)
            pe[0:2] = b'MZ'
            struct.pack_into('<I', pe, 0x3C, 0x80)
            pe[0x80:0x84] = b'PE\x00\x00'
            struct.pack_into('<H', pe, 0x84, 0xAA64)
            struct.pack_into('<H', pe, 0x98, 0x020B)
            struct.pack_into('<H', pe, 0x98 + 68, 10)
            pe_path = root / 'BOOTAA64.EFI'
            pe_path.write_bytes(pe)
            self.assertTrue(DEPLOY.check_pe32_arm64(pe_path)['ok'])

            # Bad arch must fail.
            struct.pack_into('<H', pe, 0x84, 0x8664)
            bad_pe = root / 'BOOTX64.EFI'
            bad_pe.write_bytes(pe)
            self.assertFalse(DEPLOY.check_pe32_arm64(bad_pe)['ok'])

            # Synthetic ISO + fake extractor verifies full build-winpe-usb flow.
            iso = root / 'win11_arm64.iso'
            _make_fake_iso(iso)
            drv = root / 'drivers.zip'
            _make_zip(drv, {'INSTALL_WIN11.cmd': b'@echo off\n'})
            uefi = root / 'uefi.zip'
            _make_zip(uefi, {'erhai-uefi.img': b'FAKE_UEFI'})

            dry_out = root / 'usb-dry'
            rc = DEPLOY.main([
                'build-winpe-usb', '--image', str(iso), '--drivers-zip', str(drv),
                '--uefi-zip', str(uefi), '--out', str(dry_out), '--dry-run',
                '--allow-unverified-drivers', '--allow-unverified-uefi',
            ])
            self.assertEqual(rc, 0)
            self.assertFalse(dry_out.exists())

            def fake_extract(_iso, dest):
                (dest / 'efi/boot').mkdir(parents=True, exist_ok=True)
                (dest / 'efi/microsoft/boot').mkdir(parents=True, exist_ok=True)
                (dest / 'sources').mkdir(parents=True, exist_ok=True)
                struct.pack_into('<H', pe, 0x84, 0xAA64)
                (dest / 'efi/boot/bootaa64.efi').write_bytes(pe)
                (dest / 'efi/microsoft/boot/bcd').write_bytes(b'BCD')
                (dest / 'sources/boot.wim').write_bytes(b'MSWIM\x00\x00\x00')
                return {
                    'extractor': 'mock',
                    'bootaa64': 'efi/boot/bootaa64.efi',
                    'bootaa64_pe': DEPLOY.check_pe32_arm64(dest / 'efi/boot/bootaa64.efi'),
                    'bcd': 'efi/microsoft/boot/bcd',
                    'boot_wim': 'sources/boot.wim',
                    'boot_sdi': None,
                }

            out = root / 'usb-out'
            with mock.patch.object(DEPLOY, 'extract_iso_winpe', side_effect=fake_extract):
                rc = DEPLOY.main([
                    'build-winpe-usb', '--image', str(iso), '--drivers-zip', str(drv),
                    '--uefi-zip', str(uefi), '--out', str(out),
                    '--allow-unverified-drivers', '--allow-unverified-uefi',
                ])
            self.assertEqual(rc, 0)
            self.assertTrue((out / 'ErhaiPack/INSTALL_WIN11.cmd').is_file())
            self.assertTrue((out / 'EFI/Erhai/erhai-woa-uefi.img').is_file())
            self.assertTrue((out / 'README-OPD2409-USB.txt').is_file())
            self.assertTrue((out / 'SHA256SUMS.txt').is_file())

    def test_tablet_boot_choices_supports_windows_bit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dt_file = root / 'proc/device-tree/chosen/erhai,installed-os'
            dt_file.parent.mkdir(parents=True)
            # STAGE0_OS_ANDROID (1<<1) | STAGE0_OS_MACOS (1<<2) | STAGE0_OS_WINDOWS (1<<6)
            mask = (1 << 1) | (1 << 2) | (1 << 6)
            dt_file.write_bytes(mask.to_bytes(4, 'big'))

            inst = object.__new__(tablet.TabletInstaller)
            inst.path = lambda rel: root / rel.lstrip('/')
            res = inst.boot_choices(
                {'systems': ['macos', 'android', 'windows'], 'default': 'windows'},
                ['android', 'macos', 'windows'],
            )
            self.assertEqual(res['systems'], ['macos', 'android', 'windows'])
            self.assertEqual(res['default'], 'windows')

            # Unknown system name must not raise KeyError.
            res2 = inst.boot_choices(
                {'systems': ['macos', 'unknown_os'], 'default': 'macos'},
                ['macos', 'unknown_os'],
            )
            self.assertIsNone(res2)

    def test_tablet_read_esp_probes_woa_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            esp_root = Path(tmp)
            (esp_root / 'EFI/UniXNU').mkdir(parents=True)
            (esp_root / 'EFI/Erhai').mkdir(parents=True)
            (esp_root / 'EFI/UniXNU/WoaChainload.efi').write_bytes(b'MZ')
            (esp_root / 'EFI/Erhai/erhai-woa-uefi.img').write_bytes(b'FD')

            from contextlib import contextmanager

            inst = object.__new__(tablet.TabletInstaller)
            inst.has_esp = lambda table=None: True
            inst.own_env = lambda: ('1.1.0', 'EFI/erhai-installer/1.1.0-deadbeef')

            @contextmanager
            def fake_esp(write=False, table=None):
                yield esp_root

            inst.esp = fake_esp
            found = inst.read_esp()
            self.assertEqual(found['woa'], {'chainload': True, 'uefi': True, 'bootmgfw': False})

            bm = esp_root / 'EFI/Microsoft/Boot/bootmgfw.efi'
            bm.parent.mkdir(parents=True)
            bm.write_bytes(b'MZ')
            found2 = inst.read_esp()
            self.assertTrue(found2['woa']['bootmgfw'])


if __name__ == '__main__':
    unittest.main()
