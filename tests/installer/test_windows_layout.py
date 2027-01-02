# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Unit tests for OPPO Pad 4 Pro (OPD2409) & OnePlus Pad 2 Pro (OPD2413) Windows multi-boot."""
import argparse
import hashlib
from pathlib import Path
import runpy
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
import zipfile

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tools/installer'))
sys.path.insert(0, str(REPO / 'boot/menu'))

import config as menu_config  # noqa: E402
import layout  # noqa: E402
import tablet  # noqa: E402


def _make_stock_table(model='opd2409'):
    parts = [
        layout.Partition(p['number'], p['first'], p['last'], p['name'], p['type'], f'00000000-0000-0000-0000-{p["number"]:012x}')
        for p in layout.protected(model)
    ]
    last = layout.CFG['last_usable_lba']
    parts.append(layout.Partition(15, parts[-1].last + 1, last, 'userdata', layout.ANDROID,
                                  '11111111-2222-3333-4444-555555555555'))
    return layout.Table(layout.CFG['disk_sectors'], last, 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE', parts)


class TestWindowsMultiBoot(unittest.TestCase):
    def test_opd2409_and_opd2413_windows_layouts(self):
        for model in ('opd2409', 'opd2413'):
            stock = _make_stock_table(model)
            self.assertEqual(layout.identify(stock)['name'], model)
            self.assertEqual(layout.validate(stock), 'stock')

            for lid, expected_kind in (
                ('macos-windows', 'windows-macos'),
                ('android-macos-windows', 'windows-macos'),
                ('android-linux-macos-windows', 'linux-windows-macos'),
            ):
                planned = layout.plan(stock, lid, 0)
                self.assertEqual(layout.validate(planned), expected_kind)
                self.assertEqual(planned.part(layout.WINDOWS_NAME).kind, layout.WINDOWS)
                self.assertGreaterEqual(planned.part(layout.WINDOWS_NAME).size, layout.CFG['windows_gib'] * layout.GIB)
                self.assertGreaterEqual(planned.part(layout.MACOS_NAME).size, layout.CFG['macos_gib'] * layout.GIB)
                self.assertEqual(planned.parts[-1].last, stock.last)
                self.assertEqual(planned.parts[:14], stock.parts[:14])
                # Verify all dynamic partitions after userdata are aligned & non-overlapping
                for a, b in zip(planned.parts, planned.parts[1:]):
                    self.assertLess(a.last, b.first)
                self.assertTrue(all(p.first % layout.ALIGN == 0 for p in planned.parts[15:]))

    def test_explicit_windows_gib_and_guards(self):
        stock = _make_stock_table('opd2409')
        planned = layout.plan(stock, 'android-macos-windows', 0, android_gib=32, windows_gib=128)
        self.assertEqual(planned.part('userdata').size, 32 * layout.GIB)
        self.assertEqual(planned.part(layout.WINDOWS_NAME).size, 128 * layout.GIB)
        self.assertEqual(layout.validate(planned), 'windows-macos')

        with self.assertRaisesRegex(ValueError, 'at least'):
            layout.plan(stock, 'android-macos-windows', 0, windows_gib=32)
        with self.assertRaisesRegex(ValueError, 'layouts with Windows'):
            layout.plan(stock, 'android-macos', 0, windows_gib=64)

    def test_menu_config_windows_efi_entry(self):
        for lid in ('macos-windows', 'android-macos-windows', 'android-linux-macos-windows'):
            systems = menu_config.LAYOUTS[lid]
            text = menu_config.generate_unixnu_toml(systems, title='OPPO Pad 4 Pro')
            doc = tomllib.loads(text)
            entries = {e['id']: e for e in doc['entry']}
            self.assertIn('windows', entries)
            self.assertEqual(entries['windows']['type'], 'efi')
            self.assertEqual(entries['windows']['path'], '/EFI/UniXNU/WoaChainload.efi')
            self.assertEqual(entries['windows']['title'], 'Windows')

            # Default switching to windows works cleanly
            updated = menu_config.set_default_system(text, 'windows')
            self.assertEqual(tomllib.loads(updated)['boot']['default'], 'windows')

    def test_stage0_and_boot_switch_windows_target(self):
        handoff = (REPO / 'boot/stage0/handoff.h').read_text(encoding='utf-8')
        self.assertIn('STAGE0_ID_WINDOWS  = 7u', handoff)
        self.assertIn('STAGE0_ID_UPDATE   = 6u', handoff)
        self.assertIn('STAGE0_OS_WINDOWS', handoff)
        bs = (REPO / 'tools/boot-switch/boot-switch.c').read_text(encoding='utf-8')
        self.assertIn('STAGE0_ID_WINDOWS', bs)
        self.assertIn('strcasecmp(s, "windows")', bs)

    def test_extract_woa_uefi_zip_and_stage_woa_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            payload = b'FAKE-WOA-UEFI-IMAGE-BYTES'
            zip_path = tmp_dir / 'woa.zip'
            with zipfile.ZipFile(zip_path, 'w') as zf:
                zf.writestr('README.txt', 'ignore me')
                zf.writestr('erhai-uefi.fd', b'SMALLER-FD')
                zf.writestr('erhai-uefi.img', payload)
            zip_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            dest = tmp_dir / 'out/erhai-woa-uefi.img'

            # Correct digest extracts .img over .fd
            got_sha, member = tablet.extract_woa_uefi_zip(zip_path, zip_sha, dest)
            self.assertEqual(member, 'erhai-uefi.img')
            self.assertEqual(dest.read_bytes(), payload)
            self.assertEqual(got_sha, hashlib.sha256(payload).hexdigest())

            # Mismatched digest is strictly rejected
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                tablet.extract_woa_uefi_zip(zip_path, '0' * 64, tmp_dir / 'bad.img')

            # stage_woa_files stages bundled WoaChainload.efi, custom UniXNU.efi, and local woa_uefi + .sha256 sidecar
            fake_efi = tmp_dir / 'WoaChainload.efi'
            fake_efi.write_bytes(b'MZ-FAKE-EFI')
            fake_unixnu = tmp_dir / 'UniXNU.efi'
            fake_unixnu.write_bytes(b'MZ-FAKE-UNIXNU')
            esp_root = tmp_dir / 'esp'
            esp_root.mkdir()
            inst = object.__new__(tablet.TabletInstaller)
            inst.args = argparse.Namespace(layout='android-macos-windows', woa_uefi=str(dest))
            inst.work = tmp_dir / 'work'
            with mock.patch.object(tablet, 'WOA_CHAINLOAD_BUNDLED', fake_efi), \
                 mock.patch.object(tablet, 'WOA_UNIXNU_BUNDLED', fake_unixnu):
                inst.stage_woa_files(esp_root)
            self.assertEqual((esp_root / 'EFI/UniXNU/WoaChainload.efi').read_bytes(), b'MZ-FAKE-EFI')
            self.assertEqual((esp_root / 'EFI/UniXNU/UniXNU.efi').read_bytes(), b'MZ-FAKE-UNIXNU')
            self.assertEqual((esp_root / 'EFI/Erhai/erhai-woa-uefi.img').read_bytes(), payload)
            self.assertEqual(
                (esp_root / 'EFI/Erhai/erhai-woa-uefi.sha256').read_text(),
                f'{got_sha}  erhai-woa-uefi.img\n',
            )

    def test_installer_build_version_key_includes_woa_and_url(self):
        mod = runpy.run_path(str(REPO / 'tools/installer-build'))
        base = mod['installer_version'](900)
        with tempfile.TemporaryDirectory() as tmp:
            efi = Path(tmp) / 'WoaChainload.efi'
            efi.write_bytes(b'MZ-ONE')
            with_efi = mod['installer_version'](900, woa_chainload=efi)
            unixnu = Path(tmp) / 'UniXNU.efi'
            unixnu.write_bytes(b'MZ-UNIXNU')
            with_unixnu = mod['installer_version'](900, woa_unixnu_efi=unixnu)
            with_url = mod['installer_version'](900, installer_url='https://example.invalid/installer.img')
            with_all = mod['installer_version'](900, woa_chainload=efi, woa_unixnu_efi=unixnu,
                                                installer_url='https://example.invalid/installer.img')
            self.assertEqual(len({base, with_efi, with_unixnu, with_url, with_all}), 5)

    def test_installed_layout_and_modes_recognize_windows_macos(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fake_boot = tmp_dir / 'live-boot_a.img'
            fake_boot.write_bytes(b'BOOT')
            for existing, expected_layout in (
                ('windows-macos', 'android-macos-windows'),
                ('linux-windows-macos', 'android-linux-macos-windows'),
            ):
                inst = object.__new__(tablet.TabletInstaller)
                inst.existing = existing
                inst.work = tmp_dir
                inst.inspect_boot = mock.MagicMock(return_value=(None, {'have_android': True}))
                inst.can_give = mock.MagicMock(return_value=None)
                self.assertEqual(inst.installed_layout(), expected_layout)
                esp = {'version': {'version': '1.3.0'}, 'identity': b'id', 'state': None, 'android': True}
                found_modes = inst.modes(esp)
                self.assertIn('deploy-windows', found_modes)
                self.assertIn('update', found_modes)
                self.assertIn('reinstall-macos', found_modes)


if __name__ == '__main__':
    unittest.main()
