# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Unit tests for dual zero-USB Windows 11 ARM64 installation (Scheme 1 + Scheme 2 + Hybrid)."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tools/installer'))
sys.path.insert(0, str(REPO / 'tools/woa-deploy'))

import layout  # noqa: E402
import bcd_hive  # noqa: E402
import woa_zero_usb  # noqa: E402

_DEPLOY_SPEC = importlib.util.spec_from_file_location('deploy_win11_arm64', REPO / 'tools/woa-deploy/deploy_win11_arm64.py')
DEPLOY = importlib.util.module_from_spec(_DEPLOY_SPEC)
assert _DEPLOY_SPEC and _DEPLOY_SPEC.loader
_DEPLOY_SPEC.loader.exec_module(DEPLOY)

DISK_GUID = '11111111-2222-3333-4444-555555555555'
ESP_GUID = '22222222-3333-4444-5555-666666666666'
WIN_GUID = '33333333-4444-5555-6666-777777777777'
WINPE_GUID = '44444444-5555-6666-7777-888888888888'


def _stock_table(model=layout.DEFAULT_MODEL):
    parts = [layout.Partition(p['number'], p['first'], p['last'], p['name'], p['type'], '') for p in layout.protected(model)]
    parts.append(layout.Partition(15, parts[-1].last + 1, layout.CFG['last_usable_lba'], 'userdata', layout.ANDROID, ''))
    return layout.Table(layout.CFG['disk_sectors'], layout.CFG['last_usable_lba'], DISK_GUID, parts)


class TestWoaZeroUsb(unittest.TestCase):
    def test_winpe_partition_layout_variants_and_guards(self):
        tbl = _stock_table(next(k for k in layout.VARIANTS if '2409' in k.lower()))
        for lay in ('macos-windows', 'android-macos-windows', 'android-linux-macos-windows'):
            planned = layout.plan(tbl, lay, 0, winpe_gib=8)
            names = [p.name for p in planned.parts]
            self.assertIn(layout.WINPE_NAME, names)
            self.assertLess(names.index(layout.WINPE_NAME), names.index(layout.WINDOWS_NAME))
            self.assertEqual(planned.part(layout.WINPE_NAME).size, 8 * layout.GIB)
            self.assertEqual(planned.part(layout.WINPE_NAME).kind, layout.WINDOWS)
            self.assertIn('windows', layout.validate(planned))

        # winpe_gib < 4 must fail
        with self.assertRaises(ValueError):
            layout.plan(tbl, 'android-macos-windows', 0, winpe_gib=2)

        # winpe_gib on non-Windows layout must fail
        with self.assertRaises(ValueError):
            layout.plan(tbl, 'android-macos', 0, winpe_gib=8)

        # Default (winpe_gib=None) preserves exact non-winpe layouts
        plain = layout.plan(tbl, 'android-linux-macos-windows', 0)
        self.assertNotIn(layout.WINPE_NAME, [p.name for p in plain.parts])

        mkfs = layout.mkfs_winpe(12345, '/dev/sda18')
        self.assertEqual(mkfs[:4], ['mkfs.fat', '-F', '32', '-S'])
        self.assertIn('WINPE', mkfs)

    def test_bcd_hive_build_verify_dual_and_patch(self):
        raw = bcd_hive.build_uefi_bcd_hive(DISK_GUID, ESP_GUID, DISK_GUID, WIN_GUID, testsigning=False)
        info = bcd_hive.verify_bcd_hive(raw)
        self.assertEqual(info['root'], 'BCD00000000')
        self.assertIn(bcd_hive.BOOTMGR_GUID, info['objects'])
        self.assertIn(bcd_hive.DEFAULT_OSLOADER_GUID, info['objects'])
        self.assertEqual(info['objects'][bcd_hive.BOOTMGR_GUID]['device']['part_guid'], ESP_GUID.upper())
        self.assertEqual(info['objects'][bcd_hive.DEFAULT_OSLOADER_GUID]['device']['part_guid'], WIN_GUID.upper())
        self.assertNotIn('16000049', info['objects'][bcd_hive.DEFAULT_OSLOADER_GUID]['elements'])

        # Dual-entry with WinPE fallback + testsigning enabled
        raw_dual = bcd_hive.build_uefi_bcd_hive(
            DISK_GUID, ESP_GUID, DISK_GUID, WIN_GUID,
            testsigning=True, winpe_part_guid=WINPE_GUID,
        )
        info_dual = bcd_hive.verify_bcd_hive(raw_dual)
        self.assertIn(bcd_hive.DEFAULT_WINPE_GUID, info_dual['objects'])
        self.assertEqual(info_dual['objects'][bcd_hive.DEFAULT_WINPE_GUID]['device']['part_guid'], WINPE_GUID.upper())
        self.assertIn('16000049', info_dual['objects'][bcd_hive.DEFAULT_OSLOADER_GUID]['elements'])

        # Template GUID patch updates GUID and recomputes valid checksum
        new_disk = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        new_win = '99999999-8888-7777-6666-555555555555'
        patched = bcd_hive.patch_bcd_template(raw, DISK_GUID, new_disk, WIN_GUID, new_win)
        info_p = bcd_hive.verify_bcd_hive(patched)
        self.assertEqual(info_p['objects'][bcd_hive.DEFAULT_OSLOADER_GUID]['device']['disk_guid'], new_disk.upper())
        self.assertEqual(info_p['objects'][bcd_hive.DEFAULT_OSLOADER_GUID]['device']['part_guid'], new_win.upper())

        # Corrupt checksum must fail verification
        corrupt = bytearray(raw)
        corrupt[0x1FC] ^= 0xFF
        with self.assertRaises(ValueError):
            bcd_hive.verify_bcd_hive(bytes(corrupt))

    def test_zero_usb_dry_run_and_mocked_exec(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / 'esp'
            wim = root / 'install.esd'
            wim.write_bytes(b'MSWIM\x00\x00\x00')
            src = root / 'winpe-src'
            (src / 'sources').mkdir(parents=True)
            (src / 'sources/install.esd').write_bytes(b'MSWIM\x00\x00\x00')
            (src / 'extra.iso').write_bytes(b'ISO')
            drv = root / 'Erhai-WoA-Drivers-Standard'
            (drv / 'Drivers').mkdir(parents=True)
            (drv / 'Drivers/a.inf').write_text(';inf')

            # Dry-run checks for all 3 modes
            self.assertEqual(woa_zero_usb.main([
                'stage-winpe', '--source', str(src), '--winpe-dev', '/dev/sda18', '--dry-run',
            ]), 0)
            self.assertEqual(woa_zero_usb.main([
                'direct-apply', '--wim', str(wim), '--win-dev', '/dev/sda19', '--esp-mount', str(esp),
                '--disk-guid', DISK_GUID, '--esp-part-guid', ESP_GUID, '--win-part-guid', WIN_GUID, '--dry-run',
            ]), 0)
            self.assertEqual(woa_zero_usb.main([
                'install-both', '--source', str(src), '--wim', str(wim), '--win-dev', '/dev/sda19',
                '--winpe-dev', '/dev/sda18', '--esp-mount', str(esp),
                '--disk-guid', DISK_GUID, '--esp-part-guid', ESP_GUID,
                '--win-part-guid', WIN_GUID, '--winpe-part-guid', WINPE_GUID, '--dry-run',
            ]), 0)

            # Mocked execution verifies exact commands and generated BCD hive
            ran = []

            def fake_run(cmd, check=True):
                ran.append(cmd)

            res = woa_zero_usb.direct_apply(
                wim=str(wim), win_dev='/dev/sda19', esp_mount=esp,
                disk_guid=DISK_GUID, esp_part_guid=ESP_GUID, win_part_guid=WIN_GUID,
                drivers_dir=str(drv), runner=fake_run,
            )
            self.assertEqual(res['bcd_verified']['root'], 'BCD00000000')
            self.assertTrue((esp / 'EFI/Microsoft/Boot/BCD').is_file())
            self.assertEqual(ran[0], ['mkntfs', '-Q', '-L', 'Windows', '-s', '4096', '/dev/sda19'])
            self.assertEqual(ran[1][:3], ['wimlib-imagex', 'apply', str(wim)])
            self.assertEqual(ran[2][:3], ['wimlib-imagex', 'extract', str(wim)])
            self.assertTrue(any(c[0] == 'ntfs-3g' for c in ran))

            # serve-lan manifest helper skips .iso files
            man = DEPLOY.build_lan_manifest(src)
            rels = [f['rel'] for f in man['files']]
            self.assertEqual(rels, ['sources/install.esd'])


if __name__ == '__main__':
    unittest.main()
