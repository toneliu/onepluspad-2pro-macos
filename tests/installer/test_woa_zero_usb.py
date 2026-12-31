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

    def test_discover_gpt_targets_and_lan_sha_verify(self):
        import hashlib
        import io
        import json as _json

        tbl = _stock_table(next(k for k in layout.VARIANTS if '2409' in k.lower()))
        with_pe = layout.plan(tbl, 'android-linux-macos-windows', 0, winpe_gib=8)
        with_pe.parts = [
            layout.Partition(p.number, p.first, p.last, p.name, p.kind, f'{p.number:08d}-1111-2222-3333-444444444444', p.flags)
            for p in with_pe.parts
        ]

        def render_sgdisk(table):
            pr_lines = [
                f'Disk /dev/sda: {table.sectors} sectors, 474.7 GiB',
                'Sector size (logical/physical): 4096/4096 bytes',
                f'Disk identifier (GUID): {table.guid}',
                'First usable sector is 6, last usable sector is ' + str(table.last),
                'Number  Start (sector)    End (sector)  Size       Code  Name',
            ]
            infos = {}
            for p in table.parts:
                pr_lines.append(f'  {p.number:2d}  {p.first:12d}  {p.last:12d}  1.0 GiB  0700  {p.name}')
                infos[p.number] = (
                    f'Partition GUID code: {p.kind} (Test)\n'
                    f'Partition unique GUID: {p.guid}\n'
                    f'Attribute flags: {p.flags}\n'
                    f"Partition name: '{p.name}'\n"
                )
            return '\n'.join(pr_lines) + '\n', infos

        pr_text, info_map = render_sgdisk(with_pe)

        def fake_sgdisk(cmd, text=True):
            if '--print' in cmd:
                return pr_text
            n = int(cmd[1].split('=', 1)[1])
            return info_map[n]

        got = woa_zero_usb.discover_gpt_targets('/dev/sda', runner=fake_sgdisk)
        self.assertEqual(got['disk_guid'], DISK_GUID)
        self.assertTrue(got['win_dev'].startswith('/dev/sda'))
        self.assertTrue(got['esp_dev'].startswith('/dev/sda'))
        self.assertIsNotNone(got['winpe_dev'])
        self.assertIsNotNone(got['winpe_first_lba'])

        # Fail closed when disk has no Windows partition
        no_win = layout.plan(tbl, 'android-macos', 0)
        no_win.parts = [
            layout.Partition(p.number, p.first, p.last, p.name, p.kind, f'{p.number:08d}-1111-2222-3333-444444444444', p.flags)
            for p in no_win.parts
        ]
        pr2, info2 = render_sgdisk(no_win)
        with self.assertRaises(ValueError):
            woa_zero_usb.discover_gpt_targets(
                '/dev/sda',
                runner=lambda cmd, text=True: pr2 if '--print' in cmd else info2[int(cmd[1].split('=', 1)[1])],
            )

        # LAN HTTP pull verifies SHA-256 and rejects mismatch cleanly
        wim_bytes = b'MSWIM\x00\x00\x00FAKE_ESD'
        drv_bytes = b';test-inf'
        payloads = {
            '/manifest.json': _json.dumps({'files': [
                {'rel': 'sources/install.esd', 'sha256': hashlib.sha256(wim_bytes).hexdigest()},
                {'rel': 'ErhaiPack/Erhai-WoA-Drivers-Standard/Drivers/a.inf', 'sha256': hashlib.sha256(drv_bytes).hexdigest()},
            ]}).encode(),
            '/sources/install.esd': wim_bytes,
            '/ErhaiPack/Erhai-WoA-Drivers-Standard/Drivers/a.inf': drv_bytes,
        }

        def fake_urlopen(req, timeout=30):
            url = req if isinstance(req, str) else req.full_url
            path = '/' + url.split('://', 1)[1].split('/', 1)[1]
            return io.BytesIO(payloads[path])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            esp = root / 'esp'
            ran = []
            res = woa_zero_usb.direct_apply(
                source='http://192.168.1.10:18080',
                win_dev='/dev/sda19', esp_mount=esp,
                disk_guid=DISK_GUID, esp_part_guid=ESP_GUID, win_part_guid=WIN_GUID,
                runner=lambda cmd, check=True: ran.append(cmd),
                opener=fake_urlopen,
            )
            self.assertEqual(res['lan_wim_fetched'], 'sources/install.esd')
            self.assertEqual(res['lan_driver_files_fetched'], 1)

            # Corrupt driver payload must raise ValueError and leave no .partial file
            payloads['/ErhaiPack/Erhai-WoA-Drivers-Standard/Drivers/a.inf'] = b'TAMPERED'
            with self.assertRaises(ValueError):
                woa_zero_usb.fetch_lan_entries(
                    'http://192.168.1.10:18080', root / 'bad',
                    prefix='ErhaiPack/Erhai-WoA-Drivers-Standard/', opener=fake_urlopen,
                )
            self.assertFalse((root / 'bad/ErhaiPack/Erhai-WoA-Drivers-Standard/Drivers/a.inf.partial').exists())

    def test_udp_lan_discovery_beacon_roundtrip(self):
        import json as _json
        import socket as _socket

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'sources').mkdir()
            (root / 'sources/install.esd').write_bytes(b'MSWIM\x00\x00\x00')
            (root / 'sources/boot.wim').write_bytes(b'MSWIM\x00\x00\x00')
            manifest = DEPLOY.build_lan_manifest(root)
            raw = DEPLOY.build_discovery_payload(root, manifest, 'http://192.168.1.99:18080')
            parsed = woa_zero_usb.parse_discovery_packet(raw)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed['url'], 'http://192.168.1.99:18080')
            self.assertEqual(parsed['files'], 2)
            self.assertTrue(parsed['has_esd'])
            self.assertTrue(parsed['has_winpe'])

            # Invalid packets must be ignored cleanly
            self.assertIsNone(woa_zero_usb.parse_discovery_packet(b'not-json'))
            self.assertIsNone(woa_zero_usb.parse_discovery_packet(_json.dumps({'proto': 'wrong', 'url': 'http://x'}).encode()))
            self.assertIsNone(woa_zero_usb.parse_discovery_packet(_json.dumps({'proto': DEPLOY.WOA_DISCOVERY_PROTO, 'url': 'ftp://x'}).encode()))

            # Live loopback beacon responder test on ephemeral port
            probe_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            probe_sock.bind(('127.0.0.1', 0))
            port = probe_sock.getsockname()[1]
            probe_sock.close()
            stop, thread = DEPLOY._start_discovery_beacon(raw, port=port)
            try:
                if thread is not None:
                    with _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM) as cli:
                        cli.settimeout(1.0)
                        cli.sendto(DEPLOY.WOA_DISCOVERY_QUERY, ('127.0.0.1', port))
                        reply, _ = cli.recvfrom(2048)
                    self.assertEqual(woa_zero_usb.parse_discovery_packet(reply)['url'], 'http://192.168.1.99:18080')
            finally:
                stop.set()
                if thread is not None:
                    thread.join(timeout=1.0)

    def test_setup_server_deploy_windows_wiring(self):
        import types
        sys.path.insert(0, str(REPO / 'tools/installer'))
        import setup_server

        # Confirm STEPS includes deploy-windows
        self.assertIn('deploy-windows', setup_server.STEPS)
        self.assertEqual(setup_server.STEPS['deploy-windows'], ('check', 'download', 'assemble', 'boot'))

        # Verify modes() exposes deploy-windows when windows is installed and not stopped
        import tablet
        fake_inst = object.__new__(tablet.TabletInstaller)
        fake_inst.existing = ('macos', 'windows')
        fake_inst.installed_layout = lambda: 'android-macos-windows'
        modes = fake_inst.modes({'version': {'version': '1.0'}, 'identity': {'x': 1}, 'android': True})
        self.assertIn('deploy-windows', modes)
        self.assertEqual(modes[1], 'deploy-windows')

        # Verify setup_server rejects stage-winpe when no winpe partition exists
        sent = []
        srv = setup_server.Server(lambda line: sent.append(line))
        srv.probe = types.SimpleNamespace(
            table=types.SimpleNamespace(parts=[types.SimpleNamespace(name='windows')]),
        )
        srv.history.append({'screen': 'woa_deploy', 'servers': []})
        srv.mark = lambda: None
        srv.yield_to_host = lambda: False
        srv.dispatch({'action': 'woa_deploy_start', 'scheme': 'stage-winpe', 'url': 'http://192.168.1.10:18080'})
        import json as _json
        last = _json.loads(sent[-1])
        self.assertEqual(last['screen'], 'woa_deploy')
        self.assertEqual(last['error'], 'need_winpe')

        # Verify bad URL rejected cleanly
        srv.dispatch({'action': 'woa_deploy_start', 'scheme': 'direct-apply', 'url': 'ftp://bad'})
        last = _json.loads(sent[-1])
        self.assertEqual(last['error'], 'bad_url')

        # Verify download_bytes() returns 3 GiB for deploy-windows
        srv.mode = 'deploy-windows'
        self.assertEqual(srv.download_bytes(), 3 * layout.GIB)

        # Verify back() after a failed deploy-windows run resets progress and resends woa_deploy
        srv.progress = srv.new_progress()
        srv.history.append({'screen': 'woa_deploy', 'servers': [], 'has_winpe': False, 'scheme': 'direct-apply', 'url': '', 'error': None})
        srv.back()
        self.assertIsNone(srv.progress)
        self.assertEqual(_json.loads(sent[-1])['screen'], 'woa_deploy')


if __name__ == '__main__':
    unittest.main()
