# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Static regression test ensuring boot/installer/ui/ui.c preserves 4-OS LVGL geometry and OPD2409 branding."""
from __future__ import annotations

from pathlib import Path
import re
import runpy
import unittest

REPO = Path(__file__).resolve().parents[2]
UI_C = REPO / 'boot/installer/ui/ui.c'
LAYOUTS = runpy.run_path(str(REPO / 'boot/menu/config.py'))['LAYOUTS']


class TestUi4OsInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = UI_C.read_text(encoding='utf-8')

    def test_four_partition_editor_capacity(self):
        self.assertIn('share[4];', self.src)
        self.assertIn('part_bar[4]', self.src)
        self.assertIn('divider[3]', self.src)
        self.assertIn('part_number[4]', self.src)
        self.assertIn('part_range[4]', self.src)
        self.assertIn('if (shares == 4 ||', self.src)
        self.assertIn('shares - 1', self.src)

    def test_three_by_three_card_grid_geometry(self):
        self.assertIn('int gap_x = (cols == 3) ? 56 : 72;', self.src)
        self.assertIn('int cw = (cols == 3) ? 960 : 1460;', self.src)
        self.assertIn('int ch = (cols == 3) ? 350 : 520;', self.src)
        self.assertIn('int gap_y = (cols == 3) ? 32 : 56;', self.src)
        self.assertIn('int pad_x = (cols == 3) ? 48 : 64;', self.src)
        self.assertIn('int bh = (cols == 3) ? 52 : 64;', self.src)

    def test_opd2409_branding(self):
        self.assertIn('!strcmp(device_model, "OPD2409") ? "OPPO Pad 4 Pro" : T(S_PRODUCT)', self.src)

    def test_all_layout_systems_named_and_colored(self):
        all_systems = sorted({s for parts in LAYOUTS.values() for s in parts})
        self.assertIn('windows', all_systems)
        names_match = re.search(r'SYSTEM_NAMES\[\]\s*=\s*\{(.*?)\};', self.src, re.DOTALL)
        self.assertIsNotNone(names_match)
        names_block = names_match.group(1)
        color_match = re.search(r'part_color\(const char \*id\)\s*\{(.*?)\n\}', self.src, re.DOTALL)
        self.assertIsNotNone(color_match)
        color_block = color_match.group(1)
        for sys_id in all_systems:
            self.assertIn(f'"{sys_id}"', names_block, f'Missing SYSTEM_NAMES entry for {sys_id}')
            self.assertIn(f'"{sys_id}"', color_block, f'Missing part_color entry for {sys_id}')

    def test_layout_count_supported(self):
        m = re.search(r'#define\s+MAX_LAYOUTS\s+(\d+)', self.src)
        if m:
            self.assertGreaterEqual(int(m.group(1)), len(LAYOUTS))
        self.assertGreaterEqual(len(LAYOUTS), 7)

    def test_windows_data_and_woa_status_ui(self):
        self.assertIn('"windows_data"', self.src)
        self.assertIn('jstr(dev, "woa_status")', self.src)
        self.assertIn('S_WOA_BOOT', self.src)
        self.assertIn('S_WOA_PENDING_WINPE', self.src)
        self.assertIn('Android、Ubuntu 和 Windows', self.src)

    def test_woa_deploy_zero_usb_wizard_ui(self):
        self.assertIn('"deploy-windows"', self.src)
        self.assertIn('build_woa_deploy', self.src)
        self.assertIn('"woa_deploy"', self.src)
        self.assertIn('"woa_scan"', self.src)
        self.assertIn('"woa_deploy_start"', self.src)
        self.assertIn('#define FIELD_MAX 256', self.src)
        self.assertIn('n_modes >= 5 ? 156 : 190', self.src)
        self.assertIn('部署 Windows（免 U 盘）', self.src)
        self.assertNotIn('INSTALL_WIN11.cmd', self.src)


if __name__ == '__main__':
    unittest.main()
