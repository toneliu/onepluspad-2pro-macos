#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Pure-Python UEFI GPT BCD Windows Registry hive (regf/hbin) builder, patcher, and verifier.

Zero external dependencies. Used by woa_zero_usb.py (Scheme 2 zero-USB direct apply)
to generate EFI/Microsoft/Boot/BCD pointing at the live tablet GPT GUIDs without needing WinPE.

All outputs are marked hardware_tested=false until verified on real OPD2409/OPD2413 hardware.
"""
from __future__ import annotations

import struct
import uuid

BOOTMGR_GUID = '{9dea862c-5cdd-4e70-acc1-f32b344d4795}'
DEFAULT_OSLOADER_GUID = '{a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}'
DEFAULT_WINPE_GUID = '{b5a30fa2-3d06-4e9f-b5f4-a01df9d1fcbb}'

REG_SZ = 1
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7

# Standard self-relative SECURITY_DESCRIPTOR granting SYSTEM (S-1-5-18) and Administrators full access.
_MINIMAL_SD = (
    b'\x01\x00\x04\x80\x44\x00\x00\x00\x50\x00\x00\x00\x00\x00\x00\x00\x14\x00\x00\x00'
    b'\x02\x00\x30\x00\x02\x00\x00\x00\x00\x00\x14\x00\xff\x01\x0f\x00\x01\x01\x00\x00'
    b'\x00\x00\x00\x05\x12\x00\x00\x00\x00\x00\x18\x00\xff\x01\x0f\x00\x01\x02\x00\x00'
    b'\x00\x00\x00\x05\x20\x00\x00\x00\x20\x02\x00\x00\x01\x01\x00\x00\x00\x00\x00\x05'
    b'\x12\x00\x00\x00\x01\x02\x00\x00\x00\x00\x00\x05\x20\x00\x00\x00\x20\x02\x00\x00'
)


def _norm_guid_str(g: str) -> str:
    return '{' + str(uuid.UUID(g.strip().strip('{}'))).lower() + '}'


def guid_bytes_le(g: str) -> bytes:
    """Return Windows mixed-endian 16-byte GUID representation."""
    return uuid.UUID(g.strip().strip('{}')).bytes_le


def regf_checksum(header_512: bytes) -> int:
    if len(header_512) < 508:
        raise ValueError('regf header shorter than 508 bytes')
    acc = 0
    for off in range(0, 508, 4):
        acc ^= struct.unpack_from('<I', header_512, off)[0]
    if acc == 0xFFFFFFFF:
        return 0xFFFFFFFE
    if acc == 0x00000000:
        return 0x00000001
    return acc


def encode_gpt_partition_device(disk_guid: str, part_guid: str) -> bytes:
    """Encode an 88-byte BcdDevicePartitionData locator for a GPT partition."""
    d_bytes = guid_bytes_le(disk_guid)
    p_bytes = guid_bytes_le(part_guid)
    buf = bytearray(88)
    # 0x00..0x10: Additional options GUID (zero)
    struct.pack_into('<IIII', buf, 0x10, 6, 0, 0x48, 0)  # type=PARTITION(6), flags=0, size=0x48
    struct.pack_into('<II', buf, 0x20, 0, 0)             # partition_type=GPT(0)
    buf[0x28:0x38] = p_bytes
    struct.pack_into('<II', buf, 0x38, 0, 0)             # disk_type=GPT(0)
    buf[0x40:0x50] = d_bytes
    return bytes(buf)


def _enc_sz(text: str) -> bytes:
    return (text + '\x00').encode('utf-16le')


def _enc_multi_sz(items: list[str]) -> bytes:
    return ('\x00'.join(items) + '\x00\x00').encode('utf-16le')


def _enc_dword(val: int) -> bytes:
    return struct.pack('<I', val & 0xFFFFFFFF)


class _HiveBuilder:
    def __init__(self) -> None:
        self._buf = bytearray()
        # Allocate single sk cell referenced by every nk node.
        self._sk_off = self._alloc_sk()

    def _align8(self, n: int) -> int:
        return (n + 7) & ~7

    def _alloc_cell(self, payload: bytes) -> int:
        off = len(self._buf)
        size = self._align8(4 + len(payload))
        self._buf.extend(struct.pack('<i', -size))
        self._buf.extend(payload)
        pad = size - 4 - len(payload)
        if pad:
            self._buf.extend(b'\x00' * pad)
        return 0x20 + off

    def _alloc_sk(self) -> int:
        sk_hdr = struct.pack('<2sHIIII', b'sk', 0, 0x20, 0x20, 1, len(_MINIMAL_SD))
        off = self._alloc_cell(sk_hdr + _MINIMAL_SD)
        # Self-link flink/blink to itself (file offset relative to hbin start = off).
        pos = off - 0x20 + 4
        struct.pack_into('<II', self._buf, pos + 4, off, off)
        return off

    def _alloc_data(self, data: bytes) -> tuple[int, int]:
        if len(data) <= 4:
            padded = data + b'\x00' * (4 - len(data))
            return (len(data) | 0x80000000), struct.unpack('<I', padded)[0]
        return len(data), self._alloc_cell(data)

    def _alloc_vk(self, name: str, vtype: int, data: bytes) -> int:
        name_b = name.encode('ascii')
        dlen, doff = self._alloc_data(data)
        vk = struct.pack('<2sHIIIHH', b'vk', len(name_b), dlen, doff, vtype, 1, 0) + name_b
        return self._alloc_cell(vk)

    def _alloc_values_list(self, vk_offs: list[int]) -> int:
        if not vk_offs:
            return 0xFFFFFFFF
        return self._alloc_cell(struct.pack(f'<{len(vk_offs)}I', *vk_offs))

    def _alloc_lf_list(self, entries: list[tuple[str, int]]) -> int:
        if not entries:
            return 0xFFFFFFFF
        entries = sorted(entries, key=lambda item: item[0].lower())
        parts = [struct.pack('<2sH', b'lf', len(entries))]
        for name, nk_off in entries:
            hint = name.encode('ascii')[:4].ljust(4, b'\x00')
            parts.append(struct.pack('<I4s', nk_off, hint))
        return self._alloc_cell(b''.join(parts))

    def add_key(self, name: str, parent_off: int, values: list[tuple[str, int, bytes]],
                children: list[dict], *, is_root: bool = False) -> tuple[int, int]:
        # Create placeholder nk first so children know their parent offset.
        name_b = name.encode('ascii')
        nk_off = self._alloc_cell(bytes(76 + len(name_b)))

        vk_offs = [self._alloc_vk(vn, vt, vd) for vn, vt, vd in values]
        vlist_off = self._alloc_values_list(vk_offs)
        max_vname = max((len(vn) for vn, _, _ in values), default=0)
        max_vdata = max((len(vd) for _, _, vd in values), default=0)

        child_entries: list[tuple[str, int]] = []
        for ch in children:
            c_off, _ = self.add_key(ch['name'], nk_off, ch.get('values', ()), ch.get('children', ()))
            child_entries.append((ch['name'], c_off))
        slist_off = self._alloc_lf_list(child_entries)
        max_sname = max((len(cn) for cn, _ in child_entries), default=0)

        flags = 0x002C if is_root else 0x0020
        nk_buf = bytearray(76 + len(name_b))
        struct.pack_into('<2sH', nk_buf, 0x00, b'nk', flags)
        struct.pack_into('<Q', nk_buf, 0x04, 0)                    # last write time
        struct.pack_into('<I', nk_buf, 0x0C, 0)                    # access bits
        struct.pack_into('<I', nk_buf, 0x10, parent_off)           # parent
        struct.pack_into('<I', nk_buf, 0x14, len(child_entries))   # num subkeys
        struct.pack_into('<I', nk_buf, 0x18, 0)                    # num volatile subkeys
        struct.pack_into('<I', nk_buf, 0x1C, slist_off)            # subkeys list offset
        struct.pack_into('<I', nk_buf, 0x20, 0xFFFFFFFF)           # volatile subkeys list
        struct.pack_into('<I', nk_buf, 0x24, len(vk_offs))         # num values
        struct.pack_into('<I', nk_buf, 0x28, vlist_off)            # values list offset
        struct.pack_into('<I', nk_buf, 0x2C, self._sk_off)         # security offset
        struct.pack_into('<I', nk_buf, 0x30, 0xFFFFFFFF)           # class name offset
        struct.pack_into('<I', nk_buf, 0x34, max_sname * 2)        # max subkey name len
        struct.pack_into('<I', nk_buf, 0x38, 0)                    # max subkey class len
        struct.pack_into('<I', nk_buf, 0x3C, max_vname * 2)        # max value name len
        struct.pack_into('<I', nk_buf, 0x40, max_vdata)            # max value data len
        struct.pack_into('<I', nk_buf, 0x44, 0)                    # work var
        struct.pack_into('<HH', nk_buf, 0x48, len(name_b), 0)      # name len, class len
        nk_buf[0x4C:] = name_b

        pos = nk_off - 0x20 + 4
        self._buf[pos:pos + len(nk_buf)] = nk_buf
        return nk_off, len(nk_buf)

    def finalize(self, root_tree: dict) -> bytes:
        root_off, _ = self.add_key(
            root_tree['name'], 0xFFFFFFFF, root_tree.get('values', ()), root_tree.get('children', ()), is_root=True
        )
        # Pad hbin payload to 4096-byte page boundary with a free cell if room >= 4.
        raw_len = 0x20 + len(self._buf)
        hbin_size = (raw_len + 4095) & ~4095
        rem = hbin_size - raw_len
        if rem >= 4:
            self._buf.extend(struct.pack('<i', rem))
            self._buf.extend(b'\x00' * (rem - 4))
        elif rem:
            self._buf.extend(b'\x00' * rem)

        hbin = bytearray(0x20)
        struct.pack_into('<4sII', hbin, 0x00, b'hbin', 0, hbin_size)
        hbin.extend(self._buf)

        hdr = bytearray(4096)
        struct.pack_into('<4sIIQIIII', hdr, 0x00, b'regf', 1, 1, 0, 1, 5, 0, 1)
        struct.pack_into('<III', hdr, 0x24, root_off, hbin_size, 1)
        fn = 'BCD'.encode('utf-16le')
        hdr[0x30:0x30 + len(fn)] = fn
        ck = regf_checksum(bytes(hdr[:512]))
        struct.pack_into('<I', hdr, 0x1FC, ck)
        return bytes(hdr) + bytes(hbin)


def _bcd_element(elem_id: str, vtype: int, data: bytes) -> dict:
    return {'name': elem_id, 'values': [('Element', vtype, data)]}


def _bcd_object(obj_guid: str, obj_type: int, elements: list[dict]) -> dict:
    return {
        'name': _norm_guid_str(obj_guid),
        'children': [
            {'name': 'Description', 'values': [('Type', REG_DWORD, _enc_dword(obj_type))]},
            {'name': 'Elements', 'children': elements},
        ],
    }


def build_uefi_bcd_hive(
    esp_disk_guid: str,
    esp_part_guid: str,
    win_disk_guid: str,
    win_part_guid: str,
    *,
    osloader_guid: str = DEFAULT_OSLOADER_GUID,
    locale: str = 'zh-CN',
    testsigning: bool = False,
    winpe_part_guid: str | None = None,
    winpe_loader_guid: str = DEFAULT_WINPE_GUID,
) -> bytes:
    """Build a complete UEFI GPT BCD hive targeting Windows 11 ARM64 (+ optional local WinPE fallback)."""
    os_guid = _norm_guid_str(osloader_guid)
    esp_dev = encode_gpt_partition_device(esp_disk_guid, esp_part_guid)
    win_dev = encode_gpt_partition_device(win_disk_guid, win_part_guid)

    display_order = [os_guid]
    timeout = 0
    objects = []

    os_elements = [
        _bcd_element('11000001', REG_BINARY, win_dev),
        _bcd_element('12000002', REG_SZ, _enc_sz(r'\Windows\system32\winload.efi')),
        _bcd_element('12000004', REG_SZ, _enc_sz('Windows 11 ARM64')),
        _bcd_element('12000005', REG_SZ, _enc_sz(locale)),
        _bcd_element('21000001', REG_BINARY, win_dev),
        _bcd_element('22000002', REG_SZ, _enc_sz(r'\Windows')),
        _bcd_element('25000020', REG_BINARY, struct.pack('<Q', 0)),  # nx = OptIn
    ]
    if testsigning:
        os_elements.append(_bcd_element('16000049', REG_BINARY, b'\x01'))
    objects.append(_bcd_object(os_guid, 0x10200003, os_elements))

    if winpe_part_guid:
        pe_guid = _norm_guid_str(winpe_loader_guid)
        pe_dev = encode_gpt_partition_device(win_disk_guid, winpe_part_guid)
        display_order.append(pe_guid)
        timeout = 5
        objects.append(_bcd_object(pe_guid, 0x10200003, [
            _bcd_element('11000001', REG_BINARY, pe_dev),
            _bcd_element('12000002', REG_SZ, _enc_sz(r'\EFI\BOOT\BOOTAA64.EFI')),
            _bcd_element('12000004', REG_SZ, _enc_sz('WinPE Recovery (Internal)')),
            _bcd_element('12000005', REG_SZ, _enc_sz(locale)),
        ]))

    bootmgr_elements = [
        _bcd_element('11000001', REG_BINARY, esp_dev),
        _bcd_element('12000002', REG_SZ, _enc_sz(r'\EFI\Microsoft\Boot\bootmgfw.efi')),
        _bcd_element('12000004', REG_SZ, _enc_sz('Windows Boot Manager')),
        _bcd_element('12000005', REG_SZ, _enc_sz(locale)),
        _bcd_element('23000003', REG_SZ, _enc_sz(os_guid)),
        _bcd_element('24000001', REG_MULTI_SZ, _enc_multi_sz(display_order)),
        _bcd_element('25000004', REG_BINARY, struct.pack('<Q', timeout)),
    ]
    objects.insert(0, _bcd_object(BOOTMGR_GUID, 0x10100002, bootmgr_elements))

    root = {
        'name': 'BCD00000000',
        'children': [
            {
                'name': 'Description',
                'values': [
                    ('KeyName', REG_SZ, _enc_sz('BCD00000000')),
                    ('System', REG_DWORD, _enc_dword(1)),
                    ('TreatAsSystem', REG_DWORD, _enc_dword(1)),
                ],
            },
            {'name': 'Objects', 'children': objects},
        ],
    }
    return _HiveBuilder().finalize(root)


def patch_bcd_template(raw_bcd: bytes, old_disk_guid: str, new_disk_guid: str,
                       old_part_guid: str, new_part_guid: str) -> bytes:
    """Replace exact mixed-endian GPT GUIDs in an existing BCD hive and recompute the regf checksum."""
    if len(raw_bcd) < 4096 or raw_bcd[:4] != b'regf':
        raise ValueError('Not a valid regf BCD hive')
    data = bytearray(raw_bcd)
    old_d, new_d = guid_bytes_le(old_disk_guid), guid_bytes_le(new_disk_guid)
    old_p, new_p = guid_bytes_le(old_part_guid), guid_bytes_le(new_part_guid)
    replaced_d = data.count(old_d)
    replaced_p = data.count(old_p)
    if replaced_d == 0 and replaced_p == 0:
        raise ValueError('Neither old disk GUID nor old partition GUID was found in BCD template')
    data = bytearray(bytes(data).replace(old_d, new_d).replace(old_p, new_p))
    ck = regf_checksum(bytes(data[:512]))
    struct.pack_into('<I', data, 0x1FC, ck)
    return bytes(data)


def verify_bcd_hive(raw_bcd: bytes) -> dict:
    """Independently parse and validate a regf BCD hive structure and extract embedded object/device info."""
    if len(raw_bcd) < 4096 + 0x40:
        raise ValueError('BCD hive truncated')
    if raw_bcd[:4] != b'regf':
        raise ValueError('Missing regf magic')
    stored_ck = struct.unpack_from('<I', raw_bcd, 0x1FC)[0]
    want_ck = regf_checksum(raw_bcd[:512])
    if stored_ck != want_ck:
        raise ValueError(f'regf checksum mismatch: got {stored_ck:#x}, want {want_ck:#x}')
    root_off, hbin_total = struct.unpack_from('<II', raw_bcd, 0x24)
    if raw_bcd[0x1000:0x1004] != b'hbin':
        raise ValueError('Missing hbin magic at 0x1000')
    if 0x1000 + hbin_total != len(raw_bcd):
        raise ValueError(f'hbin size mismatch: header={hbin_total}, actual={len(raw_bcd) - 0x1000}')

    def cell_data(rel_off: int) -> bytes:
        pos = 0x1000 + rel_off
        sz = struct.unpack_from('<i', raw_bcd, pos)[0]
        if sz >= 0:
            raise ValueError(f'Cell at {rel_off:#x} is not allocated (size={sz})')
        return raw_bcd[pos + 4:pos - sz]

    def parse_key(rel_off: int) -> dict:
        c = cell_data(rel_off)
        if c[:2] != b'nk':
            raise ValueError(f'Expected nk cell at {rel_off:#x}')
        num_sub = struct.unpack_from('<I', c, 0x14)[0]
        slist_off = struct.unpack_from('<I', c, 0x1C)[0]
        num_val = struct.unpack_from('<I', c, 0x24)[0]
        vlist_off = struct.unpack_from('<I', c, 0x28)[0]
        name_len = struct.unpack_from('<H', c, 0x48)[0]
        name = c[0x4C:0x4C + name_len].decode('ascii')

        values = {}
        if num_val and vlist_off != 0xFFFFFFFF:
            vl = cell_data(vlist_off)
            for i in range(num_val):
                vk_off = struct.unpack_from('<I', vl, 4 * i)[0]
                vk = cell_data(vk_off)
                if vk[:2] != b'vk':
                    raise ValueError(f'Expected vk cell at {vk_off:#x}')
                vn_len, dlen, doff, vtype = struct.unpack_from('<HIII', vk, 2)
                vn = vk[20:20 + vn_len].decode('ascii')
                if dlen & 0x80000000:
                    real_len = dlen & 0x7FFFFFFF
                    vdata = struct.pack('<I', doff)[:real_len]
                else:
                    vdata = cell_data(doff)[:dlen]
                values[vn] = (vtype, vdata)

        children = {}
        if num_sub and slist_off != 0xFFFFFFFF:
            sl = cell_data(slist_off)
            if sl[:2] not in (b'lf', b'lh'):
                raise ValueError(f'Unsupported subkey list sig {sl[:2]!r}')
            count = struct.unpack_from('<H', sl, 2)[0]
            for i in range(count):
                ch_off = struct.unpack_from('<I', sl, 4 + 8 * i)[0]
                ch = parse_key(ch_off)
                children[ch['name']] = ch
        return {'name': name, 'values': values, 'children': children}

    root = parse_key(root_off)
    objs = root['children'].get('Objects', {}).get('children', {})
    if BOOTMGR_GUID not in objs:
        raise ValueError('BCD hive missing {bootmgr} object')

    parsed_objects = {}
    for gid, obj in objs.items():
        elems = obj.get('children', {}).get('Elements', {}).get('children', {})
        dev = None
        if '11000001' in elems:
            _, raw_dev = elems['11000001']['values']['Element']
            if len(raw_dev) == 88 and struct.unpack_from('<I', raw_dev, 0x10)[0] == 6:
                dev = {
                    'part_guid': str(uuid.UUID(bytes_le=raw_dev[0x28:0x38])).upper(),
                    'disk_guid': str(uuid.UUID(bytes_le=raw_dev[0x40:0x50])).upper(),
                }
        parsed_objects[gid] = {'elements': sorted(elems), 'device': dev}

    return {
        'root': root['name'],
        'checksum': f'{stored_ck:#010x}',
        'hbin_bytes': hbin_total,
        'objects': parsed_objects,
    }
