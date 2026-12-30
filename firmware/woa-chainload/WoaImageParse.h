/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Host-testable parser for OnePlus Pad 2 Pro / OPPO Pad 4 Pro (erhai) WoA UEFI images.
 * Supports raw SILICIUM_UEFI.fd, BootShim+FD, and Android boot.img v0..v4 (raw or gzip kernel).
 */
#ifndef WOA_IMAGE_PARSE_H
#define WOA_IMAGE_PARSE_H

#include <stddef.h>
#include <stdint.h>

#define WOA_FD_BASE          0xA7100000ULL
#define WOA_FD_MAX_SIZE      0x00300000U  /* 3 MiB max FD */
#define WOA_SAFE_STAGE_MIN   0xB0000000ULL
#define WOA_FVH_OFFSET       0x28U
#define WOA_SHIM_SCAN_LIMIT  0x4000U      /* 16 KiB */

typedef enum {
    WOA_IMG_OK = 0,
    WOA_IMG_NEEDS_GUNZIP = 1,
    WOA_IMG_ERR_BAD_ARG = -1,
    WOA_IMG_ERR_TRUNCATED = -2,
    WOA_IMG_ERR_NO_FVH = -3,
    WOA_IMG_ERR_TOO_LARGE = -4,
} WoaImgStatus;

typedef struct {
    const uint8_t *Data;
    size_t         Size;
    size_t         FdOffsetInSource;
} WoaImageView;

static inline uint32_t woa_read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline int woa_is_fvh_at(const uint8_t *buf, size_t len, size_t fd_off) {
    if (fd_off + WOA_FVH_OFFSET + 4u > len) return 0;
    const uint8_t *s = buf + fd_off + WOA_FVH_OFFSET;
    return s[0] == '_' && s[1] == 'F' && s[2] == 'V' && s[3] == 'H';
}

static inline int woa_is_android_magic(const uint8_t *buf, size_t len) {
    if (len < 64u) return 0;
    return buf[0] == 'A' && buf[1] == 'N' && buf[2] == 'D' && buf[3] == 'R' &&
           buf[4] == 'O' && buf[5] == 'I' && buf[6] == 'D' && buf[7] == '!';
}

static inline WoaImgStatus woa_find_fd_in_stream(const uint8_t *buf, size_t len, size_t base_off, WoaImageView *out) {
    if (woa_is_fvh_at(buf, len, 0u)) {
        if (len == 0u || len > WOA_FD_MAX_SIZE) return WOA_IMG_ERR_TOO_LARGE;
        out->Data = buf;
        out->Size = len;
        out->FdOffsetInSource = base_off;
        return WOA_IMG_OK;
    }
    size_t scan_end = (len < WOA_SHIM_SCAN_LIMIT) ? len : WOA_SHIM_SCAN_LIMIT;
    for (size_t off = 4u; off + WOA_FVH_OFFSET + 4u <= scan_end; off += 4u) {
        if (woa_is_fvh_at(buf, len, off)) {
            size_t fd_len = len - off;
            if (fd_len == 0u || fd_len > WOA_FD_MAX_SIZE) return WOA_IMG_ERR_TOO_LARGE;
            out->Data = buf + off;
            out->Size = fd_len;
            out->FdOffsetInSource = base_off + off;
            return WOA_IMG_OK;
        }
    }
    return WOA_IMG_ERR_NO_FVH;
}

static inline WoaImgStatus WoaExtractFdFromImage(const uint8_t *buf, size_t len, WoaImageView *out) {
    if (buf == NULL || out == NULL) return WOA_IMG_ERR_BAD_ARG;
    out->Data = NULL; out->Size = 0; out->FdOffsetInSource = 0;
    if (len < 0x30u) return WOA_IMG_ERR_TRUNCATED;

    /* 1. Android boot image v0..v4 */
    if (woa_is_android_magic(buf, len)) {
        uint32_t kernel_size = woa_read_le32(buf + 8u);
        uint32_t header_ver  = woa_read_le32(buf + 40u);
        uint32_t page_size   = (header_ver >= 3u) ? 4096u : woa_read_le32(buf + 36u);
        if (page_size == 0u || kernel_size == 0u) return WOA_IMG_ERR_TRUNCATED;
        if ((size_t)page_size + (size_t)kernel_size > len) return WOA_IMG_ERR_TRUNCATED;
        const uint8_t *k = buf + page_size;
        if (kernel_size >= 18u && k[0] == 0x1fu && k[1] == 0x8bu && k[2] == 8u) {
            out->Data = k;
            out->Size = kernel_size;
            out->FdOffsetInSource = page_size;
            return WOA_IMG_NEEDS_GUNZIP;
        }
        return woa_find_fd_in_stream(k, kernel_size, page_size, out);
    }

    /* 2. Raw gzipped BootShim+FD stream */
    if (buf[0] == 0x1fu && buf[1] == 0x8bu && buf[2] == 8u) {
        out->Data = buf;
        out->Size = len;
        out->FdOffsetInSource = 0u;
        return WOA_IMG_NEEDS_GUNZIP;
    }

    /* 3. Raw FD or BootShim+FD */
    return woa_find_fd_in_stream(buf, len, 0u, out);
}

#endif /* WOA_IMAGE_PARSE_H */
