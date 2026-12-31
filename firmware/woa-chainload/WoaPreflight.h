/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Pure C pre-flight & error-classification helpers for WoaChainload.efi.
 * Host-testable with zero UEFI headers.
 */
#ifndef WOA_PREFLIGHT_H
#define WOA_PREFLIGHT_H

#include <stdint.h>

typedef enum {
    WOA_ERR_NONE = 0,
    WOA_ERR_UEFI_MISSING = 1,
    WOA_ERR_SHA256_MISMATCH = 2,
    WOA_ERR_OOM = 3,
    WOA_ERR_GUNZIP_FAIL = 4,
    WOA_ERR_BAD_IMAGE = 5,
    WOA_ERR_EXIT_BS = 6
} WoaPreflightError;

typedef enum {
    WOA_BOOTMGFW_PRESENT = 0,
    WOA_BOOTMGFW_MISSING_ALLOW_WINPE = 1
} WoaBootmgfwPolicy;

static inline const char *woa_error_title(WoaPreflightError err) {
    switch (err) {
    case WOA_ERR_NONE:            return "OK";
    case WOA_ERR_UEFI_MISSING:    return "WoA UEFI image not found";
    case WOA_ERR_SHA256_MISMATCH: return "WoA UEFI SHA-256 mismatch";
    case WOA_ERR_OOM:             return "High RAM allocation failed";
    case WOA_ERR_GUNZIP_FAIL:     return "WoA UEFI gzip inflate failed";
    case WOA_ERR_BAD_IMAGE:       return "Invalid WoA UEFI FD image";
    case WOA_ERR_EXIT_BS:         return "ExitBootServices failed";
    default:                      return "Unknown WoaChainload error";
    }
}

static inline const char *woa_error_hint(WoaPreflightError err) {
    switch (err) {
    case WOA_ERR_NONE:
        return "";
    case WOA_ERR_UEFI_MISSING:
        return "Place erhai-woa-uefi.img or woa-uefi.fd in \\EFI\\Erhai\\ and retry.";
    case WOA_ERR_SHA256_MISMATCH:
        return "Re-copy erhai-woa-uefi.img and erhai-woa-uefi.sha256 from verified release.";
    case WOA_ERR_OOM:
        return "Reboot tablet and enter Windows directly from UniXNU menu.";
    case WOA_ERR_GUNZIP_FAIL:
        return "The Android boot image gzip payload is corrupt; replace erhai-woa-uefi.img.";
    case WOA_ERR_BAD_IMAGE:
        return "Expected raw EDK2 FD (_FVH) or Android v0-v4 image <= 3 MiB.";
    case WOA_ERR_EXIT_BS:
        return "UEFI memory map kept changing; retry or cold-reboot the tablet.";
    default:
        return "Returning to UniXNU boot menu.";
    }
}

/* Missing bootmgfw.efi MUST NOT block boot so users can launch USB WinPE to install Windows 11. */
static inline WoaBootmgfwPolicy woa_bootmgfw_policy(int found_bootmgfw) {
    return found_bootmgfw ? WOA_BOOTMGFW_PRESENT : WOA_BOOTMGFW_MISSING_ALLOW_WINPE;
}

static inline int woa_should_abort_on_error(WoaPreflightError err) {
    return err != WOA_ERR_NONE;
}

#endif /* WOA_PREFLIGHT_H */
