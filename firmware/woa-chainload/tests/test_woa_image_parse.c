/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../UefiMini.h"
#include "../WoaImageParse.h"
#include "../WoaSha256.h"
#include "../WoaGunzip.h"
#include "../WoaPreflight.h"

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void make_fake_fd(uint8_t *buf, size_t len) {
    memset(buf, 0xA5, len);
    buf[0x28] = '_'; buf[0x29] = 'F'; buf[0x2a] = 'V'; buf[0x2b] = 'H';
}

static void test_raw_fd(void) {
    uint8_t fd[4096];
    make_fake_fd(fd, sizeof(fd));
    WoaImageView v;
    assert(WoaExtractFdFromImage(fd, sizeof(fd), &v) == WOA_IMG_OK);
    assert(v.Data == fd && v.Size == sizeof(fd) && v.FdOffsetInSource == 0);
}

static void test_bootshim_plus_fd(void) {
    uint8_t buf[256 + 4096];
    memset(buf, 0x11, 256);
    make_fake_fd(buf + 256, 4096);
    WoaImageView v;
    assert(WoaExtractFdFromImage(buf, sizeof(buf), &v) == WOA_IMG_OK);
    assert(v.Data == buf + 256 && v.Size == 4096 && v.FdOffsetInSource == 256);
}

static void test_android_v2_and_v4(void) {
    uint8_t img[4096 + 208 + 2048];
    memset(img, 0, sizeof(img));
    memcpy(img, "ANDROID!", 8);
    put_le32(img + 8, 208 + 2048);  /* kernel_size */
    put_le32(img + 36, 4096);       /* page_size */
    put_le32(img + 40, 2);          /* v2 */
    make_fake_fd(img + 4096 + 208, 2048);

    WoaImageView v;
    assert(WoaExtractFdFromImage(img, sizeof(img), &v) == WOA_IMG_OK);
    assert(v.Data == img + 4096 + 208 && v.Size == 2048 && v.FdOffsetInSource == 4096 + 208);

    /* v4 header ignores offset 36 and forces 4096 page size */
    put_le32(img + 36, 0);
    put_le32(img + 40, 4);
    assert(WoaExtractFdFromImage(img, sizeof(img), &v) == WOA_IMG_OK);
    assert(v.Data == img + 4096 + 208 && v.Size == 2048);
}

static void test_android_gzip_detect_and_gunzip_stored(void) {
    /* Build a valid RFC 1952 gzip wrapping a stored DEFLATE block containing "HELLO-WOA" */
    const uint8_t payload[] = "HELLO-WOA";
    const uint16_t plen = 9;
    uint8_t gz[10 + 5 + 9 + 8];
    memset(gz, 0, sizeof(gz));
    gz[0] = 0x1f; gz[1] = 0x8b; gz[2] = 8;
    gz[10] = 0x01; /* BFINAL=1, BTYPE=00 (stored) */
    gz[11] = (uint8_t)(plen & 0xff); gz[12] = 0;
    gz[13] = (uint8_t)((~plen) & 0xff); gz[14] = (uint8_t)(((~plen) >> 8) & 0xff);
    memcpy(gz + 15, payload, plen);

    uint8_t out[64];
    size_t out_len = 0;
    assert(woa_gunzip(gz, sizeof(gz), out, sizeof(out), &out_len) == 0);
    assert(out_len == plen && memcmp(out, payload, plen) == 0);

    uint8_t img[4096 + sizeof(gz)];
    memset(img, 0, sizeof(img));
    memcpy(img, "ANDROID!", 8);
    put_le32(img + 8, (uint32_t)sizeof(gz));
    put_le32(img + 40, 4);
    memcpy(img + 4096, gz, sizeof(gz));
    WoaImageView v;
    assert(WoaExtractFdFromImage(img, sizeof(img), &v) == WOA_IMG_NEEDS_GUNZIP);
    assert(v.Size == sizeof(gz));
}

static void test_sha256_nist_abc(void) {
    static const uint8_t expect[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    uint8_t got[32], parsed[32];
    woa_sha256((const uint8_t *)"abc", 3, got);
    assert(memcmp(got, expect, 32) == 0);
    const char *hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  foo.img\n";
    assert(woa_parse_sha256_hex((const uint8_t *)hex, strlen(hex), parsed) == 0);
    assert(memcmp(parsed, expect, 32) == 0);
}

static void test_negatives(void) {
    uint8_t tiny[16] = {0};
    WoaImageView v;
    assert(WoaExtractFdFromImage(NULL, 100, &v) == WOA_IMG_ERR_BAD_ARG);
    assert(WoaExtractFdFromImage(tiny, sizeof(tiny), &v) == WOA_IMG_ERR_TRUNCATED);

    uint8_t garbage[4096];
    memset(garbage, 0xCC, sizeof(garbage));
    assert(WoaExtractFdFromImage(garbage, sizeof(garbage), &v) == WOA_IMG_ERR_NO_FVH);

    uint8_t *huge = calloc(1, WOA_FD_MAX_SIZE + 1024);
    assert(huge != NULL);
    make_fake_fd(huge, WOA_FD_MAX_SIZE + 1024);
    assert(WoaExtractFdFromImage(huge, WOA_FD_MAX_SIZE + 1024, &v) == WOA_IMG_ERR_TOO_LARGE);
    free(huge);
}

static void test_preflight_and_uefi_abi_offsets(void) {
    assert(woa_bootmgfw_policy(0) == WOA_BOOTMGFW_MISSING_ALLOW_WINPE);
    assert(woa_bootmgfw_policy(1) == WOA_BOOTMGFW_PRESENT);
    assert(woa_should_abort_on_error(WOA_ERR_NONE) == 0);
    for (int e = WOA_ERR_UEFI_MISSING; e <= WOA_ERR_EXIT_BS; ++e) {
        assert(woa_should_abort_on_error((WoaPreflightError)e) == 1);
        assert(strlen(woa_error_title((WoaPreflightError)e)) > 0);
        assert(strlen(woa_error_hint((WoaPreflightError)e)) > 0);
    }

    /* Verify UEFI 2.x 64-bit ABI field offsets for ConIn, ConOut, and BootServices. */
    assert(offsetof(EFI_SYSTEM_TABLE, FirmwareVendor) == 24);
    assert(offsetof(EFI_SYSTEM_TABLE, ConIn) == 48);
    assert(offsetof(EFI_SYSTEM_TABLE, ConOut) == 64);
    assert(offsetof(EFI_SYSTEM_TABLE, StdErr) == 80);
    assert(offsetof(EFI_SYSTEM_TABLE, BootServices) == 96);
    assert(offsetof(EFI_SIMPLE_TEXT_INPUT_PROTOCOL, ReadKeyStroke) == 8);
    assert(offsetof(EFI_SIMPLE_TEXT_INPUT_PROTOCOL, WaitForKey) == 16);
    assert(offsetof(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL, OutputString) == 8);
    assert(offsetof(EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL, ClearScreen) == 48);
    assert(sizeof(EFI_INPUT_KEY) == 4);
}

int main(void) {
    test_raw_fd();
    test_bootshim_plus_fd();
    test_android_v2_and_v4();
    test_android_gzip_detect_and_gunzip_stored();
    test_sha256_nist_abc();
    test_negatives();
    test_preflight_and_uefi_abi_offsets();
    printf("test_woa_image_parse: ALL PASSED\n");
    return 0;
}
