/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * WoaChainload.efi — Dual-UEFI hot chainloader for OnePlus Pad 2 Pro (OPD2413)
 * and OPPO Pad 4 Pro (OPD2409).
 *
 * Loaded by UniXNU's graphical multi-OS boot menu (`type = "efi"`).
 * Zero proprietary blobs are embedded: the user supplies their own copy of
 * onepluspad-2pro-woa's UEFI image at:
 *   1. \EFI\Erhai\woa-uefi.fd
 *   2. \EFI\Erhai\erhai-woa-uefi.img
 * Optionally verified against \EFI\Erhai\erhai-woa-uefi.sha256 before jumping.
 */
#include "UefiMini.h"
#include "WoaImageParse.h"
#include "WoaGunzip.h"
#include "WoaSha256.h"
#include "WoaPreflight.h"

extern UINT8 WoaTrampolineStart[];
extern UINT8 WoaTrampolineEnd[];

typedef VOID (*WOA_TRAMPOLINE_FN)(UINT64 StageFdAddr, UINT64 TargetFdBase, UINT64 FdSize);

static const CHAR16 kPathFd[]       = u"\\EFI\\Erhai\\woa-uefi.fd";
static const CHAR16 kPathImg[]      = u"\\EFI\\Erhai\\erhai-woa-uefi.img";
static const CHAR16 kPathSha256[]   = u"\\EFI\\Erhai\\erhai-woa-uefi.sha256";
static const CHAR16 kPathBootmgfw[] = u"\\EFI\\Microsoft\\Boot\\bootmgfw.efi";

static VOID PrintStr(EFI_SYSTEM_TABLE *ST, const CHAR16 *Msg) {
    if (ST != NULL && ST->ConOut != NULL && ST->ConOut->OutputString != NULL) {
        ST->ConOut->OutputString(ST->ConOut, Msg);
    }
}

static VOID WaitKeyOrDelay(EFI_SYSTEM_TABLE *ST, UINTN TenthsOfSecond) {
    EFI_BOOT_SERVICES *BS = (ST != NULL) ? ST->BootServices : NULL;
    if (BS == NULL || BS->Stall == NULL) return;
    if (ST->ConIn != NULL && ST->ConIn->ReadKeyStroke != NULL) {
        EFI_INPUT_KEY Key;
        /* Drain any stale key pressed during menu tap. */
        while (!EFI_ERROR(ST->ConIn->ReadKeyStroke(ST->ConIn, &Key))) {}
    }
    for (UINTN i = 0; i < TenthsOfSecond; ++i) {
        if (ST->ConIn != NULL && ST->ConIn->ReadKeyStroke != NULL) {
            EFI_INPUT_KEY Key;
            if (!EFI_ERROR(ST->ConIn->ReadKeyStroke(ST->ConIn, &Key))) {
                break;
            }
        }
        BS->Stall(100000ULL);
    }
}

static EFI_STATUS FailAndReturnToMenu(
    EFI_SYSTEM_TABLE *ST,
    EFI_STATUS        Code,
    const CHAR16     *Cause,
    const CHAR16     *Hint
) {
    PrintStr(ST, u"\r\n============================================================\r\n");
    PrintStr(ST, u"[WoaChainload] ERROR: ");
    PrintStr(ST, Cause);
    PrintStr(ST, u"\r\n[WoaChainload] HINT:  ");
    PrintStr(ST, Hint);
    PrintStr(ST, u"\r\n[WoaChainload] Press any key or wait 5s to return to menu...\r\n");
    PrintStr(ST, u"============================================================\r\n");
    WaitKeyOrDelay(ST, 50u);
    PrintStr(ST, u"[WoaChainload] Returning to UniXNU boot menu...\r\n");
    return Code;
}

static VOID CheckWindowsBootmgfw(EFI_BOOT_SERVICES *BS, EFI_SYSTEM_TABLE *ST) {
    int Found = 0;
    UINTN HandleCount = 0;
    EFI_HANDLE *Handles = NULL;
    if (!EFI_ERROR(BS->LocateHandleBuffer(ByProtocol, &gEfiSimpleFileSystemProtocolGuid, NULL, &HandleCount, &Handles)) &&
        Handles != NULL) {
        for (UINTN i = 0; i < HandleCount && !Found; ++i) {
            EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs = NULL;
            if (EFI_ERROR(BS->HandleProtocol(Handles[i], &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs)) || Fs == NULL) {
                continue;
            }
            EFI_FILE_PROTOCOL *Root = NULL;
            if (EFI_ERROR(Fs->OpenVolume(Fs, &Root)) || Root == NULL) {
                continue;
            }
            EFI_FILE_PROTOCOL *File = NULL;
            if (!EFI_ERROR(Root->Open(Root, &File, kPathBootmgfw, EFI_FILE_MODE_READ, 0)) && File != NULL) {
                Found = 1;
                File->Close(File);
            }
            Root->Close(Root);
        }
        BS->FreePool(Handles);
    }
    if (woa_bootmgfw_policy(Found) == WOA_BOOTMGFW_MISSING_ALLOW_WINPE) {
        PrintStr(ST, u"[WoaChainload] Notice: \\EFI\\Microsoft\\Boot\\bootmgfw.efi not found on ESP yet;\r\n");
        PrintStr(ST, u"[WoaChainload] continuing to WoA UEFI (OK for USB WinPE Windows 11 install).\r\n");
        WaitKeyOrDelay(ST, 15u);
    } else {
        PrintStr(ST, u"[WoaChainload] Windows Boot Manager (bootmgfw.efi) detected.\r\n");
    }
}

static VOID CopyBytes(UINT8 *Dst, const UINT8 *Src, UINTN Len) {
    for (UINTN i = 0; i < Len; ++i) Dst[i] = Src[i];
}

static int EqualBytes(const UINT8 *A, const UINT8 *B, UINTN Len) {
    for (UINTN i = 0; i < Len; ++i) {
        if (A[i] != B[i]) return 0;
    }
    return 1;
}

static EFI_STATUS ReadWholeFile(
    EFI_BOOT_SERVICES *BS,
    EFI_FILE_PROTOCOL *Root,
    const CHAR16      *Path,
    UINT8            **OutBuf,
    UINTN             *OutSize
) {
    EFI_FILE_PROTOCOL *File = NULL;
    EFI_STATUS Status = Root->Open(Root, &File, Path, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(Status) || File == NULL) return EFI_NOT_FOUND;

    UINT8 InfoBuf[256];
    UINTN InfoSize = sizeof(InfoBuf);
    Status = File->GetInfo(File, &gEfiFileInfoGuid, &InfoSize, InfoBuf);
    if (EFI_ERROR(Status)) {
        File->Close(File);
        return Status;
    }
    UINT64 FileSize = ((EFI_FILE_INFO *)InfoBuf)->FileSize;
    if (FileSize == 0 || FileSize > 16ULL * 1024ULL * 1024ULL) {
        File->Close(File);
        return EFI_INVALID_PARAMETER;
    }

    VOID *Buf = NULL;
    Status = BS->AllocatePool(EfiLoaderData, (UINTN)FileSize, &Buf);
    if (EFI_ERROR(Status) || Buf == NULL) {
        File->Close(File);
        return EFI_OUT_OF_RESOURCES;
    }

    UINTN ReadSize = (UINTN)FileSize;
    Status = File->Read(File, &ReadSize, Buf);
    File->Close(File);
    if (EFI_ERROR(Status) || ReadSize != (UINTN)FileSize) {
        BS->FreePool(Buf);
        return EFI_ERROR(Status) ? Status : EFI_INVALID_PARAMETER;
    }

    *OutBuf = (UINT8 *)Buf;
    *OutSize = ReadSize;
    return EFI_SUCCESS;
}

static EFI_STATUS TryLoadFromHandle(
    EFI_BOOT_SERVICES *BS,
    EFI_HANDLE         Handle,
    UINT8            **OutBuf,
    UINTN             *OutSize,
    UINT8             *HasHash,
    UINT8              ExpectedSha[32]
) {
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs = NULL;
    if (EFI_ERROR(BS->HandleProtocol(Handle, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs)) || Fs == NULL) {
        return EFI_NOT_FOUND;
    }
    EFI_FILE_PROTOCOL *Root = NULL;
    if (EFI_ERROR(Fs->OpenVolume(Fs, &Root)) || Root == NULL) {
        return EFI_NOT_FOUND;
    }

    EFI_STATUS Status = ReadWholeFile(BS, Root, kPathFd, OutBuf, OutSize);
    if (EFI_ERROR(Status)) {
        Status = ReadWholeFile(BS, Root, kPathImg, OutBuf, OutSize);
    }
    if (!EFI_ERROR(Status)) {
        UINT8 *HashBuf = NULL;
        UINTN  HashLen = 0;
        *HasHash = 0;
        if (!EFI_ERROR(ReadWholeFile(BS, Root, kPathSha256, &HashBuf, &HashLen))) {
            if (woa_parse_sha256_hex(HashBuf, HashLen, ExpectedSha) == 0) {
                *HasHash = 1;
            }
            BS->FreePool(HashBuf);
        }
    }
    Root->Close(Root);
    return Status;
}

static EFI_STATUS AllocHighBuffer(EFI_BOOT_SERVICES *BS, UINT32 MemType, UINTN Bytes, EFI_PHYSICAL_ADDRESS *OutAddr) {
    UINTN Pages = (Bytes + 4095u) / 4096u;
    /* Prefer memory well above 0xA7000000..0xA7600000 and below 0xFFFFFFFF */
    EFI_PHYSICAL_ADDRESS Addr = 0xD0000000ULL;
    EFI_STATUS Status = BS->AllocatePages(AllocateMaxAddress, MemType, Pages, &Addr);
    if (!EFI_ERROR(Status) && Addr >= WOA_SAFE_STAGE_MIN) {
        *OutAddr = Addr;
        return EFI_SUCCESS;
    }
    if (!EFI_ERROR(Status)) {
        BS->FreePages(Addr, Pages);
    }
    /* Retry up to top of 4 GiB space */
    Addr = 0xF8000000ULL;
    Status = BS->AllocatePages(AllocateMaxAddress, MemType, Pages, &Addr);
    if (!EFI_ERROR(Status) && Addr >= WOA_SAFE_STAGE_MIN) {
        *OutAddr = Addr;
        return EFI_SUCCESS;
    }
    if (!EFI_ERROR(Status)) {
        BS->FreePages(Addr, Pages);
    }
    return EFI_OUT_OF_RESOURCES;
}

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_BOOT_SERVICES *BS = SystemTable->BootServices;
    PrintStr(SystemTable, u"[WoaChainload] Looking for Windows on ARM UEFI image...\r\n");

    UINT8 *RawBuf = NULL;
    UINTN  RawSize = 0;
    UINT8  HasHash = 0;
    UINT8  ExpectedSha[32];
    EFI_STATUS Status = EFI_NOT_FOUND;

    EFI_LOADED_IMAGE_PROTOCOL *Loaded = NULL;
    if (!EFI_ERROR(BS->HandleProtocol(ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded)) &&
        Loaded != NULL && Loaded->DeviceHandle != NULL) {
        Status = TryLoadFromHandle(BS, Loaded->DeviceHandle, &RawBuf, &RawSize, &HasHash, ExpectedSha);
    }
    if (EFI_ERROR(Status)) {
        UINTN HandleCount = 0;
        EFI_HANDLE *Handles = NULL;
        if (!EFI_ERROR(BS->LocateHandleBuffer(ByProtocol, &gEfiSimpleFileSystemProtocolGuid, NULL, &HandleCount, &Handles))) {
            for (UINTN i = 0; i < HandleCount; ++i) {
                if (!EFI_ERROR(TryLoadFromHandle(BS, Handles[i], &RawBuf, &RawSize, &HasHash, ExpectedSha))) {
                    Status = EFI_SUCCESS;
                    break;
                }
            }
            BS->FreePool(Handles);
        }
    }
    if (EFI_ERROR(Status) || RawBuf == NULL) {
        return FailAndReturnToMenu(
            SystemTable, EFI_NOT_FOUND,
            u"WoA UEFI image not found.",
            u"Place erhai-woa-uefi.img or woa-uefi.fd under \\EFI\\Erhai\\ and retry."
        );
    }

    if (HasHash) {
        UINT8 ActualSha[32];
        woa_sha256(RawBuf, RawSize, ActualSha);
        if (!EqualBytes(ActualSha, ExpectedSha, 32u)) {
            BS->FreePool(RawBuf);
            return FailAndReturnToMenu(
                SystemTable, EFI_SECURITY_VIOLATION,
                u"SHA-256 mismatch vs \\EFI\\Erhai\\erhai-woa-uefi.sha256.",
                u"Re-copy erhai-woa-uefi.img and erhai-woa-uefi.sha256 from verified release."
            );
        }
        PrintStr(SystemTable, u"[WoaChainload] SHA-256 verified OK.\r\n");
    }

    WoaImageView View;
    WoaImgStatus Pst = WoaExtractFdFromImage(RawBuf, RawSize, &View);
    UINT8 *Inflated = NULL;
    if (Pst == WOA_IMG_NEEDS_GUNZIP) {
        VOID *Tmp = NULL;
        Status = BS->AllocatePool(EfiLoaderData, WOA_FD_MAX_SIZE + 0x10000u, &Tmp);
        if (EFI_ERROR(Status) || Tmp == NULL) {
            BS->FreePool(RawBuf);
            return FailAndReturnToMenu(
                SystemTable, EFI_OUT_OF_RESOURCES,
                u"Out of memory for gzip inflate.",
                u"Reboot tablet and choose Windows directly from UniXNU menu."
            );
        }
        Inflated = (UINT8 *)Tmp;
        size_t OutLen = 0;
        if (woa_gunzip(View.Data, View.Size, Inflated, WOA_FD_MAX_SIZE + 0x10000u, &OutLen) != 0) {
            BS->FreePool(Inflated);
            BS->FreePool(RawBuf);
            return FailAndReturnToMenu(
                SystemTable, EFI_INVALID_PARAMETER,
                u"WoA UEFI gzip inflate failed.",
                u"The Android boot image gzip payload is corrupt; replace erhai-woa-uefi.img."
            );
        }
        Pst = WoaExtractFdFromImage(Inflated, OutLen, &View);
    }

    if (Pst != WOA_IMG_OK || View.Data == NULL || View.Size == 0 || View.Size > WOA_FD_MAX_SIZE) {
        if (Inflated) BS->FreePool(Inflated);
        BS->FreePool(RawBuf);
        return FailAndReturnToMenu(
            SystemTable, EFI_INVALID_PARAMETER,
            u"Invalid WoA UEFI FD (_FVH not found or > 3 MiB).",
            u"Expected raw EDK2 FD (_FVH) or Android v0-v4 image <= 3 MiB."
        );
    }

    CheckWindowsBootmgfw(BS, SystemTable);

    EFI_PHYSICAL_ADDRESS StageAddr = 0;
    EFI_PHYSICAL_ADDRESS TrampAddr = 0;
    UINTN TrampSize = (UINTN)(WoaTrampolineEnd - WoaTrampolineStart);

    if (EFI_ERROR(AllocHighBuffer(BS, EfiLoaderData, View.Size, &StageAddr)) ||
        EFI_ERROR(AllocHighBuffer(BS, EfiLoaderCode, TrampSize, &TrampAddr))) {
        if (Inflated) BS->FreePool(Inflated);
        BS->FreePool(RawBuf);
        return FailAndReturnToMenu(
            SystemTable, EFI_OUT_OF_RESOURCES,
            u"Could not allocate high RAM above 0xB0000000.",
            u"Reboot tablet and enter Windows directly from UniXNU menu."
        );
    }

    CopyBytes((UINT8 *)(UINTN)StageAddr, View.Data, View.Size);
    CopyBytes((UINT8 *)(UINTN)TrampAddr, WoaTrampolineStart, TrampSize);
    if (Inflated) BS->FreePool(Inflated);
    BS->FreePool(RawBuf);

    /* Ensure trampoline instructions are coherent before branching to them (no compiler-rt needed) */
    for (UINTN addr = (UINTN)TrampAddr & ~63ULL; addr < (UINTN)(TrampAddr + TrampSize); addr += 64ULL) {
        __asm__ volatile("dc cvau, %0" :: "r"(addr) : "memory");
    }
    __asm__ volatile("dsb sy\n\tic iallu\n\tdsb sy\n\tisb" ::: "memory");

    PrintStr(SystemTable, u"[WoaChainload] Exiting BootServices and jumping to WoA UEFI @ 0xA7100000...\r\n");
    BS->SetWatchdogTimer(0, 0, 0, NULL);

    /* ExitBootServices retry loop (MemoryMap may shift on the first allocation query) */
    VOID *MapBuf = NULL;
    UINTN MapCap = 0;
    for (UINTN Attempt = 0; Attempt < 4; ++Attempt) {
        UINTN MapSize = MapCap;
        UINTN MapKey = 0;
        UINTN DescSize = 0;
        UINT32 DescVer = 0;
        Status = BS->GetMemoryMap(&MapSize, MapBuf, &MapKey, &DescSize, &DescVer);
        if (Status == EFI_BUFFER_TOO_SMALL) {
            if (MapBuf) BS->FreePool(MapBuf);
            MapCap = MapSize + 4096u;
            Status = BS->AllocatePool(EfiLoaderData, MapCap, &MapBuf);
            if (EFI_ERROR(Status)) {
                return FailAndReturnToMenu(
                    SystemTable, Status,
                    u"Failed to allocate memory map buffer.",
                    u"Reboot tablet and retry from UniXNU boot menu."
                );
            }
            continue;
        }
        if (EFI_ERROR(Status)) {
            if (MapBuf) BS->FreePool(MapBuf);
            return FailAndReturnToMenu(
                SystemTable, Status,
                u"GetMemoryMap failed before ExitBootServices.",
                u"Reboot tablet and retry from UniXNU boot menu."
            );
        }
        Status = BS->ExitBootServices(ImageHandle, MapKey);
        if (!EFI_ERROR(Status)) break;
    }

    if (EFI_ERROR(Status)) {
        if (MapBuf) BS->FreePool(MapBuf);
        return FailAndReturnToMenu(
            SystemTable, Status,
            u"ExitBootServices failed after retries.",
            u"UEFI memory map kept changing; retry or cold-reboot the tablet."
        );
    }

    WOA_TRAMPOLINE_FN Jump = (WOA_TRAMPOLINE_FN)(UINTN)TrampAddr;
    Jump(StageAddr, WOA_FD_BASE, (UINT64)View.Size);
    for (;;) {}
}
