/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Position-independent AArch64 trampoline for dual-UEFI hot chainloading on erhai (OPD2409/OPD2413).
 *
 * Signature:
 *   void WoaTrampolineJump(uint64_t StageFdAddr, uint64_t TargetFdBase, uint64_t FdSize);
 *   x0 = StageFdAddr  (must lie outside [TargetFdBase, TargetFdBase + FdSize))
 *   x1 = TargetFdBase (0xA7100000 for onepluspad-2pro-woa)
 *   x2 = FdSize       (rounded up to 16 bytes, <= 3 MiB)
 *
 * Runs AFTER ExitBootServices() from a page copied into high RAM.
 * Disables IRQs, disables MMU + D-cache in SCTLR_EL1, copies FD to TargetFdBase,
 * invalidates I-cache, and branches to TargetFdBase.
 */
    .text
    .align 4
    .global WoaTrampolineStart
    .global WoaTrampolineEnd

WoaTrampolineStart:
    msr     daifset, #0xf
    mov     x19, x0                 /* save StageFdAddr */
    mov     x20, x1                 /* save TargetFdBase */
    mov     x21, x2                 /* save FdSize */

    /* Ensure stage buffer is cleaned to PoC before disabling D-cache */
    mov     x3, x19
    add     x4, x19, x21
1:
    cmp     x3, x4
    b.hs    2f
    dc      cvac, x3
    add     x3, x3, #64
    b       1b
2:
    dsb     sy
    isb

    /* Disable MMU (bit 0) and D-cache (bit 2) in SCTLR_EL1 */
    mrs     x6, sctlr_el1
    bic     x6, x6, #(1 << 0)
    bic     x6, x6, #(1 << 2)
    msr     sctlr_el1, x6
    dsb     sy
    isb

    /* Copy FD from x19 to x20 (16-byte aligned chunks) */
    mov     x3, x19
    mov     x4, x20
    add     x7, x21, #15
    bic     x7, x7, #15
3:
    cbz     x7, 4f
    ldp     x8, x9, [x3], #16
    stp     x8, x9, [x4], #16
    subs    x7, x7, #16
    b.ne    3b

4:
    /* Clean copied FD to PoU and invalidate entire I-cache */
    mov     x3, x20
    add     x4, x20, x21
5:
    cmp     x3, x4
    b.hs    6f
    dc      cvau, x3
    add     x3, x3, #64
    b       5b
6:
    dsb     sy
    ic      iallu
    dsb     sy
    isb

    /* Jump to WoA UEFI FD entry at TargetFdBase (0xA7100000) */
    mov     x5, x20
    br      x5

WoaTrampolineHalt:
    wfe
    b       WoaTrampolineHalt
WoaTrampolineEnd:
