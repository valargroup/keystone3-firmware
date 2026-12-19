@ The 64-by-64-bit carry-less multiply of `hinoki::clmul64`, for the Cortex-M4.
@
@ It computes what `hinoki::clmul64_rust` does: three 32-by-32-bit products (Karatsuba), each
@ from sixteen integer multiplies of lanes of every fourth bit. In Rust those products need more
@ live values than the core has registers, so the compiler spills about 90 times per call. Here
@ the eight lanes and two 64-bit accumulators fill the working registers, and the stack holds
@ only the Karatsuba operands and partial products.
@
@ Constant time: straight-line code with no branches or data-dependent addresses. UMULL and
@ UMLAL take one cycle on the Cortex-M4 whatever their operands.
@
@ u128 pq_bench_clmul64(u64 a, u64 b), AAPCS: a in r0:r1, b in r2:r3, the product in r0-r3.

    .syntax unified
    .thumb
    .section .text.pq_bench_clmul64, "ax", %progbits

@ (r12, lr) = the 64-bit carry-less product of x in r3 and y in r7. Clobbers r0-r11.
@
@ Lane i of x holds its bits i, i + 4, ..., i + 28, and likewise for y. The integer product of
@ lane i and lane j counts, at each bit p = i + j + 4m, the 8 - |m - 7| pairs of bits that meet
@ there (when every bit is set). Each count is at most 8, so it stays in bits p to p + 3, and
@ bit p is its parity. Two products add as integers instead of XOR when their i + j differ by
@ four: their counts at p then sum to at most 15, and still stay below p + 4. UMLAL makes such
@ a sum in one step. Masking keeps the parity bits.
    .macro pq_bmul32
    and r0, r3, #0x11111111
    and r1, r3, #0x22222222
    and r2, r3, #0x44444444
    and r3, r3, #0x88888888
    and r4, r7, #0x11111111
    and r5, r7, #0x22222222
    and r6, r7, #0x44444444
    and r7, r7, #0x88888888
    @ Bits 0 mod 4: (x0 y0 + x1 y3) ^ x2 y2 ^ x3 y1.
    umull r8, r9, r0, r4
    umlal r8, r9, r1, r7
    umull r10, r11, r2, r6
    eor r8, r8, r10
    eor r9, r9, r11
    umull r10, r11, r3, r5
    eor r8, r8, r10
    eor r9, r9, r11
    and r12, r8, #0x11111111
    and lr, r9, #0x11111111
    @ Bits 1 mod 4: (x0 y1 + x2 y3) ^ (x1 y0 + x3 y2).
    umull r8, r9, r0, r5
    umlal r8, r9, r2, r7
    umull r10, r11, r1, r4
    umlal r10, r11, r3, r6
    eor r8, r8, r10
    eor r9, r9, r11
    and r8, r8, #0x22222222
    and r9, r9, #0x22222222
    orr r12, r12, r8
    orr lr, lr, r9
    @ Bits 2 mod 4: (x0 y2 + x3 y3) ^ x1 y1 ^ x2 y0.
    umull r8, r9, r0, r6
    umlal r8, r9, r3, r7
    umull r10, r11, r1, r5
    eor r8, r8, r10
    eor r9, r9, r11
    umull r10, r11, r2, r4
    eor r8, r8, r10
    eor r9, r9, r11
    and r8, r8, #0x44444444
    and r9, r9, #0x44444444
    orr r12, r12, r8
    orr lr, lr, r9
    @ Bits 3 mod 4: x0 y3 ^ x1 y2 ^ x2 y1 ^ x3 y0. All four have i + j = 3, so none add.
    umull r8, r9, r0, r7
    umull r10, r11, r1, r6
    eor r8, r8, r10
    eor r9, r9, r11
    umull r10, r11, r2, r5
    eor r8, r8, r10
    eor r9, r9, r11
    umull r10, r11, r3, r4
    eor r8, r8, r10
    eor r9, r9, r11
    and r8, r8, #0x88888888
    and r9, r9, #0x88888888
    orr r12, r12, r8
    orr lr, lr, r9
    .endm

    .global pq_bench_clmul64
    .type pq_bench_clmul64, %function
    .thumb_func
    .p2align 2
pq_bench_clmul64:
    push {r4-r11, lr}
    @ Frame: [0] a_hi, b_hi; [8] a_lo ^ a_hi, b_lo ^ b_hi; [16] low product; [24] high
    @ product. 36 bytes keep the stack 8-byte aligned.
    sub sp, sp, #36
    eor r4, r0, r1
    eor r5, r2, r3
    strd r1, r3, [sp]
    strd r4, r5, [sp, #8]
    mov r3, r0
    mov r7, r2
    pq_bmul32
    strd r12, lr, [sp, #16]
    ldrd r3, r7, [sp]
    pq_bmul32
    strd r12, lr, [sp, #24]
    ldrd r3, r7, [sp, #8]
    pq_bmul32
    @ middle = (a_lo ^ a_hi)(b_lo ^ b_hi) ^ low ^ high, added at bit 32.
    ldrd r0, r1, [sp, #16]
    ldrd r2, r3, [sp, #24]
    eor r12, r12, r0
    eor r12, r12, r2
    eor lr, lr, r1
    eor lr, lr, r3
    eor r1, r1, r12
    eor r2, r2, lr
    add sp, sp, #36
    pop {r4-r11, pc}
    .size pq_bench_clmul64, . - pq_bench_clmul64

    .purgem pq_bmul32
