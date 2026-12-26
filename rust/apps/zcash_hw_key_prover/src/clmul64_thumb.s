@ The 64-by-64-bit carry-less multiply and the GF(2^128) multiply that halo2's Hinoki prover
@ links on a 32-bit Arm build without std, for the Cortex-M4.
@
@ The carry-less multiply is three 32-by-32-bit products (Karatsuba), each from sixteen
@ integer multiplies of lanes of every fourth bit. In Rust those products need more
@ live values than the core has registers, so the compiler spills about 90 times per call. Here
@ the eight lanes and two 64-bit accumulators fill the working registers, and the stack holds
@ only the Karatsuba operands and partial products.
@
@ Constant time: straight-line code with no branches or data-dependent addresses. UMULL and
@ UMLAL take one cycle on the Cortex-M4 whatever their operands.
@
@ u128 halo2_hinoki_clmul64(u64 a, u64 b), AAPCS: a in r0:r1, b in r2:r3, the product in r0-r3.
@ u128 halo2_hinoki_f128_mul(u64 a_lo, u64 a_hi, u64 b_lo, u64 b_hi), AAPCS: a in r0-r3, b on the
@ stack, and the reduced GF(2^128) product in r0-r3: the Karatsuba multiply and reduction of
@ `binary_field::F128`'s `Mul`, with no Rust glue between its three carry-less multiplies.

    .syntax unified
    .thumb
    .section .text.halo2_hinoki_clmul64, "ax", %progbits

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

@ (r0-r3) = the 128-bit carry-less product of a in r0:r1 and b in r2:r3. Clobbers r4-r12 and lr,
@ and uses 32 bytes at sp: [0] a_hi, b_hi; [8] a_lo ^ a_hi, b_lo ^ b_hi; [16] low product; [24]
@ high product.
    .macro pq_clmul64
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
    .endm

    .global halo2_hinoki_clmul64
    .type halo2_hinoki_clmul64, %function
    .thumb_func
    .p2align 2
halo2_hinoki_clmul64:
    push {r4-r11, lr}
    @ The multiply's 32 bytes, and 4 more keep the stack 8-byte aligned.
    sub sp, sp, #36
    pq_clmul64
    add sp, sp, #36
    pop {r4-r11, pc}
    .size halo2_hinoki_clmul64, . - halo2_hinoki_clmul64

    .global halo2_hinoki_f128_mul
    .type halo2_hinoki_f128_mul, %function
    .thumb_func
    .p2align 2
halo2_hinoki_f128_mul:
    push {r4-r11, lr}
    @ Frame: [0] the multiply's 32 bytes; [32] a_lo; [40] a_hi; [48] low product; [64] high
    @ product. 84 bytes keep the stack 8-byte aligned, and put b_lo at [120] and b_hi at [128].
    sub sp, sp, #84
    strd r0, r1, [sp, #32]
    strd r2, r3, [sp, #40]
    @ low = a_lo b_lo.
    ldrd r2, r3, [sp, #120]
    pq_clmul64
    strd r0, r1, [sp, #48]
    strd r2, r3, [sp, #56]
    @ high = a_hi b_hi.
    ldrd r0, r1, [sp, #40]
    ldrd r2, r3, [sp, #128]
    pq_clmul64
    strd r0, r1, [sp, #64]
    strd r2, r3, [sp, #72]
    @ middle = (a_lo ^ a_hi)(b_lo ^ b_hi), into r0-r3.
    ldrd r0, r1, [sp, #32]
    ldrd r4, r5, [sp, #40]
    eor r0, r0, r4
    eor r1, r1, r5
    ldrd r2, r3, [sp, #120]
    ldrd r4, r5, [sp, #128]
    eor r2, r2, r4
    eor r3, r3, r5
    pq_clmul64
    @ The 256-bit product is low ^ (cross << 64) ^ (high << 128), cross = middle ^ low ^ high:
    @ its words l0-l3 go to r4-r7 and h0-h3 to r8-r11.
    ldrd r4, r5, [sp, #48]
    ldrd r6, r7, [sp, #56]
    ldrd r8, r9, [sp, #64]
    ldrd r10, r11, [sp, #72]
    eor r0, r0, r4
    eor r0, r0, r8
    eor r1, r1, r5
    eor r1, r1, r9
    eor r2, r2, r6
    eor r2, r2, r10
    eor r3, r3, r7
    eor r3, r3, r11
    eor r6, r6, r0
    eor r7, r7, r1
    eor r8, r8, r2
    eor r9, r9, r3
    @ Reduce by X^128 = X^7 + X^2 + X + 1, as `binary_field::reduce` does: word i gets
    @ l_i ^ h_i (X^7 + X^2 + X + 1) and the bits h_(i-1) shifts into it. The bits h_3 shifts out,
    @ s = h3 >> 31 ^ h3 >> 30 ^ h3 >> 25, come back into word 0 the same way, so word 0 takes
    @ t = h0 ^ s in place of h0.
    lsr r12, r11, #31
    eor r12, r12, r11, lsr #30
    eor r12, r12, r11, lsr #25
    eor r12, r12, r8
    eor r0, r4, r12
    eor r0, r0, r12, lsl #1
    eor r0, r0, r12, lsl #2
    eor r0, r0, r12, lsl #7
    eor r1, r5, r9
    eor r1, r1, r9, lsl #1
    eor r1, r1, r9, lsl #2
    eor r1, r1, r9, lsl #7
    eor r1, r1, r8, lsr #31
    eor r1, r1, r8, lsr #30
    eor r1, r1, r8, lsr #25
    eor r2, r6, r10
    eor r2, r2, r10, lsl #1
    eor r2, r2, r10, lsl #2
    eor r2, r2, r10, lsl #7
    eor r2, r2, r9, lsr #31
    eor r2, r2, r9, lsr #30
    eor r2, r2, r9, lsr #25
    eor r3, r7, r11
    eor r3, r3, r11, lsl #1
    eor r3, r3, r11, lsl #2
    eor r3, r3, r11, lsl #7
    eor r3, r3, r10, lsr #31
    eor r3, r3, r10, lsr #30
    eor r3, r3, r10, lsr #25
    add sp, sp, #84
    pop {r4-r11, pc}
    .size halo2_hinoki_f128_mul, . - halo2_hinoki_f128_mul

    .purgem pq_clmul64
    .purgem pq_bmul32
