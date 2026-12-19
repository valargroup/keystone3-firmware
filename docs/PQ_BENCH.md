# Hash-based signature benchmark

Debug and simulator builds include a benchmark that times key generation, signing and
verification of hash-based signatures on the device:

| Name | Scheme | Library |
|---|---|---|
| `SHA-256 block` | Not a signature: 10,000 SHA-256 compressions of one 64-byte block, shown as the time per block. Every scheme here spends nearly all its time hashing, so this is the device's hashing speed on its own | `sha2`, as 192-bit leanSphincs uses it |
| `SHA-512 block` | 10,000 SHA-512 compressions of one 128-byte block; 192-bit leanSphincs uses SHA-512 for its multi-node hashes and encodings | `sha2` |
| `bonsai F` | 10,000 calls to Bonsai's F (one SHA-256 compression of a 64-byte block) through the signer's own code. Against `SHA-256 block`, the difference is what the hash wrapper costs | `zpq-sha2-160` |
| `bonsai T 2 nodes` | 10,000 calls to Bonsai's T over two nodes, a tree parent: one SHA-512 compression each | `zpq-sha2-160` |
| `bonsai T 53 nodes` | 1,000 calls to T over 53 nodes, compressing a one-time public key: nine SHA-512 compressions each, shown per block | `zpq-sha2-160` |
| `bonsai SHA-512 core` | 10,000 SHA-512 compressions of one 128-byte block through the core Bonsai signs and verifies with, which here is lib25519's Cortex-M4 assembly. `SHA-512 block` times the same work in `sha2` | `zpq-sha2-160` |
| `bonsai regular` | Bonsai (ZPQ-SHA2-160), the scheme the Zcash PQ transparent ZIP proposes: 7,812-byte signatures, 40-byte public keys. A regular key builds a 512-leaf top tree, as hardware wallets and phones do | `zpq-sha2-160` from valargroup/bonsai with its `trace` and `sha512-m4-asm` features |
| `bonsai custody` | The same scheme with a custody key, which builds all 65,536 top-tree leaves, as busy servers do. Its key setup takes minutes, so it is last | `zpq-sha2-160` |
| `lean192 wots h20 b8`, `... cache-2`, `... cache-4` | The experimental 192-bit leanSphincs family over SHA2 (SHA-256 for chain steps, SHA-512 for multi-node hashes) with the WOTS forest as the few-time signature: one tree of height 20 (2^24 signatures, sphincs.art's lowest lifetime) pruned to a kept subtree of 2^8 leaves. The plain row keeps the whole kept subtree in memory; `cache-2` and `cache-4` drop its bottom 2 or 4 levels and regenerate them on each signature, using less memory for more signing work. Its security is not proved; see sphincs.art | `sphincs::level192` from valargroup/sphincs.art |
| `sok-sk 1/32x`, `1/16x`, `1/8x`, `1/8x blake3` | Not a signature: a stand-in for the zero-knowledge proof ZIP 2005's Recovery Protocol asks of a legacy Ironwood key (`SoK^sk`), at fractions of its estimated size. Keygen builds the witness trace, sign proves and verify checks. See "SoK^sk stand-in" below | Plonky3 0.8 (`p3-uni-stark`, hiding FRI over KoalaBear) |
| `sok-sk prf x3 lowmem`, `... lowmem b3` | Not a signature: the real hash part of `SoK^sk`, the three BLAKE2b-512 `PRF^expand` calls on a random `sk`, proved with the bench's own low-memory STARK prover, with Poseidon2 or BLAKE3 commitments. See "SoK^sk hashes on a low-memory prover" below | `pq_bench::sok::lowmem` on Plonky3 0.8's field, AIR and challenger crates |
| `sok-sk full lowmem`, `... lowmem b3` | Not a signature: all of `SoK^sk` for a random `sk` and sighash, the hashes, their reductions and `[ask] G^Orchard`, on the same prover. See "Full SoK^sk" below | `pq_bench::sok::lowmem`, with `pasta_curves` for the witness |
| `hinoki F128 mul`, `hinoki blake3 1KB` | Not a signature: the two operations behind an estimate of a Hinoki prover on the device, a constant-time multiply in Hinoki's GF(2^128) and BLAKE3. See "Hinoki operations" below | `pq_bench::hinoki`, `blake3` |
| `bonsai blake2 regular`, `ml-dsa-44`, `slh-dsa sha2-128f` | Keys a hardware wallet could sign shielded spends with, if it registers a batch of one-use keys once: Bonsai as Zakura builds it (BLAKE2), ML-DSA-44 and SLH-DSA-SHA2-128f. Keygen is the time per key in a batch, sign the time per spend. See "Spend keys" below | `zpq-blake2-160` 0.4.0, `fips204` 0.4.6, `fips205` 0.4.1 |
| `hinoki binding lowmem` | Not a signature: the hardware wallet key binding proof itself, proved by a low-memory Hinoki prover. Keygen loads the key, sign proves and verify checks the proof is the host's. See "Hinoki key binding" below | `pq_bench::hinoki_prover`, generated from valargroup/halo2 `adam/hinoki-lowmem` |

Every run derives keys from fixed seeds and signs a fixed message, so runs repeat exactly. Each
signature is verified; a failure is reported as an error, not as a time. Production builds do
not contain the benchmark.

The Bonsai rows use valargroup/bonsai branch `adam/keystone-sha512-asm` (pinned by commit). It
speeds up the signer on microcontrollers without changing its keys or signatures, and adds two
features the bench turns on: `trace`, which reports each phase's time and counts every hash, and
`sha512-m4-asm`, which runs SHA-512 on lib25519's Cortex-M4 assembly (public domain, CC0-1.0).

The `sphincs` dependency is valargroup/sphincs.art branch `roman/mac/claude/no-std-keystone-192-cache`:
the experimental 192-bit family and its bounded tree cache from branch
`roman/mac/codex/192-bit-configurations` (commit 091607b), plus changes that let it build without
std and use the RustCrypto 0.10 releases of `sha2`, `sha3` and `hmac` instead of 0.11, which this
workspace cannot link. Its signatures match the family's known-answer vectors.

## SoK^sk stand-in

After the Recovery Protocol switch, spending a legacy Ironwood note needs `SoK^sk`, a
zero-knowledge proof that the prover knows the `sk` behind `ak`, `nk` and `rivk_ext`, bound to the
sighash (ZIP 2005, "Proposed Recovery Statement"). Proving it is three BLAKE2b-512 compressions and
one fixed-base Pallas scalar multiplication. The host wallet would prove everything else, so this
part decides whether a hardware wallet can recover without handing `sk` to the host.

The stand-in rows below came first, before any of the circuit existed. They prove a placeholder AIR of a chosen size
with the prover a real one would plausibly use: a Plonky3 STARK over KoalaBear with hiding FRI,
since the proof goes to the host and must not leak `sk`. Plonky3's zk benchmark settings apply
(blowup 4, 100 queries, 16-bit query and 10-bit batch grinding), with Poseidon2 for commitments,
as a proof checked inside the Recovery Statement would need. The `blake3` row swaps in BLAKE3 to
show what the hash costs on this CPU. Prover time and memory depend on the trace size and
constraint mix, not on what the constraints mean. The placeholder is mostly booleanity checks
plus a degree-3 product and a transition per group of eight columns, like a hash or
limb-arithmetic AIR.

**Size estimate (1x = 2^19 cells).** Plonky3's Blake3 AIR spends 9,168 cells per compression.
The same layout for BLAKE2b (64-bit words, 12 rounds) is about 28,700, so three compressions are
about 86k cells. The scalar multiplication over 4-bit windows is 63 affine additions of three
non-native multiplications mod q. With 8-bit limbs (so limb products fit the 31-bit field) and
bit-decomposed range checks, that is about 1,600 cells per multiplication, about 300k for the
additions plus about 70k to select window points. The three 512-bit reductions add about 6k. The
total of about 460k rounds up to 2^19. Range checks by lookup instead of bit decomposition would
cut the curve part by about 2.5x, toward 2^18.

**Rows.** A hiding commitment masks each opened row, and Plonky3 refuses traces under 216 rows
for 100 queries, so every trace here is at least 256 rows tall. The device rows keep 256 rows and
grow wider: 64, 128 and 256 columns (2^14, 2^15 and 2^16 cells). Larger sizes don't fit in the
8 MB of PSRAM, so they are host-only (`Scheme::HOST_ONLY`) and grow taller at 256 columns.

**Host numbers** (Apple M3 Ultra, one thread, `cargo run --release -p app_pq_bench --example
heap_need -- sok`):

| Row | Cells | Peak heap | Prove | Verify | Proof |
|---|---:|---:|---:|---:|---:|
| `sok-sk 1/32x` | 2^14 | 2.6 MB | 37 ms | 4 ms | 159 KB |
| `sok-sk 1/16x` | 2^15 | 3.1 MB | 22 ms | 4 ms | 185 KB |
| `sok-sk 1/8x` | 2^16 | 4.1 MB | 22 ms | 5 ms | 239 KB |
| `sok-sk 1/8x blake3` | 2^16 | 4.1 MB | 9 ms | 1 ms | 237 KB |
| `sok-sk 1/4x` (host only) | 2^17 | 7.8 MB | 43 ms | 6 ms | 265 KB |
| `sok-sk 1/2x` (host only) | 2^18 | 15.1 MB | 75 ms | 6 ms | 289 KB |
| `sok-sk 1x` (host only) | 2^19 | 29.5 MB | 153 ms | 7 ms | 315 KB |

Each time includes FRI's proof-of-work grinding, about 2^16 Poseidon2 (or BLAKE3) hashes
expected but random from run to run, which is why `1/32x` can take longer than `1/16x`. Run a row
several times and compare medians.

The prover holds the trace, its masked copy at twice the height, and their commitment at four
times that, about 60 bytes per trace cell at its peak. At 1x that is about 30 MB, close to four
times the device's PSRAM, so a stock Plonky3 zk prover cannot prove the estimate on the device at
any speed. The device rows measure how the time scales, to estimate what a prover built to fit
would take. A proof of 150 to 320 KB would also have to reach the host by animated QR.

## SoK^sk hashes on a low-memory prover

The `prf x3` rows prove the real hashes: `PRF^expand_sk` for `t` = 6, 7 and 8, which
`BindKeys^sk` turns into `ask`, `nk` and `rivk_ext`. "Full SoK^sk" below adds the rest of the
statement.

**Circuit.** `sok/blake2b.rs` is an AIR for one BLAKE2b compression per 64-row block, four
blocks per trace (the fourth is padding). Each row runs four G functions in half steps, keeping
sums as 16-bit limbs and XORs as bits, and periodic columns carry the round schedule, the
message words and the column and diagonal wiring. The 32-byte `sk` is the private witness and the
three 64-byte outputs are public. That is 256 rows by 592 columns (151,552 cells) at degree 3,
about 1.8 times the size estimate above, since that estimate assumed Plonky3's denser Blake3
layout. Tests check the outputs against `blake2b_simd` and that tampered traces are rejected.

**Prover.** Plonky3 needs about 60 bytes per trace cell at its peak, 7.1 MB for this trace. The
prover in `sok/lowmem.rs` proves any Plonky3 AIR over KoalaBear with the same FRI settings, but
never holds the extended trace. It keeps the trace as column coefficients and evaluates it on one
coset of the trace domain at a time, eight cosets in all. It keeps only the upper levels of its
Merkle trees and recomputes the opened rows and the leaf blocks under them in a last pass. It
masks like Plonky3's `HidingFriPcs` (a random multiple of the vanishing polynomial per column,
masked quotient chunks, a random FRI polynomial and salted leaves) and is just as unaudited.
Memory comes to about two trace-sized buffers plus the periodic columns.

**Host numbers** (as above):

| Row | Cells | Peak heap | Prove | Verify | Proof |
|---|---:|---:|---:|---:|---:|
| `sok-sk prf x3 lowmem` | 151,552 | 1.6 MB | 196 ms | 11 ms | 504 KB |
| `sok-sk prf x3 lowmem b3` | 151,552 | 1.6 MB | 81 ms | 2 ms | 504 KB |
| `sok-sk prf_expand x3` (Plonky3, host only) | 151,552 | 7.1 MB | 58 ms | 11 ms | 390 KB |
| `sok-sk 1/2x lowmem` (stand-in, host only) | 2^18 | 2.5 MB | 356 ms | 9 ms | 452 KB |
| `sok-sk 1x lowmem` (stand-in, host only) | 2^19 | 4.6 MB | 722 ms | 10 ms | 503 KB |

The simulator on the same Mac gives medians of 196 ms (Poseidon2) and 81 ms (BLAKE3) to prove.
On the host Plonky3 is about 3 times faster, mostly because it hashes four leaves at once with
NEON. The device's Cortex-M4 has no vector unit, so the gap there should be smaller. Most of the
low-memory prover's time is Poseidon2, which is why the BLAKE3 row exists.

Each of the 100 queries costs about 4.8 KB: the opened 592-column row is half of that, and Merkle
paths, which queries don't share, are most of the rest.

## Full SoK^sk

The `full` rows prove the whole statement for a random `sk` and sighash: with `x_t` the 512-bit
output of `PRF^expand_sk([t])`,

- `ak` is the x-coordinate of `[x_6 mod r_P] G^Orchard`,
- `nk = x_7 mod q_P`,
- `rivk_ext = x_8 mod r_P`.

`ak`, `nk`, `rivk_ext` and the sighash are public, 328 bytes as field elements, and `sk` and
`ask` stay private. Nothing constrains the sighash: the prover's transcript absorbs it, so a
proof only checks against the sighash it was made for. A test checks the public values against
the `orchard` crate's full viewing key for the same `sk`.

**Circuit.** `sok/statement.rs` puts the Pallas arithmetic beside the hash columns, in the same
256 rows. Values mod `q_P` or `r_P` are 22 limbs of 12 bits, each range-checked as 8 balanced
trits (degree 3, no lookups). Every reduction and every step of a point addition is one check
`a·b - c = k·m` with the quotient `k` and per-limb carries as witnesses, sized so each limb
position's sum stays below KoalaBear's modulus and the identity holds over the integers.
`[ask] G` splits `ask` into 64 four-bit windows and adds one point per window from fixed tables,
three rows per incomplete affine addition. The tables are offset so no addition but the last can
hit the incomplete formula's exceptional case, and the last only for 4 values of `ask` out of
about 2^254. That is 1,702 columns
(435,712 cells) with 738 periodic columns, 704 of them the window tables.

**ZIP 2005.** Three things in the statement need attention in the ZIP text:

- It asks for `ak^P = [H^ask(sk)] G^Orchard`, but Orchard key generation negates `ask` when that
  point's y-coordinate is odd. `ak^P` is a private witness and only `Extract_P(ak^P) = ak` is
  checked, so the statement holds for every key, but a prover that passes the wallet's stored
  `ak^P` fails for about half of them. A note in the ZIP would prevent that. The circuit compares
  x-coordinates only.
- `nk = H^nk` is missing its argument `(sk)`.
- The statement names `H^rivk_legacy`, while key derivation calls the same function `H^rivk`.

**Numbers.** On the host (`heap_need -- "sok-sk full"`) and in the simulator, medians of three,
and one run on a ForgeBox:

| Row | Peak heap | Prove (host) | Prove (simulator) | Verify (simulator) | Prove (device) | Verify (device) | Proof |
|---|---:|---:|---:|---:|---:|---:|---:|
| `sok-sk full lowmem` | 4.4 MB | 507 ms | 518 ms | 22 ms | 229 s | 6.3 s | 984 KB |
| `sok-sk full lowmem b3` | 4.4 MB | 218 ms | 211 ms | 5 ms | 160 s | 2.1 s | 984 KB |
| `sok-sk full` (Plonky3, host only) | 29.5 MB | 115 ms | | | | | 870 KB |

On the device, most of the BLAKE3 run is NTTs (100 s) and constraint evaluation (36 s), and
3.3 MB of PSRAM stayed free.

The peak is the quotient pass: the trace's coefficients and one coset of it (1.7 MB each) plus
the periodic columns' coefficients (0.8 MB). Plonky3 needs nearly 7 times that. The proof is
about 10 KB per query, most of it the opened 1,702-column row, so it would take a long animated
QR to reach the host. Fewer queries with more grinding, or a larger blowup, would shrink it at
some cost in proving time.

## Hinoki operations

Hinoki is the proof system of the Ironwood JoinSplit. These rows time the two operations that
would dominate a Hinoki prover on the device, for an estimate of proving a key binding there. On
a Mac, one such proof does 12.6M products and 10.1M reductions in Hinoki's binary field
GF(2^128) (mod X^128 + X^7 + X^2 + X + 1), and about 13 MB of BLAKE3 plus about 350k grinding
tries.

- `hinoki F128 mul` chains 10,000 field multiplies, shown per multiply. The Cortex-M4 has no
  carry-less multiply instruction, and the witness is secret, so it uses a constant-time one
  built from integer multiplies (BearSSL's `bmul`). Keygen times the parts and logs them as a
  `PQTRACE` line: the product alone (Hinoki's dot products reduce once per sum), the reduction
  alone, one 64-bit carry-less multiply, and Hinoki's own portable 64-bit one. It then streams
  two 256 KB tables from the heap, which is PSRAM on the device, as Hinoki's sumcheck and GKR
  do: a dot product (per pair) and an in-place fold (per output). Against `product_ns` and the
  multiply, these show what reading tables from PSRAM adds.
- `hinoki blake3 1KB` chains 1,000 hashes of 1 KB, shown per KB. Keygen logs the shapes a Hinoki
  proof hashes most: a Merkle node, a commitment leaf (a 32-byte salt and a 256-byte row) and a
  grinding try.

Verify checks the multiply chain against known answers from Hinoki's own `F128` (halo2
`0534936622`), the multiply against the field's definition, and the BLAKE3 chain against the
host's.

On a ForgeBox (two runs, default options): 5.8 to 6.8 µs per field multiply, 1.8 µs per 64-bit
carry-less multiply (3.0 µs with Hinoki's own routine) and 0.24 µs per reduction. From PSRAM
tables, a dot product takes 7.5 µs per pair and a fold 8.5 µs per output. `product_ns` came out
above the full multiply in both runs, so read it as a loop artifact. BLAKE3 takes 99 µs per KB,
25 µs per Merkle node, 81 µs per leaf and 21 µs per grinding try.

## Hinoki key binding

`hinoki binding lowmem` proves the key binding statement of orchard's `circuit::recovery::binding`
(valargroup/orchard `adam/hw-key-binding`): the device knows `sk` and the `C` it registered. The
prover is halo2's Hinoki prover in its low-memory form, which keeps the binary circuit's schedule
as zstd frames and recomputes tables instead of storing them. `tools/port_hinoki.py` copies it from
valargroup/halo2 `adam/hinoki-lowmem` into `src/hinoki_prover` for this no_std crate, with
`src/hinoki_shim.rs` standing in for std and rayon. Its GF(2^128) multiply is the constant-time
one from `hinoki F128 mul`.

The device does not synthesize the circuit. orchard's `hinoki_device_export` example (branch
`adam/hinoki-lowmem-bench`) writes the key and the advice values the prover reads, in order, to
`data/`, and the row proves from them, so its time leaves out synthesis (about 2.5 ms on a Mac).
The example also proves with the stock prover under the same fixed randomness, and verify checks
the device's proof is that proof byte for byte (59,446 bytes, BLAKE3 `decb735a...`), which the
unmodified verifier accepts. Keygen's `PQTRACE` line times reading the key (`read_us`, with its
SHA-256 check), unzstd and decoding, then probes memory (picoseconds per 32-bit access over a 1 MB
heap buffer and a 16 KB stack buffer, and one 64 KB allocation). Sign's times each prover stage
and counts its field products, hashes and grinding tries.

The device also profiles the row. Each 1 ms tick counts the bench task's PC under the prover
stage running, and the row writes the counts to `hinoki_profile.bin` on the SD card and
logs a `PQPROF` summary. `tools/hinoki_profile.py hinoki_profile.bin mh1903.elf` breaks each stage
down by function against the build's ELF, and `examples/heap_model.rs` replays the row's
allocations through a model of the device's PSRAM heap.

The key is 457 KB of incompressible data in two files. At 1 MB it pushed the signed image past the
size a ForgeBox update accepts, so the device reads it from the SD card: copy
`data/hinoki_binding_key_split.zst` and `data/hinoki_binding_frames.bin` to the card's root and
leave the card in. Without them, keygen logs `key_file=missing` or `frames_file=missing` and the
row fails verification. The second file is the 187 KB of zstd frames that hold the key's BLAKE2b
schedule. Only the witness and the ring switch read them, so after the witness their memory holds
BitZ row images instead, and the ring switch reads them from the card again
(`schedule_reload_us`). On a Mac the row peaks at 5.4 MB of heap and 43 KB of stack.

The device build leaves out the `sok-sk` rows and the ML-DSA-44 and SLH-DSA rows, whose results are
below, to make room; the simulator builds them, and the host examples take `--features extra-rows`.
The bench also builds libsecp256k1 with `lowmemory`, which shrinks its precomputed tables by 1 MB
and makes the wallet's ECDSA slower but leaves its results unchanged.


Rows 22 to 24 time keys for the hardware wallet key binding note's one-use key design. Every spend
signs with a fresh key, so keygen sets up one key of a batch and sign is the per-spend cost.
`bonsai blake2 regular` is the Bonsai build Zakura verifies and the Keystone wallet signs with;
`bonsai regular` above is the SHA-2 build with Cortex-M4 SHA-512 assembly. ML-DSA-44 and SLH-DSA
use `fips204` and `fips205`, because RustCrypto's `ml-dsa` and `slh-dsa` need `digest`, `hmac` and
`signature` releases that conflict with the firmware's pinned pre-releases.

ML-DSA and SLH-DSA keep their working arrays on the stack and need more than the 64 KB on-chip
stack (about 100 KB and 60 KB more than Bonsai on a Mac), so these two rows always run on the
PSRAM stack, and a run of all rows on the on-chip stack skips them.

| Row | Stack | Keygen (device) | Sign (device) | Verify (device) | Signature |
|-----|-------|-----------------|---------------|-----------------|-----------|
| `bonsai regular` (SHA-2) | on-chip | 3.71 s | 3.92 s | 19 ms | 7,812 B |
| `bonsai blake2 regular` | on-chip | 3.75 s | 2.86 s | 10.9 ms | 7,812 B |
| `bonsai blake2 regular` | PSRAM | 55.5 s | 43.8 s | 213 ms | 7,812 B |
| `ml-dsa-44` | PSRAM | 0.32–0.35 s | 1.26–1.27 s | 287 ms | 2,420 B + 1,312 B key |
| `slh-dsa sha2-128f` | PSRAM | 1.69 s | 39.1 s | 2.39 s | 17,088 B |

Moving the stack to PSRAM made `bonsai blake2 regular` about 15 times slower to generate and
sign and 20 times slower to verify, so the ML-DSA and SLH-DSA rows are upper bounds for code
that keeps its working arrays in on-chip RAM. On the on-chip stack, `bonsai blake2 regular`
left 13,544 of 65,536 bytes unused. The ML-DSA row is three runs of the same seed, so it
doesn't show how signing time varies with the number of rejection-sampling retries.

## Running it

- **Device screen**: Settings → About → PQ Bench. Each scheme has its own Run button, which runs
  one round of that scheme (one key generation, signature and verification); its row then shows
  the times, with a grey line saying how that run was set up. Press it again for another round.
  While it works, the row shows the step running now. Results of every scheme stay on screen, and
  in flash, until it runs again. Three toggles at the top set up the next run:
  - **Stack: on-chip / PSRAM** puts the benchmark's stack in on-chip RAM (64 KB, the default) or
    in external PSRAM (240 KB, as earlier builds did).
  - **Heap: PSRAM / on-chip** puts the memory the schemes allocate in PSRAM (the default, as
    earlier builds did) or in on-chip RAM. The `sok-sk` rows need megabytes, so run them with
    the heap in PSRAM. The on-chip heap is 424 KB, far too small for them.
  - **Priority: low / high**. Low runs below every other task, so the screen stays live. High runs
    above the screen, USB and touch tasks (only the watchdog and UART command tasks are higher),
    so the screen freezes until the run ends.
- **UART** (debug builds, UART0 at 512000 baud): send `#pq bench:all` followed by CR LF, or
  a scheme index in place of `all`. An iteration count after it runs that many rounds and reports
  their median (the default is one); `psram` puts the stack in PSRAM, `chipheap` puts the
  heap on-chip and `high` runs at high priority, as in `#pq bench:2 1 chipheap high`; `#pq bench:` with
  no arguments lists the schemes. A `pqbench,step,...` line comes before every step. Results are CSV
  lines starting with `pqbench,`, with median, minimum and maximum microseconds per operation,
  then the signature and public key sizes in bytes. The last lines report the benchmark task's
  stack size and unused stack, and the lowest free heap seen.
- **Simulator**: `PQ_BENCH="all 3" ./build/simulator` prints the same CSV and exits without
  opening a window. Simulator times measure the host computer, not the device.

**Bonsai phase traces.** After every step, a Bonsai row logs one line saying where the time
went, in microseconds, with counts of each kind of hash call:

- `PQTRACE bonsai-regular keygen ... secrets_us leaves_us merkle_us pruned_us phases_us F T Tblk dig msg`
- `PQTRACE bonsai-regular sign ... rand_us rand_tries fors_us w<L>_search_us w<L>_tries w<L>_chain_us t<L>_leaves_us t<L>_merkle_us t<L>_pruned_us paths_us phases_us F T Tblk dig msg`
- `PQTRACE bonsai-regular verify ... F T Tblk dig msg`

`L` is the hypertree layer, bottom first; only layers 0 and 1 rebuild a tree when signing.
`total_us - phases_us` is time outside the traced phases. `F` counts SHA-256 compressions of
the chain and FORS hash, `Tblk` SHA-512 compressions of the tree hashes, `dig` one-time digit
hashes (two SHA-256 compressions each, or one for each counter the signer tries) and `msg`
message digests (four SHA-512 compressions each, one per randomizer tried). Multiplying the
counts by the `SHA-256 block` and `bonsai SHA-512 core` rows' times shows how much of a step is
hashing.

**SoK phase traces.** Each `sok-sk` row logs `PQTRACE ... sign ... rows cols proof_bytes`
after proving. The low-memory rows add where the proof's time went, in microseconds:
`setup_us` (column coefficients), `masks_us` (regenerating masks from the seed), `ntt_us`,
`hash_us` (Merkle leaves, salts and trees), `constraints_us` (the AIR on the extension domain),
`openings_us` (out-of-domain openings and the FRI input), `fri_us` (folding), `grind_us`, then
`phases_us` and `grind_tries`. The full-statement rows also log `tables_us` at keygen, the time
to build the fixed-base tables before the first iteration.

A regular Bonsai run also logs `PQCHECK bonsai-regular it=1 pk=ok sig=ok sig_sha256=...` once.
It compares the first public key and signature with what Bonsai produced for the same seeds
before these speedups (commit `d5fe969`), so `MISMATCH` in place of `ok` means the output
changed.

Each run also logs `PQRUN` (what ran and how), `PQRESULT` (each row's times and sizes) and, on
the device, `PQMEM` (stack left over, and the lowest free on-chip heap and PSRAM seen). The lines
go to the UART and, on the device, to the system log: run Settings → About → Export System Log
with a microSD card in, then on a computer run `strings "/Volumes/NO NAME/Log_"*.bin | grep PQ`.
The log keeps earlier runs, so read from the bottom.

**If the device resets.** Before every step the device saves which scheme, step and iteration it
is on, plus every scheme's latest results, to a sector of SPI flash. After a reset, open PQ Bench:
the top line says which scheme was running, its row says "CRASHED: reset during <step>"
(with "iteration i of n" when it ran several), and the other rows keep their results. The UART prints
`pqbench,last_run_reset_during,...` the first time the record is read.

On the device the benchmark runs on its own task, one for each stack placement, each created on
its first run and kept. Between runs those tasks sleep until a run starts, and the screen does not
lock during a run: a locked device sleeps with PSRAM switched off, and earlier builds, whose
tasks woke every 100 ms, reset about a minute after the last touch once a PSRAM-stack run had
happened. The deepest scheme uses about 31 KB of stack
on a Mac (Bonsai), so the 64 KB on-chip stack has room for deeper configurations;
`cargo run --release -p app_pq_bench --example stack_need` measures it again. The leanSphincs rows hold at most
about 24 KB of heap at once on a Mac (`--example heap_need`), so their allocations fit on-chip
too. A regular Bonsai key holds about 35 KB, so it fits on-chip as well, but a custody key holds
about 2.6 MB, so run custody with the heap in PSRAM, the default. Times come from the 1 ms OS tick plus the SysTick
countdown within the current tick, which resolves well under a microsecond. The CPU cycle counter
does not run on this chip, so earlier builds showed 0us for every step shorter than 10 s; a run now
refuses to start if the timer is not advancing.

## Measuring on a ForgeBox

A retail Keystone 3 only boots firmware signed by Keystone. A ForgeBox boots firmware signed
with a key you register on it once.

1. Install the CLI (`npm install -g forgebox-cli`) and check that `forgebox status` sees the
   device.
2. Run `forgebox keygen`, and back up both `.pem` files offline before the next step. Then run
   `forgebox register ~/.forgebox/keys` and confirm the fingerprint on the device. The device
   accepts one key registration, ever.
3. Build a debug firmware: `python3 build.py` without `-e production`, or configure CMake with
   `-DLIB_RUST_C=ON -DRU_SUPPORT=true` and no `BUILD_PRODUCTION`. This produces
   `build/mh1903_full.bin`.
4. Sign it: `forgebox sign --s build/mh1903_full.bin --d build/forgebox.bin --key ~/.forgebox/keys/private.pem`.
   Copy `forgebox.bin` to an SD card and run the firmware upgrade on the device. If it fails to
   boot, hold the power button for six seconds to enter recovery mode and load another image.
   Keystone does not support this firmware as a drop-in ForgeBox image, so this first flash is
   the risky step.
5. Keep the device on USB power with the screen on, then run the benchmark from the screen or
   over UART. Each Run is one round; for steadier numbers press it a few times and note each
   result.
