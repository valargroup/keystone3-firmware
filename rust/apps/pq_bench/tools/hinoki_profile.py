#!/usr/bin/env python3
"""Reads the binding row's device profile (hinoki_profile.bin on the SD card) against the
build's ELF and prints, per prover stage, where the samples fell: by function, by function
family, and the hottest 16-byte spots.

    hinoki_profile.py hinoki_profile.bin mh1903.elf [llvm-nm] [stage ...]

The firmware's sampler (src/utils/pq_bench.c) counts the benchmark task's PC once per 1 ms
tick. Profiles from firmware 3d1948fa9 and earlier also hold its LR. Stage 0 is keygen, 1..15
the prover stages in mark order, 16 encoding the proof, and 127 verify.
"""
import collections
import re
import shutil
import struct
import subprocess
import sys

STAGES = {
    0: "keygen", 1: "witness", 2: "commit", 3: "pallas", 4: "bits start", 5: "bits digits",
    6: "bits sums", 7: "bits weights", 8: "bits sumcheck", 9: "bits rest", 10: "opening start",
    11: "bitz", 12: "masked", 13: "ring", 14: "beep", 15: "opening rest", 16: "encode",
    127: "verify",
}
FAMILIES = [
    ("memset/memcpy", r"^(__aeabi_mem|mem(set|cpy|move|cmp)|__memcpy|__memset)"),
    ("allocator", r"(PsramMalloc|PsramFree|pvPortMalloc|vPortFree|ExtMalloc|ExtFree|RustMalloc|RustFree|__rust_(alloc|dealloc|realloc)|__rdl_|KTAllocator|alloc::raw_vec|finish_grow)"),
    ("u64 divide/multiply", r"^(__aeabi_(u?ldivmod|lmul)|__udivmoddi4|__divdi3|__udivdi3|__multi3|__muldi3|compiler_builtins)"),
    ("clmul", r"(clmul64|bmul32)"),
    ("zstd", r"ruzstd"),
    ("hash maps", r"(hashbrown|make_hash|BuildHasher)"),
    ("blake3", r"blake3"),
    ("schedule decode", r"lowmem::compact"),
    ("word images", r"(word_image|factored_image|Powers)"),
]


def symbols(elf, nm):
    """Returns sorted (start, end, name) for the ELF's functions."""
    out = subprocess.run([nm, "--defined-only", "--print-size", "--numeric-sort", "-C", elf],
                         check=True, capture_output=True, text=True).stdout
    funcs = []
    for line in out.splitlines():
        m = re.match(r"([0-9a-f]+) ([0-9a-f]+) ([tTwW]) (.*)", line)
        if m:
            start = int(m.group(1), 16) & ~1
            funcs.append((start, start + int(m.group(2), 16), m.group(4)))
    return funcs


def short(name):
    name = re.sub(r" \(\.llvm\.\d+\)", "", name)
    name = re.sub(r"app_pq_bench::hinoki_prover::", "", name)
    return name[:110]


def main():
    path, elf = sys.argv[1], sys.argv[2]
    nm = sys.argv[3] if len(sys.argv) > 3 and not sys.argv[3].isdigit() else (
        shutil.which("llvm-nm") or "/opt/homebrew/opt/llvm/bin/llvm-nm")
    wanted = {int(a) for a in sys.argv[3:] if a.isdigit()}
    data = open(path, "rb").read()
    magic, version, slots, base, shift, samples, other, dropped = struct.unpack_from("<8I", data)
    assert magic == 0x46505150 and version == 1, "not a PQ bench profile"
    stage_samples = struct.unpack_from("<128I", data, 32)
    table = data[32 + 128 * 4:]
    assert len(table) == slots * 8, "truncated profile"
    print(f"samples {samples} (1 ms each), other tasks {other}, dropped keys {dropped}")
    funcs = symbols(elf, nm)
    starts = [f[0] for f in funcs]
    import bisect

    def lookup(addr):
        i = bisect.bisect_right(starts, addr) - 1
        if i >= 0 and funcs[i][0] <= addr < max(funcs[i][1], funcs[i][0] + 1):
            return funcs[i][2]
        return f"?{addr:08x}"

    pcs = collections.defaultdict(collections.Counter)
    lrs = collections.defaultdict(collections.Counter)
    spots = collections.defaultdict(collections.Counter)
    for key, count in struct.iter_unpack("<II", table):
        if key == 0:
            continue
        stage = (key >> 24) - 1
        addr = base + ((key & 0x7FFFFF) << shift)
        name = lookup(addr)
        if key & (1 << 23):
            lrs[stage][name] += count
        else:
            pcs[stage][name] += count
            spots[stage][addr] += count
    for stage in sorted(pcs):
        if wanted and stage not in wanted:
            continue
        total = stage_samples[stage]
        print(f"\n== stage {stage} {STAGES.get(stage, '?')}: {total} samples = {total / 1000:.1f} s")
        families = collections.Counter()
        for name, count in pcs[stage].items():
            family = next((f for f, pattern in FAMILIES if re.search(pattern, name)), "other")
            families[family] += count
        print("  by family: " + ", ".join(f"{f} {c * 100 / total:.1f}%" for f, c in families.most_common()))
        print("  functions (PC):")
        for name, count in pcs[stage].most_common(25):
            print(f"    {count * 100 / total:5.1f}% {count:7d}  {short(name)}")
        if lrs[stage]:
            print("  callers (LR):")
        for name, count in lrs[stage].most_common(12):
            print(f"    {count * 100 / total:5.1f}% {count:7d}  {short(name)}")
        print("  hottest 16-byte spots:")
        for addr, count in spots[stage].most_common(12):
            print(f"    {count * 100 / total:5.1f}% {addr:08x}  {short(lookup(addr))}")


if __name__ == "__main__":
    main()
