//! Replays one scheme's allocations through a model of the device's PSRAM heap (FreeRTOS
//! heap_4: first fit over a free list kept in address order) and prints, per Hinoki prover
//! stage, how many allocations and frees ran, how many free-list blocks they walked, and how
//! many bytes the device's `ExtMalloc` zeroes and Rust's default `realloc` copies.
//! `heap_model "hinoki binding"` models the binding row.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, Ordering};

use app_pq_bench::Scheme;

#[path = "common/data_files.rs"]
mod data_files;

/// Free bytes in the device's PSRAM heap before a run (`psram_min_free_bytes` when idle).
const HEAP_BYTES: u32 = 7_340_008;
/// heap_4's block header on a 32-bit core, and its smallest split remainder.
const HEADER: u32 = 8;
const MIN_SPLIT: u32 = 2 * HEADER;
const FREE_CAP: usize = 1 << 20;
const MAP_BITS: u32 = 23;

#[derive(Clone, Copy, Default)]
struct Stats {
    allocs: u64,
    frees: u64,
    alloc_walk: u64,
    free_walk: u64,
    zeroed: u64,
    copied: u64,
    max_free_blocks: u64,
    failed: u64,
    /// Bytes zeroed by allocations of each power-of-two size class.
    by_size: [u64; 24],
}

struct Model {
    free: [(u32, u32); FREE_CAP],
    n_free: usize,
    /// Host pointer to (model address, block size); open addressing, key 0 is empty.
    map: [(usize, u32, u32); 1 << MAP_BITS],
    stats: Stats,
    on: bool,
}

static mut MODEL: Model = Model {
    free: [(0, 0); FREE_CAP],
    n_free: 0,
    map: [(0, 0, 0); 1 << MAP_BITS],
    stats: Stats {
        allocs: 0,
        frees: 0,
        alloc_walk: 0,
        free_walk: 0,
        zeroed: 0,
        copied: 0,
        max_free_blocks: 0,
        failed: 0,
        by_size: [0; 24],
    },
    on: false,
};
static LOCK: AtomicBool = AtomicBool::new(false);

/// Runs `f` on the model under a spin lock.
fn with_model<T>(f: impl FnOnce(&mut Model) -> T) -> T {
    while LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::hint::spin_loop();
    }
    // SAFETY: the lock serializes every access to MODEL.
    let out = f(unsafe { &mut *std::ptr::addr_of_mut!(MODEL) });
    LOCK.store(false, Ordering::Release);
    out
}

impl Model {
    fn slot(&self, key: usize) -> usize {
        let mut i = (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - MAP_BITS)) as usize;
        while self.map[i].0 != 0 && self.map[i].0 != key {
            i = (i + 1) & ((1 << MAP_BITS) - 1);
        }
        i
    }

    /// Inserts a free block in address order, merging neighbours as heap_4 does; returns the
    /// blocks heap_4's insertion loop walks past.
    fn insert_free(&mut self, addr: u32, size: u32) -> u64 {
        let pos = self.free[..self.n_free].partition_point(|&(a, _)| a < addr);
        let (mut addr, mut size) = (addr, size);
        let mut lo = pos;
        if pos > 0 && self.free[pos - 1].0 + self.free[pos - 1].1 == addr {
            lo = pos - 1;
            addr = self.free[lo].0;
            size += self.free[lo].1;
        }
        let mut hi = pos;
        if pos < self.n_free && addr + size == self.free[pos].0 {
            size += self.free[pos].1;
            hi = pos + 1;
        }
        // Replace free[lo..hi] with the merged block.
        let removed = hi - lo;
        if removed == 0 {
            self.free.copy_within(pos..self.n_free, pos + 1);
            self.n_free += 1;
        } else if removed == 2 {
            self.free.copy_within(hi..self.n_free, lo + 1);
            self.n_free -= 1;
        }
        self.free[lo] = (addr, size);
        self.stats.max_free_blocks = self.stats.max_free_blocks.max(self.n_free as u64);
        pos as u64 + 1
    }

    fn alloc(&mut self, ptr: usize, size: usize) {
        let wanted = (size as u32 + HEADER + 7) & !7;
        let Some(i) = self.free[..self.n_free]
            .iter()
            .position(|&(_, s)| s >= wanted)
        else {
            self.stats.failed += 1;
            return;
        };
        self.stats.allocs += 1;
        self.stats.alloc_walk += i as u64 + 1;
        self.stats.zeroed += size as u64;
        self.stats.by_size[(usize::BITS - size.leading_zeros()) as usize] += size as u64;
        let (addr, block) = self.free[i];
        self.free.copy_within(i + 1..self.n_free, i);
        self.n_free -= 1;
        let used = if block - wanted > MIN_SPLIT {
            self.stats.alloc_walk += self.insert_free(addr + wanted, block - wanted);
            wanted
        } else {
            block
        };
        let s = self.slot(ptr);
        self.map[s] = (ptr, addr, used);
    }

    fn free(&mut self, ptr: usize) {
        let s = self.slot(ptr);
        if self.map[s].0 != ptr {
            return;
        }
        let (_, addr, size) = self.map[s];
        // Backward-shift deletion keeps every probe chain intact.
        let mask = (1 << MAP_BITS) - 1;
        let mut hole = s;
        let mut j = (s + 1) & mask;
        while self.map[j].0 != 0 {
            let home =
                (self.map[j].0.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - MAP_BITS)) as usize;
            if (j.wrapping_sub(home) & mask) >= (j.wrapping_sub(hole) & mask) {
                self.map[hole] = self.map[j];
                hole = j;
            }
            j = (j + 1) & mask;
        }
        self.map[hole] = (0, 0, 0);
        self.stats.frees += 1;
        self.stats.free_walk += self.insert_free(addr, size);
    }
}

struct Modeled;

unsafe impl GlobalAlloc for Modeled {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            with_model(|m| {
                if m.on {
                    m.alloc(ptr as usize, layout.size())
                }
            });
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        with_model(|m| {
            if m.on {
                m.free(ptr as usize)
            }
        });
        unsafe { System.dealloc(ptr, layout) }
    }

    // The device allocator has no realloc, so Rust's default runs: allocate, copy, free.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let new = unsafe { self.alloc(new_layout) };
        if !new.is_null() {
            let n = layout.size().min(new_size);
            unsafe { std::ptr::copy_nonoverlapping(ptr, new, n) };
            with_model(|m| {
                if m.on {
                    m.stats.copied += n as u64
                }
            });
            unsafe { self.dealloc(ptr, layout) };
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Modeled = Modeled;

/// Prints the model's counts since the last stage and resets them.
fn stage(name: &str) {
    let (s, blocks) = with_model(|m| {
        let s = m.stats;
        m.stats = Stats {
            max_free_blocks: m.n_free as u64,
            ..Stats::default()
        };
        (s, m.n_free)
    });
    println!(
        "  {name:<52} allocs {:>9} frees {:>9} alloc_walk {:>11} free_walk {:>11} zeroed {:>11} copied {:>10} max_free_blocks {:>6} now {:>6} failed {}",
        s.allocs, s.frees, s.alloc_walk, s.free_walk, s.zeroed, s.copied, s.max_free_blocks, blocks, s.failed
    );
    let big: Vec<String> = s
        .by_size
        .iter()
        .enumerate()
        .filter(|(_, &b)| b > 1_000_000)
        .map(|(i, b)| format!("<2^{i}:{:.1}MB", *b as f64 / 1e6))
        .collect();
    if !big.is_empty() {
        println!("      zeroed by size {}", big.join(" "));
    }
}

fn main() {
    let only = std::env::args().nth(1).unwrap_or_default();
    app_pq_bench::set_file_reader(data_files::read);
    app_pq_bench::set_stage_observer(stage);
    for &scheme in Scheme::ALL.iter().chain(Scheme::HOST_ONLY) {
        let name = scheme.name().to_str().unwrap();
        if !name.starts_with(only.as_str()) {
            continue;
        }
        println!("{name}");
        with_model(|m| {
            m.free[0] = (0, HEAP_BYTES);
            m.n_free = 1;
            m.stats = Stats::default();
            m.on = true;
        });
        let start = std::time::Instant::now();
        scheme
            .run(
                1,
                &mut || start.elapsed().as_nanos() as u64,
                &mut |step, _| {
                    if step == app_pq_bench::Step::Sign {
                        stage("keygen (and setup before sign)");
                    }
                },
                &mut |line| println!("  {line}"),
            )
            .unwrap();
        stage("after sign (encode, verify)");
        with_model(|m| m.on = false);
    }
}
