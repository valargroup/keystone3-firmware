//! Measures the most heap each scheme holds at once on the host, to tell whether its working
//! memory fits in the device's on-chip RAM. `heap_need` prints one line per scheme, or only for
//! schemes whose name starts with its argument (`heap_need sok`), with the host's time per step.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use app_pq_bench::Scheme;

#[path = "common/data_files.rs"]
mod data_files;

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(live, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn main() {
    let only = std::env::args().nth(1).unwrap_or_default();
    app_pq_bench::set_file_reader(data_files::read);
    for &scheme in Scheme::ALL.iter().chain(Scheme::HOST_ONLY) {
        let name = scheme.name().to_str().unwrap();
        if !name.starts_with(only.as_str()) {
            continue;
        }
        let before = LIVE.load(Ordering::Relaxed);
        PEAK.store(before, Ordering::Relaxed);
        let start = std::time::Instant::now();
        let report = scheme
            .run(
                1,
                &mut || start.elapsed().as_nanos() as u64,
                &mut |_, _| {},
                &mut |line| println!("  {line}"),
            )
            .unwrap();
        let ms = |stats: app_pq_bench::Stats| stats.median_ns / 1_000_000;
        println!(
            "{name:28} {:>6} KB   keygen {} ms, sign {} ms, verify {} ms, signature {} bytes",
            (PEAK.load(Ordering::Relaxed) - before).div_ceil(1024),
            ms(report.keygen),
            ms(report.sign),
            ms(report.verify),
            report.signature_bytes,
        );
    }
}
