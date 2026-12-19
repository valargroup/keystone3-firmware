//! C entry points for the hash-based signature benchmark (`app_pq_bench`).

use alloc::{ffi::CString, vec, vec::Vec};
use app_pq_bench::{Error, Report, Scheme, Stats, Step};
use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, Ordering},
};
use cty::c_char;

extern "C" {
    /// Defined in `pq_bench.c`. Reads the file at `path` into `buf`, which holds `len` bytes, or
    /// with `buf` NULL only finds its size. Returns the file's size, or -1 if it cannot be read
    /// whole.
    fn pq_bench_read_file(path: *const c_char, buf: *mut u8, len: u32) -> i32;
    /// Defined in `pq_bench.c`, like the two below: the sampling profiler.
    fn pq_bench_profile_start() -> bool;
    fn pq_bench_profile_stage(stage: u32);
    fn pq_bench_profile_finish(path: *const c_char) -> i32;
}

/// Where the binding row's profile is written on the SD card.
const PROFILE_FILE: &CStr = c"0:/hinoki_profile.bin";
/// The profiler's stage during verify. Keygen is stage 0, and sign is 1 until the prover's first
/// stage mark, then one more per mark, so the host maps stages back with the mark order.
const PROFILE_VERIFY_STAGE: u32 = 127;
static PROFILE_STAGE: AtomicU32 = AtomicU32::new(0);

/// Moves the profiler to the next stage when the binding row marks the end of a prover stage.
fn profile_next_stage(_name: &str) {
    let stage = PROFILE_STAGE.fetch_add(1, Ordering::Relaxed) + 1;
    // SAFETY: a plain call into C with a number.
    unsafe { pq_bench_profile_stage(stage) };
}

/// Reads a row's data file from the SD card, if it holds at most `max_len` bytes.
fn read_sd_file(path: &CStr, max_len: usize) -> Option<Vec<u8>> {
    // SAFETY: `path` is NUL-terminated, and a NULL buffer only sizes the file.
    let size = unsafe { pq_bench_read_file(path.as_ptr(), core::ptr::null_mut(), 0) };
    let size = usize::try_from(size).ok().filter(|&size| size <= max_len)?;
    let mut buf = vec![0; size];
    // SAFETY: `buf` holds `size` bytes, and `size` fits a u32 because it came from an i32.
    let read = unsafe { pq_bench_read_file(path.as_ptr(), buf.as_mut_ptr(), size as u32) };
    (usize::try_from(read) == Ok(size)).then_some(buf)
}

#[repr(C)]
pub struct PqBenchStats {
    pub median_ns: u64,
    pub min_ns: u64,
    pub max_ns: u64,
}

#[repr(C)]
pub struct PqBenchReport {
    pub iterations: u32,
    pub signature_bytes: u32,
    pub public_key_bytes: u32,
    pub keygen: PqBenchStats,
    pub sign: PqBenchStats,
    pub verify: PqBenchStats,
}

pub const PQ_BENCH_OK: i32 = 0;
pub const PQ_BENCH_UNKNOWN_SCHEME: i32 = -1;
pub const PQ_BENCH_NO_ITERATIONS: i32 = -2;
pub const PQ_BENCH_VERIFY_FAILED: i32 = -3;

/// Number of schemes; valid scheme indexes are below this.
#[no_mangle]
pub extern "C" fn pq_bench_scheme_count() -> u32 {
    Scheme::ALL.len() as u32
}

/// The scheme's short name as a static NUL-terminated string, or NULL for an unknown index.
#[no_mangle]
pub extern "C" fn pq_bench_scheme_name(scheme: u32) -> *const c_char {
    match Scheme::ALL.get(scheme as usize) {
        Some(scheme) => scheme.name().as_ptr() as *const c_char,
        None => core::ptr::null(),
    }
}

/// Whether the scheme needs the PSRAM stack because it does not fit the on-chip one; false for an
/// unknown index.
#[no_mangle]
pub extern "C" fn pq_bench_scheme_needs_psram_stack(scheme: u32) -> bool {
    Scheme::ALL
        .get(scheme as usize)
        .is_some_and(|scheme| scheme.needs_psram_stack())
}

/// For a hashing row, the number of blocks its sign step hashes; 0 for a signature scheme or an
/// unknown index.
#[no_mangle]
pub extern "C" fn pq_bench_scheme_blocks(scheme: u32) -> u32 {
    Scheme::ALL
        .get(scheme as usize)
        .and_then(|scheme| scheme.blocks())
        .unwrap_or(0)
}

/// For a hashing row, the size of one block in bytes (64 for SHA-256, 128 for SHA-512); 0
/// otherwise.
#[no_mangle]
pub extern "C" fn pq_bench_scheme_block_bytes(scheme: u32) -> u32 {
    Scheme::ALL
        .get(scheme as usize)
        .and_then(|scheme| scheme.block_bytes())
        .unwrap_or(0)
}

/// Whether the scheme's row times a proof (witness, prove, verify) rather than a signature;
/// false for an unknown index.
#[no_mangle]
pub extern "C" fn pq_bench_scheme_is_proof(scheme: u32) -> bool {
    Scheme::ALL
        .get(scheme as usize)
        .is_some_and(|scheme| scheme.is_proof())
}

/// Times `iterations` key generations, signatures and verifications of one scheme.
///
/// `now_ns` returns a monotonic time in nanoseconds. `progress(step, iteration)` is called
/// before each step (0 keygen, 1 sign, 2 verify), outside the timed part. `log_line` gets each
/// `PQTRACE` line, a NUL-terminated string valid only during the call, after the step it
/// describes. On success fills `out` and returns `PQ_BENCH_OK`; otherwise returns a negative
/// `PQ_BENCH_*` code and leaves `out` unchanged.
///
/// # Safety
/// `out` must point to a writable `PqBenchReport`.
#[no_mangle]
pub unsafe extern "C" fn pq_bench_run(
    scheme: u32,
    iterations: u32,
    now_ns: extern "C" fn() -> u64,
    progress: extern "C" fn(step: u32, iteration: u32),
    log_line: extern "C" fn(line: *const c_char),
    out: *mut PqBenchReport,
) -> i32 {
    let Some(&scheme) = Scheme::ALL.get(scheme as usize) else {
        return PQ_BENCH_UNKNOWN_SCHEME;
    };
    app_pq_bench::set_file_reader(read_sd_file);
    // Only the binding row is profiled: its sign step runs long enough to sample.
    let profile = scheme == Scheme::HinokiBinding && pq_bench_profile_start();
    if profile {
        app_pq_bench::set_stage_observer(profile_next_stage);
    }
    let result = scheme.run(
        iterations,
        &mut || now_ns(),
        &mut |step: Step, iteration| {
            if profile {
                let stage = match step {
                    Step::Keygen => 0,
                    Step::Sign => 1,
                    Step::Verify => PROFILE_VERIFY_STAGE,
                };
                PROFILE_STAGE.store(stage, Ordering::Relaxed);
                pq_bench_profile_stage(stage);
            }
            progress(step as u32, iteration)
        },
        &mut |line: &str| {
            // Trace lines are built from numbers and names, so they hold no NUL.
            if let Ok(line) = CString::new(line) {
                log_line(line.as_ptr());
            }
        },
    );
    if profile {
        pq_bench_profile_finish(PROFILE_FILE.as_ptr());
    }
    match result {
        Ok(report) => {
            *out = report.into();
            PQ_BENCH_OK
        }
        Err(Error::NoIterations) => PQ_BENCH_NO_ITERATIONS,
        Err(Error::VerifyFailed) => PQ_BENCH_VERIFY_FAILED,
    }
}

impl From<Stats> for PqBenchStats {
    fn from(stats: Stats) -> Self {
        Self {
            median_ns: stats.median_ns,
            min_ns: stats.min_ns,
            max_ns: stats.max_ns,
        }
    }
}

impl From<Report> for PqBenchReport {
    fn from(report: Report) -> Self {
        Self {
            iterations: report.iterations,
            signature_bytes: report.signature_bytes as u32,
            public_key_bytes: report.public_key_bytes as u32,
            keygen: report.keygen.into(),
            sign: report.sign.into(),
            verify: report.verify.into(),
        }
    }
}
