//! The hardware wallet key switch demo (`hw_demo` in Vizor). Its requests travel in a
//! `zcash-pczt` UR like Bonsai's and start with [`MAGIC`], so they use the cypherpunk
//! Zcash review and signing screens. The device keeps its demo [`Profile`] from unlock,
//! as it does its Bonsai vault key, so it checks and shows a request without the seed.
//! It takes the seed only to answer. The device proves a key switch with
//! [`app_hw_demo_prover`], and the simulator with orchard's std prover.

use spin::Mutex;

use super::structs::DisplayPczt;
use crate::common::{types::PtrBytes, utils::convert_c_char};
use crate::extract_array;
use alloc::{format, string::String, vec::Vec};
use app_zcash::{errors::ZcashError, pczt::structs::ParsedPczt};
#[cfg(feature = "hw-demo-prover")]
use hw_demo::device::auth_key;
use hw_demo::{
    device::{Device, KeySwitchProver, Profile},
    wire::MAGIC,
};

static PROFILE: Mutex<Option<Profile>> = Mutex::new(None);

/// Whether a `zcash-pczt` payload is a demo request rather than a PCZT.
pub(super) fn handles(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

/// Checks the request against the profile from unlock, as [`display`] would show it.
pub(super) fn check(data: &[u8]) -> Result<(), ZcashError> {
    with_profile(|profile| profile.check(data).map(|_| ()))
}

/// The request in the form of the Zcash transaction screen: its title and review rows.
pub(super) fn display(data: &[u8]) -> Result<DisplayPczt, ZcashError> {
    let checked = with_profile(|profile| profile.check(data))?;
    let rows = checked
        .rows
        .iter()
        .map(|row| format!("{}: {}", row.label, row.value))
        .collect::<Vec<_>>()
        .join("\n")
        // The device font has no ellipsis glyph.
        .replace('\u{2026}', "...");
    let mut display = DisplayPczt::from(&ParsedPczt::new(
        None,
        None,
        None,
        String::new(),
        String::new(),
        false,
    ));
    display.hw_demo_title = convert_c_char(checked.title);
    display.hw_demo_rows = convert_c_char(rows);
    Ok(display)
}

/// Answers the request with the device derived from `seed`. For a key switch this
/// proves the authorization statement, which takes a while.
pub(super) fn sign(data: &[u8], seed: &[u8]) -> Result<Vec<u8>, ZcashError> {
    #[cfg(feature = "hw-demo-prover")]
    let prover: &dyn KeySwitchProver = auth_key().map_err(refused)?;
    #[cfg(not(feature = "hw-demo-prover"))]
    let prover: &dyn KeySwitchProver = &keystone::Prover;
    Device::from_seed(seed)
        .and_then(|device| device.answer(data, prover))
        .map(|answer| answer.response)
        .map_err(refused)
}

/// The device's key switch prover: [`app_hw_demo_prover`] on the tasks
/// `hw_demo_prover_task.c` starts for it.
#[cfg(not(feature = "hw-demo-prover"))]
mod keystone {
    use alloc::{format, string::String, vec, vec::Vec};
    use core::ffi::{c_char, c_void, CStr};

    use app_hw_demo_prover::{KeyCommitmentExtra, KeyCommitmentTrapdoor, Platform, SpendingKey};
    use hw_demo::device::KeySwitchProver;

    use crate::bindings::GenerateTRNGRandomness;

    extern "C" {
        fn HwDemoRunOnStack(
            job: extern "C" fn(*mut c_void),
            ctx: *mut c_void,
            stack_bytes: u32,
            on_chip: bool,
            stack_used: *mut u32,
        ) -> i32;
        fn HwDemoReadFile(path: *const c_char, buf: *mut u8, len: u32) -> i32;
        fn HwDemoLargestFreeBlock() -> usize;
        fn HwDemoHeap(reset_peak: bool, peak: *mut usize) -> usize;
        fn HwDemoNowMs() -> u32;
        fn HwDemoLog(line: *const c_char);
    }

    /// The prover's stack, on-chip as in the Keystone benchmark, where it used 43 KB.
    const PROVER_STACK_BYTES: u32 = 64 << 10;
    /// Witness synthesis's stack, in PSRAM: synthesis took 49 KB of stack on a Mac to the
    /// prover's 17 KB (see [`Platform::run_deep`]).
    const SYNTHESIS_STACK_BYTES: u32 = 256 << 10;

    const PLATFORM: Platform = Platform {
        read_file,
        fill_random,
        largest_free_block,
        heap,
        now_ms,
        run_deep,
    };

    /// The device's prover, which seeds each proof from its random number generator.
    pub(super) struct Prover;

    impl KeySwitchProver for Prover {
        /// Proves on a task with an on-chip stack, and logs each step's time, the heap's
        /// peaks and the stacks used.
        fn prove(
            &self,
            sk: &SpendingKey,
            extra: &KeyCommitmentExtra,
            trapdoor: &KeyCommitmentTrapdoor,
            message: &[u8; 32],
        ) -> Result<Vec<u8>, String> {
            let mut proved = None;
            let (stack, stack_used) = run_on_stack(
                &mut || {
                    proved = Some(app_hw_demo_prover::prove(
                        PLATFORM, sk, extra, trapdoor, message,
                    ))
                },
                PROVER_STACK_BYTES,
                true,
            );
            let proved = proved.ok_or("no task to prove on")?.inspect_err(|err| {
                log(&format!("ksa failed: {err}"));
            })?;
            let stack = if stack == 0 { "on-chip" } else { "psram" };
            log(&format!(
                "ksa {} prover_stack={stack} prover_stack_bytes={stack_used}",
                proved.trace
            ));
            Ok(proved.proof)
        }
    }

    /// Runs `job` on a new task with a stack of `stack_bytes`, on-chip if `on_chip` and
    /// there is room, and returns once it has run: 0 for an on-chip stack, 1 for PSRAM,
    /// -1 when no task started, with the bytes of the stack it used.
    fn run_on_stack(job: &mut dyn FnMut(), stack_bytes: u32, on_chip: bool) -> (i32, u32) {
        extern "C" fn run(ctx: *mut c_void) {
            // SAFETY: `ctx` is the `&mut dyn FnMut()` below, which outlives the task:
            // `HwDemoRunOnStack` returns only once this has.
            unsafe { (*ctx.cast::<&mut dyn FnMut()>())() }
        }
        let mut job = job;
        let mut used = 0;
        // SAFETY: `run` takes `ctx` as passed, and the task ends before `job` is dropped.
        let stack = unsafe {
            HwDemoRunOnStack(
                run,
                (&mut job as *mut &mut dyn FnMut()).cast(),
                stack_bytes,
                on_chip,
                &mut used,
            )
        };
        (stack, used)
    }

    /// Runs witness synthesis on its PSRAM stack, and returns the bytes of it used.
    fn run_deep(job: &mut dyn FnMut()) -> usize {
        run_on_stack(job, SYNTHESIS_STACK_BYTES, false).1 as usize
    }

    /// Fills `seed` from the device's random number generator, which mixes the MCU's TRNG
    /// with both secure elements' and halts the device if any of them fails.
    fn fill_random(seed: &mut [u8]) -> bool {
        seed.chunks_mut(u8::MAX as usize).all(|chunk| {
            // SAFETY: `chunk` holds the `chunk.len()` bytes asked for, at most 255.
            unsafe { GenerateTRNGRandomness(chunk.as_mut_ptr(), chunk.len() as u8) == 0 }
        })
    }

    /// The PSRAM heap's bytes in use now, and its peak since the last reset.
    fn heap(reset_peak: bool) -> (usize, usize) {
        let mut peak = 0;
        // SAFETY: reads the heap's counters, and resets its low-water mark under the
        // scheduler lock.
        let in_use = unsafe { HwDemoHeap(reset_peak, &mut peak) };
        (in_use, peak)
    }

    /// Reads a whole file from the SD card.
    fn read_file(path: &CStr) -> Option<Vec<u8>> {
        // SAFETY: a null buffer only asks for the size.
        let size = unsafe { HwDemoReadFile(path.as_ptr(), core::ptr::null_mut(), 0) };
        let len = u32::try_from(size).ok()?;
        let mut file = vec![0; len as usize];
        // SAFETY: `file` holds `len` bytes.
        (unsafe { HwDemoReadFile(path.as_ptr(), file.as_mut_ptr(), len) } == size).then_some(file)
    }

    /// The largest block the Rust heap can allocate now.
    fn largest_free_block() -> usize {
        // SAFETY: a read of the PSRAM heap's free list, under the scheduler lock.
        unsafe { HwDemoLargestFreeBlock() }
    }

    /// Milliseconds since boot.
    fn now_ms() -> u64 {
        // SAFETY: reads the kernel tick count.
        u64::from(unsafe { HwDemoNowMs() })
    }

    /// Writes `line` to the system log as `HWDEMO <line>`.
    fn log(line: &str) {
        let line = alloc::ffi::CString::new(line).unwrap_or_default();
        // SAFETY: `line` is NUL-terminated and outlives the call, which copies it.
        unsafe { HwDemoLog(line.as_ptr()) }
    }
}

/// Derives the demo profile from the unlocked account's seed and keeps it until the next
/// unlock. Without it the device refuses demo requests.
#[no_mangle]
pub unsafe extern "C" fn load_zcash_hw_demo_profile(seed: PtrBytes, seed_len: u32) {
    let seed = extract_array!(seed, u8, seed_len as usize);
    let profile = Device::from_seed(seed).map(|device| device.profile().clone());
    *PROFILE.lock() = profile.ok();
}

/// Runs `f` on the profile from unlock.
fn with_profile<T>(f: impl FnOnce(&Profile) -> Result<T, String>) -> Result<T, ZcashError> {
    let profile = PROFILE
        .lock()
        .clone()
        .ok_or_else(|| refused("no demo profile; unlock again".into()))?;
    f(&profile).map_err(refused)
}

/// The error for a request the device refuses.
fn refused(error: String) -> ZcashError {
    ZcashError::InvalidPczt(format!("Key switch demo request refused: {error}"))
}
