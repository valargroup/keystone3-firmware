//! The key switch authorization prover: [`app_zcash_hw_key_prover`], on the tasks
//! `zcash_hw_key_prover_task.c` starts for it on the device. The simulator proves on the
//! calling thread.

use alloc::{string::String, vec::Vec};
use app_zcash_hw_key_prover::{
    KeyCommitmentExtra, KeyCommitmentTrapdoor, Platform, SpendingKey, MESSAGE_BYTES,
};

/// Proves that this device holds `sk`, whose keys open the wallet's key commitment with its
/// Bonsai `public_key` and `r`, signing `sighash`: orchard's `KeySwitchAuthKey::prove`. Seeds
/// the proof from the device's random number generator.
pub(super) fn prove(
    sk: &SpendingKey,
    public_key: &KeyCommitmentExtra,
    r: &KeyCommitmentTrapdoor,
    sighash: &[u8; MESSAGE_BYTES],
) -> Result<Vec<u8>, String> {
    #[cfg(not(feature = "simulator"))]
    return device::prove(sk, public_key, r, sighash);
    #[cfg(feature = "simulator")]
    app_zcash_hw_key_prover::prove(
        Platform {
            fill_random,
            largest_free_block: || 0,
            now_ms: || 0,
            run_deep: |job| {
                job();
                0
            },
        },
        sk,
        public_key,
        r,
        sighash,
    )
    .map(|proved| proved.proof)
}

/// Fills `seed` from the device's random number generator.
fn fill_random(seed: &mut [u8]) -> bool {
    getrandom::getrandom(seed).is_ok()
}

#[cfg(not(feature = "simulator"))]
mod device {
    use super::*;
    use alloc::format;
    use core::ffi::{c_char, c_void};

    unsafe extern "C" {
        fn ZcashHwKeyRunOnStack(
            job: extern "C" fn(*mut c_void),
            ctx: *mut c_void,
            stack_bytes: u32,
            on_chip: bool,
            stack_used: *mut u32,
        ) -> i32;
        fn ZcashHwKeyLargestFreeBlock() -> usize;
        fn ZcashHwKeyNowMs() -> u32;
        fn ZcashHwKeyLog(line: *const c_char);
    }

    /// The prover's stack, on-chip, where the Keystone benchmark measured 43 KB.
    const PROVER_STACK_BYTES: u32 = 64 << 10;
    /// Witness synthesis's stack, in PSRAM: synthesis took 49 KB of stack on a Mac to the
    /// prover's 17 KB (see [`Platform::run_deep`]).
    const SYNTHESIS_STACK_BYTES: u32 = 256 << 10;

    const PLATFORM: Platform = Platform {
        fill_random,
        largest_free_block,
        now_ms,
        run_deep,
    };

    /// Proves on a task with an on-chip stack, and logs each step's time and the stacks.
    pub(super) fn prove(
        sk: &SpendingKey,
        public_key: &KeyCommitmentExtra,
        r: &KeyCommitmentTrapdoor,
        sighash: &[u8; MESSAGE_BYTES],
    ) -> Result<Vec<u8>, String> {
        let mut proved = None;
        let (stack, stack_used) = run_on_stack(
            &mut || {
                proved = Some(app_zcash_hw_key_prover::prove(
                    PLATFORM, sk, public_key, r, sighash,
                ))
            },
            PROVER_STACK_BYTES,
            true,
        );
        let proved = proved
            .ok_or("no task to prove on")?
            .inspect_err(|err| log(&format!("ksa failed: {err}")))?;
        let stack = if stack == 0 { "on-chip" } else { "psram" };
        log(&format!(
            "ksa {} prover_stack={stack} prover_stack_bytes={stack_used}",
            proved.trace
        ));
        Ok(proved.proof)
    }

    /// Runs `job` on a new task with a stack of `stack_bytes`, on-chip if `on_chip` and
    /// there is room, and returns once it has run: 0 for an on-chip stack, 1 for PSRAM,
    /// -1 when no task started, with the bytes of the stack it used.
    fn run_on_stack(job: &mut dyn FnMut(), stack_bytes: u32, on_chip: bool) -> (i32, u32) {
        extern "C" fn run(ctx: *mut c_void) {
            // SAFETY: `ctx` is the `&mut dyn FnMut()` below, which outlives the task:
            // `ZcashHwKeyRunOnStack` returns only once this has.
            unsafe { (*ctx.cast::<&mut dyn FnMut()>())() }
        }
        let mut job = job;
        let mut used = 0;
        // SAFETY: `run` takes `ctx` as passed, and the task ends before `job` is dropped.
        let stack = unsafe {
            ZcashHwKeyRunOnStack(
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

    /// The largest block the Rust heap can allocate now.
    fn largest_free_block() -> usize {
        // SAFETY: a read of the PSRAM heap's free list, under the scheduler lock.
        unsafe { ZcashHwKeyLargestFreeBlock() }
    }

    /// Milliseconds since boot.
    fn now_ms() -> u64 {
        // SAFETY: reads the kernel tick count.
        u64::from(unsafe { ZcashHwKeyNowMs() })
    }

    /// Writes `line` to the system log.
    fn log(line: &str) {
        let line = alloc::ffi::CString::new(line).unwrap_or_default();
        // SAFETY: `line` is NUL-terminated and outlives the call, which copies it.
        unsafe { ZcashHwKeyLog(line.as_ptr()) }
    }
}
