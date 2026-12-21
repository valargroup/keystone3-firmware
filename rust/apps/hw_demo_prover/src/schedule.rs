//! The key's binary schedule frames, which a device key keeps apart from the key. Only the
//! witness and the ring switch walk the schedule, so after the witness the frames' memory goes
//! to BitZ's row-image cache, and the frames come back from the card for the ring switch. This
//! is the Keystone bench's `hinoki_binding::Schedule`.

use alloc::vec::Vec;
use core::cell::RefCell;

/// The frames, and where each one ends.
struct Frames {
    ends: Vec<usize>,
    bytes: FrameBytes,
}

enum FrameBytes {
    /// Read at load into words, so their memory can hold image-cache entries later.
    Words(Vec<u128>, usize),
    /// Read back from the card: the whole file, frames from the offset.
    File(Vec<u8>, usize),
    /// Lent to the image cache.
    Lent,
}

struct Schedule {
    state: RefCell<Option<Frames>>,
    /// Memory the frames held, lent to the image cache until BitZ takes it.
    lent: RefCell<Option<Vec<u128>>>,
}

// SAFETY: one prover runs at a time, on one task (see `crate::prove`).
unsafe impl Sync for Schedule {}

static SCHEDULE: Schedule = Schedule {
    state: RefCell::new(None),
    lent: RefCell::new(None),
};

/// Each frame's end and where the frames start in `file`, which holds the frame count, each
/// frame's length and the frames, lengths as little-endian `u32`.
fn frame_ends(file: &[u8]) -> Option<(Vec<usize>, usize)> {
    let word = |at: usize| -> Option<usize> {
        let bytes = file.get(at..at + 4)?;
        // Widening a u32.
        Some(u32::from_le_bytes(bytes.try_into().ok()?) as usize)
    };
    let count = word(0)?;
    let start = 4 + 4 * count;
    let mut ends = Vec::with_capacity(count);
    let mut end = 0;
    for i in 0..count {
        end += word(4 + 4 * i)?;
        ends.push(end);
    }
    (start + end == file.len()).then_some((ends, start))
}

/// Holds the frames in `file`, copied into words. `None` when the file is malformed.
pub(crate) fn load(file: &[u8]) -> Option<()> {
    let (ends, start) = frame_ends(file)?;
    let frames = &file[start..];
    let words = frames
        .chunks(16)
        .map(|chunk| {
            let mut word = [0; 16];
            word[..chunk.len()].copy_from_slice(chunk);
            u128::from_le_bytes(word)
        })
        .collect();
    *SCHEDULE.state.borrow_mut() = Some(Frames {
        ends,
        bytes: FrameBytes::Words(words, frames.len()),
    });
    Some(())
}

/// Moves the frames' memory to the image cache's loan, once the witness is built.
pub(crate) fn lend_frames() {
    let mut state = SCHEDULE.state.borrow_mut();
    let Some(frames) = state.as_mut() else {
        return;
    };
    if let FrameBytes::Words(words, _) = core::mem::replace(&mut frames.bytes, FrameBytes::Lent) {
        *SCHEDULE.lent.borrow_mut() = Some(words);
    }
}

/// Reads the frames back from the card for the ring switch, dropping their memory if BitZ
/// didn't take it.
pub(crate) fn reload_frames() {
    drop(SCHEDULE.lent.borrow_mut().take());
    let mut state = SCHEDULE.state.borrow_mut();
    let Some(frames) = state.as_mut() else {
        return;
    };
    if !matches!(frames.bytes, FrameBytes::Lent) {
        return;
    }
    let file = crate::platform()
        .read(crate::FRAMES_FILE)
        .expect("the schedule frames read at load read again");
    let (ends, start) = frame_ends(&file).expect("the frames file is still well formed");
    assert!(ends == frames.ends, "the frames file is the one read at load");
    frames.bytes = FrameBytes::File(file, start);
}

/// Drops the frames.
pub(crate) fn clear() {
    *SCHEDULE.state.borrow_mut() = None;
    *SCHEDULE.lent.borrow_mut() = None;
}

/// The memory the frames held, emptied, for BitZ's row-image cache.
pub(crate) fn lend_memory() -> Option<Vec<u128>> {
    let mut words = SCHEDULE.lent.borrow_mut().take()?;
    words.clear();
    Some(words)
}

/// Calls `visit` with frame `index` of the key's schedule, read by the prover in place of the
/// frames a host key holds.
pub(crate) fn with_schedule_frame<R>(index: usize, visit: impl FnOnce(&[u8]) -> R) -> R {
    let state = SCHEDULE.state.borrow();
    let frames = state.as_ref().expect("the key's schedule frames are loaded");
    let bytes: &[u8] = match &frames.bytes {
        // SAFETY: `words` holds at least `len` initialized bytes, and any byte is a valid u8.
        FrameBytes::Words(words, len) => unsafe {
            core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), *len)
        },
        FrameBytes::File(file, start) => &file[*start..],
        FrameBytes::Lent => {
            panic!("the prover walks the schedule only while its frames are in memory")
        }
    };
    let begin = index
        .checked_sub(1)
        .map_or(0, |previous| frames.ends[previous]);
    visit(&bytes[begin..frames.ends[index]])
}
