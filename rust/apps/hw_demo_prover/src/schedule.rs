//! The key's binary schedule frames, which a device key keeps apart from the key and reads
//! through [`with_schedule_frame`].

use alloc::vec::Vec;
use core::cell::RefCell;

/// The frames file, where its frames start and where each frame ends.
struct Frames {
    file: &'static [u8],
    start: usize,
    ends: Vec<usize>,
}

struct Schedule(RefCell<Option<Frames>>);

// SAFETY: one prover runs at a time, on one task (see `crate::prove`).
unsafe impl Sync for Schedule {}

static SCHEDULE: Schedule = Schedule(RefCell::new(None));

/// Each frame's end and where the frames start in `file`, which holds the frame count, each
/// frame's length and the frames, lengths as little-endian `u32`.
fn frame_ends(file: &[u8]) -> Option<(Vec<usize>, usize)> {
    let word = |at: usize| -> Option<usize> {
        let bytes = file.get(at..at + 4)?;
        // Widening a u32.
        Some(u32::from_le_bytes(bytes.try_into().ok()?) as usize)
    };
    let count = word(0)?;
    let start = 4usize.checked_add(4usize.checked_mul(count)?)?;
    let mut ends = Vec::with_capacity(count.min(file.len() / 4));
    let mut end = 0usize;
    for i in 0..count {
        end = end.checked_add(word(4 + 4 * i)?)?;
        ends.push(end);
    }
    (start.checked_add(end)? == file.len()).then_some((ends, start))
}

/// Holds the frames in `file`. `None` when the file is malformed.
pub(crate) fn load(file: &'static [u8]) -> Option<()> {
    let (ends, start) = frame_ends(file)?;
    *SCHEDULE.0.borrow_mut() = Some(Frames { file, start, ends });
    Some(())
}

/// Drops the frames.
pub(crate) fn clear() {
    *SCHEDULE.0.borrow_mut() = None;
}

/// Calls `visit` with frame `index` of the key's schedule, read by the prover in place of the
/// frames a host key holds.
pub(crate) fn with_schedule_frame(index: usize, visit: &mut dyn FnMut(&[u8])) {
    let state = SCHEDULE.0.borrow();
    let frames = state
        .as_ref()
        .expect("the key's schedule frames are loaded");
    let begin = index
        .checked_sub(1)
        .map_or(0, |previous| frames.ends[previous]);
    visit(&frames.file[frames.start + begin..frames.start + frames.ends[index]])
}
