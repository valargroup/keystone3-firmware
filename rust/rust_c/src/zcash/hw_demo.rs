//! The hardware wallet key switch demo (`hw_demo` in Vizor). Its requests travel in a
//! `zcash-pczt` UR like Bonsai's and start with [`MAGIC`], so they use the cypherpunk
//! Zcash review and signing screens. The device keeps its demo [`Profile`] from unlock,
//! as it does its Bonsai vault key, so it checks and shows a request without the seed.
//! It takes the seed only to answer. Only the simulator has the key switch prover;
//! the device refuses a key switch request.

use spin::Mutex;

use super::structs::DisplayPczt;
use crate::common::{types::PtrBytes, utils::convert_c_char};
use crate::extract_array;
use alloc::{format, string::String, vec::Vec};
use app_zcash::{errors::ZcashError, pczt::structs::ParsedPczt};
#[cfg(feature = "hw-demo-prover")]
use hw_demo::device::auth_key;
use hw_demo::{
    device::{Device, Profile},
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
    let auth = auth_key().map_err(refused)?;
    Device::from_seed(seed)
        .and_then(|device| {
            device.answer(
                data,
                #[cfg(feature = "hw-demo-prover")]
                auth,
            )
        })
        .map(|answer| answer.response)
        .map_err(refused)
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
