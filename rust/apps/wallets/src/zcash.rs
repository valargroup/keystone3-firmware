use alloc::string::{String, ToString};

use alloc::{vec, vec::Vec};

use app_utils::impl_public_struct;
use ur_registry::{
    error::{URError, URResult},
    zcash::{
        zcash_accounts::ZcashAccounts, zcash_unified_full_viewing_key::ZcashUnifiedFullViewingKey,
    },
};

impl_public_struct!(UFVKInfo {
    key_text: String,
    key_name: String,
    index: u32
});

/// Builds the connect export for `key_infos`. `bonsai_key` is the `ZBKR` key reply of account 0
/// and `hardware_wallet_key` is the public key then the commitment secret of account 0's hardware
/// wallet key, so an export with either must hold that account alone.
pub fn generate_sync_ur(
    key_infos: Vec<UFVKInfo>,
    seed_fingerprint: [u8; 32],
    device_version: Option<&str>,
    bonsai_key: Option<Vec<u8>>,
    hardware_wallet_key: Option<Vec<u8>>,
) -> URResult<ZcashAccounts> {
    if (bonsai_key.is_some() || hardware_wallet_key.is_some())
        && !matches!(key_infos.as_slice(), [info] if info.index == 0)
    {
        return Err(URError::UrEncodeError(
            "account 0's keys need an export of account 0 alone".to_string(),
        ));
    }
    let keys = key_infos
        .iter()
        .map(|info| {
            Ok(ZcashUnifiedFullViewingKey::new(
                info.key_text.clone(),
                info.index,
                Some(info.key_name.clone()),
            ))
        })
        .collect::<URResult<Vec<ZcashUnifiedFullViewingKey>>>()?;
    let mut accounts = ZcashAccounts::new(seed_fingerprint.to_vec(), keys);
    if let Some(key) = bonsai_key {
        accounts.set_bonsai_keys(vec![key]);
    }
    if let Some(key) = hardware_wallet_key {
        accounts.set_hardware_wallet_keys(vec![key]);
    }
    if let Some(version) = device_version {
        accounts.set_device_version(version.to_string());
    }
    Ok(accounts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn test_generate_sync_ur_preserves_device_version() {
        let seed_fingerprint = [1u8; 32];
        let key_infos = vec![
            UFVKInfo {
                key_text: "uview1vmle95235860km865468566554".to_string(),
                key_name: "Account 0".to_string(),
                index: 0,
            },
            UFVKInfo {
                key_text: "uview1vmle95235860km865468566555".to_string(),
                key_name: "Account 1".to_string(),
                index: 1,
            },
        ];

        let result = generate_sync_ur(key_infos, seed_fingerprint, Some("1.2.3"), None, None);
        assert!(result.is_ok());

        let accounts = result.unwrap();
        let cbor: Vec<u8> = accounts.try_into().unwrap();
        let decoded = ZcashAccounts::try_from(cbor).unwrap();

        assert_eq!(decoded.get_device_version(), Some("1.2.3".to_string()));
    }

    #[test]
    fn test_generate_sync_ur_account_0_keys_need_account_0_alone() {
        let seed_fingerprint = [1u8; 32];
        let account = |index: u32| UFVKInfo {
            key_text: alloc::format!("uview1vmle9523586{index}"),
            key_name: alloc::format!("Account {index}"),
            index,
        };
        let key = Some(vec![7; 82]);
        let hardware_wallet_key = Some(vec![9; 68]);

        let accounts = generate_sync_ur(
            vec![account(0)],
            seed_fingerprint,
            Some("1.2.3"),
            key.clone(),
            hardware_wallet_key.clone(),
        )
        .unwrap();
        let cbor: Vec<u8> = accounts.try_into().unwrap();
        let decoded = ZcashAccounts::try_from(cbor).unwrap();
        assert_eq!(decoded.get_bonsai_keys(), vec![vec![7; 82]]);
        assert_eq!(decoded.get_hardware_wallet_keys(), vec![vec![9; 68]]);
        assert_eq!(decoded.get_device_version(), Some("1.2.3".to_string()));

        for key_infos in [vec![account(0), account(1)], vec![account(1)]] {
            for (bonsai, hardware) in [(key.clone(), None), (None, hardware_wallet_key.clone())] {
                assert!(generate_sync_ur(
                    key_infos.clone(),
                    seed_fingerprint,
                    Some("1.2.3"),
                    bonsai,
                    hardware
                )
                .is_err());
            }
        }
    }
}
