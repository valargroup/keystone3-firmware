//! The QR payloads between a wallet and the device (`HWKS`, version 16), carried in a
//! `zcash-pczt` UR. No PCZT format covers a JoinSplit bundle yet, so a request has what the
//! device can't derive: the full notes of each JoinSplit and of each spend of old Orchard notes,
//! and who the new ones are for. A payment also has the transparent coins that it spends and makes.
//! The device builds the transaction from them.

use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};

use bonsai::PUBLIC_KEY_BYTES;
use orchard::{
    bundle::commitments::OpaquePayloadHash,
    hardware_wallet::{KEY_SWITCH_INPUTS, KEY_SWITCH_ORCHARD_INPUTS, KEY_SWITCH_OUTPUTS},
    note::{RandomSeed, Rho},
    value::NoteValue,
    Address, Note, NoteVersion,
};

use crate::{tx::CONSENSUS_BRANCH_ID, PAIRING_BYTES};

/// Every payload starts with these bytes and a version.
pub const MAGIC: &[u8; 4] = b"HWKS";
const VERSION: u8 = 16;

const KEY_SWITCH_REQUEST: u8 = 1;
const KEY_SWITCH_RESPONSE: u8 = 2;
const PAYMENT_REQUEST: u8 = 3;
const PAYMENT_RESPONSE: u8 = 4;

/// Who gets an output, by the byte that starts it.
const TO_CHANGE: u8 = 0;
const TO_ADDRESS: u8 = 1;
const TO_PADDING: u8 = 2;
const TO_HYBRID_ADDRESS: u8 = 3;
const TO_HYBRID_CHANGE: u8 = 4;

/// Which of the wallet's keys a transparent coin is at, by the byte before its index.
const TRANSPARENT: u8 = 0;
const TRANSPARENT_CHANGE: u8 = 1;
const VAULT: u8 = 2;

/// A JoinSplit's notes. Zero-value notes fill the slots that its size leaves over.
#[derive(Clone, Debug)]
pub struct Notes {
    /// The notes it spends, in full, so the device can compute their nullifiers.
    pub inputs: Vec<Note>,
    /// The notes it makes. Output `i` takes the nullifier of input `i` as its `rho`.
    pub outputs: Vec<Output>,
}

/// A note that a JoinSplit makes.
#[derive(Clone, Debug)]
pub struct Output {
    /// Its value in zatoshis.
    pub value: u64,
    /// The seed of its randomness.
    pub rseed: [u8; 32],
    /// The hash of its opaque payload. The device signs it without the payload, which isn't made
    /// from the notes and can't change who is paid or how much.
    pub payload: OpaquePayloadHash,
    /// Its memo.
    pub memo: Memo,
    /// Who gets it.
    pub to: To,
    /// The key that encrypts it, if the address in `to` is a hybrid one, or the wallet's change
    /// goes to its hybrid change address. The device can't derive that key.
    pub note_key: Option<[u8; 32]>,
}

/// Who gets an output.
#[derive(Clone, Debug)]
pub enum To {
    /// The wallet, at the change address that the device derives itself.
    Change,
    /// Whoever has this unified address, which the device shows.
    Address(String),
    /// Nobody, since the output only fills a slot. This is a random address.
    Padding(Address),
}

/// An output's memo as the note encryption takes it, padded with zeros (ZIP 302). Boxed to
/// keep it off the device's stack.
pub type Memo = Box<[u8; 512]>;

/// The old Orchard notes that one OrchardRecovery proof spends. Zero-value notes fill the
/// slots that the wallet leaves over.
pub type OrchardNotes = [Note; KEY_SWITCH_ORCHARD_INPUTS];

/// The transparent coins of a payment.
#[derive(Clone, Debug, Default)]
pub struct Coins {
    /// The wallet's coins that it spends, with those at PQ transparent addresses last.
    pub spent: Vec<Coin>,
    /// The coin that it makes, if any.
    pub made: Option<CoinOutput>,
}

/// One of the wallet's transparent coins.
#[derive(Clone, Copy, Debug)]
pub struct Coin {
    /// The transaction that made it.
    pub txid: [u8; 32],
    /// Which of its outputs it is, of its kind.
    pub index: u32,
    /// Its value in zatoshis, which the signature covers.
    pub value: u64,
    /// The key that it's at.
    pub key: CoinKey,
}

/// A key of the wallet's transparent coins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinKey {
    /// That of an ordinary address: `change/index` below the account's BIP 44 key, where change is
    /// 1 for `internal`.
    Transparent {
        /// Whether the wallet keeps the address for change.
        internal: bool,
        /// Its index.
        index: u32,
    },
    /// That of the PQ transparent receiver with this index. The vault is number 0.
    Vault(u32),
}

/// A coin that a payment makes.
#[derive(Clone, Debug)]
pub struct CoinOutput {
    /// Its value in zatoshis.
    pub value: u64,
    /// Who gets it.
    pub to: CoinTo,
}

/// Who gets a coin.
#[derive(Clone, Debug)]
pub enum CoinTo {
    /// The wallet, at a key that one of the spent coins was at.
    Change(CoinKey),
    /// Whoever has this address, which the device shows.
    Address(String),
}

/// The transaction that the wallet asks the device to approve, on NU9's branch.
#[derive(Clone, Debug)]
pub struct Request {
    /// The last height it may be mined at.
    pub expiry_height: u32,
    /// The fee in zatoshis.
    pub fee: u64,
    /// The SigHash of the transaction that the wallet built, if it has the device's keys. The
    /// device then refuses before a key switch's long proof if it builds another one.
    pub sighash: Option<[u8; 32]>,
    /// Each JoinSplit's notes.
    pub joinsplits: Vec<Notes>,
    /// The notes of each OrchardRecovery proof of a key switch, or `None` for a payment.
    pub orchard: Option<Vec<OrchardNotes>>,
    /// The transparent coins of a payment. A key switch has none.
    pub coins: Coins,
}

/// What the device answers.
#[derive(Clone, Debug)]
pub enum Response {
    /// A key switch's authorization proof, and what the wallet needs to build the transaction.
    KeySwitch {
        /// The Bonsai public key, then the secret `s` that the key commitment's trapdoor `r`
        /// comes from.
        pairing: [u8; PAIRING_BYTES],
        /// The SigHash that the proof signs.
        sighash: [u8; 32],
        /// orchard's `KeySwitchAuthProof` bytes.
        auth_proof: Vec<u8>,
    },
    /// The Bonsai public key and its signature over the SigHash and the range of every input.
    Payment {
        /// The Bonsai public key.
        public_key: [u8; PUBLIC_KEY_BYTES],
        /// The signature.
        signature: Vec<u8>,
        /// The script that spends each transparent coin. When one signature is for them all, the
        /// first script has it and the others are empty.
        scripts: Vec<Vec<u8>>,
    },
}

impl Request {
    /// Parses a payload, refusing anything malformed or with trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes)?;
        let key_switch = match reader.byte()? {
            KEY_SWITCH_REQUEST => true,
            PAYMENT_REQUEST => false,
            tag => return Err(format!("unknown request type {tag}")),
        };
        if u32::from_le_bytes(reader.array()?) != CONSENSUS_BRANCH_ID {
            return Err("the transaction isn't on NU9's branch".into());
        }
        let request = Request {
            expiry_height: u32::from_le_bytes(reader.array()?),
            fee: u64::from_le_bytes(reader.array()?),
            sighash: match reader.byte()? {
                0 => None,
                1 => Some(reader.array()?),
                _ => return Err("invalid SigHash".into()),
            },
            joinsplits: reader.notes(key_switch)?,
            orchard: key_switch.then(|| reader.orchard_notes()).transpose()?,
            coins: match key_switch {
                true => Coins::default(),
                false => reader.coins()?,
            },
        };
        reader.finish()?;
        Ok(request)
    }
}

impl Response {
    /// The payload bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(VERSION);
        match self {
            Response::KeySwitch {
                pairing,
                sighash,
                auth_proof,
            } => {
                out.push(KEY_SWITCH_RESPONSE);
                out.extend_from_slice(pairing);
                out.extend_from_slice(sighash);
                put_bytes(&mut out, auth_proof);
            }
            Response::Payment {
                public_key,
                signature,
                scripts,
            } => {
                out.push(PAYMENT_RESPONSE);
                out.extend_from_slice(public_key);
                put_bytes(&mut out, signature);
                for script in scripts {
                    put_bytes(&mut out, script);
                }
            }
        }
        out
    }
}

/// Writes a length-prefixed byte string.
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// The notes a payment's JoinSplit takes and makes, for each size that has a circuit.
const PAYMENT_SIZES: &[(u8, u8)] = &[(2, 2), (5, 5)];

/// The same for a key switch.
const KEY_SWITCH_SIZES: &[(u8, u8)] = &[(KEY_SWITCH_INPUTS as u8, KEY_SWITCH_OUTPUTS as u8)];

/// Reads a payload front to back.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// Starts after a valid header.
    fn new(bytes: &'a [u8]) -> Result<Self, String> {
        let mut reader = Self { bytes, at: 0 };
        if reader.take(MAGIC.len())? != MAGIC || reader.byte()? != VERSION {
            return Err(format!("not a version {VERSION} key switch payload"));
        }
        Ok(reader)
    }

    /// The next `n` bytes.
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .at
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or("payload is truncated")?;
        let slice = &self.bytes[self.at..end];
        self.at = end;
        Ok(slice)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        Ok(self.take(N)?.try_into().expect("took N bytes"))
    }

    /// The next length-prefixed byte string.
    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let len = u32::from_le_bytes(self.array()?);
        self.take(usize::try_from(len).map_err(|_| "a field is too long")?)
    }

    /// The next address.
    fn address(&mut self) -> Result<Address, String> {
        Option::from(Address::from_raw_address_bytes(&self.array()?))
            .ok_or_else(|| "invalid address".to_string())
    }

    /// The next full note, of `version`: raw address, value, `rho` and `rseed`.
    fn note(&mut self, version: NoteVersion) -> Result<Note, String> {
        let address = self.address()?;
        let value = NoteValue::from_raw(u64::from_le_bytes(self.array()?));
        let rho = Option::<Rho>::from(Rho::from_bytes(&self.array()?)).ok_or("invalid rho")?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(self.array()?, &rho))
            .ok_or("invalid rseed")?;
        Option::from(Note::from_parts(address, value, rho, rseed, version))
            .ok_or_else(|| "invalid note".to_string())
    }

    /// The next output.
    fn output(&mut self) -> Result<Output, String> {
        let value = u64::from_le_bytes(self.array()?);
        let rseed = self.array()?;
        let payload = OpaquePayloadHash::from_bytes(self.take(32)?).expect("took 32 bytes");
        let memo = self.memo()?;
        let tag = self.byte()?;
        let to = match tag {
            TO_CHANGE | TO_HYBRID_CHANGE => To::Change,
            TO_ADDRESS | TO_HYBRID_ADDRESS => To::Address(self.text()?),
            TO_PADDING => To::Padding(self.address()?),
            tag => return Err(format!("unknown recipient type {tag}")),
        };
        let hybrid = matches!(tag, TO_HYBRID_ADDRESS | TO_HYBRID_CHANGE);
        Ok(Output {
            value,
            rseed,
            payload,
            memo,
            to,
            note_key: hybrid.then(|| self.array()).transpose()?,
        })
    }

    /// The next memo, which the wallet sends without the zeros that pad it.
    fn memo(&mut self) -> Result<Memo, String> {
        let bytes = self.bytes()?;
        let mut memo = Box::new([0; 512]);
        memo.get_mut(..bytes.len())
            .ok_or("a memo is longer than 512 bytes")?
            .copy_from_slice(bytes);
        Ok(memo)
    }

    /// The next count, then each JoinSplit's input and output counts and its notes, for a
    /// key switch or a payment.
    fn notes(&mut self, key_switch: bool) -> Result<Vec<Notes>, String> {
        let count = self.byte()?;
        if count == 0 {
            return Err("a transaction needs a JoinSplit".into());
        }
        let (kind, sizes) = if key_switch {
            ("key switch", KEY_SWITCH_SIZES)
        } else {
            ("payment", PAYMENT_SIZES)
        };
        (0..count)
            .map(|_| {
                let (inputs, outputs) = (self.byte()?, self.byte()?);
                if !sizes.contains(&(inputs, outputs)) {
                    return Err(format!("a {kind} has no {inputs}x{outputs} JoinSplit"));
                }
                Ok(Notes {
                    inputs: (0..inputs)
                        .map(|_| self.note(NoteVersion::V3))
                        .collect::<Result<_, _>>()?,
                    outputs: (0..outputs)
                        .map(|_| self.output())
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect()
    }

    /// The next count, which may be zero, then the notes of each OrchardRecovery proof.
    fn orchard_notes(&mut self) -> Result<Vec<OrchardNotes>, String> {
        (0..self.byte()?)
            .map(|_| {
                let notes: Vec<_> = (0..KEY_SWITCH_ORCHARD_INPUTS)
                    .map(|_| self.note(NoteVersion::V2))
                    .collect::<Result<_, _>>()?;
                Ok(notes.try_into().expect("one per input"))
            })
            .collect()
    }

    /// The next count and that many transparent coins to spend, then a count of up to one and the
    /// coin to make.
    fn coins(&mut self) -> Result<Coins, String> {
        let spent = (0..self.byte()?).map(|_| {
            Ok(Coin {
                txid: self.array()?,
                index: u32::from_le_bytes(self.array()?),
                value: u64::from_le_bytes(self.array()?),
                key: self.coin_key()?,
            })
        });
        let spent = spent.collect::<Result<Vec<_>, String>>()?;
        if !spent.is_sorted_by_key(|coin| matches!(coin.key, CoinKey::Vault(_))) {
            return Err("the coins of the vault aren't last".into());
        }
        let made = match self.byte()? {
            0 => None,
            1 => Some(CoinOutput {
                value: u64::from_le_bytes(self.array()?),
                to: match self.byte()? {
                    TO_CHANGE => CoinTo::Change(self.coin_key()?),
                    TO_ADDRESS => CoinTo::Address(self.text()?),
                    tag => return Err(format!("unknown recipient type {tag}")),
                },
            }),
            _ => return Err("a payment makes at most one transparent coin".into()),
        };
        Ok(Coins { spent, made })
    }

    /// The key that the next transparent coin is at.
    fn coin_key(&mut self) -> Result<CoinKey, String> {
        let (chain, index) = (self.byte()?, u32::from_le_bytes(self.array()?));
        match chain {
            TRANSPARENT | TRANSPARENT_CHANGE => Ok(CoinKey::Transparent {
                internal: chain == TRANSPARENT_CHANGE,
                index,
            }),
            VAULT => Ok(CoinKey::Vault(index)),
            _ => Err(format!("unknown transparent key type {chain}")),
        }
    }

    /// The next length-prefixed address.
    fn text(&mut self) -> Result<String, String> {
        let text = String::from_utf8(self.bytes()?.to_vec());
        text.map_err(|_| "an address isn't text".into())
    }

    /// Fails on trailing bytes.
    fn finish(self) -> Result<(), String> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err("payload has trailing bytes".into())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;

    /// Encodes a request the way the wallet does.
    pub(crate) fn encode(request: &Request) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(VERSION);
        out.push(match request.orchard {
            Some(_) => KEY_SWITCH_REQUEST,
            None => PAYMENT_REQUEST,
        });
        out.extend(CONSENSUS_BRANCH_ID.to_le_bytes());
        out.extend(request.expiry_height.to_le_bytes());
        out.extend(request.fee.to_le_bytes());
        out.push(request.sighash.is_some().into());
        out.extend(request.sighash.iter().flatten());
        out.push(request.joinsplits.len() as u8);
        for notes in &request.joinsplits {
            out.push(notes.inputs.len() as u8);
            out.push(notes.outputs.len() as u8);
            for note in &notes.inputs {
                put_note(&mut out, note);
            }
            for output in &notes.outputs {
                out.extend(output.value.to_le_bytes());
                out.extend(output.rseed);
                out.extend(output.payload.as_bytes());
                let last = output.memo.iter().rposition(|&byte| byte != 0);
                put_bytes(&mut out, &output.memo[..last.map_or(0, |at| at + 1)]);
                let hybrid = output.note_key.is_some();
                match &output.to {
                    To::Change => out.push(if hybrid { TO_HYBRID_CHANGE } else { TO_CHANGE }),
                    To::Address(text) => {
                        out.push(if hybrid {
                            TO_HYBRID_ADDRESS
                        } else {
                            TO_ADDRESS
                        });
                        put_bytes(&mut out, text.as_bytes());
                    }
                    To::Padding(receiver) => {
                        out.push(TO_PADDING);
                        out.extend(receiver.to_raw_address_bytes());
                    }
                }
                out.extend(output.note_key.iter().flatten());
            }
        }
        if let Some(orchard) = &request.orchard {
            out.push(orchard.len() as u8);
            for note in orchard.as_flattened() {
                put_note(&mut out, note);
            }
            return out;
        }
        out.push(request.coins.spent.len() as u8);
        for coin in &request.coins.spent {
            out.extend(coin.txid);
            out.extend(coin.index.to_le_bytes());
            out.extend(coin.value.to_le_bytes());
            put_coin_key(&mut out, coin.key);
        }
        out.push(request.coins.made.is_some().into());
        if let Some(coin) = &request.coins.made {
            out.extend(coin.value.to_le_bytes());
            match &coin.to {
                CoinTo::Change(key) => {
                    out.push(TO_CHANGE);
                    put_coin_key(&mut out, *key);
                }
                CoinTo::Address(text) => {
                    out.push(TO_ADDRESS);
                    put_bytes(&mut out, text.as_bytes());
                }
            }
        }
        out
    }

    /// Writes which key a transparent coin is at.
    fn put_coin_key(out: &mut Vec<u8>, key: CoinKey) {
        let (chain, index) = match key {
            CoinKey::Transparent { internal, index } => (u8::from(internal), index),
            CoinKey::Vault(index) => (VAULT, index),
        };
        out.push(chain);
        out.extend(index.to_le_bytes());
    }

    /// Writes a full note.
    fn put_note(out: &mut Vec<u8>, note: &Note) {
        out.extend_from_slice(&note.recipient().to_raw_address_bytes());
        out.extend_from_slice(&note.value().inner().to_le_bytes());
        out.extend_from_slice(&note.rho().to_bytes());
        out.extend_from_slice(note.rseed().as_bytes());
    }

    /// Other versions, unknown types, other branches, a transaction without JoinSplits and
    /// payloads that are cut short are refused.
    #[test]
    fn decodes_only_whole_requests() {
        let start = b"HWKS\x10\x03\x21\x4c\x9f\x3d";
        let empty = [&start[..], &[0; 14]].concat();
        let with = |at: usize, byte| {
            let mut other = empty.clone();
            other[at] = byte;
            other
        };
        for (request, why) in [
            (empty.clone(), "a transaction needs a JoinSplit"),
            (with(4, 14), "not a version 16 key switch payload"),
            (with(5, 4), "unknown request type 4"),
            (with(6, 0), "the transaction isn't on NU9's branch"),
            (with(22, 2), "invalid SigHash"),
            (start[..5].to_vec(), "payload is truncated"),
        ] {
            assert_eq!(Request::decode(&request).err().as_deref(), Some(why));
        }
    }

    /// A memo of up to 512 bytes is padded with zeros, and a longer one is refused.
    #[test]
    fn reads_memos_of_up_to_512_bytes() {
        let read = |len| {
            let mut field = Vec::new();
            put_bytes(&mut field, &vec![b'a'; len]);
            Reader {
                bytes: &field,
                at: 0,
            }
            .memo()
        };
        let padded = [&[b'a'; 511][..], &[0]].concat();
        assert_eq!(read(511).unwrap()[..], padded);
        assert_eq!(read(512).unwrap()[..], [b'a'; 512]);
        assert_eq!(
            read(513).err().as_deref(),
            Some("a memo is longer than 512 bytes")
        );
    }
}
