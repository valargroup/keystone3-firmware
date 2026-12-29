//! The QR payloads between a wallet and the device, in the encoding of the Vizor key
//! switch demo (`HWKS`, version 14), carried in a `zcash-pczt` UR. No PCZT format covers a
//! JoinSplit bundle yet, so a request carries the unsigned transaction and, for each
//! JoinSplit and each spend of old Orchard notes, the full notes the device checks it
//! against.

use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};

use bonsai::PUBLIC_KEY_BYTES;
use orchard::{
    hardware_wallet::{KEY_SWITCH_INPUTS, KEY_SWITCH_ORCHARD_INPUTS, KEY_SWITCH_OUTPUTS},
    note::{RandomSeed, Rho},
    value::NoteValue,
    Address, Note, NoteVersion,
};

/// Every payload starts with these bytes and a version.
pub const MAGIC: &[u8; 4] = b"HWKS";
const VERSION: u8 = 14;

const EXPORT_REQUEST: u8 = 1;
const EXPORT_RESPONSE: u8 = 2;
const KEY_SWITCH_REQUEST: u8 = 3;
const KEY_SWITCH_RESPONSE: u8 = 4;
const PAYMENT_REQUEST: u8 = 5;
const PAYMENT_RESPONSE: u8 = 6;

/// A JoinSplit's notes: the full input notes, so the device can recompute their nullifiers,
/// and each output's recipient, value, `rseed`, memo and the text of the address that the user
/// entered for it, empty if none. Output `i` takes the nullifier of input `i` as its `rho`.
/// Zero-value notes fill the slots that the JoinSplit's size leaves over.
#[derive(Clone, Debug)]
pub struct Notes {
    /// The notes it spends.
    pub inputs: Vec<Note>,
    /// The notes it makes, before their `rho` is set.
    pub outputs: Vec<(Address, u64, [u8; 32], Memo, String)>,
}

/// An output's memo as the note encryption takes it, padded with zeros (ZIP 302). Boxed to
/// keep it off the device's stack.
pub type Memo = Box<[u8; 512]>;

/// The old Orchard notes that one OrchardRecovery proof spends. Zero-value notes fill the
/// slots that the wallet leaves over.
pub type OrchardNotes = [Note; KEY_SWITCH_ORCHARD_INPUTS];

/// What the wallet asks the device.
#[derive(Clone, Debug)]
pub enum Request {
    /// Share the viewing key, the trapdoor secret `s` and the Bonsai public key.
    Export,
    /// Authorize a key switch.
    KeySwitch {
        /// Its v7 encoding before its proofs are in.
        transaction: Vec<u8>,
        /// Each JoinSplit's notes, in the transaction's order.
        notes: Vec<Notes>,
        /// Each OrchardRecovery proof's notes, in the transaction's order.
        orchard: Vec<OrchardNotes>,
    },
    /// Sign a payment.
    Payment {
        /// Its v7 encoding before the JoinSplit proofs are in.
        transaction: Vec<u8>,
        /// Each JoinSplit's notes, in the transaction's order.
        notes: Vec<Notes>,
    },
}

/// What the device answers.
#[derive(Clone, Debug)]
pub enum Response {
    /// The keys the wallet needs.
    Export {
        /// The full viewing key `ak || nk || rivk` of the old addresses. The Bonsai public
        /// key turns it into the one of the new addresses.
        fvk: [u8; 96],
        /// The secret `s` that the key commitment's trapdoor `r` comes from.
        secret: [u8; 32],
        /// The Bonsai public key.
        public_key: [u8; PUBLIC_KEY_BYTES],
    },
    /// The key switch authorization proof, signing the key switch's SigHash.
    KeySwitch {
        /// orchard's `KeySwitchAuthProof` bytes.
        auth_proof: Vec<u8>,
    },
    /// The Bonsai public key and its signature over the SigHash and the range of every input.
    Payment {
        /// The Bonsai public key.
        public_key: [u8; PUBLIC_KEY_BYTES],
        /// The signature.
        signature: Vec<u8>,
    },
}

impl Request {
    /// Parses a payload, refusing anything malformed or with trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes)?;
        let request = match reader.byte()? {
            EXPORT_REQUEST => Request::Export,
            KEY_SWITCH_REQUEST => Request::KeySwitch {
                transaction: reader.bytes()?.to_vec(),
                notes: reader.notes(true)?,
                orchard: reader.orchard_notes()?,
            },
            PAYMENT_REQUEST => Request::Payment {
                transaction: reader.bytes()?.to_vec(),
                notes: reader.notes(false)?,
            },
            tag => return Err(format!("unknown request type {tag}")),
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
            Response::Export {
                fvk,
                secret,
                public_key,
            } => {
                out.push(EXPORT_RESPONSE);
                out.extend_from_slice(fvk);
                out.extend_from_slice(secret);
                out.extend_from_slice(public_key);
            }
            Response::KeySwitch { auth_proof } => {
                out.push(KEY_SWITCH_RESPONSE);
                put_bytes(&mut out, auth_proof);
            }
            Response::Payment {
                public_key,
                signature,
            } => {
                out.push(PAYMENT_RESPONSE);
                out.extend_from_slice(public_key);
                put_bytes(&mut out, signature);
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
const PAYMENT_SIZES: &[(usize, usize)] = &[(2, 2), (5, 5)];

/// The same for a key switch.
const KEY_SWITCH_SIZES: &[(usize, usize)] = &[(KEY_SWITCH_INPUTS, KEY_SWITCH_OUTPUTS)];

/// The number of notes a JoinSplit takes and makes, if a key switch, or a payment if not
/// `key_switch`, has a circuit for them.
pub(crate) fn joinsplit_size(
    inputs: u64,
    outputs: u64,
    key_switch: bool,
) -> Result<(usize, usize), String> {
    let (kind, sizes) = if key_switch {
        ("key switch", KEY_SWITCH_SIZES)
    } else {
        ("payment", PAYMENT_SIZES)
    };
    sizes
        .iter()
        .copied()
        .find(|&(n, m)| (n as u64, m as u64) == (inputs, outputs))
        .ok_or_else(|| format!("a {kind} has no {inputs}x{outputs} JoinSplit"))
}

/// Reads a payload or a transaction front to back.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// Starts at the first of `bytes`.
    pub(crate) fn over(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// Starts after a valid header.
    fn new(bytes: &'a [u8]) -> Result<Self, String> {
        let mut reader = Self::over(bytes);
        if reader.take(MAGIC.len())? != MAGIC || reader.byte()? != VERSION {
            return Err(format!("not a version {VERSION} key switch payload"));
        }
        Ok(reader)
    }

    /// The next `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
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
    pub(crate) fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    /// The next `N` bytes.
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        Ok(self.take(N)?.try_into().expect("took N bytes"))
    }

    /// The next compactSize. It may be in a longer form than its value needs.
    pub(crate) fn compact_size(&mut self) -> Result<u64, String> {
        Ok(match self.byte()? {
            0xfd => u16::from_le_bytes(self.array()?).into(),
            0xfe => u32::from_le_bytes(self.array()?).into(),
            0xff => u64::from_le_bytes(self.array()?),
            n => n.into(),
        })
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

    /// The next output's recipient, value, `rseed`, memo and entered address.
    fn output(&mut self) -> Result<(Address, u64, [u8; 32], Memo, String), String> {
        Ok((
            self.address()?,
            u64::from_le_bytes(self.array()?),
            self.array()?,
            self.memo()?,
            String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "an address isn't text")?,
        ))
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
        (0..count)
            .map(|_| {
                let (inputs, outputs) = (self.byte()?.into(), self.byte()?.into());
                let (inputs, outputs) = joinsplit_size(inputs, outputs, key_switch)?;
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
        match request {
            Request::Export => out.push(EXPORT_REQUEST),
            Request::KeySwitch {
                transaction,
                notes,
                orchard,
            } => {
                out.push(KEY_SWITCH_REQUEST);
                put_transaction(&mut out, transaction, notes);
                out.push(orchard.len() as u8);
                for note in orchard.as_flattened() {
                    put_note(&mut out, note);
                }
            }
            Request::Payment { transaction, notes } => {
                out.push(PAYMENT_REQUEST);
                put_transaction(&mut out, transaction, notes);
            }
        }
        out
    }

    /// Writes the transaction, then the count and each JoinSplit's sizes and notes.
    fn put_transaction(out: &mut Vec<u8>, transaction: &[u8], notes: &[Notes]) {
        put_bytes(out, transaction);
        out.push(notes.len() as u8);
        for notes in notes {
            out.push(notes.inputs.len() as u8);
            out.push(notes.outputs.len() as u8);
            for note in &notes.inputs {
                put_note(out, note);
            }
            for (address, value, rseed, memo, entered) in &notes.outputs {
                out.extend_from_slice(&address.to_raw_address_bytes());
                out.extend_from_slice(&value.to_le_bytes());
                out.extend_from_slice(rseed);
                let len = memo
                    .iter()
                    .rposition(|&byte| byte != 0)
                    .map_or(0, |at| at + 1);
                put_bytes(out, &memo[..len]);
                put_bytes(out, entered.as_bytes());
            }
        }
    }

    /// Writes a full note.
    fn put_note(out: &mut Vec<u8>, note: &Note) {
        out.extend_from_slice(&note.recipient().to_raw_address_bytes());
        out.extend_from_slice(&note.value().inner().to_le_bytes());
        out.extend_from_slice(&note.rho().to_bytes());
        out.extend_from_slice(note.rseed().as_bytes());
    }

    /// The export request is the header and its type, and anything after a request is
    /// refused, as are other versions, unknown types and a payment without JoinSplits.
    #[test]
    fn decodes_only_whole_requests() {
        let export = encode(&Request::Export);
        assert_eq!(export, b"HWKS\x0e\x01");
        assert!(matches!(Request::decode(&export), Ok(Request::Export)));

        let mut trailing = export.clone();
        trailing.push(0);
        let mut version = export.clone();
        version[4] = 11;
        let empty_payment = encode(&Request::Payment {
            transaction: Vec::new(),
            notes: Vec::new(),
        });
        assert_eq!(
            Request::decode(&version).err().as_deref(),
            Some("not a version 14 key switch payload")
        );
        for bad in [
            &trailing[..],
            b"HWKS\x0e\x03",
            &export[..5],
            &empty_payment[..],
        ] {
            assert!(Request::decode(bad).is_err());
        }
    }

    /// A memo of up to 512 bytes is padded with zeros, and a longer one is refused.
    #[test]
    fn reads_memos_of_up_to_512_bytes() {
        let read = |len| {
            let mut field = Vec::new();
            put_bytes(&mut field, &vec![b'a'; len]);
            Reader::over(&field).memo()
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
