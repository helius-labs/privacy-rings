use borsh::{BorshDeserialize, BorshSerialize};
use solana_pubkey::Pubkey as Address;

pub const VIEWING_PUBKEY_LEN: usize = 33;
pub const NULLIFIER_PUBKEY_LEN: usize = 32;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    pub owner: Address,
    pub bump: u8,
    pub nullifier_pubkey: [u8; NULLIFIER_PUBKEY_LEN],
    pub viewing_pubkey: [u8; VIEWING_PUBKEY_LEN],
    /// Per-user merge opt-in and the encryption scheme every `merge_transact`
    /// output for this owner must use. `Disabled` rejects `merge_transact`; any
    /// other scheme lets any caller run it with exactly that scheme (see
    /// shielded-pool spec).
    pub merge_encryption: MergeEncryptionScheme,
    /// Off-chain derivation format used for this record. Discriminator-1
    /// accounts (100 bytes) omit this byte and decode as `OffchainV0`;
    /// discriminator-2 accounts (101 bytes) store it as a trailing byte.
    pub derivation_version: DerivationVersion,
}

/// One byte. Off-chain derivation message format used to derive the record's keys.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum DerivationVersion {
    #[default]
    OffchainV0 = 0,
    OffchainV1 = 1,
}

impl DerivationVersion {
    pub fn from_byte(byte: u8) -> Option<Self> {
        Self::try_from_slice(&[byte]).ok()
    }
}

/// One byte. Each value other than `Disabled` equals the tag of the matching
/// [`MergeOutputEncryption`](#merge) variant. The values are those of the
/// former `merging_enabled: bool` (`false` = 0, `true` = 1), so records
/// created before the scheme existed decode unchanged. Borsh rejects any other byte.
#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum MergeEncryptionScheme {
    Disabled = 0,
    /// Poseidon counter mode under the owner's nullifier-secret-derived key.
    PoseidonCtrV1 = 1,
}

impl MergeEncryptionScheme {
    /// Decodes a scheme byte with the record's own borsh encoding; `None` for
    /// a byte no scheme has.
    pub fn from_byte(byte: u8) -> Option<Self> {
        Self::try_from_slice(&[byte]).ok()
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
struct UserRecordV1Body {
    owner: Address,
    bump: u8,
    nullifier_pubkey: [u8; NULLIFIER_PUBKEY_LEN],
    viewing_pubkey: [u8; VIEWING_PUBKEY_LEN],
    merge_encryption: MergeEncryptionScheme,
}

impl UserRecord {
    pub const DISCRIMINATOR: u8 = 1;
    pub const DISCRIMINATOR_V2: u8 = 2;
    pub const DISCRIMINATOR_LEN: usize = 1;
    pub const SIZE: usize =
        Self::DISCRIMINATOR_LEN + 32 + 1 + NULLIFIER_PUBKEY_LEN + VIEWING_PUBKEY_LEN + 1;
    pub const SIZE_V2: usize = Self::SIZE + 1;

    pub fn try_from_account_data(data: &[u8]) -> borsh::io::Result<Self> {
        match (data.len(), data.split_first()) {
            (Self::SIZE, Some((&Self::DISCRIMINATOR, body))) => {
                let v1 = UserRecordV1Body::deserialize(&mut &*body)?;
                Ok(Self {
                    owner: v1.owner,
                    bump: v1.bump,
                    nullifier_pubkey: v1.nullifier_pubkey,
                    viewing_pubkey: v1.viewing_pubkey,
                    merge_encryption: v1.merge_encryption,
                    derivation_version: DerivationVersion::OffchainV0,
                })
            }
            (Self::SIZE_V2, Some((&Self::DISCRIMINATOR_V2, body))) => {
                Self::deserialize(&mut &*body)
            }
            (Self::SIZE | Self::SIZE_V2, _) => {
                Err(invalid_user_record("missing user record discriminator"))
            }
            _ => Err(invalid_user_record("invalid user record size")),
        }
    }

    /// Serializes the record into an already-sized account buffer, preserving
    /// discriminator-1 (100 B) or discriminator-2 (101 B) format.
    pub fn write_account_data(&self, dst: &mut [u8]) -> borsh::io::Result<()> {
        match dst.len() {
            Self::SIZE => {
                if self.derivation_version != DerivationVersion::OffchainV0 {
                    return Err(invalid_user_record("v1 record requires OffchainV0"));
                }
                let body = UserRecordV1Body {
                    owner: self.owner,
                    bump: self.bump,
                    nullifier_pubkey: self.nullifier_pubkey,
                    viewing_pubkey: self.viewing_pubkey,
                    merge_encryption: self.merge_encryption,
                };
                let bytes = borsh::to_vec(&body)?;
                dst[0] = Self::DISCRIMINATOR;
                dst[1..].copy_from_slice(&bytes);
                Ok(())
            }
            Self::SIZE_V2 => {
                let bytes = borsh::to_vec(self)?;
                dst[0] = Self::DISCRIMINATOR_V2;
                dst[1..].copy_from_slice(&bytes);
                Ok(())
            }
            _ => Err(invalid_user_record("invalid user record size")),
        }
    }
}

fn invalid_user_record(message: &'static str) -> borsh::io::Error {
    borsh::io::Error::new(borsh::io::ErrorKind::InvalidData, message)
}
