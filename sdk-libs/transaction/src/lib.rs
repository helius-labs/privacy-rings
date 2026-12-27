use core::mem::MaybeUninit;

use spr_keypair::{constants::SIGNING_PUBKEY_LEN, SigningPubkey};
use wincode::{
    config::ConfigCore,
    error::{ReadError, ReadResult, WriteResult},
    io::{Reader, Writer},
    SchemaRead, SchemaWrite,
};

pub mod asset;
pub mod data;
pub mod decrypt;
pub mod error;
pub mod field;
pub mod history;
pub mod indexer_types;
pub mod instructions;
pub mod keys;
pub mod selection;
#[cfg(feature = "serde")]
mod serde_helpers;
pub mod serialization;
pub mod utxo;

pub use asset::{AssetAmount, AssetBalance, AssetRegistry, Balances, Mint, SOL_ASSET_ID, SOL_MINT};
pub use data::{Data, DataRecord};
pub use decrypt::{
    decrypt, decrypt_spendable, verify_owned, verify_spendable, DecryptionResult, OwnedUtxos,
    SpendableDecryptionResult,
};
pub use error::{AddressInputError, TransactionError};
pub use history::{History, HistoryEntry, HistoryKind};
pub use indexer_types::{DepositPayload, OutputContext, OutputSlot, ShieldedTransaction};
pub use instructions::transact::{ExternalData, SppProofOutputUtxo};
pub use keys::{
    DecryptLabel, DecryptRequest, DeriveRequest, KeyExchangeRequest, LocalShieldedKeys,
    ShieldedKeys, TransactionKeyRequest, TxKeyRequest,
};
pub use selection::{select_merge, select_spend, select_spend_excluding};
pub use serialization::{scheme::EncryptedScheme, DecodeCx, OwnerCx, UtxoSerialization};
pub use solana_address::Address;
pub use spr_keypair::constants::VIEW_TAG_LEN;
pub use utxo::wallet as spendable;
pub use utxo::{
    derive_output_blinding_seed, derive_private_tx_blinding, owner_utxo_hash, Blinding, Utxo,
    WalletUtxo,
};

pub const TRANSFER: u8 = 1;
pub const MERGE: u8 = 3;
pub const TRANSFER_PLAINTEXT: u8 = 4;

pub(crate) struct PublicKeySchema;

unsafe impl<C: ConfigCore> SchemaWrite<C> for PublicKeySchema {
    type Src = SigningPubkey;

    fn size_of(_: &SigningPubkey) -> WriteResult<usize> {
        Ok(SIGNING_PUBKEY_LEN)
    }

    fn write(writer: impl Writer, src: &SigningPubkey) -> WriteResult<()> {
        <[u8; SIGNING_PUBKEY_LEN] as SchemaWrite<C>>::write(writer, src.as_bytes())
    }
}

unsafe impl<'de, C: ConfigCore> SchemaRead<'de, C> for PublicKeySchema {
    type Dst = SigningPubkey;

    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<SigningPubkey>) -> ReadResult<()> {
        let mut bytes = MaybeUninit::<[u8; SIGNING_PUBKEY_LEN]>::uninit();
        <[u8; SIGNING_PUBKEY_LEN] as SchemaRead<'de, C>>::read(reader, &mut bytes)?;
        let pubkey = SigningPubkey::from_bytes(unsafe { bytes.assume_init() })
            .map_err(|_| ReadError::Custom("invalid public key"))?;
        dst.write(pubkey);
        Ok(())
    }
}
