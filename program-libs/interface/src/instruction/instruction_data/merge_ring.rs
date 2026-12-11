use alloc::vec::Vec;
use wincode::{config::DefaultConfig, SchemaRead, SchemaWrite};

use crate::attester::{append_attestation, trailing_attestation};

use super::merge_transact::{MergeTransactIxData, MergeTransactIxDataRef, RefConfig};

/// `merge_ring` instruction data (spec: SPP `merge_ring`): the
/// [`MergeTransactIxData`] body plus the output `ring_data_hash` the calling
/// ring program selected. The merge proof asserts it against
/// `Output.Utxo.RingDataHash` and folds it into the public-input hash; the
/// wallet reads it from the event to reconstruct the merged ring output. The
/// ring merge proof does not bind `merge.output_encryption`: SPP publishes it
/// unverified, and a ring that needs it recoverable enforces it in its own
/// program.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct MergeRingIxData {
    pub output_ring_data_hash: [u8; 32],
    pub merge: MergeTransactIxData,
}

impl MergeRingIxData {
    pub fn serialize(&self) -> Result<Vec<u8>, wincode::Error> {
        let mut data = wincode::serialize(self)?;
        append_attestation(&mut data, self.merge.attestation.as_ref())?;
        Ok(data)
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, wincode::Error> {
        let mut rest = data;
        let mut parsed = <Self as SchemaRead<'_, DefaultConfig>>::get(&mut rest)?;
        parsed.merge.attestation = trailing_attestation(rest)?;
        Ok(parsed)
    }
}

/// Zero-copy view of [`MergeRingIxData`]; the embedded [`MergeTransactIxDataRef`]
/// aliases the instruction buffer exactly as in `merge_transact`.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead)]
pub struct MergeRingIxDataRef<'a> {
    pub output_ring_data_hash: &'a [u8; 32],
    pub merge: MergeTransactIxDataRef<'a>,
}

impl<'a> MergeRingIxDataRef<'a> {
    pub fn from_bytes(data: &'a [u8]) -> Result<Self, wincode::ReadError> {
        let (mut parsed, rest) = Self::read(data)?;
        parsed.merge.attestation = trailing_attestation(rest)?;
        Ok(parsed)
    }

    /// See [`MergeTransactIxDataRef::from_bytes_without_attestation`].
    pub fn from_bytes_without_attestation(data: &'a [u8]) -> Result<Self, wincode::ReadError> {
        Self::read(data).map(|(parsed, _)| parsed)
    }

    fn read(data: &'a [u8]) -> Result<(Self, &'a [u8]), wincode::ReadError> {
        let mut rest = data;
        let parsed = <Self as SchemaRead<'a, RefConfig>>::get(&mut rest)?;
        parsed.merge.validate_shape()?;
        Ok((parsed, rest))
    }
}
