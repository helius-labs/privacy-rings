//! HKDF-SHA3-512 labels of the V2 keys.

// View root v2 and ConfidentialAes. These run HKDF over SHA3-512. The pair
// tags differ in the byte after `pair/`, so neither prefixes the other once a
// variable-length context is appended. `TSPP/ml-kem/encapsulate/v1` expands
// the same shared secret as the pair wrap under a context the caller chooses,
// and neither label prefixes the other. `TSPP/aes/tx` prefixes
// `TSPP/aes/tx_key`, but the two expand different keys: the pair secret and
// the transaction key. `TSPP/aes/utxo_key` expands the same transaction key
// as `TSPP/aes/tx`, and neither label prefixes the other.
pub(crate) const INFO_ML_KEM_PAIR_SEND: &[u8] = b"TSPP/ml-kem/pair/send/v1";
pub(crate) const INFO_ML_KEM_PAIR_WRAP: &[u8] = b"TSPP/ml-kem/pair/wrap/v1";
pub(crate) const INFO_ML_KEM_ENCAPSULATE: &[u8] = b"TSPP/ml-kem/encapsulate/v1";
pub(crate) const DST_ML_KEM_VIEW_ROOT_V2: &[u8] = b"TSPP/view_root/ml-kem/v2";
pub(crate) const INFO_ML_KEM_SEED: &[u8] = b"TSPP/ml-kem/seed/v1";
pub(crate) const INFO_AES_TX_KEY: &[u8] = b"TSPP/aes/tx_key";
pub(crate) const INFO_AES_TX: &[u8] = b"TSPP/aes/tx";
pub(crate) const INFO_AES_UTXO_KEY: &[u8] = b"TSPP/aes/utxo_key";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        derivation::{DERIVATION_PAYLOAD_PREFIX, ED25519_DERIVATION_MSG, INFO_NF_KEY_ED25519},
        v1::derivation as v1,
    };

    #[test]
    fn hkdf_tags_of_both_versions_are_pairwise_distinct() {
        let tags: &[&[u8]] = &[
            ED25519_DERIVATION_MSG,
            DERIVATION_PAYLOAD_PREFIX,
            INFO_NF_KEY_ED25519,
            v1::DST_X25519_VIEW_ROOT,
            v1::DST_X25519_PDA_ROOT,
            v1::INFO_VIEW_KEY_ED25519_X25519,
            v1::INFO_PDA_NF_KEY,
            v1::INFO_PDA_VIEW_KEY,
            v1::INFO_SENDER_VIEW_TAG_SECRET,
            v1::INFO_RECIPIENT_VIEW_TAG_SECRET,
            v1::INFO_TX_VIEWING_X25519,
            v1::INFO_SENDER_VIEW_TAG_PREFIX,
            v1::INFO_RECIPIENT_REQUEST_VIEW_TAG_PREFIX,
            v1::INFO_PAIR_DOMAIN_PREFIX,
            v1::INFO_PAIR_HINT_PREFIX,
            v1::HPKE_PREFIX,
            v1::ENC_INFO_TRANSFER,
            v1::ENC_INFO_RING_DEPOSIT,
            v1::MERGE_INFO,
            INFO_ML_KEM_PAIR_SEND,
            INFO_ML_KEM_PAIR_WRAP,
            INFO_ML_KEM_ENCAPSULATE,
            DST_ML_KEM_VIEW_ROOT_V2,
            INFO_ML_KEM_SEED,
            INFO_AES_TX_KEY,
            INFO_AES_TX,
            INFO_AES_UTXO_KEY,
        ];
        for (i, a) in tags.iter().enumerate() {
            for b in tags.iter().skip(i + 1) {
                assert_ne!(a, b, "duplicate HKDF domain-separation tag");
            }
        }
    }
}
