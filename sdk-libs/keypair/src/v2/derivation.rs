//! HKDF-SHA3-512 labels of the V2 keys.

// View root v2 and ConfidentialAes. These run HKDF over SHA3-512. The pair
// tags differ in the byte after `pair/`, so neither prefixes the other once a
// variable-length context is appended. `TSPP/aes/tx` prefixes
// `TSPP/aes/tx_key`, but the two expand different keys: the pair secret and
// the transaction key. `TSPP/aes/utxo_key` expands the same transaction key
// as `TSPP/aes/tx`, and neither label prefixes the other.
pub(crate) const INFO_ML_KEM_PAIR_SEND: &[u8] = b"TSPP/ml-kem/pair/send/v1";
pub(crate) const INFO_ML_KEM_PAIR_WRAP: &[u8] = b"TSPP/ml-kem/pair/wrap/v1";
pub(crate) const DST_ML_KEM_VIEW_ROOT_V2: &[u8] = b"TSPP/view_root/ml-kem/v2";
pub(crate) const INFO_ML_KEM_SEED: &[u8] = b"TSPP/ml-kem/seed/v1";
pub(crate) const INFO_AES_TX_KEY: &[u8] = b"TSPP/aes/tx_key";
pub(crate) const INFO_AES_TX: &[u8] = b"TSPP/aes/tx";
pub(crate) const INFO_AES_UTXO_KEY: &[u8] = b"TSPP/aes/utxo_key";
