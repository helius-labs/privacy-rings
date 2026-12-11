//! Lowercase hex for byte arrays of any length: the `hex` crate covers only
//! some lengths, and an X-Wing key is not one of them.

use serde::{de::Error, Deserialize, Deserializer, Serializer};

pub fn serialize<S: Serializer, const N: usize>(
    bytes: &[u8; N],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&hex::encode(bytes))
}

pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    decode(&String::deserialize(deserializer)?).map_err(D::Error::custom)
}

/// `N` bytes of hex, or why not.
pub fn decode<const N: usize>(value: &str) -> Result<[u8; N], String> {
    hex::decode(value)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("{} bytes, not {N}", bytes.len()))
}

/// Whether `value` holds only lowercase hex digits, the one spelling a signed
/// or pinned value takes.
#[cfg(feature = "verify")]
pub fn is_lowercase(value: &str) -> bool {
    value
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// An optional pin: lowercase hex only, so one key has one spelling.
#[cfg(feature = "verify")]
pub mod pin {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(
        value: &Option<[u8; N]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => super::serialize(bytes, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<Option<[u8; N]>, D::Error> {
        let value = String::deserialize(deserializer)?;
        if !super::is_lowercase(&value) {
            return Err(D::Error::custom("the key pin is not lowercase hex"));
        }
        super::decode(&value).map(Some).map_err(D::Error::custom)
    }
}
