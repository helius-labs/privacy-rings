use crate::error::TransactionError;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptedScheme {
    Proofless = 0,
    /// Reserved; anonymous encryption is not implemented in this repository.
    AnonymousRecipient = 1,
    /// Reserved; anonymous encryption is not implemented in this repository.
    AnonymousSender = 2,
    Confidential = 3,
    RingConfidential = 4,
    Merge = 6,
    PlaintextTransfer = 7,
    /// Reserved; ring deposit encryption is not implemented in this repository.
    RingDeposit = 8,
    /// Experimental offline codec; not yet handled by wallet scanning.
    ConfidentialMlKem768 = 9,
    /// Experimental offline codec; not yet handled by wallet scanning.
    ConfidentialMlKem1024 = 10,
    /// Experimental offline codec: an output encrypted with AES alone under a
    /// pair secret from an earlier key exchange.
    ConfidentialPaired = 11,
    /// Experimental offline codec: a key exchange message, not an output.
    KeyExchangeMlKem768 = 12,
    /// Experimental offline codec: a key exchange message, not an output.
    KeyExchangeMlKem1024 = 13,
}

impl EncryptedScheme {
    pub fn from_byte(byte: u8) -> Result<Self, TransactionError> {
        match byte {
            0 => Ok(Self::Proofless),
            1 => Ok(Self::AnonymousRecipient),
            2 => Ok(Self::AnonymousSender),
            3 => Ok(Self::Confidential),
            4 => Ok(Self::RingConfidential),
            6 => Ok(Self::Merge),
            7 => Ok(Self::PlaintextTransfer),
            8 => Ok(Self::RingDeposit),
            9 => Ok(Self::ConfidentialMlKem768),
            10 => Ok(Self::ConfidentialMlKem1024),
            11 => Ok(Self::ConfidentialPaired),
            12 => Ok(Self::KeyExchangeMlKem768),
            13 => Ok(Self::KeyExchangeMlKem1024),
            other => Err(TransactionError::BadDiscriminator(other)),
        }
    }

    pub fn as_byte(self) -> u8 {
        self as u8
    }
}
