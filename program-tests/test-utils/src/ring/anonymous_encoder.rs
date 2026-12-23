//! The output tags an anonymous ring spend publishes in these tests.
//!
//! The core builder tags padding with an input owner's key and change with the
//! sender's. On the anonymous rail both name the hidden signer, and the client
//! prover refuses such a spend, so the harness overrides the tags. Encoding
//! anonymous ring transfers belongs to custom-rings; this encoder only gives
//! the harness tags that name no one: a random value per dummy and the sender
//! view tag on the sender's custom-ring outputs. Ring circuits bind neither,
//! and every slot keeps the core confidential ciphertext.

use spr_event::MessageData;
use spr_interface::instruction::instruction_data::transact::OwnerTag;
use spr_keypair::{shielded::ShieldedAddress, viewing_key::random_blinding};
use spr_transaction::{
    instructions::transact::{ConfidentialTransaction, OutputEncoder, ResolvedOwnerTag},
    serialization::confidential::{Confidential, ConfidentialEncode, ConfidentialOutputPlaintext},
    TransactionError,
};

pub(crate) struct AnonymousRingEncoder {
    /// `get_sender_view_tag(tx_count)` of the sender's next unused index.
    pub sender_view_tag: [u8; 32],
}

impl OutputEncoder for AnonymousRingEncoder {
    fn owner_tags(
        &self,
        transaction: &ConfidentialTransaction,
        sender: &ShieldedAddress,
    ) -> Result<Vec<ResolvedOwnerTag>, TransactionError> {
        let mut tags = transaction.owner_tags(&sender.signing_pubkey)?;
        for (output, tag) in transaction.outputs().iter().zip(&mut tags) {
            if output.is_compact() {
                continue;
            }
            let sender_owned = output.ring_program_id.is_some()
                && output
                    .owner_address
                    .is_some_and(|address| address.signing_pubkey == sender.signing_pubkey);
            let resolved = if output.is_dummy() {
                random_blinding()
            } else if sender_owned {
                self.sender_view_tag
            } else {
                continue;
            };
            *tag = ResolvedOwnerTag {
                tag: OwnerTag::Inline(resolved),
                resolved,
            };
        }
        Ok(tags)
    }

    fn encode_slot(
        &self,
        plaintext: &ConfidentialOutputPlaintext,
        view_tag: [u8; 32],
        cx: &ConfidentialEncode,
    ) -> Result<MessageData, TransactionError> {
        Confidential.encode_slot(plaintext, view_tag, cx)
    }
}
