use solana_address::Address;
use spr_circuit::protocol::{
    CheckedTransaction, ConfidentialTransaction, DataUtxo, PublicInputs, TokenUtxos, TxContext,
    Utxo, UtxoMeta, UtxoTrait,
};
use spr_circuit::{
    CircuitError, CircuitErrorKind, Field, SigningPubkey, UtxoOwner, checked, from_bytes,
    hash_bytes, poseidon, to_bytes,
};
use spr_keypair::PublicKey;
use spr_transaction::{Data, Mint};

fn assert_rejected_by_ring_check(result: Result<(), CircuitError>) {
    let error = result.unwrap_err();
    assert!(
        matches!(error.kind(), CircuitErrorKind::RequirementFailed { file, .. } if file.ends_with("input_utxo.rs")),
        "expected the default-ring requirement, got {error}"
    );
}
use spr_instruction::{
    PrivateTxHash, derive_output_blinding_seed, derive_private_tx_blinding,
    derive_transact_output_blinding,
};

struct Public;
impl PublicInputs for Public {
    fn hash(&self, transaction_hash: &Field) -> Result<Field, spr_circuit::CircuitError> {
        poseidon(&[Field::from(31u64), *transaction_hash])
    }
}

fn context() -> TxContext {
    TxContext {
        blinding_seed: Field::from(11u64),
        output_tree_id: 17,
        uses_output_tree_id: true,
    }
}

fn owner(seed: u8) -> UtxoOwner {
    UtxoOwner::new(
        SigningPubkey::new(0x53, [seed; 32]),
        Field::from(seed as u64 + 1),
    )
}

fn input(seed: u8) -> Utxo {
    Utxo {
        owner: owner(seed),
        asset: [seed + 1; 32],
        amount: 100,
        blinding: Field::from(23u64),
        meta: UtxoMeta {
            nullifier: Field::from(29u64),
            ..UtxoMeta::default()
        },
        ..Utxo::default()
    }
}

/// The wallet's commitment to a UTXO with this preimage and the default ring.
fn wallet_hash(utxo: &Utxo) -> [u8; 32] {
    let (_, key, nullifier_pk) = utxo.owner.preimage();
    spr_transaction::Utxo {
        owner: PublicKey::from_ed25519(&key),
        asset: Mint::new(Address::new_from_array(utxo.asset), 0),
        amount: utxo.amount,
        blinding: to_bytes(&utxo.blinding),
        ring_program_id: None,
        data: Data::default(),
    }
    .hash(
        &nullifier_pk,
        &to_bytes(&utxo.data_hash),
        &[0; 32],
        utxo.tree_id,
    )
    .unwrap()
}

/// Recomputes every output, the private transaction hash and the transaction
/// hash with the instruction crate's derivations and the wallet's commitments.
fn assert_canonical_hashes(checked: &CheckedTransaction) {
    let first = to_bytes(&checked.first_nullifier);
    let seed = to_bytes(&checked.blinding_seed);
    let output_seed = derive_output_blinding_seed(&first, &seed).unwrap();
    let outputs: Vec<_> = checked
        .outputs
        .iter()
        .zip(0u32..)
        .map(|(output, slot)| {
            if output.empty {
                return [0; 32];
            }
            let blinding = derive_transact_output_blinding(&first, &output_seed, slot).unwrap();
            let utxo = Utxo {
                owner: output.output.owner,
                asset: output.output.asset,
                amount: output.output.amount,
                blinding: from_bytes(&blinding).unwrap(),
                data_hash: output.output.data_hash,
                tree_id: checked.output_tree_id,
                ..Utxo::default()
            };
            let hash = wallet_hash(&utxo);
            assert_eq!(to_bytes(&output.hash), hash, "output {slot}");
            hash
        })
        .collect();
    let inputs: Vec<_> = checked.inputs.iter().map(to_bytes).collect();
    let addresses: Vec<_> = checked
        .addresses
        .iter()
        .map(|address| to_bytes(&address.address))
        .collect();
    let blinding = derive_private_tx_blinding(&first, &seed).unwrap();
    let private_tx_hash = PrivateTxHash {
        input_hashes: &inputs,
        output_hashes: &outputs,
        address_nullifiers: Some(&addresses),
        blinding: &blinding,
    }
    .hash()
    .unwrap();
    let transfers: Vec<_> = checked
        .public_transfers
        .iter()
        .map(|transfer| spr_instruction::PublicTransfer {
            mint: Address::new_from_array(transfer.asset),
            is_deposit: transfer.is_deposit,
            amount: transfer.amount,
            account: Address::new_from_array(transfer.account),
        })
        .collect();
    let transaction_hash = spr_instruction::transaction_hash(&private_tx_hash, &transfers).unwrap();
    assert_eq!(
        [
            to_bytes(checked.private_tx_hash()),
            to_bytes(checked.transaction_hash()),
            to_bytes(checked.public_hash()),
        ],
        [
            private_tx_hash,
            transaction_hash,
            to_bytes(
                &Public
                    .hash(&from_bytes(&transaction_hash).unwrap())
                    .unwrap()
            ),
        ],
        "transaction hashes must match the canonical hashing"
    );
}

#[test]
fn token_change_and_recipient_outputs_match_the_canonical_hashes() {
    let input = input(7);
    let mut source = TokenUtxos::new_mut(&[input]).unwrap();
    let mut recipient = TokenUtxos::new_init(&owner(9), &input.asset);
    source.transfer(&mut recipient, &37).unwrap();
    let checked = ConfidentialTransaction::new(&context(), &Public)
        .with(source)
        .with(recipient)
        .check()
        .unwrap();
    assert_eq!(
        checked.inputs.iter().map(to_bytes).collect::<Vec<_>>(),
        vec![wallet_hash(&input)]
    );
    assert_canonical_hashes(&checked);
}

#[test]
fn optional_dummy_inputs_can_replace_the_owner_and_asset() {
    let mut tokens = TokenUtxos::new_mut(&[Utxo::dummy()])
        .unwrap()
        .with_optional(&owner(19), &[21; 32]);
    tokens.deposit(&47, &[22; 32]).unwrap();
    let checked = ConfidentialTransaction::new(&context(), &Public)
        .with(tokens)
        .check()
        .unwrap();
    assert_canonical_hashes(&checked);
}

#[test]
fn data_update_matches_the_original_spent_input_and_the_canonical_output() {
    let mut input = input(13);
    input.data_hash = Field::from(53u64);
    let mut state = DataUtxo::new_mut_with_hash(&input, &input.data_hash).unwrap();
    *state = Field::from(59u64);
    state.withdraw(&7, &[23; 32]).unwrap();
    let checked = ConfidentialTransaction::new(&context(), &Public)
        .with(state)
        .check()
        .unwrap();
    assert_eq!(
        checked.inputs.iter().map(to_bytes).collect::<Vec<_>>(),
        vec![wallet_hash(&input)]
    );
    assert_canonical_hashes(&checked);
}

#[test]
fn token_inputs_reject_nondefault_ring_preimages() {
    for dummy in [false, true] {
        for (data_hash, program_id) in
            [(Field::one(), Field::zero()), (Field::zero(), Field::one())]
        {
            let input = Utxo {
                ring_data_hash: data_hash,
                ring_program_id: program_id,
                ..if dummy { Utxo::dummy() } else { input(7) }
            };
            assert_rejected_by_ring_check(checked(|| TokenUtxos::new_mut(&[input]).map(drop)));
        }
    }
}

#[test]
fn data_inputs_reject_nondefault_ring_preimages() {
    for (data_hash, program_id) in [(Field::one(), Field::zero()), (Field::zero(), Field::one())] {
        let input = Utxo {
            ring_data_hash: data_hash,
            ring_program_id: program_id,
            ..input(7)
        };
        assert_rejected_by_ring_check(checked(|| {
            DataUtxo::new_mut_with_hash(&input, &input.data_hash).map(drop)
        }));
    }
}

const RING: [u8; 32] = [41; 32];

fn ring() -> Field {
    hash_bytes(&RING).unwrap()
}

fn ring_input(seed: u8, ring_program_id: Field) -> Utxo {
    Utxo {
        ring_program_id,
        ..input(seed)
    }
}

/// The wallet's commitment to `utxo` in `RING`.
fn ring_wallet_hash(utxo: &Utxo) -> [u8; 32] {
    let (_, key, nullifier_pk) = utxo.owner.preimage();
    spr_transaction::Utxo {
        owner: PublicKey::from_ed25519(&key),
        asset: Mint::new(Address::new_from_array(utxo.asset), 0),
        amount: utxo.amount,
        blinding: to_bytes(&utxo.blinding),
        ring_program_id: Some(Address::new_from_array(RING)),
        data: Data::default(),
    }
    .hash(
        &nullifier_pk,
        &to_bytes(&utxo.data_hash),
        &to_bytes(&utxo.ring_data_hash),
        utxo.tree_id,
    )
    .unwrap()
}

#[test]
fn a_ring_transaction_commits_every_note_to_the_wallet_ring_commitment() {
    let input = Utxo {
        ring_data_hash: Field::from(73u64),
        ..ring_input(7, ring())
    };
    let checked = checked(|| {
        let mut source = TokenUtxos::new_mut_on(&ring(), &[input, Utxo::dummy()])?;
        let mut recipient = TokenUtxos::new_init(&owner(9), &input.asset);
        source.transfer(&mut recipient, &37)?;
        ConfidentialTransaction::new(&context(), &Public)
            .with_ring(ring())
            .with(source)
            .with(recipient.with_ring_data_hash(input.ring_data_hash))
            .check()
    })
    .unwrap();
    assert_eq!(checked.ring_program_id(), Some(&ring()));
    assert_eq!(
        checked.inputs.iter().map(to_bytes).collect::<Vec<_>>(),
        vec![ring_wallet_hash(&input), [0; 32]]
    );
    let first = to_bytes(&checked.first_nullifier);
    let output_seed =
        derive_output_blinding_seed(&first, &to_bytes(&checked.blinding_seed)).unwrap();
    assert_eq!(
        checked
            .outputs
            .iter()
            .map(|output| output.output.amount)
            .collect::<Vec<_>>(),
        vec![63, 37]
    );
    for (output, slot) in checked.outputs.iter().zip(0u32..) {
        let blinding = derive_transact_output_blinding(&first, &output_seed, slot).unwrap();
        let utxo = Utxo {
            owner: output.output.owner,
            asset: output.output.asset,
            amount: output.output.amount,
            blinding: from_bytes(&blinding).unwrap(),
            tree_id: checked.output_tree_id,
            ring_data_hash: if slot == 1 {
                input.ring_data_hash
            } else {
                Field::zero()
            },
            ..Utxo::default()
        };
        assert_eq!(
            to_bytes(&output.hash),
            ring_wallet_hash(&utxo),
            "output {slot}"
        );
    }
}

#[test]
fn ring_inputs_reject_another_ring_and_ring_fields_on_a_dummy() {
    let other_ring = Field::from(5u64);
    for input in [
        ring_input(7, other_ring),
        Utxo {
            ring_program_id: ring(),
            ..Utxo::dummy()
        },
        Utxo {
            ring_data_hash: Field::one(),
            ..Utxo::dummy()
        },
    ] {
        assert_rejected_by_ring_check(checked(|| {
            TokenUtxos::new_mut_on(&ring(), &[input]).map(drop)
        }));
    }
    let labeled_default = Utxo {
        ring_data_hash: Field::one(),
        ..input(7)
    };
    assert_rejected_by_ring_check(checked(|| {
        TokenUtxos::new_mut_on(&Field::zero(), &[labeled_default]).map(drop)
    }));
    let input = ring_input(7, other_ring);
    assert_rejected_by_ring_check(checked(|| {
        DataUtxo::new_mut_with_hash_on(&ring(), &input, &input.data_hash).map(drop)
    }));
}

#[test]
fn only_a_real_ring_output_can_carry_ring_data() {
    for named_ring in [None, Some(ring())] {
        let result = checked(|| {
            let context = context();
            let tx = ConfidentialTransaction::new(&context, &Public);
            let tx = if let Some(ring) = named_ring {
                let note = ring_input(7, ring);
                let spent = TokenUtxos::new_mut_on(&ring, &[note])?;
                let padding = TokenUtxos::new_init(&note.owner, &note.asset);
                tx.with_ring(ring)
                    .with(spent)
                    .with(padding.with_ring_data_hash(Field::one()))
            } else {
                tx.with(TokenUtxos::new_mut(&[input(7)])?.with_ring_data_hash(Field::one()))
            };
            tx.check()
        });
        assert!(matches!(
            result.unwrap_err().kind(),
            CircuitErrorKind::RequirementFailed { file, .. } if file.ends_with("output.rs")
        ));
    }
}

#[test]
fn a_transaction_refuses_inputs_of_two_rings() {
    let other_ring = Field::from(5u64);
    let check = |transaction_ring: Option<Field>, second: Option<Field>| {
        checked(|| {
            let first = TokenUtxos::new_mut_on(&ring(), &[ring_input(7, ring())])?;
            let second = match second {
                Some(ring_program_id) => {
                    TokenUtxos::new_mut_on(&ring_program_id, &[ring_input(8, ring_program_id)])?
                }
                None => TokenUtxos::new_mut(&[input(8)])?,
            };
            let context = context();
            let transaction = ConfidentialTransaction::new(&context, &Public);
            let transaction = match transaction_ring {
                Some(ring_program_id) => transaction.with_ring(ring_program_id),
                None => transaction,
            };
            transaction.with(first).with(second).check().map(drop)
        })
        .unwrap_err()
    };
    for (transaction_ring, second) in [(None, Some(ring())), (Some(ring()), None)] {
        let error = check(transaction_ring, second);
        assert_eq!(
            error.broken_rule(),
            Some("every spent input is on the ring of the transaction")
        );
    }
    let error = check(Some(ring()), Some(other_ring));
    assert!(
        matches!(error.kind(), CircuitErrorKind::RequirementFailed { file, .. } if file.ends_with("transaction.rs")),
        "expected the transaction ring requirement, got {error}"
    );
}
