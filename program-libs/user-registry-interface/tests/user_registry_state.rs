use borsh::to_vec;
use spr_user_registry_interface::{DerivationVersion, MergeEncryptionScheme, UserRecord};

#[test]
fn size_covers_v1_and_v2_records() {
    let v1 = UserRecord {
        owner: [7u8; 32].into(),
        bump: 254,
        nullifier_pubkey: [9u8; 32],
        viewing_pubkey: [4u8; 33],
        merge_encryption: MergeEncryptionScheme::PoseidonCtrV1,
        derivation_version: DerivationVersion::OffchainV0,
    };
    let mut buf_v1 = [0u8; UserRecord::SIZE];
    v1.write_account_data(&mut buf_v1).unwrap();
    assert_eq!(buf_v1[0], UserRecord::DISCRIMINATOR);
    assert_eq!(UserRecord::try_from_account_data(&buf_v1).unwrap(), v1);

    let v2 = UserRecord {
        derivation_version: DerivationVersion::OffchainV1,
        ..v1
    };
    let body = to_vec(&v2).unwrap();
    assert_eq!(
        UserRecord::DISCRIMINATOR_LEN + body.len(),
        UserRecord::SIZE_V2
    );
    let mut buf_v2 = [0u8; UserRecord::SIZE_V2];
    v2.write_account_data(&mut buf_v2).unwrap();
    assert_eq!(buf_v2[0], UserRecord::DISCRIMINATOR_V2);
    assert_eq!(UserRecord::try_from_account_data(&buf_v2).unwrap(), v2);
}
