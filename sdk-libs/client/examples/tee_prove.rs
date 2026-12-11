//! Gets one proof from a TEE prover the way a wallet does: under the
//! network's signed policy, encrypted to the key the enclave attests.
//!
//! ```sh
//! PROVER_API_KEY=<key> cargo run -p spr-client --example tee_prove -- \
//!     https://devnet.helius-rpc.com/v1/spr devnet \
//!     prover/prover-server/tests/fixtures/transfer_confidential_2_2.request.json \
//!     transfer_confidential_2_2.key
//! ```
//!
//! The request file is a ready-made prover request. A wallet builds the same
//! request from its transaction with the SDK and sends it through the same
//! client.

use std::{env, error::Error, fs};

use spr_client::{
    error::ClientError,
    prover::{
        known_proving_keys,
        tee::{SignedTeePolicy, TeeNetwork},
        ExpectedProvingKey, ProveRequest, Prover, ProverClient,
    },
};
use url::Url;
use zeroize::Zeroizing;

struct RawRequest {
    body: String,
    key: ExpectedProvingKey,
}

impl ProveRequest for RawRequest {
    fn body(&self) -> Result<Zeroizing<String>, ClientError> {
        Ok(Zeroizing::new(self.body.clone()))
    }

    fn proving_key(&self) -> Result<ExpectedProvingKey, ClientError> {
        Ok(self.key.clone())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [url, network, request, key_name] = args.as_slice() else {
        return Err(
            "usage: tee_prove <prover url> <mainnet|devnet> <request.json> <key name>".into(),
        );
    };
    let network = TeeNetwork::ALL
        .into_iter()
        .find(|known| known.as_str() == network)
        .ok_or("the network is mainnet or devnet")?;
    let mut url = Url::parse(url)?;
    // From the environment: an argument shows in the process list.
    if let Ok(key) = env::var("PROVER_API_KEY") {
        url.query_pairs_mut().append_pair("api-key", &key);
    }

    // The client downloads the network's signed policy and checks it against
    // the release keys the SDK pins. From here on every call is refused
    // unless the prover attests an enclave image that policy approves.
    let prover =
        ProverClient::new(url.into()).with_signed_tee(SignedTeePolicy::for_network(network));

    // The attestation: the AWS signature, the image, a fresh nonce and the
    // key requests are encrypted to. `prove` attests on its own; the call is
    // here to show the result.
    let attested = prover.attest()?;
    println!("attested {attested}");

    // The proving keys, read over the encrypted channel and compared with the
    // ones this SDK build expects, and the key the prover signs proofs with.
    let report = prover.check_proving_keys()?;
    println!("{} proving keys match", report.keys.len());
    if let Some(attester) = report.attester {
        println!("attester {}", hex::encode(attester));
    }

    // The proof. The request and the answer are ciphertext to the gateway and
    // to the enclave's host.
    let sha256 = known_proving_keys()
        .find(|(known, _)| known == key_name)
        .map(|(_, sha256)| sha256)
        .ok_or("not a proving key this SDK build knows")?;
    let request = RawRequest {
        body: fs::read_to_string(request)?,
        key: ExpectedProvingKey {
            name: key_name.clone(),
            sha256,
        },
    };
    let proof = prover.prove(&request)?;
    println!(
        "proof returned, {}",
        match proof.attestation {
            Some(_) => "signed by the prover's attester",
            None => "not signed: the prover holds no attester key",
        }
    );
    Ok(())
}
