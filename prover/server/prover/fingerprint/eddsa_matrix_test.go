package fingerprint

import (
	"fmt"
	"os"
	"sort"
	"sync"
	"testing"

	"github.com/consensys/gnark/constraint"

	"github.com/helius-labs/zolana/prover/server/prover-test/spp/protocol"
	eddsaprover "github.com/helius-labs/zolana/prover/server/prover/transfer_eddsa"
)

// The EdDSA rails embed the Ed25519 and SHA-512 gadgets. Witness-generation
// changes in those gadgets must leave the matrices and the commitment wiring
// untouched, so the deployed proving and verifying keys stay valid. Unlike
// TestCircuitFingerprintsMatchRotatedKeys this pins what groth16.Setup reads,
// not only the constraint count.
//
// Every supported shape compiles (under a minute); -short keeps the two
// representative shapes.
var expectedEddsaMatrices = map[string]eddsaMatrix{
	"transfer_confidential_eddsa_16_16": {matrix: "f1030b708ee29afaec7c4a798fb35e1bcd490b3e2d005e9409f4c3f83a46f676", commitments: "b62fb78a92142ce4212bcda4a4523308af3a78a6fb2675e3e9ed7ef96aa186e3"},
	"transfer_confidential_eddsa_16_8":  {matrix: "b2c6d26a07aef64bf27a7d49f77df9238e56e0ec59fdc33aedb9184a379f889b", commitments: "921ef0cecd7698ddbfa4bdb722a371b19e59b2838603c8000a6a1284a14acf8d"},
	"transfer_confidential_eddsa_24_16": {matrix: "c4a533c77c24a51f59ec5e9fc3799dd34cbaa6019ac27939e518a61e08302642", commitments: "bb63ba6f5584683a9ae7a9476fad1991c8ae140b9797955d19f018e692bcac93"},
	"transfer_confidential_eddsa_24_8":  {matrix: "b4eb97e605ad42e1bf299f1fd254df050a5433da74949788be5b4a4cd3ceb2ea", commitments: "5b70d1a2a77693606233e123fb2fb4cb4512a28f449a6304d99ba6e740d5af82"},
	"transfer_confidential_eddsa_2_16":  {matrix: "4313a78935c3c8024f06fec6faeca592642fcf1a6f685eefb48e889fda475896", commitments: "052ee61d6bce3222d8f1c49aafc422b57509fdaea883c1e20605966e59b20b1f"},
	"transfer_confidential_eddsa_2_8":   {matrix: "9d54a1300063daccf4b61082cb89fe009c4f9bdb73d708eb876c8a85a92ea59f", commitments: "5f4b97f0e1fd82f9b3c19e1c8c7eed6cc1a3760ebad37376c450e53916d53201"},
	"transfer_confidential_eddsa_48_16": {matrix: "5b3844e281dc6cacb55a4acf8e6b0b3e9eef79e9afc512d8c0a2e8855936c053", commitments: "2a8d6a0ebad47e8eaad5655c21d234872c7ef19ad2ed61e9c6214e501902e731"},
	"transfer_confidential_eddsa_48_8":  {matrix: "0bf4c312ad0c74f6312ba78e1710d99c352aa8b8d43150a7d868aeea57ad2faf", commitments: "0fa065ecd116cc591b8686abfa4a2456ad8caef5f977afe6b2f6f42844586a2a"},
	"transfer_confidential_eddsa_4_16":  {matrix: "4863545ca35b881504ca2a007c403ec33374674113f3c10dddc66a4b16106ebd", commitments: "4520c9b68991c34812e66ae50248daa42fff14a9bbb333f8d8e1ca3e3e06739a"},
	"transfer_confidential_eddsa_4_8":   {matrix: "09755278edb6a79450af2308f470da4e1f304ae413265556837900931e5f53ec", commitments: "ea7382b5113e24a2df46b8fe4f78ea4a10c902975ac7c8a702f374648116b3d4"},
	"transfer_confidential_eddsa_8_16":  {matrix: "c4a17da24c9680caec81328ada80f3fb6484fa63bbee7e7a466d85837cc6d026", commitments: "01dcb612992f0db2425724767d8b5779712fb724c35d16cbdab92e2cb8eba34a"},
	"transfer_confidential_eddsa_8_8":   {matrix: "58ed5001fb99c4d1a1582711184125af4ecbe4388d478e75ad5d8a81d29e840a", commitments: "6e4f002758b35692e4d132ce0cacea9547ed95257a8380ec7844ac29510f1d29"},
	"transfer_eddsa_ring_12_2":          {matrix: "a5e6d29c6b05ff072a1da4cf982e093c69baf7eb87f345fb7d9917cfd3f84c03", commitments: "c47136cf4f99e2d03039d9e788e6b8eeb76b34828db8c2f738cc4c9c953fbc03"},
	"transfer_eddsa_ring_12_4":          {matrix: "87da07b4d7050e4f7eb7b6779c784c8ed8c6da5de5b78757b81fa142ec36e147", commitments: "4b6048151cd0f71cda86ab2422d48dfd06e5a91f7fb3a08b40c1474c723eeb46"},
	"transfer_eddsa_ring_12_8":          {matrix: "d24075b85bfface62a98cfc0d73e26fefe57f18e8fc66d409e2210a170893876", commitments: "5397d409447c5f153741394a8cdd1159ad7e47bc06222f0ec4519c6d77aae1bd"},
	"transfer_eddsa_ring_16_2":          {matrix: "fdb704bd2f6e16d64b4f5bb20873e1a4f37803fb8322b7b019a957ef20686ed6", commitments: "435633d3fd6f1e6b4ebc832683e9f5b6a8f56ac84156022b6eba90769b50aaa0"},
	"transfer_eddsa_ring_16_4":          {matrix: "b8fe74bfa033325fc212666c39d2020dfab3d11d804055fb88dd3dc0e460d1fa", commitments: "64815c2dbc41657b47560a4482026a9179935c6edf4f5906ecea9a036e3424ab"},
	"transfer_eddsa_ring_16_8":          {matrix: "cec00b312d5e56af9b449bfe62136c8a597476767b427354ff4df8324bc8982d", commitments: "c7d452afc6dfe631223b5c8892c659d9f4e68f52848a622024bd1e4bd71ade46"},
	"transfer_eddsa_ring_1_16":          {matrix: "558e4fcd7f9b0a2e91dc72ea03ab533308797c06baed04430adc0b7250591d37", commitments: "d22845811314a90a4ca402de80d102c7ea819e3c842cb300408e98b9f0934453"},
	"transfer_eddsa_ring_1_2":           {matrix: "8313dfe6bd55e8d9aff147987a199ba20f007fe6529628440db33d2097c8c5cf", commitments: "30b0152ae102c2a5cc7e96601be92376c6050ad6ebee82d0a3023c148667271c"},
	"transfer_eddsa_ring_1_4":           {matrix: "920be8a5ab5ba043dca643be195c12a443f95575b83880e5c76e0500f8599f3c", commitments: "5b2b94d52600a7180a0983a231a5166bdac566395ba62b204f9360513487ea7f"},
	"transfer_eddsa_ring_1_8":           {matrix: "4f3bcd1089eeada5cacffd2b913a4f7de484dfb3d978bd096334bf7a09ed3629", commitments: "74942d966d71eb23d91fb5252cdbc25a96add6eb12a03767267dacef78d6b2de"},
	"transfer_eddsa_ring_24_2":          {matrix: "8df6f112d154ccfbaa198fb3d2ff6eb38ff4c3c647865909fd1ad77900c89421", commitments: "9624ac94731110d26777ba269c166f8748dee5c58361f6355f55ee47ae47082f"},
	"transfer_eddsa_ring_24_4":          {matrix: "fb244accdceaa9ba7152143db6ff960c7b41e8b80ea7237b473d4e69da93d520", commitments: "401497216df8e6fbbdc953b73e92e80e25771eb946aaa5535d537e0bdc4bb6a5"},
	"transfer_eddsa_ring_2_16":          {matrix: "24e0ae56204b260d223d8c3182d2949ad077747d14ad88c4efaf9815b77375b8", commitments: "eb5ac4a3bb5a4486769eb75e75b5fd14c2f60f2102e316a741435f6f5007b1ca"},
	"transfer_eddsa_ring_2_2":           {matrix: "2af45518a9818a63b48574dab106b401237ffca8d47c2936040202b83346cc2a", commitments: "83e5f3fe00012431cb7dae60febb67e15efe7b188c04414d446234e7ced08438"},
	"transfer_eddsa_ring_2_4":           {matrix: "4c2ad8a4a616ce87e983168cd99ef5c752d85bb91279ee1b9fd182c44b0776c3", commitments: "f40b4955f1218106a041ae4663a5f166db58519dd899f2be085087efc8010df8"},
	"transfer_eddsa_ring_2_8":           {matrix: "d3fad01d5c53014f737525aeb3722d46fdb862234bd9e6d9f23f4adae4948788", commitments: "d7f5e498667b862822a3e792d3c4e006b292e8b08bc558fac57f4cc556e31578"},
	"transfer_eddsa_ring_32_2":          {matrix: "eda183c4cce1dbafb2a623aec427c800e508ae5f701938e7377eccc2ff1815be", commitments: "a58ddd4faf6f106fd013204de56461b2e4ef60401de0b34d52391e75fd1c4e36"},
	"transfer_eddsa_ring_3_2":           {matrix: "2b67dad48ece13ba308bc2d0a43845963b6c4d9fec9f80b3142c4e124bb93799", commitments: "63f31563b17d7b08eb719fdcd80716bcc53fdb1a31cba343b7ad0d5af458d041"},
	"transfer_eddsa_ring_3_4":           {matrix: "9eef8552fb7a42acc28297259803e1a6cdf1d1b68cbb4629a7d96f46fad28b5a", commitments: "1bbb3fb0aa4f5ee7ec3e45211337a8c60cb1d09854df0c3d2e10fdcf4d818c58"},
	"transfer_eddsa_ring_3_8":           {matrix: "e46e33d3abd9a4465914053e9e91863956f638efe2340a62eaa4a74ea2e4fc7b", commitments: "7217ed3da636cc43858ece719e83c2521020a0488843fa2ead564d1596911017"},
	"transfer_eddsa_ring_40_2":          {matrix: "f9ed150f13598e4b45f66926b0a4f9bf432f9c2e5b9b6a14b4547643202d6888", commitments: "91d5e194eef2899b3d7e8e7269dd21dff42f181add7ff14ad29762fe936051e9"},
	"transfer_eddsa_ring_48_2":          {matrix: "22071bd8cec39a863a2287d2d7f37bfbfb1415a25fbab2e1a92115d43e797b07", commitments: "a673e88e239b3d29c3e479bc92086bfb86a150ba50f65f117ae5693a67219a95"},
	"transfer_eddsa_ring_49_2":          {matrix: "d073d547b26ea8d012832d4f44dc68e92103a8ad83b8f7169054ee94e514fed0", commitments: "c1d1c6a7fc3e76c8792475f00fd68ae454e6ccd22de22c1cd2ec964b1ffb8eec"},
	"transfer_eddsa_ring_4_16":          {matrix: "09707167e2750eb36f34e92e1a77e8af0cc3a6aefcd704959de15d1fe606ba65", commitments: "d6c4a095bcc67761408ae5a63c3de07e15893ddd3eea7bb0b3fb178846066174"},
	"transfer_eddsa_ring_4_2":           {matrix: "b151b24a4a21a166dd30fa3c09186d674f3a232ab5203a8ec67ada8cc4f067e4", commitments: "f0268876e85c687d45179086afc650b290cd88b8b42ff47601878aab9e49ee72"},
	"transfer_eddsa_ring_4_4":           {matrix: "0c245d2185fb0947c3465d4a08ff6ea8eec5a1c57b81c18b015a495f28a02734", commitments: "09e0f22b4690b59cdb4f0a738a64a7ae5e169e1a88c079ef6c71295696702e89"},
	"transfer_eddsa_ring_4_8":           {matrix: "93fd74729769031cb971b5b6a38d7cb321759ac33698a3515eb5e50750b9ea24", commitments: "2c6f457e8bf5c6c23feaed7f881638ae9e5e4f2111f2e8476aded17c7fcc2453"},
	"transfer_eddsa_ring_5_16":          {matrix: "c316cc3409409acbf14c3d50dab75e59ae405dff7a593789691e767bda450f8d", commitments: "5415e07c3a0a9ce9c396c73275b6efcd71821790807251642146c974a36cda87"},
	"transfer_eddsa_ring_5_2":           {matrix: "771684a30d2c489dd59f5f58392824ca2c15125c5bc680a901e21603664dc1ee", commitments: "da6d09d96da32500a52f37ebac6d1f3d6b73881566f2e448adcd4d931e9c63ba"},
	"transfer_eddsa_ring_5_4":           {matrix: "ef91c89ac9c1b63211959ecfb829c6f429f209af5956dc96b77ebfc33d36cc9e", commitments: "37e245c3bfbb0b6aea88fd1b9d1614b1d034b75eb802a86237b8f72540ae1126"},
	"transfer_eddsa_ring_5_8":           {matrix: "2ee221f3e478ae07fde4e9545a45568c8ea74531fc4d856a7a5145640e6af26b", commitments: "76a8eb123b4f17825d5d1a4c75a73cd53ea0a564dfbc7d918f6a301c7f0c0318"},
	"transfer_eddsa_ring_6_2":           {matrix: "c092b42f5700a3ce1a4919d1a7806728e95d464e7c8355184d03a895d545f150", commitments: "77c4022fb410afbcc22eef9bc581108dc8bdad4f4632daada2ec030379a280a3"},
	"transfer_eddsa_ring_6_4":           {matrix: "4f0998c87c0d29d54e0ab8f8529fbb81f725b2ac118f32ac147c6148fc6376ab", commitments: "c466ccaff95672607ced2cf2c29b5e966da4cf980b9c0683a1343091bff27109"},
	"transfer_eddsa_ring_6_8":           {matrix: "d5457c6017eec98d598520d883edbe64e8ecc2de7d3359dfb4ddf9382db88233", commitments: "01959d91d7b6582e793a01e3e5b37bfbcb047019e31444d1deab15b83091637b"},
	"transfer_eddsa_ring_8_16":          {matrix: "81e5f8b383df5b01889ee191435f8cd04916bd8cc25630a8d430976961015d4b", commitments: "ad6510251b3f54d06ba1b3bbf6da990e0f04efec6c6b8cd2c8c683ad52b44fc1"},
	"transfer_eddsa_ring_8_2":           {matrix: "a466bea0cb88a63f69960498a072ce577297c6c7f8ac8a0081093f4a1d4d8992", commitments: "4756ea4fec449730d3361c1ad10aea0dd03fe61fe5cfa22a8d389e47a95bf821"},
	"transfer_eddsa_ring_8_4":           {matrix: "adda64f2c4d6f57930c021ae13adbb221df651de08a12116112734ba343dbde4", commitments: "c2beeb16717fe5d6e125f0237a03667467994aa6ec2e75365de7fcbba007587c"},
	"transfer_eddsa_ring_8_8":           {matrix: "b9153d2d14e70c57da394cbdb3003f7f3af8f4f42d271e18292e4389f9c9d874", commitments: "fba9e3a9ee6a81c2c28af34d2c8b1c7f071a3bd38178d831792ce3dc495d498d"},
}

type eddsaMatrix struct{ matrix, commitments string }

func eddsaShapes() []string {
	if testing.Short() {
		return []string{"transfer_eddsa_ring_2_4", "transfer_confidential_eddsa_2_8"}
	}
	var names []string
	for _, s := range protocol.SupportedShapes {
		names = append(names, fmt.Sprintf("transfer_eddsa_ring_%d_%d", s.NInputs, s.NOutputs))
	}
	for _, s := range protocol.ConfidentialEddsaShapes {
		names = append(names, fmt.Sprintf("transfer_confidential_eddsa_%d_%d", s.NInputs, s.NOutputs))
	}
	return names
}

func compileEddsa(name string) (constraint.ConstraintSystem, error) {
	var in, out uint32
	if _, err := fmt.Sscanf(name, "transfer_eddsa_ring_%d_%d", &in, &out); err == nil {
		return eddsaprover.R1CSAnonymousEddsaTransfer(in, out)
	}
	if _, err := fmt.Sscanf(name, "transfer_confidential_eddsa_%d_%d", &in, &out); err == nil {
		return eddsaprover.R1CSConfidentialEddsaTransfer(in, out)
	}
	return nil, fmt.Errorf("unknown EdDSA circuit %s", name)
}

func TestEddsaMatricesMatchDeployedKeys(t *testing.T) {
	names := eddsaShapes()
	got := make(map[string]eddsaMatrix, len(names))
	var mu sync.Mutex
	var wg sync.WaitGroup
	// Bound memory: the widest shapes hold several million constraints.
	sem := make(chan struct{}, 4)
	for _, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cs, err := compileEddsa(name)
			if err != nil {
				t.Errorf("compile %s: %v", name, err)
				return
			}
			fp := fingerprintSystem(t, cs)
			mu.Lock()
			got[name] = eddsaMatrix{matrix: fp.matrix, commitments: fp.commitments}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if os.Getenv("UPDATE_FINGERPRINTS") == "1" {
		sort.Strings(names)
		for _, name := range names {
			fp := got[name]
			fmt.Printf("\t%q: {matrix: %q, commitments: %q},\n", name, fp.matrix, fp.commitments)
		}
		t.Skip("UPDATE_FINGERPRINTS=1: printed current EdDSA matrices")
	}
	for _, name := range names {
		want, ok := expectedEddsaMatrices[name]
		if !ok {
			t.Errorf("EdDSA circuit %s has no pinned matrix", name)
			continue
		}
		if have := got[name]; have != want {
			t.Errorf("EdDSA circuit %s changed: %+v -> %+v; the deployed keys no longer match", name, want, have)
		}
	}
}
