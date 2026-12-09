package diff_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/helius-labs/zolana/prover/server/prover-test/spp/protocol"
	"github.com/helius-labs/zolana/prover/server/prover/common"
	transfereddsa "github.com/helius-labs/zolana/prover/server/prover/transfer_eddsa"
)

type diffCase struct {
	Name                  string   `json:"name"`
	ExpectAccept          bool     `json:"expectAccept"`
	TreeID                uint16   `json:"treeId"`
	OwnerPubkey           string   `json:"ownerPubkey"`
	AssetField            string   `json:"assetField"`
	Amount                uint64   `json:"amount"`
	DataHash              string   `json:"dataHash"`
	Blinding              string   `json:"blinding"`
	NullifierSecret       string   `json:"nullifierSecret"`
	UtxoLeafIndex         uint32   `json:"utxoLeafIndex"`
	UtxoRoot              string   `json:"utxoRoot"`
	UtxoPath              []string `json:"utxoPath"`
	NullifierLowValue     string   `json:"nullifierLowValue"`
	NullifierNextValue    string   `json:"nullifierNextValue"`
	NullifierLowPathIndex uint64   `json:"nullifierLowPathIndex"`
	NullifierRoot         string   `json:"nullifierRoot"`
	NullifierLowPath      []string `json:"nullifierLowPath"`
	Nullifier             string   `json:"nullifier"`
	MutateOwner           bool     `json:"mutateOwner"`
}

func feHex(v *big.Int) string {
	b := make([]byte, 32)
	v.FillBytes(b)
	return hex.EncodeToString(b)
}

func pathHex(path []*big.Int) []string {
	out := make([]string, len(path))
	for i, p := range path {
		out[i] = feHex(p)
	}
	return out
}

type caseInputs struct {
	treeID           uint16
	leafIndex        uint64
	preInsertLow     *big.Int
	asset            *big.Int
	amount           uint64
	dataHash         *big.Int
	blinding         *big.Int
	nfSecret         *big.Int
	domain           uint64
	ringProgramID    *big.Int
	ringDataHash     *big.Int
	forcePublicSol   bool
}

// buildValidSingleWithdrawParams constructs a complete 1-in/2-out
// transfer-confidential withdrawal matching public_withdraw's single-input
// statement.
func buildValidSingleWithdrawParams(
	t *testing.T,
	ownerPk [32]byte,
	in caseInputs,
) (*transfereddsa.TransferParameters, *big.Int, *big.Int) {
	t.Helper()
	treeID := big.NewInt(int64(in.treeID))
	ownerPkHash, err := protocol.SolanaPkField(ownerPk)
	if err != nil {
		t.Fatalf("owner identity: %v", err)
	}
	nfPk, err := protocol.NullifierPk(in.nfSecret)
	if err != nil {
		t.Fatalf("nullifier pk: %v", err)
	}
	ownerHash, err := protocol.OwnerHash(ownerPkHash, nfPk)
	if err != nil {
		t.Fatalf("owner hash: %v", err)
	}
	inUtxo := protocol.Utxo{
		Domain:        big.NewInt(int64(in.domain)),
		Owner:         ownerHash,
		Asset:         in.asset,
		Amount:        big.NewInt(int64(in.amount)),
		Blinding:      in.blinding,
		DataHash:      in.dataHash,
		RingDataHash:  in.ringDataHash,
		RingProgramID: in.ringProgramID,
	}
	utxoHash, err := protocol.UtxoHash(inUtxo, treeID)
	if err != nil {
		t.Fatalf("utxo hash: %v", err)
	}
	entries := map[uint64]*big.Int{in.leafIndex: utxoHash}
	if in.leafIndex > 0 {
		entries[0] = big.NewInt(123456)
	}
	stateRoot, stateWitnesses, err := protocol.BuildSparseStateTree(entries)
	if err != nil {
		t.Fatalf("state tree: %v", err)
	}
	statePath := stateWitnesses[in.leafIndex].PathElements

	nfTree, err := protocol.NewNullifierTree()
	if err != nil {
		t.Fatalf("nf tree: %v", err)
	}
	nullifier, err := protocol.Nullifier(utxoHash, in.blinding, in.nfSecret)
	if err != nil {
		t.Fatalf("nullifier: %v", err)
	}
	if in.preInsertLow != nil {
		if err := nfTree.Insert(in.preInsertLow); err != nil {
			t.Fatalf("pre-insert nullifier: %v", err)
		}
	}
	ni, err := nfTree.NonInclusionWitness(nullifier)
	if err != nil {
		t.Fatalf("non-inclusion: %v", err)
	}

	blindingSeed := big.NewInt(777)
	outBlindingSeed, err := protocol.OutputBlindingSeed(nullifier, blindingSeed)
	if err != nil {
		t.Fatalf("out blinding seed: %v", err)
	}
	outputs := make([]transfereddsa.OutputParams, 2)
	outputHashes := make([]*big.Int, 2)
	for i := 0; i < 2; i++ {
		ob, err := protocol.OutputBlinding(nullifier, outBlindingSeed, i)
		if err != nil {
			t.Fatalf("out blinding: %v", err)
		}
		outUtxo := protocol.Utxo{
			Domain:        big.NewInt(protocol.DummyDomain),
			Owner:         big.NewInt(0),
			Asset:         big.NewInt(0),
			Amount:        big.NewInt(0),
			Blinding:      ob,
			DataHash:      big.NewInt(0),
			RingDataHash:  big.NewInt(0),
			RingProgramID: big.NewInt(0),
		}
		oh, err := protocol.UtxoHash(outUtxo, treeID)
		if err != nil {
			t.Fatalf("out hash: %v", err)
		}
		outputHashes[i] = oh
		outputs[i] = transfereddsa.OutputParams{
			Utxo: transfereddsa.UtxoParams{
				Domain:        outUtxo.Domain,
				Owner:         outUtxo.Owner,
				Asset:         outUtxo.Asset,
				Amount:        outUtxo.Amount,
				Blinding:      outUtxo.Blinding,
				DataHash:      outUtxo.DataHash,
				RingDataHash:  outUtxo.RingDataHash,
				RingProgramID: outUtxo.RingProgramID,
			},
			IsDummy:     big.NewInt(1),
			Hash:        oh,
			OwnerPkHash: big.NewInt(0),
			NullifierPk: big.NewInt(0),
		}
	}

	extHash := big.NewInt(12345)
	privBlinding, err := protocol.PrivateTxBlinding(nullifier, blindingSeed)
	if err != nil {
		t.Fatalf("priv tx blinding: %v", err)
	}
	inHashesForPriv := []*big.Int{utxoHash}
	addrNullifiers := []*big.Int{big.NewInt(0)}
	if in.domain == protocol.DummyDomain {
		inHashesForPriv = []*big.Int{big.NewInt(0)}
	} else if in.domain == protocol.AddressDomain {
		inHashesForPriv = []*big.Int{big.NewInt(0)}
		addrNullifiers = []*big.Int{nullifier}
	}
	privTxHash, err := protocol.PrivateTxHash(
		inHashesForPriv,
		addrNullifiers,
		[]*big.Int{big.NewInt(0), big.NewInt(0)},
		privBlinding,
	)
	if err != nil {
		t.Fatalf("priv tx hash: %v", err)
	}

	pubAsset := in.asset
	if in.forcePublicSol {
		pubAsset = protocol.SolAsset()
	}
	negAmount := protocol.SignedToField(new(big.Int).Neg(big.NewInt(int64(in.amount))))
	publicAssets := []*big.Int{pubAsset, big.NewInt(0), big.NewInt(0)}
	publicAmounts := []*big.Int{negAmount, big.NewInt(0), big.NewInt(0)}
	if in.amount == 0 {
		publicAssets[0] = big.NewInt(0)
	}

	protoSlots, err := protocol.PadTreeSlots(protocol.TreeSlot{
		ID:            treeID,
		UtxoRoot:      stateRoot,
		NullifierRoot: nfTree.Root(),
	})
	if err != nil {
		t.Fatalf("pad tree slots: %v", err)
	}
	treeSlots := make([]common.TreeSlotParams, len(protoSlots))
	for i, s := range protoSlots {
		treeSlots[i] = common.TreeSlotParams{ID: s.ID, UtxoRoot: s.UtxoRoot, NullifierRoot: s.NullifierRoot}
	}
	signerPkHashes := []*big.Int{ownerPkHash, big.NewInt(0)}
	publishedOutOwners := []*big.Int{ownerPkHash, ownerPkHash}
	inputFlags := big.NewInt(1) // allowDummyInputs=1, input[0].treeIndex=0

	pubInputs := protocol.PublicInputs{
		Nullifiers:          []*big.Int{nullifier},
		OutputUtxoHashes:    outputHashes,
		TreeSlots:           protoSlots,
		OutputTreeID:        treeID,
		PrivateTxHash:       privTxHash,
		ExternalDataHash:    extHash,
		PublicAssets:        [3]*big.Int{publicAssets[0], publicAssets[1], publicAssets[2]},
		PublicAmounts:       [3]*big.Int{publicAmounts[0], publicAmounts[1], publicAmounts[2]},
		RingProgramID:       big.NewInt(0),
		SignerPkHashes:      signerPkHashes,
		InputFlags:          inputFlags,
		BindOutputOwnerTags: true,
		OutputOwnerPkHashes: publishedOutOwners,
		PreimageTail:        []*big.Int{big.NewInt(0), big.NewInt(0)},
	}
	pih, err := protocol.PublicInputHash(pubInputs)
	if err != nil {
		t.Fatalf("public input hash: %v", err)
	}

	params := &transfereddsa.TransferParameters{
		Variant:  transfereddsa.ConfidentialVariant,
		NInputs:  1,
		NOutputs: 2,
		Inputs: []transfereddsa.InputParams{
			{
				Utxo: transfereddsa.UtxoParams{
					Domain:        inUtxo.Domain,
					Owner:         inUtxo.Owner,
					Asset:         inUtxo.Asset,
					Amount:        inUtxo.Amount,
					Blinding:      inUtxo.Blinding,
					DataHash:      inUtxo.DataHash,
					RingDataHash:  inUtxo.RingDataHash,
					RingProgramID: inUtxo.RingProgramID,
				},
				IsDummy:                  big.NewInt(0),
				StatePathElements:        statePath,
				StatePathIndex:           new(big.Int).SetUint64(in.leafIndex),
				TreeSlot:                 big.NewInt(0),
				NullifierLowValue:        ni.LowValue,
				NullifierNextValue:       ni.NextValue,
				NullifierLowPathElements: ni.PathElements,
				NullifierLowPathIndex:    new(big.Int).SetUint64(ni.LowIndex),
				Nullifier:                nullifier,
				OwnerPkHash:              ownerPkHash,
				NullifierSecret:          in.nfSecret,
			},
		},
		Outputs:                      outputs,
		TreeSlots:                    treeSlots,
		OutputTreeID:                 treeID,
		ExternalDataHash:             extHash,
		PrivateTxHash:                privTxHash,
		BlindingSeed:                 blindingSeed,
		PublicAssets:                 publicAssets,
		PublicAmounts:                publicAmounts,
		RingProgramID:                big.NewInt(0),
		SignerPkHashes:               signerPkHashes,
		InputFlags:                   inputFlags,
		PublishedOutputOwnerPkHashes: publishedOutOwners,
		PublicInputHash:              pih,
		Cache:                        transfereddsa.CacheSelectionParams{},
	}
	return params, utxoHash, nullifier
}

func TestDifferentialSingleInputCircuitMatchesPublicWithdraw(t *testing.T) {
	ccs, err := transfereddsa.R1CSTransfer(1, 2, transfereddsa.ConfidentialVariant)
	if err != nil {
		t.Fatalf("compile 1x2 R1CS: %v", err)
	}

	var ownerPk [32]byte
	for i := range ownerPk {
		ownerPk[i] = byte(i + 1)
	}
	var splMint [32]byte
	for i := range splMint {
		splMint[i] = byte(0xA0 + i)
	}
	splAsset, err := protocol.AssetField(splMint)
	if err != nil {
		t.Fatalf("spl asset field: %v", err)
	}
	baseAmount := uint64(2_000_000)
	baseBlinding := big.NewInt(0x11223344)
	baseSecret := big.NewInt(0x55667788)
	zero := big.NewInt(0)

	base := func() caseInputs {
		return caseInputs{
			treeID:        0,
			leafIndex:     0,
			asset:         protocol.SolAsset(),
			amount:        baseAmount,
			dataHash:      zero,
			blinding:      baseBlinding,
			nfSecret:      baseSecret,
			domain:        protocol.UtxoDomain,
			ringProgramID: zero,
			ringDataHash:  zero,
		}
	}

	type spec struct {
		name         string
		expectAccept bool
		inputs       func() caseInputs
		mutate       func(p *transfereddsa.TransferParameters)
	}

	cases := []spec{
		{name: "valid_sol_withdraw", expectAccept: true, inputs: base},
		{
			name:         "valid_nonzero_data_hash",
			expectAccept: true,
			inputs: func() caseInputs {
				c := base()
				c.dataHash = big.NewInt(987654321)
				return c
			},
		},
		{
			name:         "valid_nonzero_tree_id",
			expectAccept: true,
			inputs: func() caseInputs {
				c := base()
				c.treeID = 7
				return c
			},
		},
		{
			name:         "valid_nonzero_leaf_index",
			expectAccept: true,
			inputs: func() caseInputs {
				c := base()
				c.leafIndex = 5
				return c
			},
		},
		{
			name:         "valid_nonzero_low_leaf_index",
			expectAccept: true,
			inputs: func() caseInputs {
				c := base()
				// Value 1 is strictly below our derived nullifier, so leaf 1 becomes
				// the non-inclusion low leaf (NullifierLowPathIndex == 1).
				c.preInsertLow = big.NewInt(1)
				return c
			},
		},
		{
			name:         "valid_spl_mint_withdraw",
			expectAccept: true,
			inputs: func() caseInputs {
				c := base()
				c.asset = splAsset
				return c
			},
		},
		{
			name:         "valid_pda_owner_zero_secret",
			expectAccept: true,
			inputs: func() caseInputs {
				c := base()
				c.nfSecret = zero
				return c
			},
		},
		{
			name:         "wrong_nullifier_secret",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].NullifierSecret = new(big.Int).Add(p.Inputs[0].NullifierSecret, big.NewInt(1))
			},
		},
		{
			name:         "wrong_blinding",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].Utxo.Blinding = new(big.Int).Add(p.Inputs[0].Utxo.Blinding, big.NewInt(1))
			},
		},
		{
			name:         "wrong_amount",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].Utxo.Amount = big.NewInt(int64(baseAmount - 1))
			},
		},
		{
			name:         "wrong_asset",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].Utxo.Asset = big.NewInt(2)
			},
		},
		{
			name:         "wrong_owner",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].OwnerPkHash = new(big.Int).Add(p.Inputs[0].OwnerPkHash, big.NewInt(1))
			},
		},
		{
			name:         "wrong_utxo_path",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].StatePathElements[0] = new(big.Int).Add(p.Inputs[0].StatePathElements[0], big.NewInt(1))
			},
		},
		{
			name:         "wrong_utxo_leaf_index",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].StatePathIndex = big.NewInt(1)
			},
		},
		{
			name:         "wrong_nullifier_low_path",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].NullifierLowPathElements[0] = new(big.Int).Add(p.Inputs[0].NullifierLowPathElements[0], big.NewInt(1))
			},
		},
		{
			name:         "nullifier_eq_low",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].NullifierLowValue = new(big.Int).Set(p.Inputs[0].Nullifier)
			},
		},
		{
			name:         "nullifier_eq_next",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].NullifierNextValue = new(big.Int).Set(p.Inputs[0].Nullifier)
			},
		},
		{
			name:         "nullifier_out_of_bracket",
			expectAccept: false,
			inputs:       base,
			mutate: func(p *transfereddsa.TransferParameters) {
				p.Inputs[0].NullifierLowValue, p.Inputs[0].NullifierNextValue =
					p.Inputs[0].NullifierNextValue, p.Inputs[0].NullifierLowValue
			},
		},
		{
			name:         "ring_utxo_rejected",
			expectAccept: false,
			inputs: func() caseInputs {
				c := base()
				c.ringProgramID = big.NewInt(42)
				c.ringDataHash = big.NewInt(7)
				return c
			},
		},
		{
			name:         "dummy_domain_rejected",
			expectAccept: false,
			inputs: func() caseInputs {
				c := base()
				c.domain = protocol.DummyDomain
				return c
			},
		},
		{
			name:         "address_domain_rejected",
			expectAccept: false,
			inputs: func() caseInputs {
				c := base()
				c.domain = protocol.AddressDomain
				return c
			},
		},
	}

	var exported []diffCase
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			in := tc.inputs()
			params, _, nf := buildValidSingleWithdrawParams(t, ownerPk, in)
			if tc.name == "valid_nonzero_low_leaf_index" && params.Inputs[0].NullifierLowPathIndex.Uint64() == 0 {
				t.Fatalf("expected nonzero NullifierLowPathIndex")
			}
			if tc.mutate != nil {
				tc.mutate(params)
			}
			assignment, err := params.CreateWitness()
			if err != nil {
				t.Fatalf("create witness: %v", err)
			}
			w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatalf("new witness: %v", err)
			}
			solveErr := ccs.IsSolved(w)
			accepted := solveErr == nil
			if accepted != tc.expectAccept {
				t.Fatalf("case %s: circuit accepted=%v, expected=%v (err=%v)", tc.name, accepted, tc.expectAccept, solveErr)
			}
			exported = append(exported, diffCase{
				Name:                  tc.name,
				ExpectAccept:          tc.expectAccept,
				TreeID:                in.treeID,
				OwnerPubkey:           hex.EncodeToString(ownerPk[:]),
				AssetField:            feHex(params.Inputs[0].Utxo.Asset),
				Amount:                params.Inputs[0].Utxo.Amount.Uint64(),
				DataHash:              feHex(params.Inputs[0].Utxo.DataHash),
				Blinding:              feHex(params.Inputs[0].Utxo.Blinding),
				NullifierSecret:       feHex(params.Inputs[0].NullifierSecret),
				UtxoLeafIndex:         uint32(params.Inputs[0].StatePathIndex.Uint64()),
				UtxoRoot:              feHex(params.TreeSlots[0].UtxoRoot),
				UtxoPath:              pathHex(params.Inputs[0].StatePathElements),
				NullifierLowValue:     feHex(params.Inputs[0].NullifierLowValue),
				NullifierNextValue:    feHex(params.Inputs[0].NullifierNextValue),
				NullifierLowPathIndex: params.Inputs[0].NullifierLowPathIndex.Uint64(),
				NullifierRoot:         feHex(params.TreeSlots[0].NullifierRoot),
				NullifierLowPath:      pathHex(params.Inputs[0].NullifierLowPathElements),
				Nullifier:             feHex(nf),
				MutateOwner:           tc.name == "wrong_owner",
			})
		})
	}

	raw, err := json.MarshalIndent(exported, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := append(raw, '\n')
	outPath := filepath.Join("..", "..", "test-vectors", "public_withdraw_differential.json")
	if os.Getenv("WRITE_DIFF_VECTORS") == "1" {
		if err := os.WriteFile(outPath, want, 0o644); err != nil {
			t.Fatalf("write vectors: %v", err)
		}
		return
	}
	committed, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read committed vectors %s: %v", outPath, err)
	}
	if string(committed) != string(want) {
		t.Fatalf("committed %s is stale; regenerate with WRITE_DIFF_VECTORS=1 go test ./...", outPath)
	}
}
