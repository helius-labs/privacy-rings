package fingerprint

import (
	"bytes"
	"fmt"
	"io"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	cs_bn254 "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/iden3/go-iden3-crypto/poseidon"
	"github.com/reilabs/gnark-lean-extractor/v3/abstractor"

	nullifiertreetest "github.com/helius-labs/zolana/prover/server/prover-test/nullifier_tree"
	"github.com/helius-labs/zolana/prover/server/prover/common"
	nullifiertree "github.com/helius-labs/zolana/prover/server/prover/nullifier_tree"
)

// gadgetBuilder runs every abstractor gadget through DefineGadget, as the Lean
// extractor does, so the Poseidon permutation takes its original exp5 over
// api.Mul path instead of the S-box hint: it builds the constraint system the
// committed keys were set up from.
type gadgetBuilder struct {
	frontend.Builder[constraint.U64]
}

func (b gadgetBuilder) Call(gadget abstractor.GadgetDefinition) interface{} {
	return gadget.DefineGadget(b)
}

func newGadgetBuilder(field *big.Int, config frontend.CompileConfig) (frontend.Builder[constraint.U64], error) {
	inner, err := r1cs.NewBuilder[constraint.U64](field, config)
	if err != nil {
		return nil, err
	}
	return gadgetBuilder{inner}, nil
}

// compileBoth compiles circuit through the original exp5 over api.Mul path and
// through the S-box hint, and requires the same matrix and public inputs.
func compileBoth(t *testing.T, circuit frontend.Circuit) (original, solved constraint.ConstraintSystem) {
	t.Helper()
	field := ecc.BN254.ScalarField()
	original, err := frontend.Compile(field, newGadgetBuilder, circuit)
	if err != nil {
		t.Fatal(err)
	}
	solved, err = frontend.Compile(field, r1cs.NewBuilder, circuit)
	if err != nil {
		t.Fatal(err)
	}
	if matrixHash(original) != matrixHash(solved) {
		t.Fatal("the S-box hint changed the R1CS matrix")
	}
	if original.GetNbPublicVariables() != solved.GetNbPublicVariables() {
		t.Fatal("the S-box hint changed the public inputs")
	}
	before, after := len(original.(*cs_bn254.R1CS).Levels), len(solved.(*cs_bn254.R1CS).Levels)
	if after >= before {
		t.Fatalf("solver levels %d -> %d: the S-box hint did not apply", before, after)
	}
	t.Logf("solver levels %d -> %d", before, after)
	return original, solved
}

func requireProofVerifies(t *testing.T, cs constraint.ConstraintSystem, pk groth16.ProvingKey, vk groth16.VerifyingKey, assignment frontend.Circuit) {
	t.Helper()
	full, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(cs, pk, full)
	if err != nil {
		t.Fatal(err)
	}
	public, err := full.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(proof, vk, public); err != nil {
		t.Fatalf("proof from the hint-solved system against the original key: %v", err)
	}
}

// requireKeyCompatible sets up Groth16 keys from the original constraint
// system, proves with the hint-solved one and verifies with the original key.
func requireKeyCompatible(t *testing.T, circuit, assignment frontend.Circuit) {
	t.Helper()
	original, solved := compileBoth(t, circuit)
	pk, vk, err := groth16.Setup(original)
	if err != nil {
		t.Fatal(err)
	}
	requireProofVerifies(t, solved, pk, vk, assignment)
}

func TestPoseidonSboxHintKeepsKeys(t *testing.T) {
	var assignment poseidonGadget
	x := make([]*big.Int, len(assignment.X))
	for i := range x {
		x[i] = big.NewInt(int64(1000 + i))
		assignment.X[i] = x[i]
	}
	sum := new(big.Int)
	hash := func(inputs []*big.Int, state *big.Int) {
		h, err := poseidon.HashWithState(inputs, state)
		if err != nil {
			t.Fatal(err)
		}
		sum.Add(sum, h)
	}
	for n := 1; n <= len(x); n++ {
		hash(x[:n], big.NewInt(0))
	}
	hash([]*big.Int{x[0], big.NewInt(7)}, big.NewInt(0))
	hash([]*big.Int{big.NewInt(5), x[0], big.NewInt(0), x[1]}, big.NewInt(0))
	hash(x[:2], x[2])
	assignment.Out = sum.Mod(sum, ecc.BN254.ScalarField())

	requireKeyCompatible(t, &poseidonGadget{}, &assignment)
}

func TestAddressAppendSboxHintKeepsKeys(t *testing.T) {
	const height = 10
	values := []*big.Int{new(big.Int).Lsh(big.NewInt(1), 200), new(big.Int).Lsh(big.NewInt(2), 200)}
	params, err := nullifiertreetest.BuildAddressAppendParamsFromValues(height, values, 1)
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := params.CreateWitness()
	if err != nil {
		t.Fatal(err)
	}
	circuit := nullifiertree.InitBatchAddressTreeAppendCircuit(height, uint32(len(values)))
	original, solved := compileBoth(t, &circuit)
	pk, vk, err := groth16.Setup(original)
	if err != nil {
		t.Fatal(err)
	}

	// A key file set up from the original system, repacked with the
	// hint-solved one, keeps its keys and proves.
	dir := t.TempDir()
	name := fmt.Sprintf("batch_address-append_%d_%d.key", height, len(values))
	oldPath, newPath := filepath.Join(dir, "old_"+name), filepath.Join(dir, name)
	err = common.WriteProvingSystem(&common.BatchProofSystem{
		TreeHeight: height, BatchSize: uint32(len(values)),
		ProvingKey: pk, VerifyingKey: vk, ConstraintSystem: original,
	}, oldPath, "")
	if err != nil {
		t.Fatal(err)
	}
	system, err := common.ReadSystemFromFile(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := common.ReplaceConstraintSystem(system, solved); err != nil {
		t.Fatal(err)
	}
	if err := common.WriteProvingSystem(system, newPath, ""); err != nil {
		t.Fatal(err)
	}
	loaded, err := common.ReadSystemFromFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	repacked := loaded.(*common.BatchProofSystem)
	if !bytes.Equal(keyBytes(t, pk), keyBytes(t, repacked.ProvingKey)) || !bytes.Equal(keyBytes(t, vk), keyBytes(t, repacked.VerifyingKey)) {
		t.Fatal("repacking changed the proving or verifying key")
	}
	if len(repacked.ConstraintSystem.(*cs_bn254.R1CS).Levels) != len(solved.(*cs_bn254.R1CS).Levels) {
		t.Fatal("the repacked file does not carry the hint-solved system")
	}
	requireProofVerifies(t, repacked.ConstraintSystem, repacked.ProvingKey, repacked.VerifyingKey, assignment)

	// A circuit change the keys cannot prove is refused.
	other := nullifiertree.InitBatchAddressTreeAppendCircuit(height-1, uint32(len(values)))
	changed, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &other)
	if err != nil {
		t.Fatal(err)
	}
	if err := common.ReplaceConstraintSystem(loaded, changed); err == nil {
		t.Fatal("repacked a constraint system with a different matrix")
	}
}

func keyBytes(t *testing.T, key io.WriterTo) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := key.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
