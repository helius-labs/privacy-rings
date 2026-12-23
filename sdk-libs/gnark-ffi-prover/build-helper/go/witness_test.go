package gnarkffiprover

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type arrayStructDetails struct {
	Owner frontend.Variable
}

type arrayStructItem struct {
	Amount  frontend.Variable
	Details arrayStructDetails
	Path    [2]frontend.Variable
}

type arrayStructNested struct {
	Outputs [1]arrayStructItem
}

type arrayStructCircuit struct {
	PublicInputHash frontend.Variable `gnark:",public"`
	Inputs          [2]arrayStructItem
	Nested          arrayStructNested
	Scalars         [2]frontend.Variable
}

func (c *arrayStructCircuit) Define(api frontend.API) error {
	var total frontend.Variable = 0
	for _, item := range c.Inputs {
		api.AssertIsEqual(item.Amount, api.Add(item.Details.Owner, item.Path[0], item.Path[1]))
		total = api.Add(total, item.Amount)
	}
	for _, item := range c.Nested.Outputs {
		api.AssertIsEqual(item.Amount, api.Add(item.Details.Owner, item.Path[0], item.Path[1]))
		total = api.Add(total, item.Amount)
	}
	api.AssertIsEqual(c.PublicInputHash, api.Add(total, c.Scalars[0], c.Scalars[1]))
	return nil
}

func arrayStructValues() map[string][]string {
	return map[string][]string{
		"PublicInputHash":                {"66"},
		"Inputs_0_Amount":                {"6"},
		"Inputs_0_Details_Owner":         {"1"},
		"Inputs_0_Path":                  {"2", "3"},
		"Inputs_1_Amount":                {"15"},
		"Inputs_1_Details_Owner":         {"4"},
		"Inputs_1_Path":                  {"5", "6"},
		"Nested_Outputs_0_Amount":        {"24"},
		"Nested_Outputs_0_Details_Owner": {"7"},
		"Nested_Outputs_0_Path":          {"8", "9"},
		"Scalars":                        {"10", "11"},
	}
}

func expectedArrayStructItem(amount, owner, firstPath, secondPath int64) arrayStructItem {
	return arrayStructItem{
		Amount:  big.NewInt(amount),
		Details: arrayStructDetails{Owner: big.NewInt(owner)},
		Path:    [2]frontend.Variable{big.NewInt(firstPath), big.NewInt(secondPath)},
	}
}

func TestAssignArraysOfStructs(t *testing.T) {
	assignment := new(arrayStructCircuit)
	if err := assign(assignment, arrayStructValues()); err != nil {
		t.Fatal(err)
	}
	expected := &arrayStructCircuit{
		PublicInputHash: big.NewInt(66),
		Inputs: [2]arrayStructItem{
			expectedArrayStructItem(6, 1, 2, 3),
			expectedArrayStructItem(15, 4, 5, 6),
		},
		Nested:  arrayStructNested{Outputs: [1]arrayStructItem{expectedArrayStructItem(24, 7, 8, 9)}},
		Scalars: [2]frontend.Variable{big.NewInt(10), big.NewInt(11)},
	}
	if !reflect.DeepEqual(assignment, expected) {
		t.Fatalf("assignment = %+v, want %+v", assignment, expected)
	}

	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, new(arrayStructCircuit))
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := systemRandomSetup(cs)
	if err != nil {
		t.Fatal(err)
	}
	fullWitness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := systemRandomProve(cs, pk, fullWitness)
	if err != nil {
		t.Fatal(err)
	}
	publicWitness, err := fullWitness.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err := groth16.Verify(proof, vk, publicWitness); err != nil {
		t.Fatal(err)
	}

	assignment.Inputs[1].Amount = 16
	invalidWitness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(invalidWitness); err == nil {
		t.Fatal("accepted an array element that violates the circuit")
	}
}

type nestedArrayCircuit struct {
	Matrix [1][2]arrayStructItem
	Grid   [2][2]frontend.Variable
	Empty  [0]arrayStructItem
}

func (*nestedArrayCircuit) Define(frontend.API) error { return nil }

func TestAssignNestedArrays(t *testing.T) {
	assignment := new(nestedArrayCircuit)
	values := map[string][]string{
		"Matrix_0_0_Amount":        {"6"},
		"Matrix_0_0_Details_Owner": {"1"},
		"Matrix_0_0_Path":          {"2", "3"},
		"Matrix_0_1_Amount":        {"15"},
		"Matrix_0_1_Details_Owner": {"4"},
		"Matrix_0_1_Path":          {"5", "6"},
		"Grid_0":                   {"7", "8"},
		"Grid_1":                   {"9", "10"},
	}
	if err := assign(assignment, values); err != nil {
		t.Fatal(err)
	}
	expected := &nestedArrayCircuit{
		Matrix: [1][2]arrayStructItem{{
			expectedArrayStructItem(6, 1, 2, 3),
			expectedArrayStructItem(15, 4, 5, 6),
		}},
		Grid: [2][2]frontend.Variable{
			{big.NewInt(7), big.NewInt(8)},
			{big.NewInt(9), big.NewInt(10)},
		},
	}
	if !reflect.DeepEqual(assignment, expected) {
		t.Fatalf("assignment = %+v, want %+v", assignment, expected)
	}
}

type collidingPathCircuit struct {
	Inputs         [1]arrayStructDetails
	Inputs_0_Owner frontend.Variable
}

func (*collidingPathCircuit) Define(frontend.API) error { return nil }

type integerArrayCircuit struct {
	Counts [2]uint64
}

func (*integerArrayCircuit) Define(frontend.API) error { return nil }

type sliceInArrayCircuit struct {
	Inputs [1]struct{ Path []frontend.Variable }
}

func (*sliceInArrayCircuit) Define(frontend.API) error { return nil }

func TestAssignRejectsUnsupportedCircuits(t *testing.T) {
	tests := []struct {
		name    string
		circuit frontend.Circuit
		values  map[string][]string
		want    string
	}{
		{
			"two fields with one path",
			new(collidingPathCircuit),
			map[string][]string{"Inputs_0_Owner": {"1"}},
			`witness: key "Inputs_0_Owner" names more than one circuit field`,
		},
		{
			"array of integers",
			new(integerArrayCircuit),
			map[string][]string{"Counts": {"1", "2"}},
			`witness: field "Counts" has unsupported array element kind uint64`,
		},
		{
			"slice in an array element",
			new(sliceInArrayCircuit),
			map[string][]string{"Inputs_0_Path": {"1"}},
			`witness: field "Inputs_0_Path" has unsupported kind slice`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := assign(test.circuit, test.values)
			if err == nil || err.Error() != test.want {
				t.Fatalf("assign error = %v, want %s", err, test.want)
			}
		})
	}
}

func TestAssignArraysOfStructsRejectInvalidInputs(t *testing.T) {
	tests := []struct {
		name   string
		key    string
		values []string
		remove bool
		want   string
	}{
		{"missing scalar", "Inputs_1_Amount", nil, true, `witness: missing key "Inputs_1_Amount"`},
		{"missing nested field", "Inputs_1_Details_Owner", nil, true, `witness: missing key "Inputs_1_Details_Owner"`},
		{"missing array", "Nested_Outputs_0_Path", nil, true, `witness: missing key "Nested_Outputs_0_Path"`},
		{"empty scalar", "Inputs_0_Amount", nil, false, `witness: key "Inputs_0_Amount" expected 1 value, got 0`},
		{"extra scalar values", "Inputs_0_Amount", []string{"1", "2"}, false, `witness: key "Inputs_0_Amount" expected 1 value, got 2`},
		{"short array", "Inputs_0_Path", []string{"2"}, false, `witness: key "Inputs_0_Path" expected 2 values, got 1`},
		{"long array", "Inputs_0_Path", []string{"2", "3", "4"}, false, `witness: key "Inputs_0_Path" expected 2 values, got 3`},
		{"invalid scalar", "Inputs_1_Amount", []string{"bad"}, false, `witness: key "Inputs_1_Amount"[0] invalid decimal "bad"`},
		{"invalid array value", "Inputs_1_Path", []string{"5", "bad"}, false, `witness: key "Inputs_1_Path"[1] invalid decimal "bad"`},
		{"out of bounds index", "Inputs_2_Amount", []string{"1"}, false, `witness: unexpected key "Inputs_2_Amount"`},
		{"unknown field", "Inputs_0_Unknown", []string{"1"}, false, `witness: unexpected key "Inputs_0_Unknown"`},
		{"unindexed array", "Inputs_Amount", []string{"6", "15"}, false, `witness: unexpected key "Inputs_Amount"`},
		{"whole struct", "Inputs_0", []string{"6"}, false, `witness: unexpected key "Inputs_0"`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := arrayStructValues()
			if test.remove {
				delete(values, test.key)
			} else {
				values[test.key] = test.values
			}
			err := assign(new(arrayStructCircuit), values)
			if err == nil || err.Error() != test.want {
				t.Fatalf("assign error = %v, want %s", err, test.want)
			}
		})
	}
}
