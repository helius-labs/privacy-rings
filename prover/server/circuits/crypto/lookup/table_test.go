package lookup

import (
	"errors"
	"math/big"
	"math/rand"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type lookupCircuit struct {
	Index, Value frontend.Variable
	Queries      int `gnark:"-"`
}

func (v *lookupCircuit) Define(api frontend.API) error {
	t := New(api, 1)
	for i := 0; i < 16; i++ {
		t.Insert([]frontend.Variable{7*i + 1})
	}
	for i := 0; i < v.Queries; i++ {
		api.AssertIsEqual(t.Lookup(v.Index)[0], v.Value)
	}
	return nil
}
func TestLookupRejectsForgery(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &lookupCircuit{Queries: 2})
	if err != nil {
		t.Fatal(err)
	}
	solve := func(index, value frontend.Variable, opts ...solver.Option) error {
		w, err := frontend.NewWitness(&lookupCircuit{Index: index, Value: value}, ecc.BN254.ScalarField())
		if err != nil {
			return err
		}
		return cs.IsSolved(w, opts...)
	}
	if err := solve(3, 22); err != nil {
		t.Fatal(err)
	}
	for _, v := range [][2]int{{3, 23}, {16, 0}, {-1, 0}} {
		if solve(v[0], v[1]) == nil {
			t.Fatal("invalid lookup accepted", v)
		}
	}
	for _, h := range []solver.Hint{RowLookupHint, RowCountHint} {
		called := false
		poison := func(q *big.Int, in, out []*big.Int) error {
			called = true
			if err := h(q, in, out); err != nil {
				return err
			}
			out[0].Add(out[0], big.NewInt(1))
			return nil
		}
		if solve(3, 22, solver.OverrideHint(solver.GetHintID(h), poison)) == nil || !called {
			t.Fatal("lookup forged hint not rejected", solver.GetHintName(h))
		}
	}
}

// A caller-allocated result is bound to the table exactly like Lookup's.
type checkLookupCircuit struct{ Index, Value frontend.Variable }

func (c *checkLookupCircuit) Define(api frontend.API) error {
	t := New(api, 1)
	for i := 0; i < 16; i++ {
		t.Insert([]frontend.Variable{7*i + 1})
	}
	t.CheckLookup(c.Index, []frontend.Variable{c.Value})
	return nil
}

func TestCheckLookupRejectsForgery(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &checkLookupCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	solve := func(index, value int) error {
		w, err := frontend.NewWitness(&checkLookupCircuit{Index: index, Value: value}, ecc.BN254.ScalarField())
		if err != nil {
			return err
		}
		return cs.IsSolved(w)
	}
	if err := solve(3, 22); err != nil {
		t.Fatal(err)
	}
	for _, v := range [][2]int{{3, 23}, {16, 0}, {-1, 0}, {0, 0}} {
		if solve(v[0], v[1]) == nil {
			t.Fatal("invalid lookup accepted", v)
		}
	}
}

// A late query or row must stop compilation before an unchecked proof can exist.
type lateTableCircuit struct {
	Value frontend.Variable
	Mode  int `gnark:"-"`
}

func (c *lateTableCircuit) Define(api frontend.API) error {
	table := New(api, 1)
	table.Insert([]frontend.Variable{1})
	api.Compiler().Defer(func(api frontend.API) error {
		switch c.Mode {
		case 0:
			table.Lookup(c.Value)
		case 1:
			table.Insert([]frontend.Variable{c.Value})
		default:
			table.CheckLookup(c.Value, []frontend.Variable{c.Value})
		}
		return nil
	})
	return nil
}

func TestLateTableMutationRejectsCompilation(t *testing.T) {
	for mode := range 3 {
		_, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &lateTableCircuit{Mode: mode})
		if err == nil || !strings.Contains(err.Error(), "lookup table already finalized") {
			t.Fatalf("late table mutation: %v", err)
		}
	}
}

// The integer implementation RowCountHint replaced.
func legacyRowCountHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) < 1 || int(inputs[0].Int64()) != len(outputs) {
		return errors.New("row count mismatch")
	}
	for _, out := range outputs {
		out.SetUint64(0)
	}
	for _, idx := range inputs[1:] {
		if idx.IsInt64() && idx.Int64() >= 0 && idx.Int64() < int64(len(outputs)) {
			outputs[idx.Int64()].Add(outputs[idx.Int64()], big.NewInt(1))
		}
	}
	return nil
}

func TestRowCountHintMatchesLegacy(t *testing.T) {
	random := rand.New(rand.NewSource(7))
	field := ecc.BN254.ScalarField()
	for _, size := range []int{1, 4, 64, 2048} {
		inputs := []*big.Int{big.NewInt(int64(size))}
		for range 4 * size {
			switch random.Intn(4) {
			case 0:
				inputs = append(inputs, new(big.Int).Rand(random, field))
			case 1:
				inputs = append(inputs, big.NewInt(int64(size+random.Intn(3))))
			default:
				inputs = append(inputs, big.NewInt(int64(random.Intn(size))))
			}
		}
		got, want := make([]*big.Int, size), make([]*big.Int, size)
		for i := range got {
			got[i], want[i] = big.NewInt(99), big.NewInt(99)
		}
		if err := RowCountHint(field, inputs, got); err != nil {
			t.Fatal(err)
		}
		if err := legacyRowCountHint(field, inputs, want); err != nil {
			t.Fatal(err)
		}
		for i := range got {
			if got[i].Cmp(want[i]) != 0 {
				t.Fatalf("size %d, count %d: %s != %s", size, i, got[i], want[i])
			}
		}
	}
}
