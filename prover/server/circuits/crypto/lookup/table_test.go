package lookup

import (
	"math/big"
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

// A late table, query or row must stop compilation before an unchecked proof
// can exist: the batched argument is built once, in a deferred callback.
type lateTableCircuit struct {
	Value frontend.Variable
	Late  func(api frontend.API, t *Table, v frontend.Variable) `gnark:"-"`
}

func (c *lateTableCircuit) Define(api frontend.API) error {
	table := New(api, 1)
	table.Insert([]frontend.Variable{1})
	table.Lookup(c.Value)
	if c.Late != nil {
		api.Compiler().Defer(func(api frontend.API) error {
			c.Late(api, table, c.Value)
			return nil
		})
	}
	return nil
}

func TestLateTableMutationRejectsCompilation(t *testing.T) {
	if _, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &lateTableCircuit{}); err != nil {
		t.Fatal("use before the build rejected:", err)
	}
	cases := map[string]func(api frontend.API, t *Table, v frontend.Variable){
		"Lookup":      func(_ frontend.API, t *Table, v frontend.Variable) { t.Lookup(v) },
		"CheckLookup": func(_ frontend.API, t *Table, v frontend.Variable) { t.CheckLookup(v, []frontend.Variable{1}) },
		"Insert":      func(_ frontend.API, t *Table, v frontend.Variable) { t.Insert([]frontend.Variable{v}) },
		"New":         func(api frontend.API, _ *Table, _ frontend.Variable) { New(api, 1) },
	}
	for name, late := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &lateTableCircuit{Late: late})
			if err == nil || !strings.Contains(err.Error(), "after the lookup argument was built") {
				t.Fatalf("late use not rejected: %v", err)
			}
		})
	}
}

// Tables share one challenge but keep separate membership equations, so a
// row of one table cannot answer a query of another.
type twoTableCircuit struct {
	Index, Value frontend.Variable
}

func (c *twoTableCircuit) Define(api frontend.API) error {
	small, large := New(api, 1), New(api, 1)
	for i := 0; i < 4; i++ {
		small.Insert([]frontend.Variable{i})
		large.Insert([]frontend.Variable{100 + i})
	}
	small.CheckLookup(c.Index, []frontend.Variable{c.Value})
	large.Lookup(c.Index)
	return nil
}

func TestBatchedTablesStaySeparate(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &twoTableCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	solve := func(index, value int) error {
		w, err := frontend.NewWitness(&twoTableCircuit{Index: index, Value: value}, ecc.BN254.ScalarField())
		if err != nil {
			return err
		}
		return cs.IsSolved(w)
	}
	if err := solve(2, 2); err != nil {
		t.Fatal(err)
	}
	if solve(2, 102) == nil {
		t.Fatal("a row of another table answered the query")
	}
}
