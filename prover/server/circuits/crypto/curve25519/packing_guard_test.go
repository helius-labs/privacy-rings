package curve25519

import (
	"math/big"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/helius-labs/zolana/prover/server/circuits/crypto/nonnative"
)

// Three 127-bit limbs pack or split into native values at or above 2^254.
var wideLayout = nonnative.Layout{NbLimbs: 3, LimbBits: 127, PieceBits: 10}

type wideLayoutCircuit struct {
	A, B [3]frontend.Variable
	Row  frontend.Variable
	Mode string `gnark:"-"`
}

func (c *wideLayoutCircuit) Define(api frontend.API) error {
	f := nonnative.NewFor(api, Prime(), wideLayout)
	a := f.Bounded(c.A[:], f.ReducedWidths())
	switch c.Mode {
	case "select":
		SelectConstant(api, f, []frontend.Variable{c.Row}, []frontend.Variable{1}, 3, func(int) *big.Int { return big.NewInt(1) })
	case "pack":
		PackCoordinate(api, f, a, 2)
	case "pack-scaled":
		// Three 2^62 scalings widen a 127-bit limb bound past the field.
		scaled := a
		for i := 0; i < 3; i++ {
			scaled = f.Lin([]int64{1 << 62}, scaled)
		}
		PackCoordinate(api, f, scaled, 1)
	case "distinct":
		AssertDistinct(api, f, a, f.Bounded(c.B[:], f.ReducedWidths()))
	case "select-constant":
		SelectConstant(api, f, []frontend.Variable{c.Row}, []frontend.Variable{1}, 1, func(int) *big.Int { return Prime() })
	case "select-zero-group":
		SelectConstant(api, f, []frontend.Variable{c.Row}, []frontend.Variable{1}, 0, func(int) *big.Int { return big.NewInt(1) })
	case "pack-zero-group":
		PackCoordinate(api, f, a, 0)
	}
	return nil
}

func TestWideLayoutsRejectNativeWraparound(t *testing.T) {
	for mode, want := range map[string]string{
		"select":            "packed group exceeds the native field",
		"pack":              "packed group exceeds the native field",
		"pack-scaled":       "packed group exceeds the native field",
		"distinct":          "packed halves can wrap the native field",
		"select-constant":   "table constant outside the field",
		"select-zero-group": "packing group must be positive",
		"pack-zero-group":   "packing group must be positive",
	} {
		_, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &wideLayoutCircuit{Mode: mode})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

// Reduced 51-bit limbs pack safely, so only the named guard can refuse these modes.
type coordinateGuardCircuit struct {
	A, B [5]frontend.Variable
	Mode string `gnark:"-"`
}

func (c *coordinateGuardCircuit) Define(api frontend.API) error {
	modulus := Prime()
	if c.Mode == "distinct modulus" {
		modulus = new(big.Int).Sub(Prime(), big.NewInt(2))
	}
	layout := nonnative.Layout{NbLimbs: 5, LimbBits: 51, PieceBits: 11}
	f := nonnative.NewFor(api, modulus, layout)
	layout.LimbBits = 52
	foreign := nonnative.NewFor(api, modulus, layout)
	element := func(owner *nonnative.Field, limbs []frontend.Variable) *nonnative.Element {
		return owner.Bounded(limbs, f.ReducedWidths())
	}
	a := element(f, c.A[:])
	switch c.Mode {
	case "pack layout":
		PackCoordinate(api, f, element(foreign, c.A[:]), 2)
	case "distinct first layout":
		AssertDistinct(api, f, element(foreign, c.B[:]), a)
	case "distinct second layout":
		AssertDistinct(api, f, a, element(foreign, c.B[:]))
	case "distinct modulus":
		AssertDistinct(api, f, a, element(f, c.B[:]))
	}
	return nil
}

func TestCoordinateGuardsRejectForeignFields(t *testing.T) {
	for mode, want := range map[string]string{
		"pack layout":            "element layout differs from the field",
		"distinct first layout":  "element layout differs from the field",
		"distinct second layout": "element layout differs from the field",
		"distinct modulus":       "distinct coordinate guard needs the curve prime",
	} {
		_, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &coordinateGuardCircuit{Mode: mode})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

// The range check must cover the same constant the selection packs.
type statefulConstantCircuit struct{ Want frontend.Variable }

func (c *statefulConstantCircuit) Define(api frontend.API) error {
	f := nonnative.NewFor(api, Prime(), nonnative.Layout{NbLimbs: 5, LimbBits: 51, PieceBits: 11})
	value := new(big.Int)
	one := []frontend.Variable{1}
	out := SelectConstant(api, f, one, one, 1, func(int) *big.Int { return value.Add(value, big.NewInt(1)) })
	api.AssertIsEqual(out.Limbs()[0], c.Want)
	return nil
}

func TestSelectConstantReadsEachConstantOnce(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &statefulConstantCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	w, err := frontend.NewWitness(&statefulConstantCircuit{Want: 1}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(w); err != nil {
		t.Fatal(err)
	}
}
