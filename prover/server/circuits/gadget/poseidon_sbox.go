package gadget

import (
	"fmt"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/iden3/go-iden3-crypto/ff"
	"github.com/reilabs/gnark-lean-extractor/v3/abstractor"
)

// poseidonSbox lets the solver compute a whole permutation in one hint instead
// of one solver level per multiplication, while the constraint system stays
// row for row and wire for wire the one exp5 builds over api.Mul.
//
// exp5 over api.Mul allocates the wires x^2, x^4 and x^5 of every S-box whose
// input is not a compile-time constant, in permutation order, and nothing else
// in the permutation allocates a wire. poseidonSboxHint allocates the same
// wires in the same order up front, and exp5 then emits the rows api.Mul
// would have emitted over them: x*x = x^2, x^2*x^2 = x^4, x^4*x = x^5, each
// with the operand holding more terms in L. The rows constrain every hint
// output, so the hint is not trusted. The matrix fingerprints in
// prover/fingerprint pin the equality for every circuit with a key.
type poseidonSbox struct {
	wires []frontend.Variable
	next  int
}

// newPoseidonSbox returns nil, and the caller keeps exp5 over api.Mul, unless
// api builds R1CS directly: the Lean extractor, the test engine and PLONK
// builders keep the original gadgets. It also returns nil when every element
// of the initial state is a constant, where exp5 folds the whole permutation.
func newPoseidonSbox(api frontend.API, state []frontend.Variable, rp int) *poseidonSbox {
	if _, ok := api.(abstractor.API); ok {
		return nil
	}
	comp := api.Compiler()
	if _, ok := comp.(r1cKeyValueStore); !ok {
		return nil
	}
	t := len(state)
	// Bit j marks a constant state[j], whose first-round S-box folds. After the
	// first linear layer every element depends on a variable input, so every
	// later S-box allocates its three wires; exp5 panics if one does not.
	var constant uint64
	for j, x := range state {
		if _, ok := comp.ConstantValue(x); ok {
			constant |= 1 << j
		} else if _, ok := comp.ToCanonicalVariable(x).(constraint.LinearExpression); !ok {
			return nil
		}
	}
	if constant == 1<<t-1 {
		return nil
	}
	inputs := append([]frontend.Variable{constant}, state...)
	wires, err := comp.NewHint(poseidonSboxHint, 3*poseidonSboxCount(t, rp, constant), inputs...)
	if err != nil {
		panic(fmt.Sprintf("poseidon: sbox hint: %v", err))
	}
	return &poseidonSbox{wires: wires}
}

// poseidonSboxCount is the number of S-boxes that allocate wires: all of them
// but the first-round S-boxes of the constant elements.
func poseidonSboxCount(t, rp int, constant uint64) int {
	return nRoundsF*t + rp - bits.OnesCount64(constant)
}

// exp5 constrains x^5 over the next three hint wires with the rows api.Mul
// would emit, or folds a constant x exactly as exp5 does.
func (s *poseidonSbox) exp5(api frontend.API, x frontend.Variable) frontend.Variable {
	if _, ok := api.Compiler().ConstantValue(x); ok {
		return exp5(api, x)
	}
	if s.next+3 > len(s.wires) {
		panic("poseidon: more variable S-boxes than solved wires")
	}
	x2, x4, x5 := s.wires[s.next], s.wires[s.next+1], s.wires[s.next+2]
	s.next += 3
	mulRow(api, x, x, x2)
	mulRow(api, x2, x2, x4)
	mulRow(api, x4, x, x5)
	return x5
}

// done panics unless the rounds consumed every solved wire.
func (s *poseidonSbox) done() {
	if s.next != len(s.wires) {
		panic(fmt.Sprintf("poseidon: %d solved wires, %d constrained", len(s.wires), s.next))
	}
}

// mulRow adds the row a * b = c that api.Mul(a, b) adds for its product wire
// c, with the operand holding more terms in L as gnark's R1CS builder orders
// it.
func mulRow(api frontend.API, a, b, c frontend.Variable) {
	comp := api.Compiler()
	l := comp.ToCanonicalVariable(a).(constraint.LinearExpression)
	r := comp.ToCanonicalVariable(b).(constraint.LinearExpression)
	o := comp.ToCanonicalVariable(c).(constraint.LinearExpression)
	if len(r) > len(l) {
		l, r = r, l
	}
	bp, id := r1cBlueprint(comp)
	var calldata []uint32
	bp.CompressR1C(&constraint.R1C{L: l, R: r, O: o}, &calldata)
	comp.AddInstruction(id, calldata)
}

// r1cKeyValueStore matches gnark's internal kvstore.Store, which every
// builder implements.
type r1cKeyValueStore interface {
	SetKeyValue(key, value any)
	GetKeyValue(key any) any
}

type r1cBlueprintKey struct{}

// r1cBlueprint registers the generic R1C blueprint the S-box rows use once
// per circuit. The blueprint is stateless, so only its id is cached.
func r1cBlueprint(comp frontend.Compiler) (*constraint.BlueprintGenericR1C, constraint.BlueprintID) {
	kv := comp.(r1cKeyValueStore)
	bp := &constraint.BlueprintGenericR1C{}
	if id, ok := kv.GetKeyValue(r1cBlueprintKey{}).(constraint.BlueprintID); ok {
		return bp, id
	}
	id := comp.AddBlueprint(bp)
	kv.SetKeyValue(r1cBlueprintKey{}, id)
	return bp, id
}

func init() { solver.RegisterHint(poseidonSboxHint) }

// poseidonSboxHint runs the permutation of Poseidon.DefineGadget natively from
// the state after the initial ARK. inputs[0] is the mask of constant elements
// whose first-round S-box allocates no wires; the outputs are x^2, x^4 and x^5
// of every other S-box, in permutation order.
func poseidonSboxHint(field *big.Int, inputs, outputs []*big.Int) error {
	if field.Cmp(ecc.BN254.ScalarField()) != 0 {
		return fmt.Errorf("poseidon sbox hint: field is not BN254")
	}
	t := len(inputs) - 1
	if t < 2 || t-2 >= len(nRoundsP) {
		return fmt.Errorf("poseidon sbox hint: state width %d", t)
	}
	constant := inputs[0].Uint64()
	rp := nRoundsP[t-2]
	if want := 3 * poseidonSboxCount(t, rp, constant); len(outputs) != want {
		return fmt.Errorf("poseidon sbox hint: %d outputs, want %d", len(outputs), want)
	}
	C, S, M, P := iden3C.c[t-2], iden3C.s[t-2], iden3C.m[t-2], iden3C.p[t-2]

	state := make([]*ff.Element, t)
	for j := range state {
		state[j] = ff.NewElement().SetBigInt(inputs[j+1])
	}
	next := 0
	sbox := func(x *ff.Element, record bool) {
		var x2, x4 ff.Element
		x2.Square(x)
		x4.Square(&x2)
		x.Mul(&x4, x)
		if record {
			x2.ToBigIntRegular(outputs[next])
			x4.ToBigIntRegular(outputs[next+1])
			x.ToBigIntRegular(outputs[next+2])
			next += 3
		}
	}
	fullRound := func(first bool, ark []*ff.Element, m [][]*ff.Element) {
		for j, x := range state {
			sbox(x, !first || constant&(1<<j) == 0)
			if ark != nil {
				x.Add(x, ark[j])
			}
		}
		state = mixNative(state, m)
	}

	for i := 0; i < nRoundsF/2-1; i++ {
		fullRound(i == 0, C[(i+1)*t:(i+2)*t], M)
	}
	fullRound(false, C[(nRoundsF/2)*t:(nRoundsF/2+1)*t], P)
	var mul ff.Element
	for r := 0; r < rp; r++ {
		sbox(state[0], true)
		state[0].Add(state[0], C[(nRoundsF/2+1)*t+r])
		row := S[(2*t-1)*r : (2*t-1)*(r+1)]
		newState0 := ff.NewElement().SetZero()
		for j, x := range state {
			newState0.Add(newState0, mul.Mul(row[j], x))
		}
		for k := 1; k < t; k++ {
			state[k].Add(state[k], mul.Mul(state[0], row[t+k-1]))
		}
		state[0] = newState0
	}
	for i := 0; i < nRoundsF/2-1; i++ {
		start := (nRoundsF/2+1)*t + rp + i*t
		fullRound(false, C[start:start+t], M)
	}
	fullRound(false, nil, M)
	return nil
}

// mixNative is mix over native elements: newState[i] = sum_j m[j][i] * state[j].
func mixNative(state []*ff.Element, m [][]*ff.Element) []*ff.Element {
	var mul ff.Element
	out := make([]*ff.Element, len(state))
	for i := range out {
		out[i] = ff.NewElement().SetZero()
		for j, x := range state {
			out[i].Add(out[i], mul.Mul(m[j][i], x))
		}
	}
	return out
}
