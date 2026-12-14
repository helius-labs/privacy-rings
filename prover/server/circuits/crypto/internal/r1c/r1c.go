// Package r1c emits rank-one constraints with an exact L/R orientation.
//
// Groth16 proving costs one G2 and one G1 point per wire that appears in the
// B (R) matrix. The gnark builder places the operand with fewer terms in R,
// which can move a full-width random wire there. These helpers keep a chosen
// operand in R and add no constraints beyond the stated rows. Every hint they
// use is an ordinary solver.Hint, and every row uses gnark's own
// BlueprintGenericR1C and BlueprintBatchInverse, so compiled systems keep the
// standard CBOR serialization.
package r1c

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// Registers untrusted witness hints. Their callers enforce the required relations.
func init() {
	solver.RegisterHint(pow2kHint, batchDivHint)
}

// batchChunk bounds the outputs of one batch inversion instruction.
const batchChunk = 4096

// AssertProduct adds a * b = c directly on R1CS builders, avoiding a product
// wire. Other builders use Mul and AssertIsEqual to check the same relation.
func AssertProduct(api frontend.API, a, b, c frontend.Variable) {
	comp := api.Compiler()
	if va, okA := comp.ConstantValue(a); okA {
		if vb, okB := comp.ConstantValue(b); okB {
			if vc, okC := comp.ConstantValue(c); okC {
				p := comp.Field()
				lhs := new(big.Int).Mul(va, vb)
				lhs.Mod(lhs, p)
				if lhs.Cmp(new(big.Int).Mod(vc, p)) != 0 {
					panic(fmt.Sprintf("r1c: constant row %s * %s = %s does not hold", va, vb, vc))
				}
				return
			}
		}
	}
	AssertProductParts(api, []frontend.Variable{a}, []frontend.Variable{b}, []frontend.Variable{c})
}

// AssertProductParts adds the single row (sum a) * (sum b) = (sum c) without
// forming the sums through the API. The builder would compress a long sum
// into a fresh wire, at the cost of an extra row. A row may hold any number
// of terms, and a repeated wire simply adds.
func AssertProductParts(api frontend.API, a, b, c []frontend.Variable) {
	comp := api.Compiler()
	la, okA := concat(comp, a)
	lb, okB := concat(comp, b)
	lc, okC := concat(comp, c)
	kv, okKV := comp.(keyValueStore)
	if !okA || !okB || !okC || !okKV {
		api.AssertIsEqual(api.Mul(sum(api, a...), sum(api, b...)), sum(api, c...))
		return
	}
	bp, bID := genericBlueprint(comp, kv)
	var calldata []uint32
	bp.CompressR1C(&constraint.R1C{L: la, R: lb, O: lc}, &calldata)
	comp.AddInstruction(bID, calldata)
}

// Pow2k returns base^(2^k) for k = 0..maxK. One hint supplies every power and
// maxK product rows check them, so the solver resolves them in one level
// instead of a chain of maxK dependent multiplications.
func Pow2k(api frontend.API, base frontend.Variable, maxK int) []frontend.Variable {
	pows := make([]frontend.Variable, maxK+1)
	pows[0] = base
	if maxK <= 0 {
		return pows
	}
	squares, err := api.Compiler().NewHint(pow2kHint, maxK, base)
	if err != nil {
		panic(err)
	}
	copy(pows[1:], squares)
	for k := 1; k <= maxK; k++ {
		AssertProduct(api, pows[k-1], pows[k-1], pows[k])
	}
	return pows
}

// Suggest repeated squares. Pow2k checks each one against its predecessor.
func pow2kHint(q *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) != 1 {
		return errors.New("r1c: pow2k hint expects one input")
	}
	cur := new(big.Int).Set(inputs[0])
	for _, out := range outputs {
		cur.Mul(cur, cur).Mod(cur, q)
		out.Set(cur)
	}
	return nil
}

// BatchInvertLeft returns 1/dens[i] and constrains inv[i] * dens[i] = 1 with
// inv[i] in L and dens[i] in R. Shared-challenge denominators then keep the
// full-width inverses out of the B matrix. A zero denominator has no solution.
func BatchInvertLeft(api frontend.API, dens []frontend.Variable) []frontend.Variable {
	if len(dens) == 0 {
		return nil
	}
	comp := api.Compiler()
	kv, okKV := comp.(keyValueStore)
	if !okKV || !constraint.FitsElement[constraint.U64](comp.Field()) {
		return invertEach(api, dens)
	}
	res := make([]frontend.Variable, len(dens))
	type entry struct {
		index int
		le    constraint.LinearExpression
	}
	entries := make([]entry, 0, len(dens))
	for i, d := range dens {
		if c, ok := comp.ConstantValue(d); ok {
			if new(big.Int).Mod(c, comp.Field()).Sign() == 0 {
				panic("r1c: inverse of constant zero")
			}
			res[i] = new(big.Int).ModInverse(c, comp.Field())
			continue
		}
		le, ok := comp.ToCanonicalVariable(d).(constraint.LinearExpression)
		if !ok {
			return invertEach(api, dens)
		}
		entries = append(entries, entry{index: i, le: onConstantWire(le)})
	}
	if len(entries) == 0 {
		return res
	}
	batchID := cachedBlueprint(comp, kv, batchInverseKey{}, func() constraint.Blueprint {
		return &constraint.BlueprintBatchInverse[constraint.U64]{}
	})
	bp, rowID := genericBlueprint(comp, kv)
	one := onConstantWire(comp.ToCanonicalVariable(frontend.Variable(1)).(constraint.LinearExpression))
	for start := 0; start < len(entries); start += batchChunk {
		chunk := entries[start:min(start+batchChunk, len(entries))]
		calldata := make([]uint32, 2, 2+3*len(chunk))
		calldata[1] = uint32(len(chunk))
		for _, e := range chunk {
			appendLinearExpression(&calldata, e.le)
		}
		calldata[0] = uint32(len(calldata))
		wires := comp.AddInstruction(batchID, calldata)
		for k, e := range chunk {
			res[e.index] = assertWireLeft(comp, bp, rowID, wires[k], e.le, one)
		}
	}
	return res
}

// BatchDivLeft returns nums[i]/dens[i] from one batch-inversion hint and
// constrains q[i] * dens[i] = nums[i] with q[i] in L and dens[i] in R. A zero
// denominator has no solution unless its numerator is zero too, so callers
// must rule out that case, as the lookup challenge does with high probability.
func BatchDivLeft(api frontend.API, nums, dens []frontend.Variable) []frontend.Variable {
	if len(nums) != len(dens) {
		panic("r1c: division length mismatch")
	}
	if len(nums) == 0 {
		return nil
	}
	inputs := append(append(make([]frontend.Variable, 0, 2*len(nums)), nums...), dens...)
	qs, err := api.Compiler().NewHint(batchDivHint, len(nums), inputs...)
	if err != nil {
		panic(err)
	}
	for i := range qs {
		AssertProduct(api, qs[i], dens[i], nums[i])
	}
	return qs
}

// Suggest quotients with one Montgomery batch inversion. A zero denominator
// yields a zero quotient; BatchDivLeft's product rows decide acceptance.
func batchDivHint(q *big.Int, inputs, outputs []*big.Int) error {
	n := len(outputs)
	if len(inputs) != 2*n {
		return errors.New("r1c: division hint shape mismatch")
	}
	if q.Cmp(ecc.BN254.ScalarField()) == 0 {
		dens := make([]fr.Element, n)
		for i := range dens {
			dens[i].SetBigInt(inputs[n+i])
		}
		invs := fr.BatchInvert(dens)
		var num, quotient fr.Element
		for i := range outputs {
			num.SetBigInt(inputs[i])
			quotient.Mul(&num, &invs[i])
			quotient.BigInt(outputs[i])
		}
		return nil
	}
	for i := range outputs {
		inv := new(big.Int).ModInverse(new(big.Int).Mod(inputs[n+i], q), q)
		if inv == nil {
			outputs[i].SetUint64(0)
			continue
		}
		outputs[i].Mul(inputs[i], inv).Mod(outputs[i], q)
	}
	return nil
}

// invertEach serves builders without direct R1CS rows.
func invertEach(api frontend.API, dens []frontend.Variable) []frontend.Variable {
	if bi, ok := api.(frontend.BatchInverter); ok {
		return bi.BatchInvert(dens)
	}
	out := make([]frontend.Variable, len(dens))
	for i, d := range dens {
		out[i] = api.Inverse(d)
	}
	return out
}

// assertWireLeft adds the row w * r = o for the solver output wire w, with w
// in L, and returns w as a variable.
func assertWireLeft(comp frontend.Compiler, bp *constraint.BlueprintGenericR1C, rowID constraint.BlueprintID, w uint32, r, o constraint.LinearExpression) frontend.Variable {
	v := comp.InternalVariable(w)
	l := onConstantWire(comp.ToCanonicalVariable(v).(constraint.LinearExpression))
	var row []uint32
	bp.CompressR1C(&constraint.R1C{L: l, R: r, O: o}, &row)
	comp.AddInstruction(rowID, row)
	return v
}

// appendLinearExpression writes the calldata encoding BlueprintBatchInverse reads.
func appendLinearExpression(dst *[]uint32, le constraint.LinearExpression) {
	*dst = append(*dst, uint32(len(le)))
	for _, t := range le {
		*dst = append(*dst, t.CID, t.VID)
	}
}

func concat(comp frontend.Compiler, parts []frontend.Variable) (constraint.LinearExpression, bool) {
	var out constraint.LinearExpression
	for _, p := range parts {
		l, ok := comp.ToCanonicalVariable(p).(constraint.LinearExpression)
		if !ok {
			return nil, false
		}
		out = append(out, onConstantWire(l)...)
	}
	return out, true
}

func sum(api frontend.API, vs ...frontend.Variable) frontend.Variable {
	switch len(vs) {
	case 0:
		return 0
	case 1:
		return vs[0]
	default:
		return api.Add(vs[0], vs[1], vs[2:]...)
	}
}

// keyValueStore matches gnark's internal kvstore.Store, which every builder implements.
type keyValueStore interface {
	SetKeyValue(key, value any)
	GetKeyValue(key any) any
}

type (
	genericKey      struct{}
	batchInverseKey struct{}
)

type genericEntry struct {
	bp *constraint.BlueprintGenericR1C
	id constraint.BlueprintID
}

// genericBlueprint caches the compiler instruction used for an exact multiplication row.
func genericBlueprint(comp frontend.Compiler, kv keyValueStore) (*constraint.BlueprintGenericR1C, constraint.BlueprintID) {
	if v := kv.GetKeyValue(genericKey{}); v != nil {
		entry, ok := v.(genericEntry)
		if !ok {
			panic("r1c: stored blueprint has an unexpected type")
		}
		return entry.bp, entry.id
	}
	bp := &constraint.BlueprintGenericR1C{}
	id := comp.AddBlueprint(bp)
	kv.SetKeyValue(genericKey{}, genericEntry{bp: bp, id: id})
	return bp, id
}

// cachedBlueprint returns the blueprint stored under key, adding it on first use.
func cachedBlueprint(comp frontend.Compiler, kv keyValueStore, key any, newBlueprint func() constraint.Blueprint) constraint.BlueprintID {
	if v := kv.GetKeyValue(key); v != nil {
		id, ok := v.(constraint.BlueprintID)
		if !ok {
			panic("r1c: stored blueprint has an unexpected type")
		}
		return id
	}
	id := comp.AddBlueprint(newBlueprint())
	kv.SetKeyValue(key, id)
	return id
}

// onConstantWire moves the constant terms that ToCanonicalVariable marks with
// wire MaxUint32 onto the R1CS constant-one wire 0.
func onConstantWire(l constraint.LinearExpression) constraint.LinearExpression {
	for i := range l {
		if l[i].IsConstant() {
			out := make(constraint.LinearExpression, len(l))
			copy(out, l)
			for j := range out {
				if out[j].IsConstant() {
					out[j].VID = 0
				}
			}
			return out
		}
	}
	return l
}
