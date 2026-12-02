package sha512

import (
	stdsha512 "crypto/sha512"
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/lookup"
	"github.com/helius-labs/zolana/prover/server/prover-test/hintattack"
)

type sha512Circuit struct {
	Message []frontend.Variable
	Digest  [64]frontend.Variable `gnark:",public"`
}

func (c *sha512Circuit) Define(api frontend.API) error {
	d := Hash(api, c.Message)
	for i := range d {
		api.AssertIsEqual(d[i], c.Digest[i])
	}
	return nil
}
func TestSha512(t *testing.T) {
	for _, n := range []int{0, 3, 32, 64, 96, 111, 112, 128, 257} {
		t.Run(fmt.Sprintf("%dB", n), func(t *testing.T) {
			cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &sha512Circuit{Message: make([]frontend.Variable, n)})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%d bytes: %d constraints", n, cs.GetNbConstraints())
			msg := make([]byte, n)
			w := &sha512Circuit{Message: make([]frontend.Variable, n)}
			for i := range msg {
				msg[i] = byte(17*i + 31)
				w.Message[i] = msg[i]
			}
			d := stdsha512.Sum512(msg)
			for i := range d {
				w.Digest[i] = d[i]
			}
			solve := func(opts ...solver.Option) error {
				wit, err := frontend.NewWitness(w, ecc.BN254.ScalarField())
				if err != nil {
					return err
				}
				return cs.IsSolved(wit, opts...)
			}
			if err := solve(); err != nil {
				t.Fatal(err)
			}
			w.Digest[0] = d[0] ^ 1
			if solve() == nil {
				t.Fatal("wrong digest accepted")
			}
			w.Digest[0] = d[0]
			if n > 0 {
				w.Message[0] = 256
				if solve() == nil {
					t.Fatal("out-of-range byte accepted")
				}
				w.Message[0] = msg[0]
			}
			if n == 64 {
				called := false
				bad := forgedParity(&called, func(chunks []*big.Int) { chunks[0].Add(chunks[0], big.NewInt(1)) })
				err := solve(solver.OverrideHint(solver.GetHintID(sha512ParityHint), bad))
				if !called {
					t.Fatal("forged chunks hint was not called")
				}
				hintattack.RequireConstraintRejection(t, err)
				called = false
				badSlices := forgedSplit(&called, func(slices []*big.Int) { slices[0].Add(slices[0], big.NewInt(1)) })
				err = solve(solver.OverrideHint(solver.GetHintID(sha512SplitHint), badSlices))
				if !called {
					t.Fatal("forged typed slices hint was not called")
				}
				hintattack.RequireConstraintRejection(t, err)
				called = false
				badSpread := func(q *big.Int, in, out []*big.Int) error {
					called = true
					if err := sha512SpreadHint(q, in, out); err != nil {
						return err
					}
					out[0].Add(out[0], big.NewInt(1))
					return nil
				}
				err = solve(solver.OverrideHint(solver.GetHintID(sha512SpreadHint), badSpread))
				if !called {
					t.Fatal("forged spread hint was not called")
				}
				hintattack.RequireConstraintRejection(t, err)
			}
		})
	}
}

func TestSha512ConstantsFromPrimeRoots(t *testing.T) {
	var primes []int64
	for n := int64(2); len(primes) < 80; n++ {
		prime := true
		for d := int64(2); d*d <= n; d++ {
			if n%d == 0 {
				prime = false
				break
			}
		}
		if prime {
			primes = append(primes, n)
		}
	}
	cubeRoot := func(n *big.Int) *big.Int {
		low := new(big.Int)
		high := new(big.Int).Lsh(big.NewInt(1), uint((n.BitLen()+2)/3))
		for new(big.Int).Sub(high, low).Cmp(big.NewInt(1)) > 0 {
			mid := new(big.Int).Rsh(new(big.Int).Add(low, high), 1)
			cube := new(big.Int).Mul(mid, mid)
			cube.Mul(cube, mid)
			if cube.Cmp(n) <= 0 {
				low = mid
			} else {
				high = mid
			}
		}
		return low
	}
	for i, p := range primes {
		k := cubeRoot(new(big.Int).Lsh(big.NewInt(p), 192)).Uint64()
		if k != sha512K[i] {
			t.Fatalf("round constant %d", i)
		}
		if i < 8 {
			iv := new(big.Int).Sqrt(new(big.Int).Lsh(big.NewInt(p), 128)).Uint64()
			if iv != sha512IV[i] {
				t.Fatalf("IV %d", i)
			}
		}
	}
}

// This circuit deliberately exposes the claimed raw sum. The adversarial
// assignments below preserve its integer recomposition or its carry equation,
// so rejection specifically relies on each slice having its exact width.
type sha512SliceAdderCircuit struct{ A, B, Result frontend.Variable }

func (c *sha512SliceAdderCircuit) Define(api frontend.API) error {
	e := sha512New(api)
	e.rc.Check(c.A, 64)
	e.rc.Check(c.B, 64)
	out := e.add(sha512ScheduleWidths, c.A, c.B)
	api.AssertIsEqual(out.value, c.Result)
	return nil
}
func TestSha512TypedSlicesRejectOverflow(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &sha512SliceAdderCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name                  string
		a, b, honest, claimed *big.Int
		mutate                func([]*big.Int)
	}{
		{"one_bit_carry", big.NewInt(2), new(big.Int), big.NewInt(2), big.NewInt(2), func(out []*big.Int) { out[0].SetInt64(2); out[1].SetInt64(0) }},
		{"eight_bit_carry", sha512Pow(51), new(big.Int), sha512Pow(51), sha512Pow(51), func(out []*big.Int) { out[9].SetInt64(256); out[10].SetInt64(0) }},
		{"top_slice_carry", new(big.Int).Sub(sha512Pow(64), big.NewInt(1)), big.NewInt(1), new(big.Int), sha512Pow(64), func(out []*big.Int) { out[len(out)-1].SetInt64(8) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assignment := &sha512SliceAdderCircuit{tc.a, tc.b, tc.honest}
			honest, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.IsSolved(honest); err != nil {
				t.Fatal(err)
			}
			assignment.Result = tc.claimed
			witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			called := false
			bad := forgedSplit(&called, tc.mutate)
			err = cs.IsSolved(witness, solver.OverrideHint(solver.GetHintID(sha512SplitHint), bad))
			if !called {
				t.Fatal("forged hint was not reached")
			}
			hintattack.RequireConstraintRejection(t, err)
		})
	}
}

// forgedSplit mutates the slices of the fused split hint and recomputes their
// spreads as separate table lookups would, so a forgery is rejected by the
// slice widths and the spread table, not by an inconsistent spread.
func forgedSplit(called *bool, mutate func([]*big.Int)) solver.Hint {
	return func(q *big.Int, in, out []*big.Int) error {
		*called = true
		if err := sha512SplitHint(q, in, out); err != nil {
			return err
		}
		n := len(in) - 1
		mutate(out[:n])
		spreads := out[n:]
		for i, width := range in[1:] {
			if width.Int64() == 1 {
				continue
			}
			if err := sha512SpreadHint(q, []*big.Int{width, out[i]}, spreads[:1]); err != nil {
				return err
			}
			spreads = spreads[1:]
		}
		return nil
	}
}

// forgedParity mutates the chunks of the fused parity hint and recomputes
// their parity rows as separate table lookups would.
func forgedParity(called *bool, mutate func([]*big.Int)) solver.Hint {
	return func(q *big.Int, in, out []*big.Int) error {
		*called = true
		if err := sha512ParityHint(q, in, out); err != nil {
			return err
		}
		n := len(out) / 2
		mutate(out[:n])
		for i, chunk := range out[:n] {
			out[n+i].SetUint64(0)
			if chunk.IsUint64() && chunk.Uint64() < 1024 {
				out[n+i].SetUint64(parityRow(chunk.Uint64()))
			}
		}
		return nil
	}
}

// parityRow is the parity table row of sha512New, written out independently.
func parityRow(i uint64) uint64 {
	var parity uint64
	for j := 0; j < 5; j++ {
		parity |= ((i >> (2 * j)) & 1) << j
	}
	return parity
}

// The fused hints return what the replaced slice/chunk hints followed by
// generic table lookups returned, including for out-of-range inputs.
func TestFusedHintsMatchTableLookups(t *testing.T) {
	random := rand.New(rand.NewSource(3))
	field := ecc.BN254.ScalarField()
	rowLookup := func(index *big.Int, rows []*big.Int) *big.Int {
		in := append([]*big.Int{index, big.NewInt(int64(len(rows))), big.NewInt(1)}, rows...)
		out := []*big.Int{new(big.Int)}
		if err := lookup.RowLookupHint(field, in, out); err != nil {
			t.Fatal(err)
		}
		return out[0]
	}
	spreadRows := map[int][]*big.Int{}
	for width := 2; width <= 8; width++ {
		for i := 0; i < 1<<width; i++ {
			spreadRows[width] = append(spreadRows[width], sha512Spread(uint64(i), 2, width))
		}
	}
	var parityRows []*big.Int
	for i := uint64(0); i < 1024; i++ {
		parityRows = append(parityRows, new(big.Int).SetUint64(parityRow(i)))
	}
	newOutputs := func(n int) []*big.Int {
		out := make([]*big.Int, n)
		for i := range out {
			out[i] = new(big.Int)
		}
		return out
	}
	for range 2000 {
		sum := new(big.Int).Rand(random, sha512Pow(67+random.Intn(64)))
		for _, widths := range [][]int{sha512ScheduleWidths, sha512AWidths, sha512EWidths, sha512ByteWidths} {
			in := []*big.Int{sum}
			spreads := 0
			for _, w := range widths {
				in = append(in, big.NewInt(int64(w)))
				if w > 1 {
					spreads++
				}
			}
			got := newOutputs(len(widths) + spreads)
			if err := sha512SplitHint(field, in, got); err != nil {
				t.Fatal(err)
			}
			slices := newOutputs(len(widths))
			if err := sha512SlicesHint(field, in, slices); err != nil {
				t.Fatal(err)
			}
			want := slices
			for i, w := range widths {
				if w > 1 {
					want = append(want, rowLookup(slices[i], spreadRows[w]))
				}
			}
			for i := range got {
				if got[i].Cmp(want[i]) != 0 {
					t.Fatalf("split output %d: %s != %s", i, got[i], want[i])
				}
			}
		}
		got := newOutputs(26)
		in := []*big.Int{big.NewInt(10), sum}
		if err := sha512ParityHint(field, in, got); err != nil {
			t.Fatal(err)
		}
		chunks := newOutputs(13)
		if err := sha512ChunksHint(field, in, chunks); err != nil {
			t.Fatal(err)
		}
		for i, chunk := range chunks {
			if got[i].Cmp(chunk) != 0 || got[13+i].Cmp(rowLookup(chunk, parityRows)) != 0 {
				t.Fatalf("parity output %d", i)
			}
		}
		width := 2 + random.Intn(7)
		piece := new(big.Int).Rand(random, sha512Pow(width+1))
		if random.Intn(8) == 0 {
			piece.Rand(random, field)
		}
		spread := newOutputs(1)
		if err := sha512SpreadHint(field, []*big.Int{big.NewInt(int64(width)), piece}, spread); err != nil {
			t.Fatal(err)
		}
		if want := rowLookup(piece, spreadRows[width]); spread[0].Cmp(want) != 0 {
			t.Fatalf("spread of %s width %d: %s != %s", piece, width, spread[0], want)
		}
	}
}
