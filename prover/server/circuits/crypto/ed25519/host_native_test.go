package ed25519

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/curve25519"
	"github.com/helius-labs/zolana/prover/server/circuits/crypto/nonnative"
)

// The integer hint implementations the native-field port replaced. Hint ids
// and outputs must not change, so the differential tests below compare both
// on recorded solver inputs and on edge cases.

var ratio = curve25519.ModRatio

func montNumerator(x *big.Int) *big.Int {
	return new(big.Int).Add(new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(x, x)), montA)
}

func legacyHostAdd(p, q hostPoint) hostPoint {
	mod, d := fieldPrime(), hostD
	product := new(big.Int).Mul(p.x, q.x)
	product.Mul(product, p.y).Mul(product, q.y).Mul(product, d).Mod(product, mod)
	nx := new(big.Int).Mul(p.x, q.y)
	nx.Add(nx, new(big.Int).Mul(p.y, q.x))
	ny := new(big.Int).Mul(p.y, q.y)
	ny.Add(ny, new(big.Int).Mul(p.x, q.x))
	dx := new(big.Int).Add(big.NewInt(1), product)
	dy := new(big.Int).Sub(big.NewInt(1), product)
	inverse := new(big.Int).Mul(dx, dy)
	if inverse.ModInverse(inverse, mod) == nil {
		nx.Set(ratio(mod, nx, dx))
		ny.Set(ratio(mod, ny, dy))
	} else {
		nx.Mul(nx, dy).Mul(nx, inverse).Mod(nx, mod)
		ny.Mul(ny, dx).Mul(ny, inverse).Mod(ny, mod)
	}
	return hostPoint{nx, ny}
}

func legacyHostMul(p hostPoint, s *big.Int) hostPoint {
	mod := fieldPrime()
	mul := func(out, a, b *big.Int) { out.Mul(a, b).Mod(out, mod) }
	add := func(out, a, b *big.Int) { out.Add(a, b).Mod(out, mod) }
	sub := func(out, a, b *big.Int) { out.Sub(a, b).Mod(out, mod) }
	var baseMinus, basePlus, baseD2T big.Int
	sub(&baseMinus, p.y, p.x)
	add(&basePlus, p.y, p.x)
	baseD2T.Mul(p.x, p.y).Mul(&baseD2T, hostD).Lsh(&baseD2T, 1).Mod(&baseD2T, mod)
	var x, y, z, t big.Int
	y.SetInt64(1)
	z.SetInt64(1)
	var a, b, c, d, e, f, g, h big.Int
	for i := s.BitLen() - 1; i >= 0; i-- {
		mul(&a, &x, &x)
		mul(&b, &y, &y)
		c.Mul(&z, &z).Lsh(&c, 1).Mod(&c, mod)
		d.Neg(&a).Mod(&d, mod)
		e.Add(&x, &y)
		e.Mul(&e, &e).Sub(&e, &a).Sub(&e, &b).Mod(&e, mod)
		add(&g, &d, &b)
		sub(&h, &d, &b)
		sub(&f, &g, &c)
		mul(&x, &e, &f)
		mul(&y, &g, &h)
		mul(&z, &f, &g)
		mul(&t, &e, &h)
		if s.Bit(i) != 0 {
			a.Sub(&y, &x)
			mul(&a, &a, &baseMinus)
			b.Add(&y, &x)
			mul(&b, &b, &basePlus)
			mul(&c, &t, &baseD2T)
			d.Lsh(&z, 1).Mod(&d, mod)
			sub(&e, &b, &a)
			sub(&f, &d, &c)
			add(&g, &d, &c)
			add(&h, &b, &a)
			mul(&x, &e, &f)
			mul(&y, &g, &h)
			mul(&z, &f, &g)
			mul(&t, &e, &h)
		}
	}
	inverse := new(big.Int).ModInverse(&z, mod)
	if inverse == nil {
		return hostPoint{new(big.Int), new(big.Int)}
	}
	mul(&x, &x, inverse)
	mul(&y, &y, inverse)
	return hostPoint{&x, &y}
}

func legacyHostMont(p hostPoint) hostPoint {
	prime := fieldPrime()
	u := ratio(prime, new(big.Int).Add(big.NewInt(1), p.y), new(big.Int).Sub(big.NewInt(1), p.y))
	y := ratio(prime, new(big.Int).Mul(u, montScale), p.x)
	return hostPoint{new(big.Int).Mod(new(big.Int).Add(u, montOffset), prime), y}
}

func legacyHostNeg(p hostPoint) hostPoint {
	return hostPoint{new(big.Int).Mod(new(big.Int).Neg(p.x), fieldPrime()), p.y}
}

func legacyHostIdentity(p hostPoint) bool { return p.x.Sign() == 0 && p.y.Cmp(big.NewInt(1)) == 0 }

func legacyMontFromEdHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(_ *big.Int, _, v, o []*big.Int) error {
		if len(v) != 2 || len(o) != 2 {
			return errors.New("montgomery map shape")
		}
		r := legacyHostMont(hostPoint{v[0], v[1]})
		o[0].Set(r.x)
		o[1].Set(r.y)
		return nil
	})
}

func legacyEdFromMontHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(p *big.Int, _, v, o []*big.Int) error {
		if len(v) != 2 || len(o) != 2 {
			return errors.New("edwards map shape")
		}
		u := new(big.Int).Sub(v[0], montOffset)
		o[0].Set(ratio(p, new(big.Int).Mul(montScale, u), v[1]))
		o[1].Set(ratio(p, new(big.Int).Sub(u, big.NewInt(1)), new(big.Int).Add(u, big.NewInt(1))))
		return nil
	})
}

func legacyMontTangentHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(p *big.Int, _, v, o []*big.Int) error {
		if len(v) != 2 || len(o) != 1 {
			return errors.New("montgomery tangent shape")
		}
		o[0].Set(ratio(p, montNumerator(v[0]), new(big.Int).Lsh(v[1], 1)))
		return nil
	})
}

func legacyMontSlopeHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(p *big.Int, n, v, o []*big.Int) error {
		if len(n) != 1 || len(v) != 4 || len(o) != 1 {
			return errors.New("montgomery slope shape")
		}
		if n[0].Sign() != 0 || (new(big.Int).Mod(new(big.Int).Sub(v[2], v[0]), p).Sign() == 0 && new(big.Int).Mod(new(big.Int).Sub(v[3], v[1]), p).Sign() == 0) {
			o[0].Set(ratio(p, montNumerator(v[0]), new(big.Int).Lsh(v[1], 1)))
		} else {
			o[0].Set(ratio(p, new(big.Int).Sub(v[3], v[1]), new(big.Int).Sub(v[2], v[0])))
		}
		return nil
	})
}

func legacyMontSecondHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(p *big.Int, _, v, o []*big.Int) error {
		if len(v) != 3 || len(o) != 1 {
			return errors.New("montgomery second slope shape")
		}
		o[0].Set(ratio(p, new(big.Int).Lsh(v[1], 1), new(big.Int).Sub(v[2], v[0])))
		return nil
	})
}

func legacyAddHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(_ *big.Int, _, values, outputs []*big.Int) error {
		if len(values) != 4 || len(outputs) != 2 {
			return errors.New("ed25519 addition shape")
		}
		r := legacyHostAdd(hostPoint{values[0], values[1]}, hostPoint{values[2], values[3]})
		outputs[0].Set(r.x)
		outputs[1].Set(r.y)
		return nil
	})
}

func legacyDoubleHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(_ *big.Int, _, values, outputs []*big.Int) error {
		if len(values) != 2 || len(outputs) != 2 {
			return errors.New("ed25519 doubling shape")
		}
		p := hostPoint{values[0], values[1]}
		r := legacyHostAdd(p, p)
		outputs[0].Set(r.x)
		outputs[1].Set(r.y)
		return nil
	})
}

func legacyTorsionTable() []hostPoint {
	x, _ := new(big.Int).SetString("14399317868200118260347934320527232580618823971194345261214217575416788799818", 10)
	y, _ := new(big.Int).SetString("2707385501144840649318225287225658788936804267575313519463743609750303402022", 10)
	g := hostPoint{x, y}
	points := make([]hostPoint, 8)
	points[0] = hostPoint{new(big.Int), big.NewInt(1)}
	for i := 1; i < 8; i++ {
		points[i] = legacyHostAdd(points[i-1], g)
	}
	return points
}

func legacyTorsionIndexHint(q *big.Int, in, out []*big.Int) error {
	if len(in) != 1+2*layout.NbLimbs || len(out) != 1 {
		return errors.New("torsion index shape")
	}
	n := layout.NbLimbs
	bits := int(in[0].Int64())
	p := hostPoint{curve25519.BalancedInteger(q, in[1:1+n], bits), curve25519.BalancedInteger(q, in[1+n:], bits)}
	p.x.Mod(p.x, fieldPrime())
	p.y.Mod(p.y, fieldPrime())
	t := legacyHostMul(legacyHostMul(p, groupOrder()), big.NewInt(5))
	for i, v := range legacyTorsionTable() {
		if t.x.Cmp(v.x) == 0 && t.y.Cmp(v.y) == 0 {
			out[0].SetInt64(int64(i))
			return nil
		}
	}
	return errors.New("point has no torsion split")
}

func legacyTorsionRootHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(_ *big.Int, n, v, o []*big.Int) error {
		if len(n) != 1 || len(v) != 2 || len(o) != 2 || !n[0].IsUint64() || n[0].Uint64() >= 8 {
			return errors.New("torsion root shape")
		}
		t := legacyTorsionTable()[n[0].Uint64()]
		p := legacyHostAdd(hostPoint{v[0], v[1]}, legacyHostNeg(t))
		p = legacyHostMul(p, new(big.Int).ModInverse(big.NewInt(8), groupOrder()))
		o[0].Set(p.x)
		o[1].Set(p.y)
		return nil
	})
}

func legacyOffsetHint(q *big.Int, in, out []*big.Int) error {
	if len(in) < 4 || len(out) != 1 {
		return errors.New("offset shape")
	}
	bits, nu, nv, n := int(in[0].Int64()), int(in[1].Int64()), int(in[2].Int64()), int(in[3].Int64())
	if len(in) != 4+nu+nv+4*n {
		return errors.New("offset length")
	}
	pos := 4
	take := func(count int) *big.Int {
		v := curve25519.BalancedInteger(q, in[pos:pos+count], bits)
		pos += count
		return v
	}
	u, v := adjustedScalar(take(nu)), adjustedScalar(take(nv))
	a := hostPoint{take(n), take(n)}
	b := hostPoint{take(n), take(n)}
	a.x.Mod(a.x, fieldPrime())
	a.y.Mod(a.y, fieldPrime())
	b.x.Mod(b.x, fieldPrime())
	b.y.Mod(b.y, fieldPrime())
	ua := new(big.Int).Rsh(new(big.Int).Add(u, new(big.Int).Sub(pow2(shortBits), big.NewInt(1))), 1)
	vb := new(big.Int).Rsh(new(big.Int).Add(v, new(big.Int).Sub(pow2(shortBits), big.NewInt(1))), 1)
	multiples := func(p hostPoint) []hostPoint {
		three := legacyHostAdd(legacyHostAdd(p, p), p)
		return []hostPoint{legacyHostNeg(three), legacyHostNeg(p), p, three}
	}
	aa, bb := multiples(a), multiples(b)
	g := generator()
	j := g
	for candidate := 0; candidate < 256; candidate++ {
		var grid [4][4]hostPoint
		good := !legacyHostIdentity(legacyHostAdd(j, a)) && j.y.Cmp(a.y) != 0 && legacyHostAdd(j, a).y.Cmp(b.y) != 0
		for col := 0; col < 4; col++ {
			for row := 0; row < 4; row++ {
				grid[row][col] = legacyHostAdd(legacyHostAdd(j, aa[row]), bb[col])
				if legacyHostIdentity(grid[row][col]) {
					good = false
				}
			}
		}
		ta, tb := legacyHostAdd(a, a), legacyHostAdd(b, b)
		if grid[2][2].y.Cmp(tb.y) == 0 || grid[2][1].y.Cmp(tb.y) == 0 {
			good = false
		}
		for col := 0; col < 4; col++ {
			if grid[2][col].y.Cmp(ta.y) == 0 || grid[1][col].y.Cmp(ta.y) == 0 {
				good = false
			}
		}
		acc := grid[2][2]
		if good {
			for start := shortBits - 3; start >= 0; start -= 2 {
				i := int(ua.Bit(start)) + 2*int(ua.Bit(start+1))
				k := int(vb.Bit(start)) + 2*int(vb.Bit(start+1))
				t := grid[i][k]
				d := legacyHostAdd(acc, acc)
				if d.y.Cmp(t.y) == 0 && d.x.Cmp(t.x) != 0 {
					good = false
					break
				}
				acc = legacyHostAdd(legacyHostAdd(d, d), t)
				if legacyHostIdentity(acc) {
					good = false
					break
				}
			}
		}
		if good {
			out[0].SetInt64(int64(candidate))
			return nil
		}
		j = legacyHostAdd(j, g)
	}
	return errors.New("no valid bounded offset")
}

// Values that hit the zero-denominator and non-canonical branches.
func edgeIntegers(random *rand.Rand) []*big.Int {
	p := fieldPrime()
	values := []*big.Int{
		new(big.Int), big.NewInt(1), big.NewInt(-1), big.NewInt(2), new(big.Int).Sub(p, big.NewInt(1)),
		new(big.Int).Set(p), new(big.Int).Add(p, big.NewInt(1)), new(big.Int).Neg(p), pow2(255), new(big.Int).Neg(pow2(300)),
		new(big.Int).Set(montOffset), new(big.Int).Sub(montOffset, big.NewInt(1)), new(big.Int).Add(montOffset, big.NewInt(1)),
	}
	for range 12 {
		v := new(big.Int).Rand(random, pow2(300))
		if random.Intn(2) == 0 {
			v.Neg(v)
		}
		values = append(values, v)
	}
	return values
}

func TestNativeHostArithmeticMatchesLegacy(t *testing.T) {
	random := rand.New(rand.NewSource(20261202))
	values := edgeIntegers(random)
	points := []hostPoint{generator(), {new(big.Int), big.NewInt(1)}, {new(big.Int), big.NewInt(-1)}}
	points = append(points, legacyTorsionTable()...)
	for range 8 {
		points = append(points, legacyHostMul(generator(), new(big.Int).Rand(random, pow2(256))))
	}
	for i, x := range values {
		points = append(points, hostPoint{x, values[(i*7+3)%len(values)]})
	}
	scalars := []*big.Int{new(big.Int), big.NewInt(1), big.NewInt(5), groupOrder(), shortAlpha, new(big.Int).ModInverse(big.NewInt(8), groupOrder())}
	for i, p := range points {
		for _, q := range points {
			sameHostPoint(t, hostAdd(p, q), legacyHostAdd(p, q))
		}
		sameHostPoint(t, hostMont(p), legacyHostMont(p))
		sameHostPoint(t, hostMul(p, scalars[i%len(scalars)]), legacyHostMul(p, scalars[i%len(scalars)]))
	}
}

// Every hint call of a full verification runs both implementations on the
// solver's exact inputs. Random signatures and the CCTV edge vectors (small
// order and mixed-torsion keys, non-canonical encodings) reach the
// exceptional branches, through both Verify and the reference circuit.
func TestNativeHintsMatchLegacyOnSolverInputs(t *testing.T) {
	pairs := map[string][2]solver.Hint{
		"add":       {addHint, legacyAddHint},
		"double":    {doubleHint, legacyDoubleHint},
		"montFrom":  {montFromEdHint, legacyMontFromEdHint},
		"edFrom":    {edFromMontHint, legacyEdFromMontHint},
		"tangent":   {montTangentHint, legacyMontTangentHint},
		"slope":     {montSlopeHint, legacyMontSlopeHint},
		"second":    {montSecondHint, legacyMontSecondHint},
		"torsionIx": {torsionIndexHint, legacyTorsionIndexHint},
		"torsionRt": {torsionRootHint, legacyTorsionRootHint},
		"offset":    {offsetHint, legacyOffsetHint},
	}
	var mu sync.Mutex
	calls := map[string]int{}
	var mismatches []string
	var options []solver.Option
	for name, pair := range pairs {
		current, legacy := pair[0], pair[1]
		options = append(options, solver.OverrideHint(solver.GetHintID(current), func(q *big.Int, in, out []*big.Int) error {
			want := make([]*big.Int, len(out))
			for i := range want {
				want[i] = new(big.Int)
			}
			wantErr := legacy(q, in, want)
			gotErr := current(q, in, out)
			mu.Lock()
			defer mu.Unlock()
			calls[name]++
			if (gotErr == nil) != (wantErr == nil) {
				mismatches = append(mismatches, fmt.Sprintf("%s: error native=%v legacy=%v", name, gotErr, wantErr))
			}
			for i := range out {
				if out[i].Cmp(want[i]) != 0 {
					mismatches = append(mismatches, fmt.Sprintf("%s: output %d native=%s legacy=%s", name, i, out[i], want[i]))
				}
			}
			return gotErr
		}))
	}
	type vector struct {
		key, sig, msg []byte
		accept        bool
	}
	var vectors []vector
	for i := range 16 {
		seed := sha256.Sum256(fmt.Appendf(nil, "native hint differential %d", i))
		sk := ed25519.NewKeyFromSeed(seed[:])
		message := sha256.Sum256(seed[:])
		vectors = append(vectors, vector{sk.Public().(ed25519.PublicKey), ed25519.Sign(sk, message[:]), message[:], true})
	}
	data, err := os.ReadFile("testdata/cctv-dalek-1.0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var cctv []struct {
		Key, Sig, Msg string
		Accept        bool `json:"dalek_strict"`
	}
	if err := json.Unmarshal(data, &cctv); err != nil {
		t.Fatal(err)
	}
	for _, v := range cctv {
		key, _ := hex.DecodeString(v.Key)
		sig, _ := hex.DecodeString(v.Sig)
		vectors = append(vectors, vector{key, sig, []byte(v.Msg), v.Accept})
	}
	for _, reference := range []bool{false, true} {
		compiled := map[int]constraint.ConstraintSystem{}
		for i, v := range vectors {
			cs := compiled[len(v.msg)]
			if cs == nil {
				if cs, err = frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &verifyCircuit{Reference: reference, Message: make([]frontend.Variable, len(v.msg))}); err != nil {
					t.Fatal(err)
				}
				compiled[len(v.msg)] = cs
			}
			w := &verifyCircuit{Reference: reference, Message: make([]frontend.Variable, len(v.msg))}
			for j, b := range v.key {
				w.PublicKey[j] = b
			}
			for j, b := range v.sig {
				w.Signature[j] = b
			}
			for j, b := range v.msg {
				w.Message[j] = b
			}
			witness, err := frontend.NewWitness(w, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			// Verify also rejects mixed-torsion keys that verify_strict accepts,
			// so on CCTV only the reference circuit must agree with the verdict.
			if err := cs.IsSolved(witness, options...); (reference || i < 16) && (err == nil) != v.accept {
				t.Fatalf("vector %d (reference=%v): accept=%v, solve error=%v", i, reference, v.accept, err)
			}
		}
	}
	if len(mismatches) != 0 {
		t.Fatalf("%d native/legacy hint mismatches, first: %s", len(mismatches), mismatches[0])
	}
	for name := range pairs {
		if calls[name] == 0 {
			t.Errorf("hint %s never ran", name)
		}
	}
}
