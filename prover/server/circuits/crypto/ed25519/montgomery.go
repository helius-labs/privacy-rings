package ed25519

import (
	"errors"
	"math/big"
	"sync"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/curve25519"
	"github.com/helius-labs/zolana/prover/server/circuits/crypto/nonnative"
)

// Short Weierstrass coordinates keep lazy values and balanced slopes. Signed odd
// digits avoid identity points, and complete Edwards addition fixes zero and even scalars.
type montPoint struct{ x, y *nonnative.Element }

// The shifted model X=u+A/3 shares its coefficients with the X25519 checker.
var montOffset = curve25519.Offset()
var montA, montB = curve25519.Coefficients(false)
var montScale = new(big.Int).ModSqrt(new(big.Int).Sub(fieldPrime(), big.NewInt(curve25519.MontgomeryA+2)), fieldPrime())

// Bind the birational map of an on-curve point. Checking the result closes the
// order-two 0/0 case. The identity has no finite image and is rejected.
func (c *curve) montFromEd(p *point) *montPoint {
	fp := c.fp
	// 1 - Reduction preserves residues. Membership must be established separately.
	p = &point{x: fp.EvalProjected(nonnative.T(1, p.x)), y: fp.EvalProjected(nonnative.T(1, p.y))}
	// 2 - Bind the candidate to the rational map, including its exceptional equations.
	out := fp.Hint(montFromEdHint, 2, nil, p.x, p.y)
	u := fp.Sub(out[0], fp.Const(montOffset))
	fp.AssertZeroProjected(nonnative.T(1, u, fp.Sub(c.one, p.y)), nonnative.T(-1, c.one), nonnative.T(-1, p.y))
	fp.AssertZeroProjected(nonnative.T(1, out[1], p.x), nonnative.T(-1, fp.Const(montScale), u))
	result := &montPoint{out[0], out[1]}
	// 3 - The order-two input leaves y free in the map. Target membership closes 0/0.
	c.assertMontOnCurve(result)
	return result
}

// Bind the inverse map of an on-curve point so exceptional denominators cannot
// admit an off-curve output. Subgroup policy belongs to the caller.
func (c *curve) edFromMont(p *montPoint) *point {
	fp := c.fp
	// 1 - Bind both coordinates to the same source point.
	out := fp.Hint(edFromMontHint, 2, nil, p.x, p.y)
	u := fp.Sub(p.x, fp.Const(montOffset))
	fp.AssertZeroProjected(nonnative.T(1, out[1], fp.Add(u, c.one)), nonnative.T(-1, u), nonnative.T(1, c.one))
	fp.AssertZeroProjected(nonnative.T(1, out[0], p.y), nonnative.T(-1, fp.Const(montScale), u))
	result := &point{x: out[0], y: out[1]}
	// 2 - Target membership prevents an exceptional denominator freeing a coordinate.
	c.assertOnCurve(result)
	return result
}

// Reduce coordinate representatives while retaining their residues. This
// uses existing limb bounds and does not establish curve membership.
func (c *curve) montReduce(p *montPoint) *montPoint {
	reduce := func(e *nonnative.Element) *nonnative.Element {
		if e.IsReduced(c.fp.ReducedWidths()) {
			return e
		}
		return c.fp.EvalProjected(nonnative.T(1, e))
	}
	return &montPoint{reduce(p.x), reduce(p.y)}
}

// Check a balanced tangent l on an on-curve finite point. An order-two
// input has no finite double and cannot satisfy its tangent equation.
func (c *curve) montDouble(p *montPoint, l *nonnative.Element) *montPoint {
	fp := c.fp
	fp.AssertZeroProjected(nonnative.T(2, l, p.y), nonnative.T(-3, p.x, p.x), nonnative.T(-1, fp.Const(montA)))
	x := fp.Lazy(nonnative.T(1, l, l), nonnative.T(-2, p.x))
	y := fp.Lazy(nonnative.T(1, l, fp.Sub(p.x, x)), nonnative.T(-1, p.y))
	return &montPoint{x, y}
}

// Bind a balanced slope l and the finite group law on on-curve inputs. With complete
// false, the caller proves unequal x. Complete handles equal points, not opposites.
func (c *curve) montAdd(p, q *montPoint, l *nonnative.Element, complete bool) *montPoint {
	fp := c.fp
	if complete {
		// Equal finite points use the tangent. The eq*dy certificate rejects
		// opposite points. Honest canonical scalar witnesses never encounter them.
		p = c.montReduce(p)
		q = c.montReduce(q)
		dx := fp.EvalProjected(nonnative.T(1, q.x), nonnative.T(-1, p.x))
		fp.AssertCanonical(dx)
		eq := c.api.IsZero(c.api.Add(0, 0, dx.Limbs()...))
		e := fp.Bounded([]frontend.Variable{eq}, []int{1})
		dy := fp.Sub(q.y, p.y)
		fp.AssertZeroProjected(nonnative.T(1, e, dy))
		fp.AssertZeroProjected(nonnative.T(1, l, fp.Sub(q.x, p.x)), nonnative.T(2, l, e, p.y), nonnative.T(-3, e, p.x, p.x), nonnative.T(-1, e, fp.Const(montA)), nonnative.T(-1, dy))
	} else {
		fp.AssertZeroProjected(nonnative.T(1, l, fp.Sub(q.x, p.x)), nonnative.T(-1, q.y), nonnative.T(1, p.y))
	}
	x := fp.Lazy(nonnative.T(1, l, l), nonnative.T(-1, p.x), nonnative.T(-1, q.x))
	y := fp.Lazy(nonnative.T(1, l, fp.Sub(q.x, x)), nonnative.T(-1, q.y))
	return &montPoint{x, y}
}

// Bind every signed-odd digit to the reduced scalar modulo L. Callers supply its
// true odd and zero flags. The range argument below lifts this to integer equality.
func (c *curve) recodeValue(s *nonnative.Element, odd, zero frontend.Variable, nbits int) ([]frontend.Variable, frontend.Variable, frontend.Variable) {
	api, fr := c.api, c.fr
	inputs := []frontend.Variable{nbits, layout.LimbBits}
	inputs = append(inputs, s.Limbs()...)
	out, err := api.Compiler().NewHint(oddRecodeHint, nbits, inputs...)
	if err != nil {
		panic(err)
	}
	for _, b := range out {
		api.AssertIsBoolean(b)
	}
	api.AssertIsEqual(out[len(out)-1], 1)
	b := fr.Bounded([]frontend.Variable{odd}, []int{1})
	z := fr.Bounded([]frontend.Variable{zero}, []int{1})
	constant := fr.Const(new(big.Int).Sub(big.NewInt(2), pow2(nbits)))
	fr.AssertZero(nonnative.T(2, c.fromBits(fr, out)), nonnative.T(1, constant), nonnative.T(-1, s), nonnative.T(-1, b), nonnative.T(-2, z))
	// Both sides are positive odd integers below 2^253, so they differ by an even
	// multiple of L below 2L in size, which is zero.
	return out, odd, zero
}

// Undo odd-digit recoding with complete Edwards addition. Inputs must be
// on-curve and odd/zero must be the Boolean flags proved by the recoder.
func (c *curve) correctScalar(p, base *point, odd, zero frontend.Variable) *point {
	fp := c.fp
	// If T=d*x*y is available, one sign controls both correction x and T.
	// odd selects the identity, zero selects -base, otherwise selects base.
	if base.t != nil {
		sign := c.api.Mul(c.api.Sub(1, odd), c.api.Sub(1, c.api.Mul(2, zero)))
		scalar := fp.WithBounds([]frontend.Variable{sign}, []*big.Int{big.NewInt(-1)}, []*big.Int{big.NewInt(1)})
		correction := &point{x: fp.Lazy(nonnative.T(1, scalar, base.x)), y: fp.Select(odd, c.one, base.y), t: fp.Lazy(nonnative.T(1, scalar, base.t))}
		return c.add(p, correction)
	}
	correction := &point{x: fp.Select(zero, fp.Neg(base.x), base.x), y: base.y}
	correction = &point{x: fp.Select(odd, c.identity().x, correction.x), y: fp.Select(odd, c.one, correction.y)}
	return c.add(p, correction)
}

var montBaseOnce sync.Once
var montBaseWindows [][]hostPoint
var montBaseNativeWindows [][]nativeMont

// montBaseWindow is the digit width of one fixed-base comb window.
const montBaseWindow = 8

// montBaseTables builds the trusted signed-odd comb windows once, as host
// integers for the circuit constants and as native elements for the hint.
func montBaseTables() ([][]hostPoint, [][]nativeMont) {
	montBaseOnce.Do(func() {
		b := generator()
		for start := 0; start < 253; start += montBaseWindow {
			width := min(montBaseWindow, 253-start)
			half := 1 << (width - 1)
			d := hostAdd(b, b)
			pos := make([]hostPoint, half)
			pos[0] = b
			for i := 1; i < half; i++ {
				pos[i] = hostAdd(pos[i-1], d)
			}
			rows := make([]hostPoint, 1<<width)
			nativeRows := make([]nativeMont, 1<<width)
			for idx := range rows {
				v := 2*idx - (1 << width) + 1
				sign := 1
				if v < 0 {
					sign = -1
					v = -v
				}
				q := pos[(v-1)/2]
				if sign < 0 {
					q = hostPoint{new(big.Int).Sub(fieldPrime(), q.x), q.y}
				}
				rows[idx] = hostMont(q)
				nativeRows[idx] = nativeMont{x: feFromBig(rows[idx].x), y: feFromBig(rows[idx].y)}
			}
			montBaseWindows = append(montBaseWindows, rows)
			montBaseNativeWindows = append(montBaseNativeWindows, nativeRows)
			for i := 0; i < montBaseWindow; i++ {
				b = hostAdd(b, b)
			}
		}
	})
	return montBaseWindows, montBaseNativeWindows
}

// Converts a host Edwards point to Montgomery coordinates for hint computation.
func hostMont(p hostPoint) hostPoint {
	prime := fieldPrime()
	u := ratio(prime, new(big.Int).Add(big.NewInt(1), p.y), new(big.Int).Sub(big.NewInt(1), p.y))
	y := ratio(prime, new(big.Int).Mul(u, montScale), p.x)
	return hostPoint{new(big.Int).Mod(new(big.Int).Add(u, montOffset), prime), y}
}

// Signed odd windows contain opposite pairs with the same Montgomery x.
// Select the positive magnitude, then apply the sign only to its packed y.
// Hamburg, Fast and compact elliptic-curve cryptography, 2012, §3.3, https://www.shiftleft.org/papers/fff/fff.pdf.
// Möller, Improved Techniques for Fast Exponentiation, ICISC 2002, §2.1, https://www.bmoeller.de/pdf/fastexp-icisc2002.pdf.
func (c *curve) montConstantSelect(points []hostPoint, bits []frontend.Variable) *montPoint {
	if len(bits) < 2 {
		return c.montConstantSelectTable(points, bits)
	}
	positive := bits[len(bits)-1]
	magnitude := make([]frontend.Variable, len(bits)-1)
	for i := range magnitude {
		// 1-b-p+2pb equals Select(p, b, 1-b) on Boolean inputs. Its product
		// wire pb is 0 or 1, where Select's p*(2b-1) can be -1, a full-width
		// field element in the witness.
		pb := c.api.Mul(positive, bits[i])
		magnitude[i] = c.api.Add(1, c.api.Neg(bits[i]), c.api.Neg(positive), c.api.Mul(2, pb))
	}
	p := c.montConstantSelectTable(points[len(points)/2:], magnitude)
	p.y = c.fp.Select(positive, p.y, c.fp.Neg(p.y))
	return p
}

// Select all coordinate limbs from trusted curve constants. Boolean input
// bits make the one-hot products exclusive, justifying metadata-only bounds.
// Boyar, Find, Multiplicative Complexity of Vector Valued Boolean Functions, TCS 2018, §3.2, proof of Thm. 7, https://arxiv.org/abs/1407.6169.
func (c *curve) montConstantSelectTable(points []hostPoint, bits []frontend.Variable) *montPoint {
	rb := curve25519.RowSplit(len(bits), layout.NbLimbs)
	rows, cols := oneHot(c.api, bits[:rb]), oneHot(c.api, bits[rb:])
	x := curve25519.SelectConstant(c.api, c.fp, rows, cols, 2, func(i int) *big.Int { return points[i].x })
	y := curve25519.SelectConstant(c.api, c.fp, rows, cols, 3, func(i int) *big.Int { return points[i].y })
	return &montPoint{x, y}
}

// s is a reduced scalar below 2^253. The recoding and the comb bind its integer,
// whose multiple of B depends only on its residue modulo L.
func (c *curve) montBaseElement(s *nonnative.Element) *point {
	odd := c.lowBits(s.Limbs()[0], 1)[0]
	zero := c.api.IsZero(c.api.Add(0, 0, s.Limbs()...))
	digits, _, _ := c.recodeValue(s, odd, zero, 253)
	return c.montBaseRecoded(digits, odd, zero)
}

// Evaluate the fixed-base comb from fully constrained signed-odd digits.
// The 253-bit layout and correctScalar flags must come from recodeValue.
// Hamburg, Fast and compact elliptic-curve cryptography, 2012, §3.3, https://www.shiftleft.org/papers/fff/fff.pdf.
// Möller, Improved Techniques for Fast Exponentiation, ICISC 2002, §2.1, https://www.bmoeller.de/pdf/fastexp-icisc2002.pdf.
func (c *curve) montBaseRecoded(digits []frontend.Variable, odd, zero frontend.Variable) *point {
	windows, _ := montBaseTables()
	// One hint proposes every comb slope from the digits alone, so no slope
	// waits for the previous window's checked sum. montAdd binds each slope.
	nbWindows := (len(digits) + montBaseWindow - 1) / montBaseWindow
	var slopes []frontend.Variable
	if nbWindows > 1 {
		var err error
		slopes, err = c.api.Compiler().NewHint(montBaseSlopesHint, (nbWindows-1)*elementPieces, digits...)
		if err != nil {
			panic(err)
		}
	}
	var acc *montPoint
	for i, start := 0, 0; start < len(digits); i, start = i+1, start+montBaseWindow {
		q := c.montConstantSelect(windows[i], digits[start:min(start+montBaseWindow, len(digits))])
		if acc == nil {
			acc = q
		} else {
			l := c.fp.BalancedFromPieces(slopes[(i-1)*elementPieces : i*elementPieces])
			acc = c.montAdd(acc, q, l, start+montBaseWindow >= len(digits))
		}
	}
	g := generator()
	base := &point{x: c.fp.Const(g.x), y: c.fp.Const(g.y), t: c.fp.Const(new(big.Int).Mod(new(big.Int).Mul(new(big.Int).Mul(parameterD(), g.x), g.y), fieldPrime()))}
	return c.correctScalar(c.edFromMont(c.montReduce(acc)), base, odd, zero)
}

// nativeConstantSelect returns the point montConstantSelect selects with these digits.
func nativeConstantSelect(points []nativeMont, digits []*big.Int) nativeMont {
	value := func(bits []*big.Int) int {
		v := 0
		for i, b := range bits {
			if b.Sign() != 0 {
				v |= 1 << i
			}
		}
		return v
	}
	if len(digits) < 2 {
		return points[value(digits)]
	}
	top := len(digits) - 1
	magnitude := value(digits[:top])
	if digits[top].Sign() != 0 {
		return points[len(points)/2+magnitude]
	}
	p := points[len(points)/2+(1<<top-1-magnitude)]
	p.y.Negate(&p.y)
	return p
}

// Suggest the balanced slope of every comb addition after the first window,
// following montBaseRecoded. montAdd checks each slope against its points.
func montBaseSlopesHint(_ *big.Int, in, out []*big.Int) error {
	_, windows := montBaseTables()
	nbWindows := (len(in) + montBaseWindow - 1) / montBaseWindow
	if nbWindows > len(windows) || len(out) != max(nbWindows-1, 0)*elementPieces {
		return errors.New("montgomery comb slopes shape")
	}
	var acc nativeMont
	for i, start := 0, 0; start < len(in); i, start = i+1, start+montBaseWindow {
		last := start+montBaseWindow >= len(in)
		q := nativeConstantSelect(windows[i], in[start:min(start+montBaseWindow, len(in))])
		if i == 0 {
			acc = q
			continue
		}
		l := nativeSlope(&acc, &q, last && acc.x.Equal(&q.x) == 1)
		writeBalanced(out[(i-1)*elementPieces:i*elementPieces], &l)
		acc = nativeAdd(&acc, &q, &l)
	}
	return nil
}

// Registers untrusted witness hints. Their callers enforce the required relations.
func init() {
	solver.RegisterHint(montFromEdHint, edFromMontHint, oddRecodeHint, montBaseSlopesHint)
}

// Computes a host field quotient for a hint. Circuit equations must bind the result.
var ratio = curve25519.ModRatio

// Suggest finite map coordinates. montFromEd checks both membership and map.
func montFromEdHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(_ *big.Int, _, v, o []*big.Int) error {
		if len(v) != 2 || len(o) != 2 {
			return errors.New("montgomery map shape")
		}
		r := hostMont(hostPoint{v[0], v[1]})
		o[0].Set(r.x)
		o[1].Set(r.y)
		return nil
	})
}

// Suggest inverse-map coordinates. edFromMont checks membership and map.
func edFromMontHint(q *big.Int, in, out []*big.Int) error {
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

// Suggest signed-odd digits. recodeValue/shortRecode bind all digits to inputs.
func oddRecodeHint(_ *big.Int, in, out []*big.Int) error {
	if len(in) < 3 || int(in[0].Int64()) != len(out) {
		return errors.New("odd recoding shape")
	}
	s := curve25519.Integer(in[2:], int(in[1].Uint64()))
	if s.Sign() == 0 {
		s.SetInt64(1)
	} else if s.Bit(0) == 0 {
		s.Sub(s, big.NewInt(1))
	}
	s.Add(s, new(big.Int).Sub(pow2(len(out)), big.NewInt(1))).Rsh(s, 1)
	for i, o := range out {
		o.SetUint64(uint64(s.Bit(i)))
	}
	return nil
}
