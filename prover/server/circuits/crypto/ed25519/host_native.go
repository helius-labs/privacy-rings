package ed25519

import (
	"encoding/binary"
	"math/big"
	"slices"

	"filippo.io/edwards25519/field"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/curve25519"
)

// Witness generation in the native Curve25519 field. These helpers only
// propose hint outputs; circuit equations bind every value they produce.

// Read-only constants, safe to share between concurrent hint calls.
var (
	nativeOne        = *new(field.Element).One()
	nativeMontOffset = feFromBig(montOffset)
	nativeMontScale  = feFromBig(montScale)
	nativeMontA      = feFromBig(montA)
	nativeD          = feFromBig(hostD)
	// nativeBalanceOffset maps a residue to the unsigned pieces whose
	// half-range-shifted limbs BalancedFromPieces reads back.
	nativeBalanceOffset = func() field.Element {
		s := new(big.Int)
		for i, w := range fpWidths {
			s.Add(s, new(big.Int).Lsh(pow2(w-1), uint(layout.LimbBits*i)))
		}
		return feFromBig(s)
	}()
)

// fpWidths are the reduced limb widths of the base field under layout.
var fpWidths = func() []int {
	var widths []int
	for rem := fieldPrime().BitLen(); rem > 0; rem -= layout.LimbBits {
		widths = append(widths, min(layout.LimbBits, rem))
	}
	return widths
}()

// elementPieces is the number of range-check pieces of one base-field element.
var elementPieces = func() int {
	n := 0
	for _, w := range fpWidths {
		n += (w + layout.PieceBits - 1) / layout.PieceBits
	}
	return n
}()

// feFromBig reduces any integer, negative ones included, into the field.
func feFromBig(v *big.Int) field.Element {
	var canonical big.Int
	canonical.Mod(v, fieldPrime())
	var encoded [32]byte
	canonical.FillBytes(encoded[:])
	slices.Reverse(encoded[:])
	var out field.Element
	if _, err := out.SetBytes(encoded[:]); err != nil {
		panic(err) // unreachable: the input is exactly 32 bytes
	}
	return out
}

// feFromLimbs recomposes signed hint limbs, as offsetHint and torsionIndexHint do.
func feFromLimbs(q *big.Int, limbs []*big.Int) field.Element {
	return feFromBig(curve25519.BalancedInteger(q, limbs, layout.LimbBits))
}

type nativeMont struct{ x, y field.Element }

// nativeEdwards is an affine Edwards point in the native field.
type nativeEdwards struct{ x, y field.Element }

func nativeEdwardsFromHost(p hostPoint) nativeEdwards {
	return nativeEdwards{feFromBig(p.x), feFromBig(p.y)}
}

// nativeEdAdd is hostAdd in the native field: the complete twisted Edwards
// law with one shared inversion of both denominators.
func nativeEdAdd(p, q *nativeEdwards) nativeEdwards {
	var product, nx, ny, dx, dy, inv, t1, t2 field.Element
	product.Multiply(&p.x, &q.x)
	product.Multiply(&product, &p.y)
	product.Multiply(&product, &q.y)
	product.Multiply(&product, &nativeD)
	t1.Multiply(&p.x, &q.y)
	t2.Multiply(&p.y, &q.x)
	nx.Add(&t1, &t2)
	t1.Multiply(&p.y, &q.y)
	t2.Multiply(&p.x, &q.x)
	ny.Add(&t1, &t2)
	dx.Add(&nativeOne, &product)
	dy.Subtract(&nativeOne, &product)
	inv.Multiply(&dx, &dy)
	inv.Invert(&inv)
	var r nativeEdwards
	r.x.Multiply(&nx, &dy)
	r.x.Multiply(&r.x, &inv)
	r.y.Multiply(&ny, &dx)
	r.y.Multiply(&r.y, &inv)
	return r
}

func nativeEdNeg(p nativeEdwards) nativeEdwards {
	p.x.Negate(&p.x)
	return p
}

func (p *nativeEdwards) isIdentity() bool {
	return p.x.Equal(new(field.Element)) == 1 && p.y.Equal(&nativeOne) == 1
}

// nativeMontFromEd is hostMont in the native field. Invert(0)=0 matches ratio.
func nativeMontFromEd(x, y *field.Element) nativeMont {
	var num, den, u, inv field.Element
	num.Add(&nativeOne, y)
	den.Subtract(&nativeOne, y)
	inv.Invert(&den)
	u.Multiply(&num, &inv)
	var r nativeMont
	r.x.Add(&u, &nativeMontOffset)
	r.y.Multiply(&u, &nativeMontScale)
	inv.Invert(x)
	r.y.Multiply(&r.y, &inv)
	return r
}

// nativeTangent is the slope montTangentHint proposed: (3x^2+A)/(2y).
func nativeTangent(p *nativeMont) field.Element {
	var x2, num, den, l field.Element
	x2.Square(&p.x)
	num.Add(&x2, &x2)
	num.Add(&num, &x2)
	num.Add(&num, &nativeMontA)
	den.Add(&p.y, &p.y)
	den.Invert(&den)
	l.Multiply(&num, &den)
	return l
}

// nativeSlope is the slope montSlopeHint proposed: the tangent for equal
// points or when equalX is set, the chord otherwise.
func nativeSlope(p, q *nativeMont, equalX bool) field.Element {
	if equalX || (p.x.Equal(&q.x) == 1 && p.y.Equal(&q.y) == 1) {
		return nativeTangent(p)
	}
	var num, den, l field.Element
	num.Subtract(&q.y, &p.y)
	den.Subtract(&q.x, &p.x)
	den.Invert(&den)
	l.Multiply(&num, &den)
	return l
}

// nativeAdd evaluates montAdd's lazy output for slope l.
func nativeAdd(p, q *nativeMont, l *field.Element) nativeMont {
	var r nativeMont
	var t field.Element
	r.x.Square(l)
	r.x.Subtract(&r.x, &p.x)
	r.x.Subtract(&r.x, &q.x)
	t.Subtract(&q.x, &r.x)
	r.y.Multiply(l, &t)
	r.y.Subtract(&r.y, &q.y)
	return r
}

// nativeDouble evaluates montDouble's lazy output for slope l.
func nativeDouble(p *nativeMont, l *field.Element) nativeMont {
	var r nativeMont
	var t field.Element
	r.x.Square(l)
	r.x.Subtract(&r.x, &p.x)
	r.x.Subtract(&r.x, &p.x)
	t.Subtract(&p.x, &r.x)
	r.y.Multiply(l, &t)
	r.y.Subtract(&r.y, &p.y)
	return r
}

// nativeQuadrupleAdd evaluates quadrupleAddChecked: the three slopes the
// montTangentHint, montSlopeHint and montSecondHint steps proposed, and the
// lazy output point of the fused step.
func nativeQuadrupleAdd(p, t *nativeMont) (r nativeMont, l0, l1, mu field.Element) {
	l0 = nativeTangent(p)
	d := nativeDouble(p, &l0)
	l1 = nativeSlope(&d, t, false)
	var x2, den, sum, diff, tmp field.Element
	x2.Square(&l1)
	x2.Subtract(&x2, &d.x)
	x2.Subtract(&x2, &t.x)
	den.Subtract(&x2, &d.x)
	den.Invert(&den)
	mu.Add(&d.y, &d.y)
	mu.Multiply(&mu, &den)
	sum.Add(&mu, &l1)
	// x = (mu+l1)^2 - l1^2 + tx
	r.x.Square(&sum)
	tmp.Square(&l1)
	r.x.Subtract(&r.x, &tmp)
	r.x.Add(&r.x, &t.x)
	// y = (l1+mu)(x - xd) + l1(tx - xd) - ty
	tmp.Subtract(&r.x, &d.x)
	r.y.Multiply(&sum, &tmp)
	diff.Subtract(&t.x, &d.x)
	tmp.Multiply(&l1, &diff)
	r.y.Add(&r.y, &tmp)
	r.y.Subtract(&r.y, &t.y)
	return r, l0, l1, mu
}

// canonicalLimbs splits the canonical residue of v into its unsigned limbs.
func canonicalLimbs(v *field.Element) []uint64 {
	encoded := v.Bytes()
	var words [5]uint64 // the zero fifth word pads reads past bit 255
	for i := range 4 {
		words[i] = binary.LittleEndian.Uint64(encoded[8*i:])
	}
	limbs := make([]uint64, len(fpWidths))
	offset := uint(0)
	for i, w := range fpWidths {
		shift := offset % 64
		limb := words[offset/64] >> shift
		if shift+uint(w) > 64 {
			limb |= words[offset/64+1] << (64 - shift)
		}
		limbs[i] = limb & (1<<uint(w) - 1)
		offset += uint(w)
	}
	return limbs
}

// writeBalanced writes the pieces of v+offset, the form BalancedFromPieces reads.
func writeBalanced(out []*big.Int, v *field.Element) {
	var shifted field.Element
	shifted.Add(v, &nativeBalanceOffset)
	pieceBits := uint(layout.PieceBits)
	pos := 0
	for i, limb := range canonicalLimbs(&shifted) {
		for rem := uint(fpWidths[i]); rem > 0; pos++ {
			w := min(pieceBits, rem)
			out[pos].SetUint64(limb & (1<<w - 1))
			limb >>= w
			rem -= w
		}
	}
}

// writePacked writes the canonical limbs of v grouped in pairs, the lookup
// row form of curve25519.PackCoordinate with group two.
func writePacked(out []*big.Int, v *field.Element) {
	limbs := canonicalLimbs(v)
	for g := 0; g*2 < len(limbs); g++ {
		out[g].SetUint64(limbs[2*g])
		if 2*g+1 < len(limbs) {
			out[g].Add(out[g], new(big.Int).Lsh(new(big.Int).SetUint64(limbs[2*g+1]), uint(layout.LimbBits)))
		}
	}
}
