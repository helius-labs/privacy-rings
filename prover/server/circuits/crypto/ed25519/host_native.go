package ed25519

import (
	"math/big"
	"slices"

	"filippo.io/edwards25519/field"
)

// Hint and table arithmetic over the native Curve25519 field. It computes the
// same affine values as the integer formulas it replaced; the differential
// tests in host_native_test.go pin that. Circuit constraints bind every result.

type nativePoint struct{ x, y field.Element }

// These values are only read, including across concurrent hints.
var (
	nativeD          = fromBig(hostD)
	nativeOne        = *new(field.Element).One()
	nativeMontA      = fromBig(montA)
	nativeMontScale  = fromBig(montScale)
	nativeMontOffset = fromBig(montOffset)
)

// fromBig reduces an arbitrary signed integer modulo p. SetBytes alone would
// ignore bit 255, so it is not an integer reduction by itself.
func fromBig(v *big.Int) field.Element {
	var canonical big.Int
	canonical.Mod(v, fieldPrime())
	var encoded [32]byte
	canonical.FillBytes(encoded[:])
	slices.Reverse(encoded[:])
	var out field.Element
	if _, err := out.SetBytes(encoded[:]); err != nil {
		panic(err) // Unreachable: the input is exactly 32 bytes.
	}
	return out
}

// toBig returns a new canonical integer.
func toBig(v *field.Element) *big.Int {
	encoded := v.Bytes()
	slices.Reverse(encoded)
	return new(big.Int).SetBytes(encoded)
}

func toNative(p hostPoint) nativePoint { return nativePoint{fromBig(p.x), fromBig(p.y)} }

func (p *nativePoint) host() hostPoint { return hostPoint{toBig(&p.x), toBig(&p.y)} }

// nativeRatio returns num/den, and zero for a zero denominator like
// curve25519.ModRatio.
func nativeRatio(num, den *field.Element) field.Element {
	var out field.Element
	out.Invert(den) // Invert(0) = 0.
	out.Multiply(&out, num)
	return out
}

// nativeAdd is the complete twisted Edwards addition of hostAdd.
func nativeAdd(p, q *nativePoint) nativePoint {
	var product, nx, ny, dx, dy, t field.Element
	product.Multiply(&p.x, &q.x)
	product.Multiply(&product, &p.y)
	product.Multiply(&product, &q.y)
	product.Multiply(&product, &nativeD)
	nx.Multiply(&p.x, &q.y)
	t.Multiply(&p.y, &q.x)
	nx.Add(&nx, &t)
	ny.Multiply(&p.y, &q.y)
	t.Multiply(&p.x, &q.x)
	ny.Add(&ny, &t)
	dx.Add(&nativeOne, &product)
	dy.Subtract(&nativeOne, &product)
	// On the curve both denominators are nonzero. Share their inversion.
	t.Multiply(&dx, &dy)
	var r nativePoint
	if t.Equal(new(field.Element).Zero()) == 1 {
		// Keep malformed hint inputs total, as in the individual divisions.
		r.x = nativeRatio(&nx, &dx)
		r.y = nativeRatio(&ny, &dy)
		return r
	}
	t.Invert(&t)
	r.x.Multiply(&nx, &dy)
	r.x.Multiply(&r.x, &t)
	r.y.Multiply(&ny, &dx)
	r.y.Multiply(&r.y, &t)
	return r
}

func nativeNeg(p *nativePoint) nativePoint {
	var r nativePoint
	r.x.Negate(&p.x)
	r.y = p.y
	return r
}

func nativeIdentity(p *nativePoint) bool {
	return p.x.Equal(new(field.Element).Zero()) == 1 && p.y.Equal(&nativeOne) == 1
}

// nativeMul is the extended-coordinate double-and-add of hostMul.
func nativeMul(p *nativePoint, s *big.Int) nativePoint {
	var baseMinus, basePlus, baseD2T field.Element
	baseMinus.Subtract(&p.y, &p.x)
	basePlus.Add(&p.y, &p.x)
	baseD2T.Multiply(&p.x, &p.y)
	baseD2T.Multiply(&baseD2T, &nativeD)
	baseD2T.Add(&baseD2T, &baseD2T)
	var x, y, z, t field.Element
	y.One()
	z.One()
	var a, b, c, d, e, f, g, h field.Element
	for i := s.BitLen() - 1; i >= 0; i-- {
		a.Square(&x)
		b.Square(&y)
		c.Square(&z)
		c.Add(&c, &c)
		d.Negate(&a)
		e.Add(&x, &y)
		e.Square(&e)
		e.Subtract(&e, &a)
		e.Subtract(&e, &b)
		g.Add(&d, &b)
		h.Subtract(&d, &b)
		f.Subtract(&g, &c)
		x.Multiply(&e, &f)
		y.Multiply(&g, &h)
		z.Multiply(&f, &g)
		t.Multiply(&e, &h)
		if s.Bit(i) != 0 {
			a.Subtract(&y, &x)
			a.Multiply(&a, &baseMinus)
			b.Add(&y, &x)
			b.Multiply(&b, &basePlus)
			c.Multiply(&t, &baseD2T)
			d.Add(&z, &z) // The fixed base has Z=1.
			e.Subtract(&b, &a)
			f.Subtract(&d, &c)
			g.Add(&d, &c)
			h.Add(&b, &a)
			x.Multiply(&e, &f)
			y.Multiply(&g, &h)
			z.Multiply(&f, &g)
			t.Multiply(&e, &h)
		}
	}
	// Invalid coordinates can yield Z=0. Invert(0)=0 then returns (0,0), and
	// hints must not panic. Circuit constraints reject invalid points.
	z.Invert(&z)
	var r nativePoint
	r.x.Multiply(&x, &z)
	r.y.Multiply(&y, &z)
	return r
}

// nativeMont is the birational map of hostMont.
func nativeMont(p *nativePoint) nativePoint {
	var num, den nativePoint
	num.x.Add(&nativeOne, &p.y)
	den.x.Subtract(&nativeOne, &p.y)
	u := nativeRatio(&num.x, &den.x)
	num.y.Multiply(&u, &nativeMontScale)
	var r nativePoint
	r.y = nativeRatio(&num.y, &p.x)
	r.x.Add(&u, &nativeMontOffset)
	return r
}

// nativeMontTangent returns (3x^2+A)/(2y).
func nativeMontTangent(x, y *field.Element) field.Element {
	var x2, num, den field.Element
	x2.Square(x)
	num.Add(&x2, &x2)
	num.Add(&num, &x2)
	num.Add(&num, &nativeMontA)
	den.Add(y, y)
	return nativeRatio(&num, &den)
}
