package ed25519

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/nonnative"
)

func (c *curve) montBase(bits []frontend.Variable) *point {
	digits, odd, zero := c.recode(bits)
	return c.montBaseRecoded(digits, odd, zero)
}

func (c *curve) recode(bits []frontend.Variable) ([]frontend.Variable, frontend.Variable, frontend.Variable) {
	s := c.fromBits(c.fr, bits)
	odd := bits[0]
	zero := c.api.IsZero(c.api.Add(0, 0, bits...))
	return c.recodeValue(s, odd, zero, len(bits))
}

// quadrupleAddHinted runs one ladder step with each slope from its own
// per-slope hint, so tests can forge a single slope of quadrupleAddChecked.
func (c *curve) quadrupleAddHinted(p, t *montPoint) *montPoint {
	fp := c.fp
	l0 := fp.HintBalanced(montTangentHint, 1, nil, p.x, p.y)[0]
	xd := fp.Lazy(nonnative.T(1, l0, l0), nonnative.T(-2, p.x))
	yd := fp.Lazy(nonnative.T(1, l0, fp.Sub(p.x, xd)), nonnative.T(-1, p.y))
	l1 := fp.HintBalanced(montSlopeHint, 1, []frontend.Variable{0}, xd, yd, t.x, t.y)[0]
	x2 := fp.Lazy(nonnative.T(1, l1, l1), nonnative.T(-1, xd), nonnative.T(-1, t.x))
	mu := fp.HintBalanced(montSecondHint, 1, nil, xd, yd, x2)[0]
	return c.quadrupleAddChecked(p, t, l0, l1, mu)
}

func init() {
	solver.RegisterHint(montTangentHint, montSlopeHint, montSecondHint)
}

// Evaluates the Montgomery curve polynomial over the host field.
func montNumerator(x *big.Int) *big.Int {
	return new(big.Int).Add(new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(x, x)), montA)
}

// Suggest a tangent. Callers range-check its signed limbs and bind 2*y*slope.
func montTangentHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(p *big.Int, _, v, o []*big.Int) error {
		if len(v) != 2 || len(o) != 1 {
			return errors.New("montgomery tangent shape")
		}
		o[0].Set(ratio(p, montNumerator(v[0]), new(big.Int).Lsh(v[1], 1)))
		return nil
	})
}

// Suggest chord/tangent slope. The ladder step binds its relation.
func montSlopeHint(q *big.Int, in, out []*big.Int) error {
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

// Suggest the second ladder slope. quadrupleAddChecked owns its relation.
func montSecondHint(q *big.Int, in, out []*big.Int) error {
	return nonnative.Unwrap(q, in, out, func(p *big.Int, _, v, o []*big.Int) error {
		if len(v) != 3 || len(o) != 1 {
			return errors.New("montgomery second slope shape")
		}
		o[0].Set(ratio(p, new(big.Int).Lsh(v[1], 1), new(big.Int).Sub(v[2], v[0])))
		return nil
	})
}
