package releasesign

import (
	"crypto/ed25519"
	"math/big"
)

// The Ed25519 curve, -x^2 + y^2 = 1 + d*x^2*y^2 over the field of p = 2^255 - 19 (RFC 8032, section 5.1).
var (
	fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// curveD is -121665/121666 mod p.
	curveD = func() *big.Int {
		inv := new(big.Int).ModInverse(big.NewInt(121666), fieldP)
		d := new(big.Int).Mul(big.NewInt(-121665), inv)
		return d.Mod(d, fieldP)
	}()
)

// edPoint is an affine point on the curve.
type edPoint struct{ x, y *big.Int }

// isStrongPublicKey reports whether pub is a canonical encoding of a curve point whose order is not a divisor of 8.
// crypto/ed25519 checks neither. A key of small order (the identity among them) lets a signature with R and S chosen
// without the private key verify, and a non-canonical encoding is a second spelling of a key. Every honest key is a
// multiple of the base point and passes.
func isStrongPublicKey(pub []byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	p, ok := decodePoint(pub)
	if !ok {
		return false
	}
	for i := 0; i < 3; i++ {
		p = addPoints(p, p)
	}
	// 8P is the identity (0, 1) exactly when the order of P divides 8.
	return p.x.Sign() != 0 || p.y.Cmp(big.NewInt(1)) != 0
}

// decodePoint decodes a 32-byte point (RFC 8032, section 5.1.3) and refuses any encoding that is not canonical.
func decodePoint(enc []byte) (edPoint, bool) {
	le := make([]byte, len(enc))
	copy(le, enc)
	sign := le[31] >> 7
	le[31] &= 0x7f
	be := make([]byte, len(le))
	for i := range le {
		be[len(le)-1-i] = le[i]
	}
	y := new(big.Int).SetBytes(be)
	if y.Cmp(fieldP) >= 0 {
		return edPoint{}, false
	}
	y2 := new(big.Int).Mul(y, y)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, fieldP)
	v := new(big.Int).Mul(curveD, y2)
	v.Add(v, big.NewInt(1))
	v.Mod(v, fieldP)
	vInv := new(big.Int).ModInverse(v, fieldP)
	if vInv == nil {
		return edPoint{}, false
	}
	x2 := new(big.Int).Mul(u, vInv)
	x2.Mod(x2, fieldP)
	x := new(big.Int).ModSqrt(x2, fieldP)
	if x == nil {
		return edPoint{}, false
	}
	if x.Sign() == 0 && sign == 1 {
		return edPoint{}, false
	}
	if x.Bit(0) != uint(sign) {
		x.Sub(fieldP, x)
	}
	return edPoint{x: x, y: y}, true
}

// addPoints adds two affine points. The Ed25519 addition law is complete, so the denominators are never zero; a zero
// one is still handled, by returning a point that is not the identity, so it can never pass as small order by accident.
func addPoints(a, b edPoint) edPoint {
	x1y2 := new(big.Int).Mul(a.x, b.y)
	y1x2 := new(big.Int).Mul(a.y, b.x)
	y1y2 := new(big.Int).Mul(a.y, b.y)
	x1x2 := new(big.Int).Mul(a.x, b.x)
	dxy := new(big.Int).Mul(curveD, x1x2)
	dxy.Mul(dxy, y1y2)
	dxy.Mod(dxy, fieldP)

	xNum := new(big.Int).Add(x1y2, y1x2)
	xDen := new(big.Int).Add(big.NewInt(1), dxy)
	yNum := new(big.Int).Add(y1y2, x1x2)
	yDen := new(big.Int).Sub(big.NewInt(1), dxy)
	xInv := new(big.Int).ModInverse(xDen.Mod(xDen, fieldP), fieldP)
	yInv := new(big.Int).ModInverse(yDen.Mod(yDen, fieldP), fieldP)
	if xInv == nil || yInv == nil {
		return edPoint{x: big.NewInt(1), y: big.NewInt(0)}
	}
	x := xNum.Mul(xNum, xInv)
	y := yNum.Mul(yNum, yInv)
	return edPoint{x: x.Mod(x, fieldP), y: y.Mod(y, fieldP)}
}
