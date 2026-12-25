package releasesign

import (
	"math/big"
	"testing"
)

// groupOrder is L, the order of the base point: 2^252 + 27742317777372353535851937790883648493 (RFC 8032).
var groupOrder = func() *big.Int {
	c, ok := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	if !ok {
		panic("bad constant")
	}
	return c.Add(c, new(big.Int).Lsh(big.NewInt(1), 252))
}()

// scalarMult computes k*p by double and add.
func scalarMult(k *big.Int, p edPoint) edPoint {
	acc := edPoint{x: big.NewInt(0), y: big.NewInt(1)}
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc = addPoints(acc, acc)
		if k.Bit(i) == 1 {
			acc = addPoints(acc, p)
		}
	}
	return acc
}

// encodePoint is the RFC 8032 encoding: y little-endian, the low bit of x in the top bit.
func encodePoint(p edPoint) []byte {
	be := p.y.FillBytes(make([]byte, 32))
	le := make([]byte, 32)
	for i := range be {
		le[31-i] = be[i]
	}
	if p.x.Bit(0) == 1 {
		le[31] |= 0x80
	}
	return le
}

func isIdentity(p edPoint) bool { return p.x.Sign() == 0 && p.y.Cmp(big.NewInt(1)) == 0 }

// The curve arithmetic is checked against the curve's own structure rather than typed-in constants: the base point
// (y = 4/5, x even) decodes, re-encodes and has order L; every honest test key has order L; and the torsion points
// L*Q, for many decodable Q, are all of small order and all refused.
func TestCurveArithmeticAndTorsionPoints(t *testing.T) {
	y := new(big.Int).Mul(big.NewInt(4), new(big.Int).ModInverse(big.NewInt(5), fieldP))
	y.Mod(y, fieldP)
	baseEnc := encodePoint(edPoint{x: big.NewInt(0), y: y}) // x even: sign bit 0
	base, ok := decodePoint(baseEnc)
	if !ok || string(encodePoint(base)) != string(baseEnc) {
		t.Fatal("the base point does not decode and re-encode")
	}
	if !isIdentity(scalarMult(groupOrder, base)) {
		t.Fatal("L times the base point is not the identity: the addition law is wrong")
	}
	if !isStrongPublicKey(baseEnc) {
		t.Fatal("the base point was refused")
	}
	for _, b := range []byte{1, 2, 3} {
		_, pub := testKey(b)
		p, ok := decodePoint(pub)
		if !ok || !isIdentity(scalarMult(groupOrder, p)) || !isStrongPublicKey(pub) {
			t.Fatalf("test key %d is not a strong point of order L", b)
		}
	}

	torsion := map[string]bool{}
	for i := byte(0); i < 40 && len(torsion) < 8; i++ {
		enc := make([]byte, 32)
		enc[0], enc[5] = i, 0x5a
		q, ok := decodePoint(enc)
		if !ok {
			continue
		}
		tp := scalarMult(groupOrder, q)
		eight := tp
		for j := 0; j < 3; j++ {
			eight = addPoints(eight, eight)
		}
		if !isIdentity(eight) {
			t.Fatal("L*Q is not of order dividing 8")
		}
		torsion[string(encodePoint(tp))] = true
	}
	if len(torsion) < 4 {
		t.Fatalf("found only %d torsion points: the check compared too little", len(torsion))
	}
	for enc := range torsion {
		if isStrongPublicKey([]byte(enc)) {
			t.Errorf("small-order point %x was accepted", enc)
		}
	}
	t.Logf("%d distinct small-order points refused", len(torsion))
}
