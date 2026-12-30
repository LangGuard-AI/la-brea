package shell

import (
	"crypto/sha256"
	"math/big"
	"testing"
	"time"
)

// pf2PlainPrime is the search seededRSA made before the sieve: every candidate through ProbablyPrime.
func pf2PlainPrime(x *big.Int) *big.Int {
	p, one, e := new(big.Int).Set(x), big.NewInt(1), big.NewInt(65537)
	for !p.ProbablyPrime(20) || new(big.Int).GCD(nil, nil, new(big.Int).Sub(p, one), e).Cmp(one) != 0 {
		p.Add(p, big.NewInt(2))
	}
	return p
}

// TestPf2NextPrimeSameAsPlain: the sieved search finds the prime that testing each candidate finds,
// so every RSA key stays as it was: from seededRSA-like starts, a start an odd prime above
// ProbablyPrime's own trial divisors divides, a prime whose p-1 65537 divides (skipped), and with
// passes of a few candidates as well as the usual 4096.
func TestPf2NextPrimeSameAsPlain(t *testing.T) {
	var starts []*big.Int
	for i := range 3 {
		b := make([]byte, 0, 192)
		for ctr := 0; len(b) < 192; ctr++ {
			s := sha256.Sum256([]byte{byte(i), byte(ctr)})
			b = append(b, s[:]...)
		}
		b[0] |= 0xc0
		b[191] |= 1
		starts = append(starts, new(big.Int).SetBytes(b[:192]))
	}
	x59 := new(big.Int).Sub(starts[0], new(big.Int).Mod(starts[0], big.NewInt(59)))
	if x59.Bit(0) == 0 {
		x59.Add(x59, big.NewInt(59))
	}
	starts = append(starts, x59)
	step := big.NewInt(2 * 65537) // a prime 1 above a multiple of 65537: the search passes it
	p := new(big.Int).Add(new(big.Int).Sub(starts[1], new(big.Int).Mod(starts[1], step)), big.NewInt(1))
	for !p.ProbablyPrime(20) {
		p.Add(p, step)
	}
	starts = append(starts, p)
	for i, x := range starts {
		t0 := time.Now()
		want := pf2PlainPrime(x)
		plain := time.Since(t0)
		t0 = time.Now()
		got := nextPrime(x, 4096)
		sieved := time.Since(t0)
		if got.Cmp(want) != 0 || nextPrime(x, 7).Cmp(want) != 0 {
			t.Errorf("start %d: sieve gives another prime", i)
		}
		if i == len(starts)-1 && got.Cmp(x) == 0 {
			t.Errorf("start %d: the prime whose p-1 65537 divides was taken", i)
		}
		t.Logf("start %d: %d candidates on; plain %v, sieved %v", i, new(big.Int).Sub(want, x).Int64()/2, plain, sieved)
	}
}
