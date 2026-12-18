package vmdir

import (
	"crypto/rand"
	"crypto/sha1"
	"fmt"
	"math/big"

	"labrea/internal/proto"
)

// SRP as cyrus-sasl 2.1.28's srp plug-in computes it with vmdir's srp_mda sha1 (plugins/srp.c):
// x = H(salt | H(user ":" pass)), v = g^x mod N, B = (3v + g^b) mod N with b a random 128-bit
// number plus the bits of N. vmdir keeps { utf8(mda) mpi(v) os(salt) } as vmwSRPSecret.

// Group is the server's SRP group and options, read from the recorded step-1 reply.
type Group struct {
	N, G *big.Int
	L    string // the server options it offers
}

// ReadStart reads a server's recorded step-1 message { 0x00 mpi(N) mpi(g) os(salt) mpi(B) utf8(L) }.
func ReadStart(blob []byte) (Group, error) {
	p := proto.ParseSRPBuffer(blob, "cmmoms")
	if p == nil || p[0][0] != 0 {
		return Group{}, fmt.Errorf("not an SRP server step-1 message")
	}
	return Group{N: new(big.Int).SetBytes(p[1]), G: new(big.Int).SetBytes(p[2]), L: string(p[5])}, nil
}

// Start is the server's step-1 message.
func (g Group) Start(salt, B []byte) []byte {
	return proto.SRPBuffer("cmmoms", []byte{0}, g.N.Bytes(), g.G.Bytes(), salt, B, []byte(g.L))
}

// Verifier is v for user and password with salt.
func (g Group) Verifier(salt []byte, user, pass string) *big.Int {
	h := sha1.Sum([]byte(user + ":" + pass))
	x := sha1.Sum(append(append([]byte{}, salt...), h[:]...))
	return new(big.Int).Exp(g.G, new(big.Int).SetBytes(x[:]), g.N)
}

// Secret is vmwSRPSecret as vmdir stores it.
func Secret(v *big.Int, salt []byte) []byte {
	return proto.SRPBuffer("smo", []byte("SHA-1"), v.Bytes(), salt)
}

// B is a fresh server public value for verifier v.
func (g Group) B(v *big.Int) []byte {
	b, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	b.Add(b, big.NewInt(int64(g.N.BitLen())))
	B := new(big.Int).Exp(g.G, b, g.N)
	B.Add(B, new(big.Int).Mul(big.NewInt(3), v)).Mod(B, g.N)
	return B.Bytes()
}
