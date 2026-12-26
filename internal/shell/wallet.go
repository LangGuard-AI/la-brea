package shell

import (
	"bytes"
	"crypto/sha256"
	"strings"
)

// Cryptocurrency wallet addresses in a program's strings or a script: the payout address of a
// miner, or where a ransom note asks to pay. Monero (base58, 95 characters from 4 or 8, 106 for an
// integrated address), Bitcoin (base58check from 1 or 3, bech32 from bc1) and Ethereum (0x and 40
// hex digits, only next to a mining pool or stratum key: alone it is any contract or hash).

const base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// walletNearMax bounds the context checks (nearPool) one inspection makes: each reads about 512
// bytes, and a crafted text can hold many 0x-hex tokens. Past it a coin wallet is kept with no
// check (it is not marked a miner's), and an Ethereum one is not kept; a token turned down is not
// checked again.
const walletNearMax = 64

func isBase58(s string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(base58, s[i]) < 0 {
			return false
		}
	}
	return true
}

// moneroAddr is a Monero standard address, subaddress or integrated address. shortcut: its Keccak
// checksum is not checked (the standard library has no Keccak-256); the length, the first character
// and the alphabet are, and random text of that length rarely passes all three.
func moneroAddr(s string) bool {
	return (len(s) == 95 && (s[0] == '4' || s[0] == '8') || len(s) == 106 && s[0] == '4') && isBase58(s)
}

// base58Decode decodes a short base58 string: at most 35 characters (26 bytes), so the work is tiny.
func base58Decode(s string) []byte {
	var buf [40]byte // big-endian, its last n bytes used
	n := 0
	for i := 0; i < len(s) && i < 35; i++ {
		carry := strings.IndexByte(base58, s[i])
		for j := len(buf) - 1; j >= len(buf)-n; j-- {
			carry += int(buf[j]) * 58
			buf[j] = byte(carry)
			carry >>= 8
		}
		for carry > 0 && n < len(buf) {
			n++
			buf[len(buf)-n] = byte(carry)
			carry >>= 8
		}
	}
	z := 0 // each leading 1 is a zero byte
	for z < len(s) && s[z] == '1' {
		z++
	}
	out := make([]byte, z+n)
	copy(out[z:], buf[len(buf)-n:])
	return out
}

// bitcoinBase58 is a Bitcoin P2PKH (1...) or P2SH (3...) address whose checksum is right.
func bitcoinBase58(s string) bool {
	if len(s) < 26 || len(s) > 35 || s[0] != '1' && s[0] != '3' || !isBase58(s) {
		return false
	}
	b := base58Decode(s)
	if len(b) != 25 || b[0] != 0 && b[0] != 5 {
		return false
	}
	h := sha256.Sum256(b[:21])
	h = sha256.Sum256(h[:])
	return bytes.Equal(h[:4], b[21:])
}

const bech32Chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(v []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, x := range v {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(x)
		for i := range 5 {
			if b>>i&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// bitcoinBech32 is a Bitcoin segwit address (bc1..., lower case) whose bech32 or bech32m checksum
// is right.
func bitcoinBech32(s string) bool {
	if len(s) < 14 || len(s) > 74 || !strings.HasPrefix(s, "bc1") {
		return false
	}
	v := []byte{3, 3, 0, 2, 3} // "bc" expanded: the high bits, 0, the low bits
	for i := 3; i < len(s); i++ {
		x := strings.IndexByte(bech32Chars, s[i])
		if x < 0 {
			return false
		}
		v = append(v, byte(x))
	}
	c := bech32Polymod(v)
	return c == 1 || c == 0x2bc830a3
}

// ethereumAddr is 0x and 40 hex digits.
func ethereumAddr(s string) bool {
	if len(s) != 42 || s[0] != '0' || s[1] != 'x' {
		return false
	}
	return strings.Trim(s[2:], "0123456789abcdefABCDEF") == ""
}

// wallet sorts a token: "" for none, "eth" for an Ethereum address (kept only next to a pool key),
// "coin" for the others.
func wallet(s string) string {
	switch {
	case len(s) < 26:
		return ""
	case ethereumAddr(s):
		return "eth"
	case moneroAddr(s) || bitcoinBase58(s) || bitcoinBech32(s):
		return "coin"
	}
	return ""
}

// nearPool says whether d, read every stride bytes from at, holds a mining pool setting (case
// aside) within 256 characters of the n characters there: a stratum URL (stratum+tcp://), a
// "pool" or "pools" key, a host name with "pool" in it (pool.example.com), or the host:port
// after a miner's -o or --url. A bare word is not one: ThreadPool, AppPool and spool are not.
func nearPool(d []byte, at, stride, n int) bool {
	lo := at - 256*stride
	for lo < 0 {
		lo += stride
	}
	hi := min(len(d), at+(n+256)*stride)
	w := make([]byte, 0, (hi-lo)/stride+1)
	for k := lo; k < hi; k += stride {
		c := d[k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		w = append(w, c)
	}
	for _, k := range []string{"stratum+", "stratum://", `"pool"`, `"pools"`} {
		if bytes.Contains(w, []byte(k)) {
			return true
		}
	}
	for i := 0; i < len(w); {
		if !hostChar(w[i]) {
			i++
			continue
		}
		j := i
		for j < len(w) && hostChar(w[j]) {
			j++
		}
		tok := strings.Trim(string(w[i:j]), ".-:")
		h, port, hasPort := strings.Cut(tok, ":")
		if hostToken(tok) && strings.Contains(h, "pool") {
			return true
		}
		if hasPort && port != "" && len(port) <= 5 && strings.Trim(port, "0123456789") == "" && minerFlag(w[:i]) {
			return true
		}
		i = j
	}
	return false
}

// minerFlag says whether pre ends in a miner's pool flag and its blanks or "=": -o, -url, --url.
func minerFlag(pre []byte) bool {
	k := len(pre)
	for k > 0 && (pre[k-1] == ' ' || pre[k-1] == '=') {
		k--
	}
	if k == len(pre) {
		return false
	}
	p := pre[:k]
	return bytes.HasSuffix(p, []byte("-url")) || bytes.HasSuffix(p, []byte("-o")) && (k == 2 || !hostChar(p[k-3]))
}
