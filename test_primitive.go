package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/cloudflare/bn256"
)

// ---------- PPRF types and functions ----------
const (
	InputLenBits = 32
	SeedLen      = 32
)

type Key struct {
	nodes map[uint64][]byte
}

func makeKey(depth int, prefix uint32) uint64 {
	return (uint64(depth) << 32) | uint64(prefix)
}

func prg(seed []byte) (left, right []byte) {
	hLeft := sha256.New()
	hLeft.Write(seed)
	hLeft.Write([]byte("left"))
	left = hLeft.Sum(nil)

	hRight := sha256.New()
	hRight.Write(seed)
	hRight.Write([]byte("right"))
	right = hRight.Sum(nil)
	return
}

func NewKey() (*Key, error) {
	seed := make([]byte, SeedLen)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return &Key{nodes: map[uint64][]byte{makeKey(0, 0): seed}}, nil
}

func Eval(k *Key, val uint32) ([]byte, error) {
	curDepth := -1
	var curSeed []byte

	for d := 32; d >= 0; d-- {
		prefix := val & (0xFFFFFFFF << (32 - d))
		if seed, ok := k.nodes[makeKey(d, prefix)]; ok {
			curSeed = seed
			curDepth = d
			break
		}
	}
	if curSeed == nil {
		return nil, errors.New("invalid key: no root seed")
	}

	for i := curDepth; i < 32; i++ {
		left, right := prg(curSeed)
		if (val>>(31-i))&1 == 0 {
			curSeed = left
		} else {
			curSeed = right
		}
	}
	return curSeed, nil
}

func Puncture(k *Key, val uint32) (*Key, error) {
	newNodes := make(map[uint64][]byte, len(k.nodes)+32)
	for key, v := range k.nodes {
		newNodes[key] = v
	}

	curDepth := -1
	var curSeed []byte
	for d := 32; d >= 0; d-- {
		prefix := val & (0xFFFFFFFF << (32 - d))
		if seed, ok := k.nodes[makeKey(d, prefix)]; ok {
			curSeed = seed
			curDepth = d
			break
		}
	}
	if curSeed == nil {
		return nil, errors.New("cannot puncture: no seed for prefix")
	}

	for i := curDepth; i < 32; i++ {
		left, right := prg(curSeed)
		bit := (val >> (31 - i)) & 1

		mask := uint32(0xFFFFFFFF) << (31 - i)
		siblingVal := (val & mask) ^ (1 << (31 - i))

		if bit == 0 {
			newNodes[makeKey(i+1, siblingVal)] = right
			curSeed = left
		} else {
			newNodes[makeKey(i+1, siblingVal)] = left
			curSeed = right
		}
	}

	for d := curDepth; d <= 32; d++ {
		prefix := val & (0xFFFFFFFF << (32 - d))
		delete(newNodes, makeKey(d, prefix))
	}

	return &Key{nodes: newNodes}, nil
}

// ---------- global test data ----------
var (
	sha256Data []byte

	eccK  *big.Int
	eccP1 *bn256.G1
	eccP2 *bn256.G1

	aesKey    []byte
	aesPlain  []byte
	aesNonce  []byte
	aesCipher []byte

	pairP *bn256.G1
	pairQ *bn256.G2

	chebMod *big.Int
	chebX   *big.Int
	chebS   *big.Int

	pprfKey *Key
	pprfVal uint32
)

func init() {
	sha256Data = make([]byte, 128)
	rand.Read(sha256Data)

	kBytes := make([]byte, 32)
	rand.Read(kBytes)
	eccK = new(big.Int).SetBytes(kBytes)
	eccK.Mod(eccK, bn256.Order)

	k1, _ := rand.Int(rand.Reader, bn256.Order)
	k2, _ := rand.Int(rand.Reader, bn256.Order)
	eccP1 = new(bn256.G1).ScalarBaseMult(k1)
	eccP2 = new(bn256.G1).ScalarBaseMult(k2)

	aesKey = make([]byte, 16)
	rand.Read(aesKey)
	aesPlain = make([]byte, 128)
	rand.Read(aesPlain)
	aesNonce = make([]byte, aes.BlockSize)
	rand.Read(aesNonce)
	aesCipher = make([]byte, len(aesPlain))

	aBytes := make([]byte, 32)
	bBytes := make([]byte, 32)
	rand.Read(aBytes)
	rand.Read(bBytes)
	a := new(big.Int).SetBytes(aBytes)
	b := new(big.Int).SetBytes(bBytes)
	a.Mod(a, bn256.Order)
	b.Mod(b, bn256.Order)
	pairP = new(bn256.G1).ScalarBaseMult(a)
	pairQ = new(bn256.G2).ScalarBaseMult(b)

	chebMod, _ = new(big.Int).SetString("1120333675872070021299531270329543505825074287223", 10)
	chebX = big.NewInt(25749480)
	sBytes := make([]byte, 20)
	rand.Read(sBytes)
	chebS = new(big.Int).SetBytes(sBytes)

	// PPRF: create a key and random value
	pprfKey, _ = NewKey()
	valBytes := make([]byte, 4)
	rand.Read(valBytes)
	pprfVal = uint32(valBytes[0])<<24 | uint32(valBytes[1])<<16 | uint32(valBytes[2])<<8 | uint32(valBytes[3])
}

// ---------- benchmark helper ----------
func benchmark(name string, n int, fn func()) {
	start := time.Now()
	for i := 0; i < n; i++ {
		fn()
	}
	elapsed := time.Since(start)
	avg := elapsed / time.Duration(n)
	fmt.Printf("%-20s: %10d ops, total %10v, avg %8v per op\n", name, n, elapsed, avg)
}

// ---------- benchmark functions ----------
func benchSHA256() {
	h := sha256.New()
	h.Write(sha256Data)
	h.Sum(nil)
}

func benchECCMul() {
	new(bn256.G1).ScalarBaseMult(eccK)
}

func benchECCAdd() {
	new(bn256.G1).Add(eccP1, eccP2)
}

func benchAESCTREncrypt() {
	block, _ := aes.NewCipher(aesKey)
	stream := cipher.NewCTR(block, aesNonce)
	stream.XORKeyStream(aesCipher, aesPlain)
}

func benchAESCTRDecrypt() {
	block, _ := aes.NewCipher(aesKey)
	stream := cipher.NewCTR(block, aesNonce)
	stream.XORKeyStream(aesPlain, aesCipher)
}

func benchPairing() {
	bn256.Pair(pairP, pairQ)
}

// ---------- Chebyshev helpers ----------
type Matrix [2][2]*big.Int

func matMul(a, b Matrix, mod *big.Int) Matrix {
	var res Matrix
	res[0][0] = new(big.Int).Mul(a[0][0], b[0][0])
	res[0][0].Add(res[0][0], new(big.Int).Mul(a[0][1], b[1][0]))
	res[0][0].Mod(res[0][0], mod)

	res[0][1] = new(big.Int).Mul(a[0][0], b[0][1])
	res[0][1].Add(res[0][1], new(big.Int).Mul(a[0][1], b[1][1]))
	res[0][1].Mod(res[0][1], mod)

	res[1][0] = new(big.Int).Mul(a[1][0], b[0][0])
	res[1][0].Add(res[1][0], new(big.Int).Mul(a[1][1], b[1][0]))
	res[1][0].Mod(res[1][0], mod)

	res[1][1] = new(big.Int).Mul(a[1][0], b[0][1])
	res[1][1].Add(res[1][1], new(big.Int).Mul(a[1][1], b[1][1]))
	res[1][1].Mod(res[1][1], mod)

	return res
}

func matPow(mat Matrix, power, mod *big.Int) Matrix {
	res := Matrix{
		{big.NewInt(1), big.NewInt(0)},
		{big.NewInt(0), big.NewInt(1)},
	}
	zero := big.NewInt(0)
	p := new(big.Int).Set(power)
	for p.Cmp(zero) > 0 {
		if new(big.Int).And(p, big.NewInt(1)).Cmp(big.NewInt(1)) == 0 {
			res = matMul(res, mat, mod)
		}
		mat = matMul(mat, mat, mod)
		p.Rsh(p, 1)
	}
	return res
}

func chebyshevFast(n, x, mod *big.Int) *big.Int {
	zero := big.NewInt(0)
	one := big.NewInt(1)
	two := big.NewInt(2)

	if n.Cmp(zero) == 0 {
		return new(big.Int).Mod(one, mod)
	}
	if n.Cmp(one) == 0 {
		return new(big.Int).Mod(x, mod)
	}

	twoX := new(big.Int).Mul(two, x)
	twoX.Mod(twoX, mod)
	mat := Matrix{
		{big.NewInt(0), big.NewInt(1)},
		{big.NewInt(1), twoX},
	}
	exp := new(big.Int).Sub(n, one)
	matN := matPow(mat, exp, mod)

	t1 := new(big.Int).Mod(x, mod)
	t2 := new(big.Int).Mul(two, x)
	t2.Mul(t2, x)
	t2.Sub(t2, one)
	t2.Mod(t2, mod)

	res := new(big.Int).Mul(matN[0][0], t1)
	res.Add(res, new(big.Int).Mul(matN[0][1], t2))
	res.Mod(res, mod)
	return res
}

func benchChebyshev() {
	chebyshevFast(chebS, chebX, chebMod)
}

// ---------- PPRF benchmark functions ----------
func benchPPRFEval() {
	Eval(pprfKey, pprfVal)
}

func benchPPRFPuncture() {
	// Create a fresh key for each puncture to avoid exhausting the key
	key, _ := NewKey()
	Puncture(key, pprfVal)
}

// ---------- main ----------
func main() {
	fmt.Println("=== Cryptographic primitive benchmark (average per operation) ===")
	fmt.Println()

	const (
		nSHA256   = 100000
		nAES      = 100000
		nECCMul   = 10000
		nECCAdd   = 10000
		nPairing  = 1000
		nCheb     = 10000
		nPPRFEval = 10000
		nPPRFPunc = 1000
	)

	benchmark("SHA256", nSHA256, benchSHA256)
	benchmark("AES-CTR Encrypt", nAES, benchAESCTREncrypt)
	benchmark("AES-CTR Decrypt", nAES, benchAESCTRDecrypt)
	benchmark("ECC ScalarMul", nECCMul, benchECCMul)
	benchmark("ECC Add", nECCAdd, benchECCAdd)
	benchmark("Bilinear Pairing", nPairing, benchPairing)
	benchmark("Chebyshev (160-bit)", nCheb, benchChebyshev)
	benchmark("PPRF Eval", nPPRFEval, benchPPRFEval)
	benchmark("PPRF Puncture", nPPRFPunc, benchPPRFPuncture)

	fmt.Println()
	fmt.Println("=== Done ===")
}
