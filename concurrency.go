package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/gob"
	"errors"
	"math/big"
	"unsafe"

	// mathrand "math/rand"
	"fmt"
	"time"

	"github.com/cloudflare/bn256"
)

var (
	Byt = int(32)
)

const (
	InputLenBits = 32
	SeedLen      = 32
)

type Message1 struct {
	CID []byte
	A1  []byte
	CTR uint32
}

type St struct {
	aki  []byte
	CTRi uint32
}

type Message2 struct {
	A2 []byte
}

type Key struct {
	nodes map[uint64][]byte
}

func (k *Key) GobEncode() ([]byte, error) {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(k.nodes); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (k *Key) GobDecode(data []byte) error {
	buf := bytes.NewBuffer(data)
	dec := gob.NewDecoder(buf)
	return dec.Decode(&k.nodes)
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
func uint32ToBytes(val uint32) []byte {
	b := make([]byte, 4)
	b[0] = byte(val >> 24)
	b[1] = byte(val >> 16)
	b[2] = byte(val >> 8)
	b[3] = byte(val)
	return b
}

// func Server(CIDi []byte, A1 []byte, CTRi uint32, CIDs []byte, creds []byte, akms *Key, CTRs uint32) {
// 	aki, _ := Eval(akms, CTRi)
// 	Hash(concat(aki, creds, CIDi, uint32ToBytes(CTRs))) //A1
// 	ctri := uint32ToBytes(CTRi)
// 	Hash(concat(aki, ctri)) //A2
// 	Hash(concat(aki, ctri)) //SK
// 	akms, _ = Puncture(akms, CTRs)

// }

func main() {

	const RTT = 60 * time.Millisecond // 往返时延，可调整
	oneWayDelay := RTT / 2

	ConcurNum := uint32(1)
	for ConcurNum <= 1024 {

		messages := make([]Message1, ConcurNum)
		mmessages := make([]Message2, ConcurNum)
		st := make([]St, ConcurNum)

		//Zhao registration
		ID := RS(16)
		PW := RS(16)
		r := RS(16)
		BPW := Hash(concat(r, PW))
		CTRi := uint32(0)
		CTRs := uint32(0)

		akm, _ := NewKey()
		rr := RS(16)
		T := RS(4)
		cred := Hash(concat(ID, rr, T))
		B := Xor(cred, Hash(Xor(BPW, ID)))
		byteakm, _ := akm.GobEncode()
		BB := Xor(byteakm, Hash(Xor(BPW, ID)))
		akms := akm
		creds := cred
		//Login
		var LoginTime, UserAuthTime1, UserAuthTime2, ServerAuthTime time.Duration
		LoginStart := time.Now()
		BPW = Hash(concat(r, PW))
		Hash(Xor(Hash(ID), BPW))
		Xor(B, Hash(Xor(BPW, ID)))

		LoginTime = time.Since(LoginStart)

		//Authentication
		UserAuthStart1 := time.Now()
		for i := uint32(0); i < ConcurNum; i++ {
			aki, _ := Eval(akm, CTRi)
			CIDi := Xor(Hash(ID), Hash(aki))
			A1 := Hash(concat(aki, cred, CIDi, uint32ToBytes(CTRi)))
			messages[i] = Message1{
				CID: CIDi,
				A1:  A1,
				CTR: CTRi,
			}
			st[i] = St{
				aki:  aki,
				CTRi: CTRi,
			}
			CTRi++
		}
		UserAuthTime1 = time.Since(UserAuthStart1)

		ServerAuthStart := time.Now()
		for i := uint32(0); i < ConcurNum; i++ {
			aki, _ := Eval(akms, messages[i].CTR)
			Hash(concat(aki, creds, messages[i].CID, uint32ToBytes(CTRs))) //A1
			ctri := uint32ToBytes(CTRi)
			A2 := Hash(concat(aki, ctri)) //A2
			Hash(concat(aki, ctri))       //SK
			akms, _ = Puncture(akms, CTRs)
			CTRs = messages[i].CTR + 1
			aki_, _ := Eval(akms, CTRs)
			Xor(messages[i].CID, Hash(aki_), Hash(aki)) //update CIDi
			mmessages[i].A2 = A2
		}
		ServerAuthTime = time.Since(ServerAuthStart)

		UserAuthStart2 := time.Now()
		for i := uint32(0); i < ConcurNum; i++ {
			Hash(concat(st[i].aki, uint32ToBytes(st[i].CTRi))) //A2
			Hash(concat(st[i].aki, uint32ToBytes(st[i].CTRi))) //sk
			akm, _ = Puncture(akm, st[i].CTRi)
		}
		UserAuthTime2 = time.Since(UserAuthStart2)

		fmt.Println("============= ConcurNum = ", ConcurNum, "=============")
		// fmt.Println(LoginTime, UserAuthTime1, UserAuthTime2, ServerAuthTime)
		fmt.Println("Our", (LoginTime + UserAuthTime1 + oneWayDelay + UserAuthTime2 + oneWayDelay + ServerAuthTime).Microseconds())

		CTRi = uint32(0)
		CTRs = uint32(0)
		akm, _ = NewKey()
		akms = akm
		//Login
		var ZhaoTime time.Duration
		ZhaoTimeStart := time.Now()
		BPW = Hash(concat(r, PW))
		Hash(Xor(Hash(ID), BPW))
		Xor(B, Hash(Xor(BPW, ID)))
		for i := uint32(0); i < ConcurNum; i++ {
			Xor(BB, Hash(Xor(BPW, ID)))
			useraki, _ := Eval(akm, CTRi)
			CIDi := Xor(Hash(ID), Hash(useraki))
			A1 := Hash(concat(useraki, cred, CIDi, uint32ToBytes(CTRi)))
			messages[i] = Message1{
				CID: CIDi,
				A1:  A1,
				CTR: CTRi,
			}
			st[i] = St{
				aki:  useraki,
				CTRi: CTRi,
			}

			time.Sleep(oneWayDelay) //Send m1

			serveraki, _ := Eval(akms, messages[i].CTR)
			Hash(concat(serveraki, creds, messages[i].CID, uint32ToBytes(CTRs))) //A1
			ctri := uint32ToBytes(CTRi)
			A2 := Hash(concat(serveraki, ctri)) //A2
			Hash(concat(serveraki, ctri))       //SK
			akms, _ = Puncture(akms, CTRs)
			CTRs = messages[i].CTR + 1
			aki_, _ := Eval(akms, CTRs)
			Xor(messages[i].CID, Hash(aki_), Hash(serveraki)) //update CIDi
			mmessages[i].A2 = A2

			time.Sleep(oneWayDelay) //Send m2

			Hash(concat(st[i].aki, uint32ToBytes(st[i].CTRi))) //A2
			Hash(concat(st[i].aki, uint32ToBytes(st[i].CTRi))) //sk
			akm, _ = Puncture(akm, st[i].CTRi)
			akmbytes, _ := akm.GobEncode()
			BB = Xor(BB, akmbytes, akmbytes)
			CTRi++
		}

		ZhaoTime = time.Since(ZhaoTimeStart)

		ConcurNum *= 2
		// fmt.Println("=============", ConcurNum, "=============")

		fmt.Println("Zhao", ZhaoTime.Microseconds())

		//Wang
		var WangUserTime1, WangUserTime2, WangServerTime1, WangServerTime2 time.Duration
		bytes32 := RS(32)
		bytes16 := RS(16)
		//Registration
		kBytes := make([]byte, 32)
		rand.Read(kBytes)
		k := new(big.Int).SetBytes(kBytes)
		k.Mod(k, bn256.Order)
		//Login
		UserTime1 := time.Now()
		Hash(Xor(Hash(ID), Hash(concat(r, PW))))
		for i := uint32(0); i < ConcurNum; i++ {
			RS(16)                                           //u
			new(bn256.G1).ScalarBaseMult(k)                  //g^u
			new(bn256.G1).ScalarBaseMult(k)                  //y^u
			Hash(concat(r, ID, T))                           //k
			Xor(ID, Hash(concat(B, BB)))                     //CID
			Xor(ID, Hash(concat(B, BB)))                     //ai
			Xor(ID, Hash(concat(B, BB)))                     //k
			Hash(concat(bytes32, bytes16, bytes16, bytes16)) //M_i
			//send m1
		}
		WangUserTime1 = time.Since(UserTime1)

		ServerTime := time.Now()
		for i := uint32(0); i < ConcurNum; i++ {
			new(bn256.G1).ScalarBaseMult(k)                          //Y1
			Xor(bytes16, Hash(concat(bytes16, bytes32)))             //IDi
			Hash(concat(bytes16, ID, T))                             //k
			Hash(concat(bytes32, bytes16, bytes16, bytes16))         //M_i
			Xor(ID, Hash(concat(B, BB)))                             //ai
			Xor(ID, Hash(concat(B, BB)))                             //k
			RS(16)                                                   //v
			new(bn256.G1).ScalarBaseMult(k)                          //k_s
			new(bn256.G1).ScalarBaseMult(k)                          //y^v
			Hash(concat(ID, ID, bytes32, bytes32, bytes16, bytes32)) //C3
			//send m2
		}
		WangServerTime1 = time.Since(ServerTime)

		UserTime2 := time.Now()
		for i := uint32(0); i < ConcurNum; i++ {
			new(bn256.G1).ScalarBaseMult(k)                          //k_u
			Hash(concat(ID, ID, bytes32, bytes32, bytes16, bytes32)) //C3
			Hash(concat(ID, ID, bytes32, bytes32, bytes16, bytes32)) //C4
			Hash(concat(ID, ID, bytes32, bytes32, bytes16, bytes32)) //sk
		}
		WangUserTime2 = time.Since(UserTime2)

		ServerTime2 := time.Now()
		for i := uint32(0); i < ConcurNum; i++ {
			Hash(concat(ID, ID, bytes32, bytes32, bytes16, bytes32)) //C4
			Hash(concat(ID, ID, bytes32, bytes32, bytes16, bytes32)) //sk
		}
		WangServerTime2 = time.Since(ServerTime2)
		// fmt.Println(WangUserTime1, WangUserTime2, WangServerTime1, WangServerTime2)
		fmt.Println("Wang", (WangUserTime1 + oneWayDelay + WangServerTime1 + oneWayDelay + WangUserTime2 + oneWayDelay + WangServerTime2).Microseconds())
	}
}

/**------------*/
func benchmark(name string, echo int, fn func()) {
	t0 := time.Now().UnixNano()
	for i := 0; i < echo; i++ {
		fn()
	}
	t1 := time.Now().UnixNano()
	elapsed := t1 - t0
	fmt.Printf("%s echo:%d %.3f ms %d ns\n", name, echo, float64(elapsed)/1e6, elapsed)
}

func RS(Byt int) []byte {
	r := make([]byte, Byt)
	rand.Read(r)
	return r
}

func concat(bb ...[]byte) []byte {
	var n int
	for _, b := range bb {
		n += len(b)
	}
	out := make([]byte, n)

	var off int
	for _, b := range bb {
		off += copy(out[off:], b)
	}
	return out
}

func Xor(parts ...[]byte) []byte {
	if len(parts) == 0 {
		return nil
	}
	minLen := len(parts[0])
	for _, p := range parts[1:] {
		if len(p) < minLen {
			minLen = len(p)
		}
	}
	dst := make([]byte, minLen)

	for i := 0; i < minLen; i++ {
		val := parts[0][i]
		for _, p := range parts[1:] {
			val ^= p[i]
		}
		dst[i] = val
	}
	return dst
}

func XorUnsafe(parts ...[]byte) []byte {
	if len(parts) == 0 {
		return nil
	}
	minLen := len(parts[0])
	for _, p := range parts[1:] {
		if len(p) < minLen {
			minLen = len(p)
		}
	}
	dst := make([]byte, minLen)

	n64 := minLen / 8
	if n64 > 0 {
		d64 := (*[]uint64)(unsafe.Pointer(&dst))
		p64 := make([][]uint64, len(parts))
		for j := range parts {
			p64[j] = *(*[]uint64)(unsafe.Pointer(&parts[j]))
		}
		for i := 0; i < n64; i++ {
			v := p64[0][i]
			for j := 1; j < len(p64); j++ {
				v ^= p64[j][i]
			}
			(*d64)[i] = v
		}
	}

	off := n64 * 8
	for i := off; i < minLen; i++ {
		val := parts[0][i]
		for _, p := range parts[1:] {
			val ^= p[i]
		}
		dst[i] = val
	}
	return dst
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func min(a, b int) int {
	if a > b {
		return b
	}
	return a
}
func Hash(s []byte) []byte {
	h := sha256.New()
	h.Write(s)
	return h.Sum(nil)
}

// AES CTR
func AESEncryptCTR(PlainText, key []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("err")
	}
	iv := []byte("12345678asdfghjk")
	stream := cipher.NewCTR(block, iv)
	cipherText := make([]byte, len(PlainText))
	stream.XORKeyStream(cipherText, PlainText)
	return cipherText
}
func AESDecryptCTR(cipherText, key []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("err")
	}
	iv := []byte("12345678asdfghjk")
	stream := cipher.NewCTR(block, iv)

	stream.XORKeyStream(cipherText, cipherText)
	return cipherText
}
