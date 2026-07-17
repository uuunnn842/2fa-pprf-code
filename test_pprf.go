package main

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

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

func main() {
	total := 1 << 20 // 1,048,576

	fmt.Printf("=== PPRF Performance Test: 32-bit input, sequential puncture 1 ~ %d ===\n", total)
	fmt.Println("Initializing key...")

	key, err := NewKey()
	if err != nil {
		panic(err)
	}

	var evalTotalTime, puncTotalTime time.Duration
	initialNodes := len(key.nodes)
	currentNodes := initialNodes
	maxNodes := initialNodes
	maxAt := 0

	fmt.Printf("Ready to test %d points (1 ~ %d)...\n", total, total)

	progressInterval := total / 10
	if progressInterval < 1 {
		progressInterval = 1
	}

	startAll := time.Now()
	for val := uint32(1); val <= uint32(total); val++ {
		start := time.Now()
		_, err := Eval(key, val)
		evalTotalTime += time.Since(start)
		if err != nil {
			fmt.Printf("Eval error at val=%d: %v\n", val, err)
			return
		}

		start = time.Now()
		newKey, err := Puncture(key, val)
		puncTotalTime += time.Since(start)
		if err != nil {
			fmt.Printf("Puncture error at val=%d: %v\n", val, err)
			return
		}

		key = newKey
		currentNodes = len(key.nodes)

		if currentNodes > maxNodes {
			maxNodes = currentNodes
			maxAt = int(val)
		}

		if val%uint32(progressInterval) == 0 {
			fmt.Printf("Processed %d / %d, current nodes: %d\n", val, total, currentNodes)
		}
	}
	totalWallTime := time.Since(startAll)

	fmt.Println("\n=== Test Completed ===")
	fmt.Printf("Total points: %d\n", total)
	fmt.Printf("Eval total time: %v (avg per point: %v)\n", evalTotalTime, evalTotalTime/time.Duration(total))
	fmt.Printf("Puncture total time: %v (avg per point: %v)\n", puncTotalTime, puncTotalTime/time.Duration(total))
	fmt.Printf("Total time (Eval + Puncture): %v\n", evalTotalTime+puncTotalTime)
	fmt.Printf("Wall-clock time: %v\n", totalWallTime)

	fmt.Println("\nNode count statistics:")
	fmt.Printf("Initial nodes: %d\n", initialNodes)
	fmt.Printf("Final nodes: %d\n", currentNodes)
	fmt.Printf("Max nodes: %d (after %d punctures)\n", maxNodes, maxAt)
	fmt.Printf("Average new nodes per puncture: %.2f\n", float64(currentNodes-initialNodes)/float64(total))
}
