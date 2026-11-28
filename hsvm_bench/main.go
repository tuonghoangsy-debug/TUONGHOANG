// Microbenchmark of the HSVM verification core (formula (9)) for one transaction:
// 1 client hybrid signature (0x0101) + 2 endorsement hybrid signatures.
package main

import (
	"os"
	"strconv"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"runtime"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type rec struct {
	pkBytes []byte
	ecPub   *ecdsa.PublicKey
	sigT    []byte
	sigP    []byte
	ctx     []byte
	h       []byte
}

var halfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

func lbl(p string, tau uint16) []byte {
	b := make([]byte, 16)
	copy(b, p)
	binary.BigEndian.PutUint16(b[12:], tau)
	return b
}
func encGamma(chain, epoch, ver []byte) []byte {
	var out []byte
	for _, f := range [][]byte{chain, epoch, ver} {
		l := make([]byte, 2)
		binary.BigEndian.PutUint16(l, uint16(len(f)))
		out = append(out, l...)
		out = append(out, f...)
	}
	return out
}

type ecSig struct{ R, S *big.Int }

func verifyHybrid(r *rec) bool {
	// ECDSA component: strict DER + low-S, then verify SHA-256(c||h)
	var s ecSig
	rest, err := asn1.Unmarshal(r.sigT, &s)
	if err != nil || len(rest) != 0 || s.S.Cmp(halfN) > 0 {
		return false
	}
	d := sha256.Sum256(append(append([]byte{}, r.ctx...), r.h...))
	if !ecdsa.Verify(r.ecPub, d[:], s.R, s.S) {
		return false
	}
	// ML-DSA component: unpack registered key each time (conservative), verify with ctx
	var pk mldsa65.PublicKey
	if pk.UnmarshalBinary(r.pkBytes) != nil {
		return false
	}
	return mldsa65.Verify(&pk, r.h, r.ctx, r.sigP)
}

func mk(prefix string, msg []byte, gamma []byte) *rec {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pk, sk, _ := mldsa65.GenerateKey(rand.Reader)
	h := sha512.Sum512(msg)
	c := append(lbl(prefix, 0x0101), gamma...)
	d := sha256.Sum256(append(append([]byte{}, c...), h[:]...))
	R, S, _ := ecdsa.Sign(rand.Reader, ek, d[:])
	if S.Cmp(halfN) > 0 {
		S.Sub(elliptic.P256().Params().N, S)
	}
	der, _ := asn1.Marshal(ecSig{R, S})
	sigP := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, h[:], c, false, sigP); err != nil {
		panic(err)
	}
	pkb, _ := pk.MarshalBinary()
	return &rec{pkb, &ek.PublicKey, der, sigP, c, h[:]}
}

func main() {
	runtime.GOMAXPROCS(1)
	gamma := encGamma(make([]byte, 16), make([]byte, 8), make([]byte, 4))
	canon := make([]byte, 1024)  // Canon(tx), ~1 KB
	prp := make([]byte, 4096)    // ProposalResponsePayload incl. RWSet, ~4 KB
	rand.Read(canon); rand.Read(prp)
	cl := mk("FABRIC-PQS-1", canon, gamma)
	e1 := mk("FABRIC-END-1", prp, gamma)
	e2 := mk("FABRIC-END-1", prp, gamma)
	if !verifyHybrid(cl) || !verifyHybrid(e1) || !verifyHybrid(e2) {
		panic("verify failed")
	}
	tx := func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			h := sha512.Sum512(canon) // recompute hmsg
			hp := sha512.Sum512(prp)  // recompute hprp
			_ = h; _ = hp
			if !verifyHybrid(cl) || !verifyHybrid(e1) || !verifyHybrid(e2) {
				panic("x")
			}
		}
	}
	unpack := func(b *testing.B) {
		for i := 0; i < b.N; i++ { var pk mldsa65.PublicKey; pk.UnmarshalBinary(cl.pkBytes) }
	}
	mlOnly := func(b *testing.B) {
		var pk mldsa65.PublicKey
		pk.UnmarshalBinary(cl.pkBytes)
		for i := 0; i < b.N; i++ {
			if !mldsa65.Verify(&pk, cl.h, cl.ctx, cl.sigP) { panic("x") }
		}
	}
	ecOnly := func(b *testing.B) {
		var s ecSig
		asn1.Unmarshal(cl.sigT, &s)
		d := sha256.Sum256(append(append([]byte{}, cl.ctx...), cl.h...))
		for i := 0; i < b.N; i++ {
			if !ecdsa.Verify(cl.ecPub, d[:], s.R, s.S) { panic("x") }
		}
	}
	reps := 30
	if v, err := strconv.Atoi(os.Getenv("REPS")); err == nil && v > 0 { reps = v }
	for rep := 0; rep < reps; rep++ {
		a := testing.Benchmark(tx); m := testing.Benchmark(mlOnly); e := testing.Benchmark(ecOnly); u := testing.Benchmark(unpack)
		fmt.Printf("rep%d tx(3 hybrid)=%.1f us  mldsa65.Verify=%.1f us  ecdsaP256.Verify=%.1f us unpack=%.1f us\n", rep,
			float64(a.NsPerOp())/1e3, float64(m.NsPerOp())/1e3, float64(e.NsPerOp())/1e3, float64(u.NsPerOp())/1e3)
	}
	fmt.Println(runtime.Version())
}
