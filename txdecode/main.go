// Reconstructs one CreateDocument and one SignDocument transaction of the
// reproducibility package [25] (chaincode document_pqc, published source) as
// Fabric 2.5 protobuf envelopes, and prints a byte breakdown.
//
// The chaincode functions are executed unmodified on a shimtest.MockStub;
// the read/write set, chaincode event and proposal arguments they produce are
// assembled into Proposal / ProposalResponsePayload / Transaction / Envelope
// exactly as Fabric's protoutil does (CreateChaincodeProposal,
// CreateProposalResponse, CreateSignedTx).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang/protobuf/proto"
	"github.com/hyperledger/fabric-chaincode-go/shim"
	"github.com/hyperledger/fabric-chaincode-go/shimtest"
	"github.com/hyperledger/fabric-contract-api-go/contractapi"
	cb "github.com/hyperledger/fabric-protos-go/common"
	kvrw "github.com/hyperledger/fabric-protos-go/ledger/rwset/kvrwset"
	rw "github.com/hyperledger/fabric-protos-go/ledger/rwset"
	mspp "github.com/hyperledger/fabric-protos-go/msp"
	pb "github.com/hyperledger/fabric-protos-go/peer"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ---------- identities (Fabric-CA-style X.509, ECDSA P-256) ----------

type ident struct {
	mspid string
	pem   []byte
	key   *ecdsa.PrivateKey
}

func mkCA(cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{Country: []string{"US"}, Province: []string{"North Carolina"},
			Organization: []string{"Hyperledger"}, OrganizationalUnit: []string{"Fabric"}, CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(15, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, _ := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	return c, k
}

// Fabric CA enrollment certificate: subject OU=<type>, CN=<enrollment id>,
// SAN = host name, attribute extension 1.2.3.4.5.6.7.8.1 with hf.* attributes.
func mkCert(ca *x509.Certificate, cak *ecdsa.PrivateKey, cn, ou, host, attrs string) ([]byte, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{Country: []string{"US"}, Province: []string{"North Carolina"},
			Organization: []string{"Hyperledger"}, OrganizationalUnit: []string{ou}, CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		DNSNames:  []string{host},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7, 8, 1}, Value: []byte(attrs)}},
	}
	der, _ := x509.CreateCertificate(rand.Reader, t, ca, &k.PublicKey, cak)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), k
}

func (id ident) serialized() []byte {
	b, _ := proto.Marshal(&mspp.SerializedIdentity{Mspid: id.mspid, IdBytes: id.pem})
	return b
}

func sign(k *ecdsa.PrivateKey, msg []byte) []byte {
	h := sha256.Sum256(msg)
	r, s, _ := ecdsa.Sign(rand.Reader, k, h[:])
	// Fabric enforces low-S
	n := elliptic.P256().Params().N
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s.Sub(n, s)
	}
	der, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	return der
}

// ---------- chaincode execution with read tracking ----------

type trackStub struct {
	*shimtest.MockStub
	args  [][]byte
	reads []string
}

func (t *trackStub) GetArgs() [][]byte { return t.args }
func (t *trackStub) GetStringArgs() []string {
	s := make([]string, len(t.args))
	for i, a := range t.args {
		s[i] = string(a)
	}
	return s
}
func (t *trackStub) GetFunctionAndParameters() (string, []string) {
	s := t.GetStringArgs()
	return s[0], s[1:]
}
func (t *trackStub) GetState(k string) ([]byte, error) {
	t.reads = append(t.reads, k)
	return t.MockStub.GetState(k)
}

type simResult struct {
	reads  []string
	writes map[string][]byte
	event  *pb.ChaincodeEvent
	resp   pb.Response
}

var ms *shimtest.MockStub
var cc shim.Chaincode

func invoke(txid string, args []string) simResult {
	ba := make([][]byte, len(args))
	for i, a := range args {
		ba[i] = []byte(a)
	}
	before := map[string][]byte{}
	for k, v := range ms.State {
		before[k] = v
	}
	ts := &trackStub{MockStub: ms, args: ba}
	ms.MockTransactionStart(txid)
	resp := cc.Invoke(ts)
	ms.MockTransactionEnd(txid)
	var ev *pb.ChaincodeEvent
	for {
		select {
		case e := <-ms.ChaincodeEventsChannel:
			ev = e // Fabric keeps only the last SetEvent of a transaction
			continue
		default:
		}
		break
	}
	w := map[string][]byte{}
	for k, v := range ms.State {
		if string(before[k]) != string(v) {
			w[k] = v
		}
	}
	// dedupe reads (Fabric records each key once)
	seen := map[string]bool{}
	var rd []string
	for _, k := range ts.reads {
		if !seen[k] {
			seen[k] = true
			rd = append(rd, k)
		}
	}
	return simResult{rd, w, ev, resp}
}

// ---------- transaction assembly (mirrors protoutil) ----------

const ccName = "document_pqc"
const channel = "tokenchannel"

type parts map[string]int

func build(creator ident, endorsers []ident, args []string, sim simResult, version map[string]*kvrw.Version, dropEvent bool) ([]byte, parts) {
	p := parts{}
	nonce := make([]byte, 24)
	rand.Read(nonce)
	creatorBytes := creator.serialized()
	h := sha256.Sum256(append(append([]byte{}, nonce...), creatorBytes...))
	txid := hex.EncodeToString(h[:])

	ext, _ := proto.Marshal(&pb.ChaincodeHeaderExtension{ChaincodeId: &pb.ChaincodeID{Name: ccName}})
	chdr, _ := proto.Marshal(&cb.ChannelHeader{Type: int32(cb.HeaderType_ENDORSER_TRANSACTION), ChannelId: channel,
		TxId: txid, Timestamp: timestamppb.Now(), Extension: ext})
	shdr, _ := proto.Marshal(&cb.SignatureHeader{Creator: creatorBytes, Nonce: nonce})

	ba := make([][]byte, len(args))
	for i, a := range args {
		ba[i] = []byte(a)
	}
	cis, _ := proto.Marshal(&pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
		Type: pb.ChaincodeSpec_GOLANG, ChaincodeId: &pb.ChaincodeID{Name: ccName}, Input: &pb.ChaincodeInput{Args: ba}}})
	ccpp, _ := proto.Marshal(&pb.ChaincodeProposalPayload{Input: cis})
	p["args (ChaincodeProposalPayload)"] = len(ccpp)

	// read/write set: _lifecycle read of the chaincode definition + chaincode namespace
	sort.Strings(sim.reads)
	var reads []*kvrw.KVRead
	for _, k := range sim.reads {
		reads = append(reads, &kvrw.KVRead{Key: k, Version: version[k]})
	}
	var wkeys []string
	for k := range sim.writes {
		wkeys = append(wkeys, k)
	}
	sort.Strings(wkeys)
	var writes []*kvrw.KVWrite
	for _, k := range wkeys {
		writes = append(writes, &kvrw.KVWrite{Key: k, Value: sim.writes[k]})
	}
	lc, _ := proto.Marshal(&kvrw.KVRWSet{Reads: []*kvrw.KVRead{{Key: "namespaces/fields/" + ccName + "/Sequence",
		Version: &kvrw.Version{BlockNum: 6, TxNum: 0}}}})
	ns, _ := proto.Marshal(&kvrw.KVRWSet{Reads: reads, Writes: writes})
	txrw, _ := proto.Marshal(&rw.TxReadWriteSet{DataModel: rw.TxReadWriteSet_KV, NsRwset: []*rw.NsReadWriteSet{
		{Namespace: "_lifecycle", Rwset: lc}, {Namespace: ccName, Rwset: ns}}})
	p["read/write set"] = len(txrw)
	wv := 0
	for _, v := range sim.writes {
		wv += len(v)
	}
	p["  of which written values"] = wv

	var evb []byte
	if sim.event != nil && !dropEvent {
		evb, _ = proto.Marshal(&pb.ChaincodeEvent{ChaincodeId: ccName, TxId: txid, EventName: sim.event.EventName, Payload: sim.event.Payload})
	}
	p["chaincode event"] = len(evb)
	act, _ := proto.Marshal(&pb.ChaincodeAction{Results: txrw, Events: evb,
		Response: &pb.Response{Status: sim.resp.Status, Message: sim.resp.Message, Payload: sim.resp.Payload},
		ChaincodeId: &pb.ChaincodeID{Name: ccName, Version: "1.0"}})
	prop, _ := proto.Marshal(&pb.Proposal{Header: mustHdr(chdr, shdr), Payload: ccpp})
	ph := sha256.Sum256(prop) // stands in for GetProposalHash1 (32 bytes)
	prp, _ := proto.Marshal(&pb.ProposalResponsePayload{ProposalHash: ph[:], Extension: act})
	p["ProposalResponsePayload"] = len(prp)

	var ends []*pb.Endorsement
	el := 0
	for _, e := range endorsers {
		eb := e.serialized()
		sig := sign(e.key, append(append([]byte{}, prp...), eb...))
		ends = append(ends, &pb.Endorsement{Endorser: eb, Signature: sig})
		x, _ := proto.Marshal(ends[len(ends)-1])
		el += len(x)
	}
	p["endorsements (2 certs + sigs)"] = el
	cap_, _ := proto.Marshal(&pb.ChaincodeActionPayload{ChaincodeProposalPayload: ccpp,
		Action: &pb.ChaincodeEndorsedAction{ProposalResponsePayload: prp, Endorsements: ends}})
	tx, _ := proto.Marshal(&pb.Transaction{Actions: []*pb.TransactionAction{{Header: shdr, Payload: cap_}}})
	pl, _ := proto.Marshal(&cb.Payload{Header: &cb.Header{ChannelHeader: chdr, SignatureHeader: shdr}, Data: tx})
	env, _ := proto.Marshal(&cb.Envelope{Payload: pl, Signature: sign(creator.key, pl)})
	p["creator SignatureHeader (x2 in tx)"] = 2 * len(shdr)
	p["ChannelHeader"] = len(chdr)
	p["ENVELOPE TOTAL"] = len(env)
	p["in-block size (+Data tag/len, +1 B tx filter)"] = len(env) + 1 + varintLen(len(env)) + 1
	return env, p
}

func mustHdr(chdr, shdr []byte) []byte {
	b, _ := proto.Marshal(&cb.Header{ChannelHeader: chdr, SignatureHeader: shdr})
	return b
}
func varintLen(n int) int {
	l := 1
	for n >= 128 {
		n >>= 7
		l++
	}
	return l
}

func main() {
	mode := flag.String("mode", "hybrid", "hybrid|ecdsa")
	flag.Parse()
	ca, cak := mkCA("satcertca")
	adm, admk := mkCert(ca, cak, "adminOrg1", "admin", "hyperledger-host",
		`{"attrs":{"hf.Affiliation":"","hf.EnrollmentID":"adminOrg1","hf.Type":"admin"}}`)
	creator := ident{"Org1MSP", adm, admk}
	p1, p1k := mkCert(ca, cak, "peer0org1", "peer", "peer0.org1.finance.com",
		`{"attrs":{"hf.Affiliation":"","hf.EnrollmentID":"peer0org1","hf.Type":"peer"}}`)
	ca2, ca2k := mkCA("satcertca2")
	p2, p2k := mkCert(ca2, ca2k, "peer0org2", "peer", "peer0.org2.finance.com",
		`{"attrs":{"hf.Affiliation":"","hf.EnrollmentID":"peer0org2","hf.Type":"peer"}}`)
	endorsers := []ident{{"Org1MSP", p1, p1k}, {"Org2MSP", p2, p2k}}

	var err error
	cc, err = contractapi.NewChaincode(&DocumentPQCContract{})
	if err != nil {
		panic(err)
	}
	ms = shimtest.NewMockStub(ccName, cc)
	ms.ChaincodeEventsChannel = make(chan *pb.ChaincodeEvent, 100)
	ms.Creator = creator.serialized()

	// record artifacts as returned by the signing service (Base64)
	var sigB64, pkB64, sigSize, tms string
	if *mode == "hybrid" {
		pk, sk, _ := mldsa65.GenerateKey(rand.Reader)
		pkb, _ := pk.MarshalBinary()
		s := make([]byte, mldsa65.SignatureSize)
		h := sha256.Sum256([]byte("x"))
		mldsa65.SignTo(sk, h[:], nil, false, s)
		sigB64, pkB64, sigSize, tms = base64.StdEncoding.EncodeToString(s), base64.StdEncoding.EncodeToString(pkb), "3309", "0.2264"
	} else {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		pemPK := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
		der := sign(k, []byte("x"))
		sigB64, pkB64, sigSize, tms = base64.StdEncoding.EncodeToString(der), base64.StdEncoding.EncodeToString(pemPK), fmt.Sprint(len(der)), "0.0412"
	}
	fmt.Printf("mode=%s  Base64 record: sig %d + pk %d = %d chars\n", *mode, len(sigB64), len(pkB64), len(sigB64)+len(pkB64))

	v := func(b, t uint64) *kvrw.Version { return &kvrw.Version{BlockNum: b, TxNum: t} }
	invoke("t0", []string{"RegisterPQCKey", pkB64})
	docID := fmt.Sprintf("SDOC_w0_r0_%d_123", time.Now().UnixMilli())
	cargs := []string{"CreateDocument", docID, "CONTRACT", "Org1MSP", hex.EncodeToString(make([]byte, 32)), `["Org1MSP"]`, "1"}
	csim := invoke("t1", cargs)
	sargs := []string{"SignDocument", docID, "signer_w0_tx123", "Org1MSP", sigB64, pkB64, sigSize, tms}
	ssim := invoke("t2", sargs)
	if ssim.resp.Status != 200 {
		fmt.Println("SignDocument failed:", ssim.resp.Message)
		os.Exit(1)
	}
	ver := map[string]*kvrw.Version{docID: v(98700, 3), "PQCKEY_Org1MSP": v(98620, 0)}
	cver := map[string]*kvrw.Version{} // CreateDocument reads a non-existent key: no version

	_, cp := build(creator, endorsers, cargs, csim, cver, false)
	_, sp := build(creator, endorsers, sargs, ssim, ver, false)
	_, sp2 := build(creator, endorsers, sargs, ssim, ver, true)
	fmt.Printf("SignDocument event: %q (%d B payload); reads=%v; writes=%d keys\n",
		ssim.event.EventName, len(ssim.event.Payload), ssim.reads, len(ssim.writes))
	keys := []string{"ChannelHeader", "creator SignatureHeader (x2 in tx)", "args (ChaincodeProposalPayload)",
		"ProposalResponsePayload", "read/write set", "  of which written values", "chaincode event",
		"endorsements (2 certs + sigs)", "ENVELOPE TOTAL", "in-block size (+Data tag/len, +1 B tx filter)"}
	fmt.Printf("%-48s %12s %12s %16s\n", "component (bytes)", "Create", "Sign", "Sign w/o event")
	for _, k := range keys {
		fmt.Printf("%-48s %12d %12d %16d\n", k, cp[k], sp[k], sp2[k])
	}
	fmt.Println("occurrences of Base64 signature in Sign envelope:", strings.Count(string(mustEnv(creator, endorsers, sargs, ssim, ver)), sigB64))
	fmt.Println("creator cert PEM bytes:", len(adm), " peer certs:", len(p1), len(p2))
}

func mustEnv(c ident, e []ident, a []string, s simResult, v map[string]*kvrw.Version) []byte {
	env, _ := build(c, e, a, s, v, false)
	return env
}
