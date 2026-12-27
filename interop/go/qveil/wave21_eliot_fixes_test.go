package qveil

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func encodeBase58Test(b []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	digits := []byte{0}
	for _, v := range b[zeros:] {
		carry := int(v)
		for i := len(digits) - 1; i >= 0; i-- {
			carry += int(digits[i]) * 256
			digits[i] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits = append([]byte{byte(carry % 58)}, digits...)
			carry /= 58
		}
	}
	var out []byte
	for i := 0; i < zeros; i++ {
		out = append(out, '1')
	}
	start := 0
	for start < len(digits) && digits[start] == 0 {
		start++
	}
	for _, d := range digits[start:] {
		out = append(out, alphabet[d])
	}
	return string(out)
}

func TestSolanaAntiFrontRunWalletProof(t *testing.T) {
	payerPub, payerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, attackerPriv, _ := ed25519.GenerateKey(rand.Reader)
	payerB58 := encodeBase58Test(payerPub)
	txSig := "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d1234567890"

	mockRPC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"meta":{"err":null,"preBalances":[0],"postBalances":[0],"preTokenBalances":[{"mint":"4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump","owner":"3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc","uiTokenAmount":{"amount":"0"}}],"postTokenBalances":[{"mint":"4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump","owner":"3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc","uiTokenAmount":{"amount":"135000000"}}]},"transaction":{"message":{"accountKeys":["%s"]}}}}`, payerB58)
	}))
	defer mockRPC.Close()

	mockDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"pairs":[{"priceUsd":"0.05","liquidity":{"usd":500000}}]}`))
	}))
	defer mockDS.Close()
	oracle := NewTSOTCHKEPriceOracle("4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump")
	oracle.EndpointURL = mockDS.URL

	v := &SolanaTreasuryVerifier{
		RPCURL:           mockRPC.URL,
		TreasuryAddress:  "3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc",
		TokenMintAddress: "4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump",
		MinTokenUnits:    10_000_000,
		VouchersPerTx:    10,
		PriceOracle:      oracle,
	}

	// 1. Bare public tx signature (front-runner watching chain!) MUST fail closed
	if _, _, err := v.VerifyPayment(context.Background(), txSig); err == nil {
		t.Fatalf("SECURITY FAILURE: bare public txSig accepted without wallet ownership proof")
	}

	// 2. Attacker signing with wrong wallet MUST fail closed
	badSig := base64.StdEncoding.EncodeToString(ed25519.Sign(attackerPriv, []byte("qveil-claim-v1:"+txSig)))
	if _, _, err := v.VerifyPayment(context.Background(), "solclaim:"+txSig+":"+badSig); err == nil {
		t.Fatalf("SECURITY FAILURE: wrong wallet signature accepted")
	}

	// 3. Real buyer signing with fee-payer wallet MUST succeed and mint 30 passes
	goodSig := base64.StdEncoding.EncodeToString(ed25519.Sign(payerPriv, []byte("qveil-claim-v1:"+txSig)))
	quota, receiptID, err := v.VerifyPayment(context.Background(), "solclaim:"+txSig+":"+goodSig)
	if err != nil || quota != 30 || receiptID != "solana:"+txSig {
		t.Fatalf("legitimate solclaim failed: quota=%d receiptID=%q err=%v", quota, receiptID, err)
	}
}

type countingRWC struct {
	io.ReadWriteCloser
	written atomic.Int64
}

func (c *countingRWC) Write(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Write(p)
	c.written.Add(int64(n))
	return n, err
}

func TestCoalescedInnerCellEliminates4xUploadOverhead(t *testing.T) {
	// Measure exact outer wire bytes for sending 64 KiB of user data over padded inner+outer sessions!
	cOuterPipe, sOuterPipe := net.Pipe()
	defer cOuterPipe.Close()
	defer sOuterPipe.Close()
	counter := &countingRWC{ReadWriteCloser: cOuterPipe}

	idC, _ := GenerateScopedIdentity("c")
	idG, _ := GenerateScopedIdentity("g")
	doneG := make(chan *Session, 1)
	go func() {
		s, _ := HandshakeResponder(sOuterPipe, idG, true)
		doneG <- s
	}()
	outerC, err := HandshakeInitiator(counter, idC, true)
	if err != nil {
		t.Fatalf("outer handshake: %v", err)
	}
	outerG := <-doneG
	defer outerC.Close()
	defer outerG.Close()

	// Drain outerG into inner pipe
	inClientPipe := &sessionPipe{sess: outerC}
	inExitSide, gBridge := net.Pipe()
	defer inExitSide.Close()
	defer gBridge.Close()
	go func() {
		for {
			mt, _, data, _, err := outerG.RecvFrame()
			if err != nil || mt != MsgGuardTunnelRaw {
				return
			}
			_, _ = gBridge.Write(data)
		}
	}()
	go func() {
		buf := make([]byte, CellSize-4)
		for {
			n, err := gBridge.Read(buf)
			if n > 0 {
				_ = outerG.SendFrame(MsgGuardTunnelRaw, 0, buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	idE, _ := GenerateScopedIdentity("e")
	doneE := make(chan *Session, 1)
	go func() {
		s, _ := HandshakeResponder(inExitSide, idE, true)
		doneE <- s
	}()
	innerC, err := HandshakeInitiator(inClientPipe, idC, true)
	if err != nil {
		t.Fatalf("inner handshake: %v", err)
	}
	innerC.cellSize = 4050
	innerE := <-doneE
	defer innerC.Close()
	defer innerE.Close()

	go func() {
		for {
			if _, _, _, _, err := innerE.RecvFrame(); err != nil {
				return
			}
		}
	}()

	before := counter.written.Load()
	const totalPayload = 64 * 1024
	chunk := bytes.Repeat([]byte("A"), 3968)
	for sent := 0; sent < totalPayload; sent += len(chunk) {
		if err := innerC.SendFrame(MsgStreamData, 1, chunk); err != nil {
			t.Fatalf("SendFrame: %v", err)
		}
	}
	wireBytes := counter.written.Load() - before
	ratio := float64(wireBytes) / float64(totalPayload)
	if ratio > 1.35 {
		t.Fatalf("upload overhead still too high: %d wire bytes for %d payload (%.2fx, want <=1.35x)", wireBytes, totalPayload, ratio)
	}
}

func TestConcurrentStreamsNoHeadOfLineBlocking(t *testing.T) {
	exit, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExit: %v", err)
	}
	defer exit.Close()
	guard, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartGuard: %v", err)
	}
	defer guard.Close()
	client, err := StartClientSOCKS5("127.0.0.1:0", guard.Listener.Addr().String(), exit.Listener.Addr().String(), true)
	if err != nil {
		t.Fatalf("StartClientSOCKS5: %v", err)
	}
	defer client.Close()

	// Target 1: Floods 256 KiB immediately (simulating a slow/stalled download)
	slowSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	defer slowSrv.Close()
	go func() {
		c, err := slowSrv.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(bytes.Repeat([]byte("Z"), 256*1024))
		time.Sleep(2 * time.Second)
	}()

	// Target 2: Tiny fast echo server
	fastSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	defer fastSrv.Close()
	go func() {
		c, err := fastSrv.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("PONG"))
	}()

	// Open slow stream and intentionally DO NOT read from it (stalled consumer!)
	slowConn, err := client.Dial(slowSrv.Addr().String())
	if err != nil {
		t.Fatalf("dial slow: %v", err)
	}
	defer slowConn.Close()
	time.Sleep(100 * time.Millisecond)

	// Open concurrent tiny stream -> MUST complete in <500ms despite stalled download!
	start := time.Now()
	fastConn, err := client.Dial(fastSrv.Addr().String())
	if err != nil {
		t.Fatalf("dial fast: %v", err)
	}
	defer fastConn.Close()
	_ = fastConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(fastConn, buf); err != nil || string(buf) != "PONG" {
		t.Fatalf("fast stream failed/blocked: buf=%q err=%v elapsed=%v", string(buf), err, time.Since(start))
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("head-of-line blocking detected: tiny stream took %v", time.Since(start))
	}
}
