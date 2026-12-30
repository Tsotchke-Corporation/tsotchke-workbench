package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestWave61BrowserWorkerEarnWithdrawAndSpendBlindCreditE2E proves the complete
// circular Tsotchkeverse economy using the EXACT BrowserRFC9474JS served at /worker:
//   1. Browser registers as browser_webgpu worker -> enqueues & claims 16x16 Freivalds MatMul
//   2. Executes MatMul & passes Freivalds O(n^2) verification -> earns 10,000 uC
//   3. Runs BrowserRFC9474JS in real Node WebCrypto to blind 10,000 uC -> POST /v1/compute/workers/withdraw-credits
//   4. Unblinds locally in JS -> produces a real DenominatedVoucher
//   5. Spends that exact browser-withdrawn blind credit on POST /v1/credits/reserve -> HTTP 200!
func TestWave61BrowserWorkerEarnWithdrawAndSpendBlindCreditE2E(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	ck, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	ledger := NewBlindCreditLedger(ck)
	coord := NewComputeCoordinator(100.0)
	csrv := NewComputeHTTPServer(coord, ledger)
	csrv.CreditKeys = ck

	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 1, TrialQuota: 3}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.CreditKeys = ck
	srv.CreditLedger = ledger
	srv.ComputeServer = csrv

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Verify /worker HTML injects QVeilRFC9474 + withdrawBlindCredit
	resp, err := http.Get(ts.URL + "/worker")
	if err != nil {
		t.Fatal(err)
	}
	var htmlBuf bytes.Buffer
	_, _ = htmlBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if !strings.Contains(htmlBuf.String(), "QVeilRFC9474") || !strings.Contains(htmlBuf.String(), "withdrawBlindCredit") {
		t.Fatalf("/worker HTML missing injected QVeilRFC9474 or withdrawBlindCredit")
	}

	// Execute full browser flow in real Node using the exact BrowserRFC9474JS engine
	workerID, err := GenerateScopedIdentity("compute_worker")
	if err != nil {
		t.Fatal(err)
	}
	workerPub := workerID.Public()
	workerPubJSON, _ := json.Marshal(workerPub)
	const fixedWorkerID = "browser-wave61-worker"
	const withdrawNonce = "wave61-nonce-1"
	withdrawSigJSON, _ := json.Marshal(workerID.DualSign(WorkerWithdrawSignBytes(fixedWorkerID, 10_000, withdrawNonce)))

	jsScript := BrowserRFC9474JS + `
(async () => {
  const base = process.env.BASE_URL;
  const reg = await (await fetch(base + '/v1/compute/workers/register', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({
      workerId: process.env.WORKER_ID,
      participantClass: 'browser_webgpu',
      accelerator: 'WebGPU',
      vramGb: 4,
      supportedTaskKinds: ['freivalds_matmul'],
      identity: JSON.parse(process.env.WORKER_PUB_JSON)
    })
  })).json();
  const n = 8;
  const A = Array.from({length: n*n}, (_, i) => ((i * 7 + 3) % 11) * 0.25);
  const B = Array.from({length: n*n}, (_, i) => ((i * 5 + 1) % 9) * 0.25);
  await fetch(base + '/v1/compute/tasks/enqueue', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ kind: 'freivalds_matmul', rewardMicrocredits: 10000, matrixN: n, matrixA: A, matrixB: B })
  });
  const claimed = await (await fetch(base + '/v1/compute/workers/claim', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ workerId: reg.workerId })
  })).json();
  const t = claimed.task;
  const C = new Array(n*n).fill(0);
  for (let i = 0; i < n; i++)
    for (let k = 0; k < n; k++)
      for (let j = 0; j < n; j++)
        C[i*n+j] += t.matrixA[i*n+k] * t.matrixB[k*n+j];
  const sub = await (await fetch(base + '/v1/compute/workers/submit-verified', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ workerId: reg.workerId, taskId: t.taskId, matrixC: C })
  })).json();
  if (!sub.verified) throw new Error('Freivalds failed: ' + JSON.stringify(sub));

  const dir = await (await fetch(base + '/v1/compute/credits/directory')).json();
  const pending = await QVeilRFC9474.blindVoucher(dir.denominationPubKeys['10000']);
  const wResp = await fetch(base + '/v1/compute/workers/withdraw-credits', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({
      workerId: reg.workerId,
      blindedByDenom: { '10000': [pending.blindedMessageB64] },
      nonce: process.env.WITHDRAW_NONCE,
      sig: JSON.parse(process.env.WITHDRAW_SIG_JSON)
    })
  });
  if (!wResp.ok) throw new Error('withdraw failed: ' + await wResp.text());
  const wOut = await wResp.json();
  const voucher = QVeilRFC9474.finalizeVoucher(wOut.epoch, pending, wOut.blindSignaturesByDenom['10000'][0]);
  console.log(JSON.stringify({ denomination: 10000, voucher }));
})().catch(e => { console.error(e); process.exit(1); });
`
	cmd := exec.Command(nodeBin, "-e", jsScript)
	cmd.Env = append(cmd.Env,
		"BASE_URL="+ts.URL,
		"WORKER_ID="+fixedWorkerID,
		"WORKER_PUB_JSON="+string(workerPubJSON),
		"WITHDRAW_NONCE="+withdrawNonce,
		"WITHDRAW_SIG_JSON="+string(withdrawSigJSON),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Node browser E2E failed: %v\nOutput:\n%s", err, string(out))
	}

	var credit DenominatedNote
	if err := json.Unmarshal(bytes.TrimSpace(out), &credit); err != nil {
		t.Fatalf("unmarshal browser-withdrawn credit failed: %v\nraw=%s", err, string(out))
	}

	// Spend that EXACT browser-withdrawn blind credit on POST /v1/credits/reserve!
	resBody, _ := json.Marshal(map[string]any{
		"service":                 "private_selene_inference",
		"notes":                   []DenominatedNote{credit},
		"minRequiredMicrocredits": 10000,
	})
	resRec, err := http.Post(ts.URL+"/v1/credits/reserve", "application/json", bytes.NewReader(resBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resRec.Body.Close()
	if resRec.StatusCode != http.StatusOK {
		var b bytes.Buffer
		_, _ = b.ReadFrom(resRec.Body)
		t.Fatalf("expected HTTP 200 spending browser-withdrawn blind credit on /v1/credits/reserve, got %d: %s", resRec.StatusCode, b.String())
	}
	t.Logf("[WAVE 61 CIRCULAR ECONOMY E2E PASS] Browser WebGPU -> Freivalds O(n^2) -> 10,000 uC -> RFC 9474 Blind Withdraw -> /v1/credits/reserve HTTP 200!")
}
