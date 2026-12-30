#!/usr/bin/env node
/**
 * Wave 119B — Live `old-donkey` <-> `atlas` <-> `workbench.tsotchke.net`
 * GeoRefine / PUC Verifiable Useful Compute End-to-End Dogfood Pipeline
 *
 * Real distributed execution across:
 *   - `atlas` (`100.96.130.16`, macOS arm64):
 *       Generates a deterministic 1 MiB float32 GeoRefine weight tensor (262,144 weights =
 *       64 x 16 KiB BLAKE2b SwarmDAG leaves), builds `InputMerkleRoot`, establishes a
 *       Post-Quantum MLS group (X25519 + ML-KEM-1024 TreeKEM + RFC 9605 SFrame), starts
 *       `UFTQUICServer` on `100.96.130.16:19444`, and streams all 64 encrypted
 *       `UFTv2ClassAIWeightDAG` (`0x04`) leaves over real Tailscale UDP/QUIC to `old-donkey`.
 *   - `old-donkey` (`100.121.14.68`, Linux x86_64 via SSH `BatchMode=yes`):
 *       Cross-compiled standalone Go worker (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`) using
 *       our real `interop/go/qveil` package. Receives all 64 leaves over Tailscale UDP/QUIC,
 *       decrypts PQ-MLS SFrame, verifies every leaf's BLAKE2b Merkle proof against
 *       `InputMerkleRoot`, runs a real deterministic int8 symmetric block quantization
 *       (block size 32 -> 8,192 blocks = 288 KiB = 18 x 16 KiB output SwarmDAG leaves),
 *       computes `OutputMerkleRoot`, signs a Triple-Family PQ `PUCJobReceipt`
 *       (`JobClass = GeoRefineQuant`, Ed25519 + ML-DSA-87 + FIPS-205 SLH-DSA-SHA2-128f),
 *       and streams the signed receipt + 18 output SwarmDAG leaves back to `atlas` over QUIC.
 *   - `atlas` + LIVE `https://workbench.tsotchke.net/api/qveil/puc/verify`:
 *       Verifies returned output SwarmDAG leaves bit-for-bit against independent local
 *       recomputation, verifies `VerifyPUCReceiptWithDAGs`, attaches 2 independent
 *       Triple-Family PQ verifier attestations (`SignPUCVerifierAttestation`), settles on
 *       `PUCReceiptLedger` (`CreditBalance` + local replay rejection), POSTs the real receipt
 *       to live `https://workbench.tsotchke.net/api/qveil/puc/verify` confirming HTTP 200
 *       (`ok: true, jobClassName: "georefine_quant"`), and immediately replays the exact same
 *       nonce confirming HTTP 409!
 *
 * Temporary build sources & binaries live strictly under `/tmp` on `atlas` and `old-donkey`
 * and are completely cleaned up on exit.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const INTEROP_GO_DIR = path.join(REPO_ROOT, 'interop', 'go');

const ATLAS_IP = process.env.QVEIL_ATLAS_IP || '100.96.130.16';
const QUIC_PORT = Number(process.env.QVEIL_UFT_QUIC_PORT || 19444);
const QUIC_LISTEN_ADDR = `${ATLAS_IP}:${QUIC_PORT}`;
const REMOTE_HOST = process.env.QVEIL_WORKER_HOST || 'old-donkey';
const REMOTE_EXPECTED_IP = process.env.QVEIL_WORKER_IP || '100.121.14.68';
const LIVE_VERIFY_URL = process.env.QVEIL_PUC_VERIFY_URL || 'https://workbench.tsotchke.net/api/qveil/puc/verify';

const RUN_ID = `qveil-dogfood-puc-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
const LOCAL_TMP_DIR = path.join('/tmp', RUN_ID);
const REMOTE_TMP_DIR = `/tmp/${RUN_ID}`;

const SSH_BASE_ARGS = [
  '-o', 'BatchMode=yes',
  '-o', 'ConnectTimeout=10',
  '-o', 'ServerAliveInterval=15',
  '-o', 'ServerAliveCountMax=3',
];

// ============================================================================
// EMBEDDED STANDALONE GO SOURCES (WRITTEN ONLY TO /tmp AND CLEANED UP ON EXIT)
// ============================================================================

const GO_COMMON_PROTOCOL = String.raw`package common

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

const (
	TensorBytes      = 1024 * 1024 // 1 MiB exact (64 x 16 KiB SwarmDAG leaves)
	Float32Count     = TensorBytes / 4
	QuantBlockSize   = 32
	QuantBlockCount  = Float32Count / QuantBlockSize // 8,192 blocks
	QuantBlockBytes  = 4 + QuantBlockSize            // 4-byte float32 scale + 32 int8 weights = 36 bytes
	QuantOutputBytes = QuantBlockCount * QuantBlockBytes // 294,912 bytes = 288 KiB = 18 x 16 KiB leaves

	AtlasMemberID  = "atlas-orchestrator"
	WorkerMemberID = "old-donkey-worker"
	MLSGroupID     = "georefine-puc-dogfood-wave119b"

	AtlasSenderKID  uint32 = 0xA71A5001
	WorkerSenderKID uint32 = 0xD04CE701

	// MTU-safe fragment payload for Tailscale WireGuard (MTU 1280 -> QUIC datagram <= ~1150 bytes).
	// Wire size: 25 (UFTv2 hdr) + 16 (SFrame GCM tag) + 12 (frag hdr) + 960 (payload) = 1,013 bytes.
	MaxFragPayload = 960
	FragHeaderSize = 12
	MaxNackPairs   = 180

	MsgWorkerReady uint8 = 0x01
	MsgDataFrag    uint8 = 0x02
	MsgEndOfBurst  uint8 = 0x03
	MsgNack        uint8 = 0x04
	MsgAckComplete uint8 = 0x05
	MsgWorkerBye   uint8 = 0x06

	StreamInputLeaves  uint8 = 0
	StreamOutputLeaves uint8 = 1
	StreamReceiptJSON  uint8 = 2
)

// Control messages exchanged on the tiny JSON control channel (MLS key exchange only).
type WorkerLeafMessage struct {
	Type     string                ` + "`json:\"type\"`" + `
	LeafPub  qveil.PQMLSLeafPublic ` + "`json:\"leafPub\"`" + `
	Hostname string                ` + "`json:\"hostname\"`" + `
	OS       string                ` + "`json:\"os\"`" + `
	Arch     string                ` + "`json:\"arch\"`" + `
	NumCPU   int                   ` + "`json:\"numCPU\"`" + `
}

type JobWelcomeMessage struct {
	Type            string             ` + "`json:\"type\"`" + `
	QuicAddr        string             ` + "`json:\"quicAddr\"`" + `
	Welcome         qveil.PQMLSWelcome ` + "`json:\"welcome\"`" + `
	JobID           string             ` + "`json:\"jobId\"`" + `
	ModelID         string             ` + "`json:\"modelId\"`" + `
	ShardID         string             ` + "`json:\"shardId\"`" + `
	InputRootHex    string             ` + "`json:\"inputRootHex\"`" + `
	InputByteLength int64              ` + "`json:\"inputByteLength\"`" + `
	InputChunkCount int                ` + "`json:\"inputChunkCount\"`" + `
	InputFragCounts []uint16           ` + "`json:\"inputFragCounts\"`" + `
	ComputeUnits    uint64             ` + "`json:\"computeUnits\"`" + `
	DeadlineUnix    int64              ` + "`json:\"deadlineUnix\"`" + `
}

type QuantStats struct {
	InputBytes         int     ` + "`json:\"inputBytes\"`" + `
	OutputBytes        int     ` + "`json:\"outputBytes\"`" + `
	Float32Count       int     ` + "`json:\"float32Count\"`" + `
	BlockSize          int     ` + "`json:\"blockSize\"`" + `
	BlockCount         int     ` + "`json:\"blockCount\"`" + `
	CompressionRatio   float64 ` + "`json:\"compressionRatio\"`" + `
	RMSE               float64 ` + "`json:\"rmse\"`" + `
	MaxAbsError        float64 ` + "`json:\"maxAbsError\"`" + `
	SQNRdB             float64 ` + "`json:\"sqnrDb\"`" + `
	QuantSHA256Hex     string  ` + "`json:\"quantSha256Hex\"`" + `
	InputSHA256Hex     string  ` + "`json:\"inputSha256Hex\"`" + `
}

// WorkerReceiptEnvelope is sent back from old-donkey -> atlas over QUIC StreamReceiptJSON
// before the 18 quantized output SwarmDAG leaves stream back on StreamOutputLeaves.
type WorkerReceiptEnvelope struct {
	Hostname          string              ` + "`json:\"hostname\"`" + `
	OS                string              ` + "`json:\"os\"`" + `
	Arch              string              ` + "`json:\"arch\"`" + `
	NumCPU            int                 ` + "`json:\"numCPU\"`" + `
	Receipt           qveil.PUCJobReceipt ` + "`json:\"receipt\"`" + `
	OutputRootHex     string              ` + "`json:\"outputRootHex\"`" + `
	OutputByteLength  int64               ` + "`json:\"outputByteLength\"`" + `
	OutputChunkCount  int                 ` + "`json:\"outputChunkCount\"`" + `
	OutputFragCounts  []uint16            ` + "`json:\"outputFragCounts\"`" + `
	QuantStats        QuantStats          ` + "`json:\"quantStats\"`" + `
	InputRecvMs       float64             ` + "`json:\"inputRecvMs\"`" + `
	InputVerifyMs     float64             ` + "`json:\"inputVerifyMs\"`" + `
	QuantComputeMs    float64             ` + "`json:\"quantComputeMs\"`" + `
	OutputDAGBuildMs  float64             ` + "`json:\"outputDagBuildMs\"`" + `
	PQIdentityGenMs   float64             ` + "`json:\"pqIdentityGenMs\"`" + `
	PQReceiptSignMs   float64             ` + "`json:\"pqReceiptSignMs\"`" + `
	InputDatagramsRx  uint64              ` + "`json:\"inputDatagramsRx\"`" + `
	InputNacksSent    uint64              ` + "`json:\"inputNacksSent\"`" + `
	InputLeavesOK     int                 ` + "`json:\"inputLeavesOk\"`" + `
}

// GenerateGeoRefineTensor produces a deterministic 1 MiB synthetic float32 weight tensor
// with bell-curved weight values in [-3.5, +3.5] suitable for symmetric block-32 int8 quantization.
func GenerateGeoRefineTensor(seed uint64) []byte {
	out := make([]byte, TensorBytes)
	state := seed
	nextU64 := func() uint64 {
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		return z ^ (z >> 31)
	}
	for i := 0; i < Float32Count; i++ {
		r := nextU64()
		// Sum 3 independent 16-bit uniform draws for a realistic Gaussian-like weight distribution.
		u1 := int32(r&0xFFFF) - 32768
		u2 := int32((r>>16)&0xFFFF) - 32768
		u3 := int32((r>>32)&0xFFFF) - 32768
		w := float32(u1+u2+u3) / float32(32768.0)
		// Add occasional GeoRefine outlier channel scaling every 128th weight.
		if i%128 == 0 {
			w *= 1.75
		}
		binary.LittleEndian.PutUint32(out[i*4:(i+1)*4], math.Float32bits(w))
	}
	return out
}

// QuantizeInt8BlockSymmetric performs deterministic symmetric per-block (32 weights) int8
// quantization identical across arm64 and x86_64:
//   Each block encodes: [float32 scale (4 bytes LE)][32 x int8 quantized weights (32 bytes)]
//   where scale = max(|w_i|) / 127.0, q_i = clamp(round(w_i / scale), -127, 127).
func QuantizeInt8BlockSymmetric(inputBytes []byte) ([]byte, QuantStats, error) {
	if len(inputBytes) != TensorBytes {
		return nil, QuantStats{}, fmt.Errorf("expected %d-byte float32 tensor, got %d", TensorBytes, len(inputBytes))
	}
	out := make([]byte, QuantOutputBytes)

	var sumSqSignal float64
	var sumSqErr float64
	var maxAbsErr float64

	for b := 0; b < QuantBlockCount; b++ {
		inBase := b * QuantBlockSize * 4
		outBase := b * QuantBlockBytes

		var vals [QuantBlockSize]float32
		var maxAbs float64
		for j := 0; j < QuantBlockSize; j++ {
			bits := binary.LittleEndian.Uint32(inputBytes[inBase+j*4 : inBase+(j+1)*4])
			w := math.Float32frombits(bits)
			vals[j] = w
			a := math.Abs(float64(w))
			if a > maxAbs {
				maxAbs = a
			}
		}

		var scale float32
		if maxAbs > 0 {
			scale = float32(maxAbs / 127.0)
		}
		binary.LittleEndian.PutUint32(out[outBase:outBase+4], math.Float32bits(scale))

		if scale == 0 {
			continue
		}
		scale64 := float64(scale)
		for j := 0; j < QuantBlockSize; j++ {
			wf := float64(vals[j])
			q := math.Round(wf / scale64)
			if q > 127 {
				q = 127
			} else if q < -127 {
				q = -127
			}
			qi := int8(q)
			out[outBase+4+j] = byte(qi)

			recon := float64(qi) * scale64
			diff := math.Abs(wf - recon)
			if diff > maxAbsErr {
				maxAbsErr = diff
			}
			sumSqErr += diff * diff
			sumSqSignal += wf * wf
		}
	}

	rmse := math.Sqrt(sumSqErr / float64(Float32Count))
	sqnr := 0.0
	if sumSqErr > 0 {
		sqnr = 10.0 * math.Log10(sumSqSignal/sumSqErr)
	}
	inHash := sha256.Sum256(inputBytes)
	outHash := sha256.Sum256(out)

	return out, QuantStats{
		InputBytes:       len(inputBytes),
		OutputBytes:      len(out),
		Float32Count:     Float32Count,
		BlockSize:        QuantBlockSize,
		BlockCount:       QuantBlockCount,
		CompressionRatio: float64(len(inputBytes)) / float64(len(out)),
		RMSE:             rmse,
		MaxAbsError:      maxAbsErr,
		SQNRdB:           sqnr,
		QuantSHA256Hex:   hex.EncodeToString(outHash[:]),
		InputSHA256Hex:   hex.EncodeToString(inHash[:]),
	}, nil
}

// FragPacket is the decrypted SFrame payload carried inside every UFTv2ClassAIWeightDAG (0x04) datagram.
type FragPacket struct {
	MsgType      uint8
	StreamID     uint8
	ItemIndex    uint16
	FragIndex    uint16
	FragCount    uint16
	TotalItemLen uint32
	Payload      []byte
}

func MarshalFragPacket(p FragPacket) []byte {
	buf := make([]byte, FragHeaderSize+len(p.Payload))
	buf[0] = p.MsgType
	buf[1] = p.StreamID
	binary.BigEndian.PutUint16(buf[2:4], p.ItemIndex)
	binary.BigEndian.PutUint16(buf[4:6], p.FragIndex)
	binary.BigEndian.PutUint16(buf[6:8], p.FragCount)
	binary.BigEndian.PutUint32(buf[8:12], p.TotalItemLen)
	copy(buf[12:], p.Payload)
	return buf
}

func UnmarshalFragPacket(raw []byte) (FragPacket, error) {
	if len(raw) < FragHeaderSize {
		return FragPacket{}, fmt.Errorf("truncated frag packet (%d bytes)", len(raw))
	}
	payload := make([]byte, len(raw)-FragHeaderSize)
	copy(payload, raw[FragHeaderSize:])
	return FragPacket{
		MsgType:      raw[0],
		StreamID:     raw[1],
		ItemIndex:    binary.BigEndian.Uint16(raw[2:4]),
		FragIndex:    binary.BigEndian.Uint16(raw[4:6]),
		FragCount:    binary.BigEndian.Uint16(raw[6:8]),
		TotalItemLen: binary.BigEndian.Uint32(raw[8:12]),
		Payload:      payload,
	}, nil
}

type FragRef struct {
	ItemIndex uint16
	FragIndex uint16
}

func EncodeNackPairs(pairs []FragRef) []byte {
	if len(pairs) > MaxNackPairs {
		pairs = pairs[:MaxNackPairs]
	}
	buf := make([]byte, len(pairs)*4)
	for i, p := range pairs {
		binary.BigEndian.PutUint16(buf[i*4:i*4+2], p.ItemIndex)
		binary.BigEndian.PutUint16(buf[i*4+2:i*4+4], p.FragIndex)
	}
	return buf
}

func DecodeNackPairs(raw []byte) []FragRef {
	n := len(raw) / 4
	out := make([]FragRef, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, FragRef{
			ItemIndex: binary.BigEndian.Uint16(raw[i*4 : i*4+2]),
			FragIndex: binary.BigEndian.Uint16(raw[i*4+2 : i*4+4]),
		})
	}
	return out
}

// SliceItems splits a list of logical items (e.g. 64 UFTWeightLeaf blobs, or 1 receipt JSON)
// into MTU-safe fragments (<= MaxFragPayload bytes each).
func SliceItems(items [][]byte) ([][][]byte, []uint16) {
	sliced := make([][][]byte, len(items))
	counts := make([]uint16, len(items))
	for i, item := range items {
		fc := (len(item) + MaxFragPayload - 1) / MaxFragPayload
		if fc == 0 {
			fc = 1
		}
		frags := make([][]byte, fc)
		for f := 0; f < fc; f++ {
			start := f * MaxFragPayload
			end := start + MaxFragPayload
			if end > len(item) {
				end = len(item)
			}
			frags[f] = item[start:end]
		}
		sliced[i] = frags
		counts[i] = uint16(fc)
	}
	return sliced, counts
}

// EncodeFragCounts encodes item fragment counts as [uint16 count][uint16 fc_0]...[uint16 fc_n-1].
func EncodeFragCounts(counts []uint16) []byte {
	buf := make([]byte, 2+len(counts)*2)
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(counts)))
	for i, c := range counts {
		binary.BigEndian.PutUint16(buf[2+i*2:4+i*2], c)
	}
	return buf
}

func DecodeFragCounts(raw []byte) ([]uint16, error) {
	if len(raw) < 2 {
		return nil, errors.New("short fragCounts payload")
	}
	n := int(binary.BigEndian.Uint16(raw[0:2]))
	if len(raw) < 2+n*2 {
		return nil, fmt.Errorf("truncated fragCounts: want %d items, got %d bytes", n, len(raw))
	}
	out := make([]uint16, n)
	for i := 0; i < n; i++ {
		out[i] = binary.BigEndian.Uint16(raw[2+i*2 : 4+i*2])
	}
	return out, nil
}

// UFTPeer wraps SFrame-encrypted UFTv2ClassAIWeightDAG (0x04) frame sending and receiving
// over a real UFTQUICServer/UFTQUICClient pair.
type UFTPeer struct {
	Pub          *qveil.UFTQUICClient
	Sub          *qveil.UFTQUICClient
	Epoch        uint32
	SendKID      uint32
	RecvKID      uint32
	SendSpatial  uint8
	SendKey      [32]byte
	SendSalt     [12]byte
	RecvKey      [32]byte
	RecvSalt     [12]byte
	seq          atomic.Uint64
	DatagramsTx  atomic.Uint64
	DatagramsRx  atomic.Uint64
	BytesTx      atomic.Uint64
	BytesRx      atomic.Uint64
}

func (p *UFTPeer) SendPacket(pkt FragPacket) error {
	seq := p.seq.Add(1)
	hdr := qveil.UFTv2Header{
		Version:       qveil.UFTv2Version,
		StreamClass:   qveil.UFTv2ClassAIWeightDAG,
		Epoch:         p.Epoch,
		SenderKID:     p.SendKID,
		Seq:           seq,
		SpatialLayer:  p.SendSpatial,
		TemporalLayer: 0,
		Flags:         qveil.UFTv2FlagMerkleLeaf,
	}
	plain := MarshalFragPacket(pkt)
	ct, err := qveil.SFrameEncrypt(p.SendKey, p.SendSalt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), plain)
	if err != nil {
		return fmt.Errorf("sframe encrypt seq=%d: %w", seq, err)
	}
	wire, err := qveil.MarshalUFTv2Frame(hdr, ct)
	if err != nil {
		return fmt.Errorf("marshal UFTv2 seq=%d: %w", seq, err)
	}
	if err := p.Pub.SendUFTFrame(wire); err != nil {
		return fmt.Errorf("SendUFTFrame seq=%d (%d bytes): %w", seq, len(wire), err)
	}
	p.DatagramsTx.Add(1)
	p.BytesTx.Add(uint64(len(wire)))
	return nil
}

// RecvPacket reads the next authenticated SFrame-decrypted UFTv2ClassAIWeightDAG packet from RecvKID,
// transparently ignoring any echoed frames sent by SendKID.
func (p *UFTPeer) RecvPacket(ctx context.Context) (qveil.UFTv2Header, FragPacket, error) {
	for {
		raw, err := p.Sub.ReceiveUFTFrame(ctx)
		if err != nil {
			return qveil.UFTv2Header{}, FragPacket{}, err
		}
		hdr, ct, err := qveil.UnmarshalUFTv2Frame(raw)
		if err != nil {
			return qveil.UFTv2Header{}, FragPacket{}, fmt.Errorf("unmarshal UFTv2: %w", err)
		}
		if hdr.SenderKID == p.SendKID {
			continue
		}
		if hdr.SenderKID != p.RecvKID {
			continue
		}
		if hdr.StreamClass != qveil.UFTv2ClassAIWeightDAG {
			return hdr, FragPacket{}, fmt.Errorf("unexpected stream class 0x%02x (want 0x04)", hdr.StreamClass)
		}
		if hdr.Flags&qveil.UFTv2FlagMerkleLeaf == 0 {
			return hdr, FragPacket{}, errors.New("missing UFTv2FlagMerkleLeaf flag")
		}
		plain, err := qveil.SFrameDecrypt(p.RecvKey, p.RecvSalt, uint64(hdr.SenderKID), hdr.Seq, hdr.MarshalAAD(), ct)
		if err != nil {
			return hdr, FragPacket{}, fmt.Errorf("sframe decrypt seq=%d: %w", hdr.Seq, err)
		}
		pkt, err := UnmarshalFragPacket(plain)
		if err != nil {
			return hdr, FragPacket{}, err
		}
		p.DatagramsRx.Add(1)
		p.BytesRx.Add(uint64(len(raw)))
		return hdr, pkt, nil
	}
}

type StreamSendStats struct {
	ItemsSent          int
	InitialDatagrams   int
	RetransmitDatagrams int
	NacksHandled       int
	ElapsedMs          float64
}

// SendReliableStream streams all items as SFrame-encrypted UFTv2ClassAIWeightDAG datagrams
// with gentle pacing and selective-NACK recovery until the remote peer sends MsgAckComplete.
func SendReliableStream(
	ctx context.Context,
	peer *UFTPeer,
	streamID uint8,
	items [][]byte,
	incoming <-chan FragPacket,
) (StreamSendStats, error) {
	sliced, fragCounts := SliceItems(items)
	eobPayload := EncodeFragCounts(fragCounts)

	start := time.Now()
	stats := StreamSendStats{ItemsSent: len(items)}

	sendFrag := func(itemIdx, fragIdx int, isRetx bool) error {
		pkt := FragPacket{
			MsgType:      MsgDataFrag,
			StreamID:     streamID,
			ItemIndex:    uint16(itemIdx),
			FragIndex:    uint16(fragIdx),
			FragCount:    fragCounts[itemIdx],
			TotalItemLen: uint32(len(items[itemIdx])),
			Payload:      sliced[itemIdx][fragIdx],
		}
		if err := peer.SendPacket(pkt); err != nil {
			return err
		}
		if isRetx {
			stats.RetransmitDatagrams++
		} else {
			stats.InitialDatagrams++
		}
		return nil
	}

	sendEOB := func() error {
		return peer.SendPacket(FragPacket{
			MsgType:  MsgEndOfBurst,
			StreamID: streamID,
			Payload:  eobPayload,
		})
	}

	// Helper to check non-blockingly whether AckComplete already arrived.
	checkAck := func() bool {
		for {
			select {
			case pkt := <-incoming:
				if pkt.StreamID == streamID && pkt.MsgType == MsgAckComplete {
					stats.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
					return true
				}
			default:
				return false
			}
		}
	}

	// Stream initial pass with mild pacing (8 datagrams / 1 ms) so Tailscale/kernel UDP queues stay clean.
	burstCount := 0
	for itemIdx := range sliced {
		for fragIdx := range sliced[itemIdx] {
			if burstCount%8 == 0 && checkAck() {
				return stats, nil
			}
			if err := sendFrag(itemIdx, fragIdx, false); err != nil {
				return stats, err
			}
			burstCount++
			if burstCount%8 == 0 {
				time.Sleep(1 * time.Millisecond)
			}
		}
	}
	for i := 0; i < 2; i++ {
		if checkAck() {
			return stats, nil
		}
		if err := sendEOB(); err != nil {
			return stats, err
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Handle selective NACKs until AckComplete arrives.
	probeTicker := time.NewTicker(350 * time.Millisecond)
	defer probeTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return stats, fmt.Errorf("stream %d send timeout waiting for AckComplete: %w", streamID, ctx.Err())
		case pkt := <-incoming:
			if pkt.StreamID != streamID {
				continue
			}
			switch pkt.MsgType {
			case MsgAckComplete:
				stats.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
				return stats, nil
			case MsgNack:
				pairs := DecodeNackPairs(pkt.Payload)
				stats.NacksHandled++
				reSent := 0
				for _, ref := range pairs {
					if reSent%8 == 0 && checkAck() {
						return stats, nil
					}
					ii := int(ref.ItemIndex)
					fi := int(ref.FragIndex)
					if ii >= 0 && ii < len(sliced) && fi >= 0 && fi < len(sliced[ii]) {
						if err := sendFrag(ii, fi, true); err != nil {
							return stats, err
						}
						reSent++
						if reSent%8 == 0 {
							time.Sleep(1 * time.Millisecond)
						}
					}
				}
				if checkAck() {
					return stats, nil
				}
				_ = sendEOB()
			}
		case <-probeTicker.C:
			_ = sendEOB()
		}
	}
}

type StreamRecvStats struct {
	ItemsReceived int
	DatagramsRx   uint64
	NacksSent     uint64
	ElapsedMs     float64
}

// RecvReliableStream receives all items for streamID over QUIC, invoking onItemReady immediately
// as each item completes, sending selective NACKs for any missing fragments, and sending
// MsgAckComplete once all items pass validation.
func RecvReliableStream(
	ctx context.Context,
	peer *UFTPeer,
	streamID uint8,
	knownFragCounts []uint16,
	incoming <-chan FragPacket,
	onItemReady func(itemIdx int, data []byte) error,
) ([][]byte, StreamRecvStats, error) {
	var fragCounts []uint16
	if len(knownFragCounts) > 0 {
		fragCounts = append([]uint16(nil), knownFragCounts...)
	}

	type itemBuf struct {
		totalLen int
		fc       int
		gotCount int
		frags    [][]byte
		done     bool
		raw      []byte
	}
	items := make(map[int]*itemBuf)
	completed := 0
	var stats StreamRecvStats
	var firstRx time.Time
	started := false

	initItemsIfKnown := func() {
		if len(fragCounts) == 0 {
			return
		}
		for i, fc := range fragCounts {
			if _, ok := items[i]; !ok {
				items[i] = &itemBuf{
					fc:    int(fc),
					frags: make([][]byte, int(fc)),
				}
			}
		}
	}
	initItemsIfKnown()

	sendNackIfIncomplete := func() {
		if len(fragCounts) == 0 {
			return
		}
		var missing []FragRef
		for i, fc := range fragCounts {
			ib := items[i]
			if ib != nil && ib.done {
				continue
			}
			for f := 0; f < int(fc); f++ {
				if ib == nil || f >= len(ib.frags) || ib.frags[f] == nil {
					missing = append(missing, FragRef{ItemIndex: uint16(i), FragIndex: uint16(f)})
					if len(missing) >= MaxNackPairs {
						break
					}
				}
			}
			if len(missing) >= MaxNackPairs {
				break
			}
		}
		if len(missing) > 0 {
			_ = peer.SendPacket(FragPacket{
				MsgType:  MsgNack,
				StreamID: streamID,
				Payload:  EncodeNackPairs(missing),
			})
			stats.NacksSent++
		}
	}

	nackTicker := time.NewTicker(200 * time.Millisecond)
	defer nackTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, stats, fmt.Errorf("stream %d recv timeout (%d/%d items): %w", streamID, completed, len(fragCounts), ctx.Err())
		case <-nackTicker.C:
			if started && len(fragCounts) > 0 && completed < len(fragCounts) {
				sendNackIfIncomplete()
			}
		case pkt := <-incoming:
			if pkt.StreamID != streamID {
				continue
			}
			if !started {
				started = true
				firstRx = time.Now()
			}
			switch pkt.MsgType {
			case MsgEndOfBurst:
				if len(fragCounts) == 0 && len(pkt.Payload) >= 2 {
					if fc, err := DecodeFragCounts(pkt.Payload); err == nil && len(fc) > 0 {
						fragCounts = fc
						initItemsIfKnown()
					}
				}
				if len(fragCounts) > 0 && completed >= len(fragCounts) {
					for i := 0; i < 3; i++ {
						_ = peer.SendPacket(FragPacket{MsgType: MsgAckComplete, StreamID: streamID})
						time.Sleep(10 * time.Millisecond)
					}
					break
				}
				sendNackIfIncomplete()

			case MsgDataFrag:
				stats.DatagramsRx++
				ii := int(pkt.ItemIndex)
				fi := int(pkt.FragIndex)
				fc := int(pkt.FragCount)
				if fc <= 0 || fi < 0 || fi >= fc {
					continue
				}
				ib, ok := items[ii]
				if !ok {
					ib = &itemBuf{
						totalLen: int(pkt.TotalItemLen),
						fc:       fc,
						frags:    make([][]byte, fc),
					}
					items[ii] = ib
				}
				if ib.done {
					continue
				}
				if ib.totalLen == 0 {
					ib.totalLen = int(pkt.TotalItemLen)
				}
				if len(ib.frags) != fc {
					continue
				}
				if ib.frags[fi] == nil {
					ib.frags[fi] = pkt.Payload
					ib.gotCount++
				}
				if ib.gotCount == ib.fc {
					assembled := make([]byte, 0, ib.totalLen)
					for _, f := range ib.frags {
						assembled = append(assembled, f...)
					}
					if len(assembled) != ib.totalLen {
						return nil, stats, fmt.Errorf("stream %d item %d length mismatch: got %d want %d", streamID, ii, len(assembled), ib.totalLen)
					}
					if onItemReady != nil {
						if err := onItemReady(ii, assembled); err != nil {
							return nil, stats, err
						}
					}
					ib.raw = assembled
					ib.done = true
					ib.frags = nil
					completed++
				}
			}

			if len(fragCounts) > 0 && completed == len(fragCounts) {
				stats.ItemsReceived = completed
				stats.ElapsedMs = float64(time.Since(firstRx).Microseconds()) / 1000.0
				// Send triple AckComplete so sender exits cleanly even if a single datagram drops.
				for i := 0; i < 3; i++ {
					_ = peer.SendPacket(FragPacket{MsgType: MsgAckComplete, StreamID: streamID})
					time.Sleep(10 * time.Millisecond)
				}
				out := make([][]byte, len(fragCounts))
				for i := range out {
					out[i] = items[i].raw
				}
				return out, stats, nil
			}
		}
	}
}

// BuildWeightLeafItems packs every 16 KiB SwarmDAG leaf + its BLAKE2b Merkle ChunkProof
// using qveil.MarshalUFTWeightLeaf.
func BuildWeightLeafItems(modelID, shardID string, blob []byte, dag *qveil.SwarmDAG) ([][]byte, error) {
	items := make([][]byte, dag.ChunkCount)
	for i := 0; i < dag.ChunkCount; i++ {
		start := i * qveil.SwarmChunkSize
		end := start + qveil.SwarmChunkSize
		if end > len(blob) {
			end = len(blob)
		}
		proof, err := dag.ProveChunk(i)
		if err != nil {
			return nil, fmt.Errorf("prove chunk %d: %w", i, err)
		}
		meta := qveil.UFTWeightLeafMeta{
			ModelID:    modelID,
			ShardID:    shardID,
			RootHex:    dag.RootHex,
			ChunkIndex: i,
			ChunkCount: dag.ChunkCount,
			ByteLength: dag.ByteLength,
			Proof:      *proof,
		}
		raw, err := qveil.MarshalUFTWeightLeaf(meta, blob[start:end])
		if err != nil {
			return nil, fmt.Errorf("marshal weight leaf %d: %w", i, err)
		}
		items[i] = raw
	}
	return items, nil
}
`;

const GO_WORKER_MAIN = String.raw`package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
	"qveil-dogfood-puc/common"
)

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[worker] FATAL: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	hostname, _ := os.Hostname()
	workerLeaf, err := qveil.GeneratePQMLSLeafKeyPair(common.WorkerMemberID)
	if err != nil {
		fatal("GeneratePQMLSLeafKeyPair: %v", err)
	}

	// Step 1: Send worker's hybrid X25519 + ML-KEM-1024 leaf public key to atlas orchestrator.
	leafMsg := common.WorkerLeafMessage{
		Type:     "worker_leaf",
		LeafPub:  workerLeaf.Public,
		Hostname: hostname,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		NumCPU:   runtime.NumCPU(),
	}
	leafBytes, err := json.Marshal(leafMsg)
	if err != nil {
		fatal("marshal worker_leaf: %v", err)
	}
	fmt.Println(string(leafBytes))

	// Step 2: Receive PQ-MLS Welcome + job metadata + InputMerkleRoot from atlas.
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	if !scanner.Scan() {
		fatal("stdin closed waiting for job_welcome: %v", scanner.Err())
	}
	var job common.JobWelcomeMessage
	if err := json.Unmarshal(scanner.Bytes(), &job); err != nil {
		fatal("unmarshal job_welcome: %v", err)
	}

	// Join PQ-MLS group at Epoch 1 and export bidirectional RFC 9605 SFrame keys.
	workerGroup, err := qveil.JoinPQMLSGroup(&job.Welcome, workerLeaf)
	if err != nil {
		fatal("JoinPQMLSGroup: %v", err)
	}
	epoch := workerGroup.CurrentEpoch()
	atlasKey, atlasSalt, err := workerGroup.ExportSFrameKey(common.AtlasMemberID, epoch)
	if err != nil {
		fatal("ExportSFrameKey(atlas): %v", err)
	}
	workerKey, workerSalt, err := workerGroup.ExportSFrameKey(common.WorkerMemberID, epoch)
	if err != nil {
		fatal("ExportSFrameKey(worker): %v", err)
	}

	// Step 3: Dial atlas UFTQUICServer over real Tailscale UDP/QUIC (100.96.130.16:19444).
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	subClient, err := qveil.DialUFTQUICClient(ctx, job.QuicAddr, qveil.UFTQUICControlRequest{
		Role:        qveil.UFTQUICRoleSubscriber,
		MaxSpatial:  0, // Only receive SpatialLayer=0 (atlas -> worker); BlindMeshRelay prunes our own SpatialLayer=1 frames!
		MaxTemporal: 0,
	})
	if err != nil {
		fatal("DialUFTQUICClient(subscriber -> %s): %v", job.QuicAddr, err)
	}
	defer subClient.Close()

	pubClient, err := qveil.DialUFTQUICClient(ctx, job.QuicAddr, qveil.UFTQUICControlRequest{
		Role: qveil.UFTQUICRolePublisher,
	})
	if err != nil {
		fatal("DialUFTQUICClient(publisher -> %s): %v", job.QuicAddr, err)
	}
	defer pubClient.Close()

	peer := &common.UFTPeer{
		Pub:         pubClient,
		Sub:         subClient,
		Epoch:       uint32(epoch),
		SendKID:     common.WorkerSenderKID,
		RecvKID:     common.AtlasSenderKID,
		SendSpatial: 1, // SpatialLayer=1 -> routed to atlas (MaxSpatial=1), pruned from worker (MaxSpatial=0)
		SendKey:     workerKey,
		SendSalt:    workerSalt,
		RecvKey:     atlasKey,
		RecvSalt:    atlasSalt,
	}

	// Demultiplex incoming SFrame-decrypted UFTv2 packets.
	inCh := make(chan common.FragPacket, 4096)
	rxErrCh := make(chan error, 1)
	go func() {
		for {
			_, pkt, err := peer.RecvPacket(ctx)
			if err != nil {
				select {
				case rxErrCh <- err:
				default:
				}
				return
			}
			select {
			case inCh <- pkt:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Signal atlas over real QUIC datagrams that workerSub is live until first input fragment arrives.
	readyStop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(120 * time.Millisecond)
		defer ticker.Stop()
		_ = peer.SendPacket(common.FragPacket{MsgType: common.MsgWorkerReady, StreamID: common.StreamInputLeaves})
		for {
			select {
			case <-readyStop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = peer.SendPacket(common.FragPacket{MsgType: common.MsgWorkerReady, StreamID: common.StreamInputLeaves})
			}
		}
	}()

	// Step 4: Receive all 64 x 16 KiB encrypted UFTv2ClassAIWeightDAG (0x04) leaves,
	// decrypt PQ-MLS SFrame, and verify EVERY leaf's BLAKE2b Merkle proof against InputMerkleRoot.
	reassembler, err := qveil.NewUFTWeightReassemblerFromRoot(
		job.ShardID,
		job.InputRootHex,
		job.InputByteLength,
		job.InputChunkCount,
	)
	if err != nil {
		fatal("NewUFTWeightReassemblerFromRoot: %v", err)
	}

	var verifyTotalDur time.Duration
	verifiedLeaves := 0
	stopReadyOnce := false

	inputStreamCh := make(chan common.FragPacket, 4096)
	ctrlCh := make(chan common.FragPacket, 1024)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case pkt := <-inCh:
				if !stopReadyOnce && pkt.StreamID == common.StreamInputLeaves {
					stopReadyOnce = true
					close(readyStop)
				}
				if pkt.StreamID == common.StreamInputLeaves {
					inputStreamCh <- pkt
				} else {
					ctrlCh <- pkt
				}
			}
		}
	}()

	_, rxStats, err := common.RecvReliableStream(
		ctx,
		peer,
		common.StreamInputLeaves,
		job.InputFragCounts,
		inputStreamCh,
		func(itemIdx int, leafRaw []byte) error {
			t0 := time.Now()
			meta, chunkData, err := qveil.UnmarshalUFTWeightLeaf(leafRaw)
			if err != nil {
				return fmt.Errorf("leaf %d unmarshal: %w", itemIdx, err)
			}
			// Explicit BLAKE2b Merkle proof check via VerifyChunk + fail-closed reassembler ingest.
			if !qveil.VerifyChunk(job.InputRootHex, meta.ChunkIndex, chunkData, &meta.Proof) {
				return fmt.Errorf("FAIL-CLOSED: VerifyChunk rejected leaf %d", meta.ChunkIndex)
			}
			if _, err := reassembler.IngestLeaf(meta, chunkData); err != nil {
				return fmt.Errorf("IngestLeaf(%d): %w", meta.ChunkIndex, err)
			}
			verifyTotalDur += time.Since(t0)
			verifiedLeaves++
			return nil
		},
	)
	if err != nil {
		fatal("RecvReliableStream(input): %v", err)
	}

	inputTensor, err := reassembler.Assemble()
	if err != nil {
		fatal("Assemble input tensor: %v", err)
	}

	// Step 5: Run real deterministic int8 symmetric block quantization on old-donkey's CPU!
	tQuant := time.Now()
	quantBytes, quantStats, err := common.QuantizeInt8BlockSymmetric(inputTensor)
	if err != nil {
		fatal("QuantizeInt8BlockSymmetric: %v", err)
	}
	quantDur := time.Since(tQuant)

	// Step 6: Build output BLAKE2b SwarmDAG (OutputMerkleRoot) over the 288 KiB quantized tensor.
	tOutDAG := time.Now()
	outputDAG, err := qveil.BuildSwarmDAG(quantBytes)
	if err != nil {
		fatal("BuildSwarmDAG(output): %v", err)
	}
	outDAGDur := time.Since(tOutDAG)

	outputLeafItems, err := common.BuildWeightLeafItems(job.ModelID, job.ShardID+"-int8", quantBytes, outputDAG)
	if err != nil {
		fatal("BuildWeightLeafItems(output): %v", err)
	}
	_, outputFragCounts := common.SliceItems(outputLeafItems)

	// Step 7: Generate Triple-Family PQ worker identity & sign PUCJobReceipt (Ed25519 + ML-DSA-87 + SLH-DSA).
	tID := time.Now()
	workerID, err := qveil.GenerateScopedIdentity("puc_worker")
	if err != nil {
		fatal("GenerateScopedIdentity(puc_worker): %v", err)
	}
	idGenDur := time.Since(tID)

	var inRoot [32]byte
	inRootSlice, err := hex.DecodeString(job.InputRootHex)
	if err != nil || len(inRootSlice) != 32 {
		fatal("invalid inputRootHex: %v", err)
	}
	copy(inRoot[:], inRootSlice)

	var nonceBuf [16]byte
	if _, err := rand.Read(nonceBuf[:]); err != nil {
		fatal("rand.Read(nonce): %v", err)
	}

	nowUnix := time.Now().Unix()
	deadlineUnix := job.DeadlineUnix
	if deadlineUnix < nowUnix+60 {
		deadlineUnix = nowUnix + 600
	}

	receipt := &qveil.PUCJobReceipt{
		JobID:            job.JobID,
		WorkerID:         workerID.IDHex,
		JobClass:         qveil.PUCJobClassGeoRefineQuant,
		InputMerkleRoot:  inRoot,
		OutputMerkleRoot: outputDAG.Root,
		ComputeUnits:     job.ComputeUnits,
		CompletedAtUnix:  nowUnix,
		DeadlineUnix:     deadlineUnix,
		NonceHex:         hex.EncodeToString(nonceBuf[:]),
	}

	tSign := time.Now()
	if err := qveil.SignPUCReceipt(workerID, receipt); err != nil {
		fatal("SignPUCReceipt: %v", err)
	}
	signDur := time.Since(tSign)

	env := common.WorkerReceiptEnvelope{
		Hostname:         hostname,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		NumCPU:           runtime.NumCPU(),
		Receipt:          *receipt,
		OutputRootHex:    outputDAG.RootHex,
		OutputByteLength: outputDAG.ByteLength,
		OutputChunkCount: outputDAG.ChunkCount,
		OutputFragCounts: outputFragCounts,
		QuantStats:       quantStats,
		InputRecvMs:      rxStats.ElapsedMs,
		InputVerifyMs:    float64(verifyTotalDur.Microseconds()) / 1000.0,
		QuantComputeMs:   float64(quantDur.Microseconds()) / 1000.0,
		OutputDAGBuildMs: float64(outDAGDur.Microseconds()) / 1000.0,
		PQIdentityGenMs:  float64(idGenDur.Microseconds()) / 1000.0,
		PQReceiptSignMs:  float64(signDur.Microseconds()) / 1000.0,
		InputDatagramsRx: rxStats.DatagramsRx,
		InputNacksSent:   rxStats.NacksSent,
		InputLeavesOK:    verifiedLeaves,
	}
	envJSON, err := json.Marshal(env)
	if err != nil {
		fatal("marshal WorkerReceiptEnvelope: %v", err)
	}

	// Step 8: Stream signed receipt envelope (StreamReceiptJSON) + all 18 quantized output
	// SwarmDAG leaves (StreamOutputLeaves) back to atlas over the SAME Tailscale UDP/QUIC link!
	if _, err := common.SendReliableStream(ctx, peer, common.StreamReceiptJSON, [][]byte{envJSON}, ctrlCh); err != nil {
		fatal("SendReliableStream(receipt): %v", err)
	}
	if _, err := common.SendReliableStream(ctx, peer, common.StreamOutputLeaves, outputLeafItems, ctrlCh); err != nil {
		fatal("SendReliableStream(outputLeaves): %v", err)
	}

	// Notify atlas that worker received final AckComplete so atlas can close UFTQUICServer cleanly.
	for i := 0; i < 3; i++ {
		_ = peer.SendPacket(common.FragPacket{MsgType: common.MsgWorkerBye, StreamID: common.StreamOutputLeaves})
		time.Sleep(15 * time.Millisecond)
	}
	fmt.Fprintf(os.Stderr, "[worker] completed cleanly: outputRoot=%s quantMs=%.2f signMs=%.2f\n",
		outputDAG.RootHex, env.QuantComputeMs, env.PQReceiptSignMs)
}
`;

const GO_ORCHESTRATOR_MAIN = String.raw`package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
	"qveil-dogfood-puc/common"
)

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[atlas] FATAL: "+format+"\n", args...)
	os.Exit(1)
}

type FinalReport struct {
	Type   string ` + "`json:\"type\"`" + `
	Atlas  struct {
		Hostname       string ` + "`json:\"hostname\"`" + `
		OS             string ` + "`json:\"os\"`" + `
		Arch           string ` + "`json:\"arch\"`" + `
		ListenAddr     string ` + "`json:\"listenAddr\"`" + `
		TensorGenMs    float64 ` + "`json:\"tensorGenMs\"`" + `
		InputDAGBuildMs float64 ` + "`json:\"inputDagBuildMs\"`" + `
		MLSSetupMs     float64 ` + "`json:\"mlsSetupMs\"`" + `
	} ` + "`json:\"atlas\"`" + `
	Worker struct {
		Hostname          string  ` + "`json:\"hostname\"`" + `
		OS                string  ` + "`json:\"os\"`" + `
		Arch              string  ` + "`json:\"arch\"`" + `
		NumCPU            int     ` + "`json:\"numCPU\"`" + `
		WorkerIDHex       string  ` + "`json:\"workerIdHex\"`" + `
		InputRecvMs       float64 ` + "`json:\"inputRecvMs\"`" + `
		InputVerifyMs     float64 ` + "`json:\"inputVerifyMs\"`" + `
		QuantComputeMs    float64 ` + "`json:\"quantComputeMs\"`" + `
		OutputDAGBuildMs  float64 ` + "`json:\"outputDagBuildMs\"`" + `
		PQIdentityGenMs   float64 ` + "`json:\"pqIdentityGenMs\"`" + `
		PQReceiptSignMs   float64 ` + "`json:\"pqReceiptSignMs\"`" + `
		InputLeavesOK     int     ` + "`json:\"inputLeavesOk\"`" + `
		InputDatagramsRx  uint64  ` + "`json:\"inputDatagramsRx\"`" + `
		InputNacksSent    uint64  ` + "`json:\"inputNacksSent\"`" + `
	} ` + "`json:\"worker\"`" + `
	Transport struct {
		QuicAddr                string                   ` + "`json:\"quicAddr\"`" + `
		MLSEpoch                uint64                   ` + "`json:\"mlsEpoch\"`" + `
		InputLeaves             int                      ` + "`json:\"inputLeaves\"`" + `
		InputBytes              int                      ` + "`json:\"inputBytes\"`" + `
		InputWireDatagrams      int                      ` + "`json:\"inputWireDatagrams\"`" + `
		InputRetransmits        int                      ` + "`json:\"inputRetransmits\"`" + `
		InputNacksHandled       int                      ` + "`json:\"inputNacksHandled\"`" + `
		InputTransferMs         float64                  ` + "`json:\"inputTransferMs\"`" + `
		InputThroughputMbps     float64                  ` + "`json:\"inputThroughputMbps\"`" + `
		InputWireThroughputMbps float64                  ` + "`json:\"inputWireThroughputMbps\"`" + `
		ReceiptRecvMs           float64                  ` + "`json:\"receiptRecvMs\"`" + `
		OutputLeaves            int                      ` + "`json:\"outputLeaves\"`" + `
		OutputBytes             int                      ` + "`json:\"outputBytes\"`" + `
		OutputTransferMs        float64                  ` + "`json:\"outputTransferMs\"`" + `
		OutputThroughputMbps    float64                  ` + "`json:\"outputThroughputMbps\"`" + `
		ServerStats             qveil.UFTQUICServerStats ` + "`json:\"serverStats\"`" + `
	} ` + "`json:\"transport\"`" + `
	Quantization struct {
		common.QuantStats
		AtlasBitExactMatch bool    ` + "`json:\"atlasBitExactMatch\"`" + `
		AtlasRecomputeMs   float64 ` + "`json:\"atlasRecomputeMs\"`" + `
	} ` + "`json:\"quantization\"`" + `
	Verification struct {
		InputMerkleRoot       string  ` + "`json:\"inputMerkleRoot\"`" + `
		OutputMerkleRoot      string  ` + "`json:\"outputMerkleRoot\"`" + `
		VerifyWithDAGsOK      bool    ` + "`json:\"verifyWithDagsOk\"`" + `
		VerifyWithDAGsMs      float64 ` + "`json:\"verifyWithDagsMs\"`" + `
		EdSigBytes            int     ` + "`json:\"edSigBytes\"`" + `
		MLDSA87SigBytes       int     ` + "`json:\"mldsa87SigBytes\"`" + `
		SLHDSASigBytes        int     ` + "`json:\"slhDsaSigBytes\"`" + `
		Verifier1IDHex        string  ` + "`json:\"verifier1IdHex\"`" + `
		Verifier2IDHex        string  ` + "`json:\"verifier2IdHex\"`" + `
		AttestationCount      int     ` + "`json:\"attestationCount\"`" + `
		AttestSignMs          float64 ` + "`json:\"attestSignMs\"`" + `
		LedgerUnitRate        uint64  ` + "`json:\"ledgerUnitRate\"`" + `
		LedgerMaxReward       uint64  ` + "`json:\"ledgerMaxReward\"`" + `
		LedgerMinQuorum       int     ` + "`json:\"ledgerMinQuorum\"`" + `
		LedgerRewardSettled   uint64  ` + "`json:\"ledgerRewardSettled\"`" + `
		LedgerCreditBalance   uint64  ` + "`json:\"ledgerCreditBalance\"`" + `
		LedgerLocalReplayFail bool    ` + "`json:\"ledgerLocalReplayFail\"`" + `
		LedgerSettleMs        float64 ` + "`json:\"ledgerSettleMs\"`" + `
	} ` + "`json:\"verification\"`" + `
	LiveVerifyPayload struct {
		JobClass         int    ` + "`json:\"jobClass\"`" + `
		ComputeUnits     uint64 ` + "`json:\"computeUnits\"`" + `
		UnitRate         uint64 ` + "`json:\"unitRate\"`" + `
		MaxReward        uint64 ` + "`json:\"maxReward\"`" + `
		VerifierCount    int    ` + "`json:\"verifierCount\"`" + `
		MinQuorum        int    ` + "`json:\"minQuorum\"`" + `
		CompletedAt      int64  ` + "`json:\"completedAt\"`" + `
		DeadlineAt       int64  ` + "`json:\"deadlineAt\"`" + `
		Nonce            string ` + "`json:\"nonce\"`" + `
		InputMerkleRoot  string ` + "`json:\"inputMerkleRoot\"`" + `
		OutputMerkleRoot string ` + "`json:\"outputMerkleRoot\"`" + `
	} ` + "`json:\"liveVerifyPayload\"`" + `
}

func main() {
	listenAddr := flag.String("listen", "100.96.130.16:19444", "Tailscale UDP/QUIC listen address")
	flag.Parse()

	const (
		computeUnits uint64 = 256
		unitRate     uint64 = 10
		maxReward    uint64 = 10000
		minQuorum           = 2
	)

	hostname, _ := os.Hostname()

	// Step 1a: Generate deterministic 1 MiB synthetic float32 GeoRefine weight tensor.
	tGen := time.Now()
	seed := uint64(time.Now().UnixNano()) ^ 0x47454F524546494E // "GEOREFIN"
	inputTensor := common.GenerateGeoRefineTensor(seed)
	genDur := time.Since(tGen)

	// Step 1b: Build 64 x 16 KiB BLAKE2b SwarmDAG (InputMerkleRoot) and pack leaf proofs.
	tDAG := time.Now()
	inputDAG, err := qveil.BuildSwarmDAG(inputTensor)
	if err != nil {
		fatal("BuildSwarmDAG(input): %v", err)
	}
	inputLeafItems, err := common.BuildWeightLeafItems("georefine-dogfood-1m", "weights-layer0-fp32", inputTensor, inputDAG)
	if err != nil {
		fatal("BuildWeightLeafItems(input): %v", err)
	}
	_, inputFragCounts := common.SliceItems(inputLeafItems)
	dagDur := time.Since(tDAG)

	// Step 1c: Read worker's PQ-MLS hybrid leaf public key from stdin.
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	if !scanner.Scan() {
		fatal("stdin closed waiting for worker_leaf: %v", scanner.Err())
	}
	var workerLeaf common.WorkerLeafMessage
	if err := json.Unmarshal(scanner.Bytes(), &workerLeaf); err != nil {
		fatal("unmarshal worker_leaf: %v", err)
	}

	// Step 1d: Establish PQ-MLS group (X25519 + ML-KEM-1024 TreeKEM) & add old-donkey worker.
	tMLS := time.Now()
	atlasGroup, err := qveil.NewPQMLSGroup(common.MLSGroupID, common.AtlasMemberID)
	if err != nil {
		fatal("NewPQMLSGroup: %v", err)
	}
	_, welcome, err := atlasGroup.AddMember(common.WorkerMemberID, workerLeaf.LeafPub)
	if err != nil {
		fatal("AddMember(old-donkey): %v", err)
	}
	epoch := atlasGroup.CurrentEpoch()
	atlasKey, atlasSalt, err := atlasGroup.ExportSFrameKey(common.AtlasMemberID, epoch)
	if err != nil {
		fatal("ExportSFrameKey(atlas): %v", err)
	}
	workerKey, workerSalt, err := atlasGroup.ExportSFrameKey(common.WorkerMemberID, epoch)
	if err != nil {
		fatal("ExportSFrameKey(worker): %v", err)
	}
	mlsDur := time.Since(tMLS)

	// Step 1e: Start real zero-knowledge UFTQUICServer on 100.96.130.16:19444 (holds ZERO keys!).
	srv, err := qveil.ListenUFTQUICServer(*listenAddr, qveil.UFTQUICServerConfig{
		MaxDatagramSize:   4096,
		RateLimitPerSec:   100000.0,
		RateBurst:         8192,
		SubscriberBufSize: 8192,
	})
	if err != nil {
		fatal("ListenUFTQUICServer(%s): %v", *listenAddr, err)
	}
	defer srv.Close()
	boundAddr := srv.Addr().String()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Connect local atlas publisher + subscriber to our UFTQUICServer.
	atlasSub, err := qveil.DialUFTQUICClient(ctx, boundAddr, qveil.UFTQUICControlRequest{
		Role:        qveil.UFTQUICRoleSubscriber,
		MaxSpatial:  1, // Receives SpatialLayer=1 (old-donkey -> atlas); peer ignores our own SpatialLayer=0 echoes.
		MaxTemporal: 0,
	})
	if err != nil {
		fatal("DialUFTQUICClient(atlasSub): %v", err)
	}
	defer atlasSub.Close()

	atlasPub, err := qveil.DialUFTQUICClient(ctx, boundAddr, qveil.UFTQUICControlRequest{
		Role: qveil.UFTQUICRolePublisher,
	})
	if err != nil {
		fatal("DialUFTQUICClient(atlasPub): %v", err)
	}
	defer atlasPub.Close()

	peer := &common.UFTPeer{
		Pub:         atlasPub,
		Sub:         atlasSub,
		Epoch:       uint32(epoch),
		SendKID:     common.AtlasSenderKID,
		RecvKID:     common.WorkerSenderKID,
		SendSpatial: 0,
		SendKey:     atlasKey,
		SendSalt:    atlasSalt,
		RecvKey:     workerKey,
		RecvSalt:    workerSalt,
	}

	// Emit PQ-MLS Welcome + job metadata so old-donkey joins group and dials 100.96.130.16:19444.
	jobID := fmt.Sprintf("georefine-puc-w119b-%d", time.Now().Unix())
	welcomeMsg := common.JobWelcomeMessage{
		Type:            "job_welcome",
		QuicAddr:        boundAddr,
		Welcome:         *welcome,
		JobID:           jobID,
		ModelID:         "georefine-dogfood-1m",
		ShardID:         "weights-layer0-fp32",
		InputRootHex:    inputDAG.RootHex,
		InputByteLength: inputDAG.ByteLength,
		InputChunkCount: inputDAG.ChunkCount,
		InputFragCounts: inputFragCounts,
		ComputeUnits:    computeUnits,
		DeadlineUnix:    time.Now().Unix() + 600,
	}
	welcomeBytes, err := json.Marshal(welcomeMsg)
	if err != nil {
		fatal("marshal job_welcome: %v", err)
	}
	fmt.Println(string(welcomeBytes))

	// Demultiplex incoming SFrame-decrypted UFTv2 packets from old-donkey.
	readyCh := make(chan struct{}, 1)
	byeCh := make(chan struct{}, 1)
	inputCtrlCh := make(chan common.FragPacket, 1024)
	receiptCh := make(chan common.FragPacket, 512)
	outputLeafCh := make(chan common.FragPacket, 2048)

	go func() {
		signaledReady := false
		signaledBye := false
		for {
			_, pkt, err := peer.RecvPacket(ctx)
			if err != nil {
				return
			}
			if pkt.MsgType == common.MsgWorkerReady {
				if !signaledReady {
					signaledReady = true
					readyCh <- struct{}{}
				}
				continue
			}
			if pkt.MsgType == common.MsgWorkerBye {
				if !signaledBye {
					signaledBye = true
					byeCh <- struct{}{}
				}
				continue
			}
			switch pkt.StreamID {
			case common.StreamInputLeaves:
				inputCtrlCh <- pkt
			case common.StreamReceiptJSON:
				receiptCh <- pkt
			case common.StreamOutputLeaves:
				outputLeafCh <- pkt
			}
		}
	}()

	// Wait for old-donkey to connect over real Tailscale UDP/QUIC and send MsgWorkerReady.
	select {
	case <-readyCh:
	case <-time.After(20 * time.Second):
		fatal("timeout waiting for old-donkey MsgWorkerReady over Tailscale UDP/QUIC %s", boundAddr)
	}

	// Step 1f: Stream all 64 encrypted UFTv2ClassAIWeightDAG (0x04) leaves to old-donkey over QUIC!
	bytesTxBefore := peer.BytesTx.Load()
	sendStats, err := common.SendReliableStream(ctx, peer, common.StreamInputLeaves, inputLeafItems, inputCtrlCh)
	if err != nil {
		fatal("SendReliableStream(input): %v", err)
	}
	inputWireBytes := peer.BytesTx.Load() - bytesTxBefore
	inputThroughputMbps := (float64(len(inputTensor)) * 8.0) / (sendStats.ElapsedMs / 1000.0) / 1e6
	inputWireThroughputMbps := (float64(inputWireBytes) * 8.0) / (sendStats.ElapsedMs / 1000.0) / 1e6

	// Step 2 (return): Receive signed Triple-Family PQ PUCJobReceipt envelope over QUIC.
	receiptItems, receiptStats, err := common.RecvReliableStream(ctx, peer, common.StreamReceiptJSON, nil, receiptCh, nil)
	if err != nil {
		fatal("RecvReliableStream(receipt): %v", err)
	}
	var workerEnv common.WorkerReceiptEnvelope
	if err := json.Unmarshal(receiptItems[0], &workerEnv); err != nil {
		fatal("unmarshal WorkerReceiptEnvelope: %v", err)
	}

	// Step 2 (return): Receive all 18 quantized output SwarmDAG leaves over QUIC and verify every
	// leaf's BLAKE2b Merkle proof against receipt.OutputMerkleRoot!
	outReassembler, err := qveil.NewUFTWeightReassemblerFromRoot(
		"weights-layer0-fp32-int8",
		workerEnv.OutputRootHex,
		workerEnv.OutputByteLength,
		workerEnv.OutputChunkCount,
	)
	if err != nil {
		fatal("NewUFTWeightReassemblerFromRoot(output): %v", err)
	}
	_, outRxStats, err := common.RecvReliableStream(
		ctx,
		peer,
		common.StreamOutputLeaves,
		workerEnv.OutputFragCounts,
		outputLeafCh,
		func(itemIdx int, leafRaw []byte) error {
			meta, chunkData, err := qveil.UnmarshalUFTWeightLeaf(leafRaw)
			if err != nil {
				return fmt.Errorf("output leaf %d unmarshal: %w", itemIdx, err)
			}
			if !qveil.VerifyChunk(workerEnv.OutputRootHex, meta.ChunkIndex, chunkData, &meta.Proof) {
				return fmt.Errorf("FAIL-CLOSED: VerifyChunk rejected output leaf %d", meta.ChunkIndex)
			}
			_, err = outReassembler.IngestLeaf(meta, chunkData)
			return err
		},
	)
	if err != nil {
		fatal("RecvReliableStream(outputLeaves): %v", err)
	}

	// Keep echoing AckComplete for any in-flight EndOfBurst from old-donkey until MsgWorkerBye arrives.
	ackResponderStop := make(chan struct{})
	go func() {
		for {
			select {
			case <-ackResponderStop:
				return
			case <-ctx.Done():
				return
			case pkt := <-outputLeafCh:
				if pkt.MsgType == common.MsgEndOfBurst {
					_ = peer.SendPacket(common.FragPacket{MsgType: common.MsgAckComplete, StreamID: common.StreamOutputLeaves})
				}
			}
		}
	}()

	returnedQuantBytes, err := outReassembler.Assemble()
	if err != nil {
		fatal("Assemble output quantized tensor: %v", err)
	}
	outputDAG, err := qveil.BuildSwarmDAG(returnedQuantBytes)
	if err != nil {
		fatal("BuildSwarmDAG(returned output): %v", err)
	}
	outputThroughputMbps := (float64(len(returnedQuantBytes)) * 8.0) / (outRxStats.ElapsedMs / 1000.0) / 1e6

	// Step 3a: Independently recompute deterministic int8 block quantization on atlas (macOS arm64)
	// and verify 100% bit-exact agreement with old-donkey (Linux x86_64)!
	tRecomp := time.Now()
	expectedQuantBytes, _, err := common.QuantizeInt8BlockSymmetric(inputTensor)
	if err != nil {
		fatal("atlas QuantizeInt8BlockSymmetric: %v", err)
	}
	recompDur := time.Since(tRecomp)
	bitExact := bytes.Equal(returnedQuantBytes, expectedQuantBytes)
	if !bitExact {
		fatal("FAIL-CLOSED: old-donkey quantized output differs from independent atlas recomputation!")
	}

	// Step 3b: VerifyPUCReceiptWithDAGs (Ed25519 + ML-DSA-87 + SLH-DSA + input & output BLAKE2b SwarmDAGs).
	receipt := &workerEnv.Receipt
	tVerify := time.Now()
	if err := qveil.VerifyPUCReceiptWithDAGs(receipt, receipt.WorkerPub, inputDAG, outputDAG); err != nil {
		fatal("VerifyPUCReceiptWithDAGs FAILED: %v", err)
	}
	verifyDur := time.Since(tVerify)

	// Step 3c: Attach 2 independent Triple-Family PQ verifier attestations.
	tAttest := time.Now()
	v1, err := qveil.GenerateScopedIdentity("puc_verifier")
	if err != nil {
		fatal("GenerateScopedIdentity(v1): %v", err)
	}
	v2, err := qveil.GenerateScopedIdentity("puc_verifier")
	if err != nil {
		fatal("GenerateScopedIdentity(v2): %v", err)
	}
	att1, err := qveil.SignPUCVerifierAttestation(v1, receipt)
	if err != nil {
		fatal("SignPUCVerifierAttestation(v1): %v", err)
	}
	att2, err := qveil.SignPUCVerifierAttestation(v2, receipt)
	if err != nil {
		fatal("SignPUCVerifierAttestation(v2): %v", err)
	}
	attestDur := time.Since(tAttest)

	// Step 3d: Settle on PUCReceiptLedger and prove local nonce replay fails closed.
	tSettle := time.Now()
	ledger, err := qveil.NewPUCReceiptLedger(qveil.PUCLedgerConfig{
		MinQuorum: minQuorum,
		UnitRate:  unitRate,
		MaxReward: maxReward,
		TrustedVerifiers: map[string]qveil.PublicIdentity{
			v1.IDHex: v1.Public(),
			v2.IDHex: v2.Public(),
		},
	})
	if err != nil {
		fatal("NewPUCReceiptLedger: %v", err)
	}
	reward, err := ledger.SubmitReceipt(receipt, receipt.WorkerPub, []qveil.PUCVerifierAttestation{att1, att2})
	if err != nil {
		fatal("ledger.SubmitReceipt: %v", err)
	}
	balance := ledger.CreditBalance(receipt.WorkerID)
	if balance != reward {
		fatal("ledger CreditBalance mismatch: got %d want %d", balance, reward)
	}
	// Verify local replay fails closed with ErrPUCReceiptReplay without mutating balance.
	_, replayErr := ledger.SubmitReceipt(receipt, receipt.WorkerPub, []qveil.PUCVerifierAttestation{att1, att2})
	localReplayBlocked := errors.Is(replayErr, qveil.ErrPUCReceiptReplay) && ledger.CreditBalance(receipt.WorkerID) == balance
	if !localReplayBlocked {
		fatal("expected local ErrPUCReceiptReplay, got: %v", replayErr)
	}
	settleDur := time.Since(tSettle)

	// Wait briefly for old-donkey's MsgWorkerBye so UFTQUICServer closes cleanly after worker exits.
	select {
	case <-byeCh:
	case <-time.After(1500 * time.Millisecond):
	}
	close(ackResponderStop)

	srvStats := srv.Stats()

	var report FinalReport
	report.Type = "final_report"

	report.Atlas.Hostname = hostname
	report.Atlas.OS = runtime.GOOS
	report.Atlas.Arch = runtime.GOARCH
	report.Atlas.ListenAddr = boundAddr
	report.Atlas.TensorGenMs = float64(genDur.Microseconds()) / 1000.0
	report.Atlas.InputDAGBuildMs = float64(dagDur.Microseconds()) / 1000.0
	report.Atlas.MLSSetupMs = float64(mlsDur.Microseconds()) / 1000.0

	report.Worker.Hostname = workerEnv.Hostname
	report.Worker.OS = workerEnv.OS
	report.Worker.Arch = workerEnv.Arch
	report.Worker.NumCPU = workerEnv.NumCPU
	report.Worker.WorkerIDHex = receipt.WorkerID
	report.Worker.InputRecvMs = workerEnv.InputRecvMs
	report.Worker.InputVerifyMs = workerEnv.InputVerifyMs
	report.Worker.QuantComputeMs = workerEnv.QuantComputeMs
	report.Worker.OutputDAGBuildMs = workerEnv.OutputDAGBuildMs
	report.Worker.PQIdentityGenMs = workerEnv.PQIdentityGenMs
	report.Worker.PQReceiptSignMs = workerEnv.PQReceiptSignMs
	report.Worker.InputLeavesOK = workerEnv.InputLeavesOK
	report.Worker.InputDatagramsRx = workerEnv.InputDatagramsRx
	report.Worker.InputNacksSent = workerEnv.InputNacksSent

	report.Transport.QuicAddr = boundAddr
	report.Transport.MLSEpoch = epoch
	report.Transport.InputLeaves = inputDAG.ChunkCount
	report.Transport.InputBytes = len(inputTensor)
	report.Transport.InputWireDatagrams = sendStats.InitialDatagrams + sendStats.RetransmitDatagrams
	report.Transport.InputRetransmits = sendStats.RetransmitDatagrams
	report.Transport.InputNacksHandled = sendStats.NacksHandled
	report.Transport.InputTransferMs = sendStats.ElapsedMs
	report.Transport.InputThroughputMbps = inputThroughputMbps
	report.Transport.InputWireThroughputMbps = inputWireThroughputMbps
	report.Transport.ReceiptRecvMs = receiptStats.ElapsedMs
	report.Transport.OutputLeaves = outputDAG.ChunkCount
	report.Transport.OutputBytes = len(returnedQuantBytes)
	report.Transport.OutputTransferMs = outRxStats.ElapsedMs
	report.Transport.OutputThroughputMbps = outputThroughputMbps
	report.Transport.ServerStats = srvStats

	report.Quantization.QuantStats = workerEnv.QuantStats
	report.Quantization.AtlasBitExactMatch = bitExact
	report.Quantization.AtlasRecomputeMs = float64(recompDur.Microseconds()) / 1000.0

	report.Verification.InputMerkleRoot = hex.EncodeToString(receipt.InputMerkleRoot[:])
	report.Verification.OutputMerkleRoot = hex.EncodeToString(receipt.OutputMerkleRoot[:])
	report.Verification.VerifyWithDAGsOK = true
	report.Verification.VerifyWithDAGsMs = float64(verifyDur.Microseconds()) / 1000.0
	report.Verification.EdSigBytes = len(receipt.WorkerSig.EdSig)
	report.Verification.MLDSA87SigBytes = len(receipt.WorkerSig.DsaSig)
	report.Verification.SLHDSASigBytes = len(receipt.WorkerSig.SlhSig)
	report.Verification.Verifier1IDHex = v1.IDHex
	report.Verification.Verifier2IDHex = v2.IDHex
	report.Verification.AttestationCount = 2
	report.Verification.AttestSignMs = float64(attestDur.Microseconds()) / 1000.0
	report.Verification.LedgerUnitRate = unitRate
	report.Verification.LedgerMaxReward = maxReward
	report.Verification.LedgerMinQuorum = minQuorum
	report.Verification.LedgerRewardSettled = reward
	report.Verification.LedgerCreditBalance = balance
	report.Verification.LedgerLocalReplayFail = localReplayBlocked
	report.Verification.LedgerSettleMs = float64(settleDur.Microseconds()) / 1000.0

	report.LiveVerifyPayload.JobClass = int(receipt.JobClass)
	report.LiveVerifyPayload.ComputeUnits = receipt.ComputeUnits
	report.LiveVerifyPayload.UnitRate = unitRate
	report.LiveVerifyPayload.MaxReward = maxReward
	report.LiveVerifyPayload.VerifierCount = 2
	report.LiveVerifyPayload.MinQuorum = minQuorum
	report.LiveVerifyPayload.CompletedAt = receipt.CompletedAtUnix
	report.LiveVerifyPayload.DeadlineAt = receipt.DeadlineUnix
	report.LiveVerifyPayload.Nonce = receipt.NonceHex
	report.LiveVerifyPayload.InputMerkleRoot = hex.EncodeToString(receipt.InputMerkleRoot[:])
	report.LiveVerifyPayload.OutputMerkleRoot = hex.EncodeToString(receipt.OutputMerkleRoot[:])

	out, err := json.Marshal(report)
	if err != nil {
		fatal("marshal final_report: %v", err)
	}
	fmt.Println(string(out))
}
`;

// ============================================================================
// BUILD, REMOTE DEPLOY, RUN, LIVE VERIFY, AND GUARANTEED /tmp CLEANUP
// ============================================================================

function buildTempGoMod() {
  const upstreamMod = fs.readFileSync(path.join(INTEROP_GO_DIR, 'go.mod'), 'utf8');
  const goVersionMatch = upstreamMod.match(/^go\s+([0-9.]+)/m);
  const goVersion = goVersionMatch ? goVersionMatch[1] : '1.26.0';
  const requireBlocks = upstreamMod.match(/require\s*\([\s\S]*?\)/g) || [];
  return [
    'module qveil-dogfood-puc',
    '',
    `go ${goVersion}`,
    '',
    'require github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go v0.0.0',
    '',
    ...requireBlocks,
    '',
    `replace github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go => ${INTEROP_GO_DIR}`,
    '',
  ].join('\n');
}

async function prepareAndBuildBinaries() {
  fs.mkdirSync(path.join(LOCAL_TMP_DIR, 'common'), { recursive: true });
  fs.mkdirSync(path.join(LOCAL_TMP_DIR, 'cmd', 'worker'), { recursive: true });
  fs.mkdirSync(path.join(LOCAL_TMP_DIR, 'cmd', 'orchestrator'), { recursive: true });

  fs.writeFileSync(path.join(LOCAL_TMP_DIR, 'go.mod'), buildTempGoMod(), 'utf8');
  fs.copyFileSync(path.join(INTEROP_GO_DIR, 'go.sum'), path.join(LOCAL_TMP_DIR, 'go.sum'));
  fs.writeFileSync(path.join(LOCAL_TMP_DIR, 'common', 'protocol.go'), GO_COMMON_PROTOCOL, 'utf8');
  fs.writeFileSync(path.join(LOCAL_TMP_DIR, 'cmd', 'worker', 'main.go'), GO_WORKER_MAIN, 'utf8');
  fs.writeFileSync(path.join(LOCAL_TMP_DIR, 'cmd', 'orchestrator', 'main.go'), GO_ORCHESTRATOR_MAIN, 'utf8');

  const orchBin = path.join(LOCAL_TMP_DIR, 'puc-orchestrator');
  const workerBin = path.join(LOCAL_TMP_DIR, 'puc-worker-linux-amd64');

  const t0 = performance.now();
  // Resolve any transitive dependencies (e.g. qpack for http3) strictly inside LOCAL_TMP_DIR.
  await execFileAsync('go', ['mod', 'tidy'], {
    cwd: LOCAL_TMP_DIR,
    env: { ...process.env },
    maxBuffer: 10 * 1024 * 1024,
  });
  await Promise.all([
    execFileAsync('go', ['build', '-o', orchBin, './cmd/orchestrator'], {
      cwd: LOCAL_TMP_DIR,
      env: { ...process.env },
      maxBuffer: 10 * 1024 * 1024,
    }),
    execFileAsync('go', ['build', '-o', workerBin, './cmd/worker'], {
      cwd: LOCAL_TMP_DIR,
      env: { ...process.env, GOOS: 'linux', GOARCH: 'amd64', CGO_ENABLED: '0' },
      maxBuffer: 10 * 1024 * 1024,
    }),
  ]);
  const buildMs = performance.now() - t0;

  return {
    orchBin,
    workerBin,
    orchSize: fs.statSync(orchBin).size,
    workerSize: fs.statSync(workerBin).size,
    buildMs,
  };
}

async function deployWorkerToRemote(workerBin) {
  const t0 = performance.now();
  const { stdout: probeOut } = await execFileAsync('ssh', [
    ...SSH_BASE_ARGS,
    REMOTE_HOST,
    `mkdir -p ${REMOTE_TMP_DIR} && hostname && uname -sm && ip -4 addr show tailscale0 | awk '/inet /{print $2}'`,
  ]);
  await execFileAsync('scp', [
    ...SSH_BASE_ARGS,
    workerBin,
    `${REMOTE_HOST}:${REMOTE_TMP_DIR}/puc-worker`,
  ]);
  await execFileAsync('ssh', [
    ...SSH_BASE_ARGS,
    REMOTE_HOST,
    `chmod 700 ${REMOTE_TMP_DIR}/puc-worker`,
  ]);
  return {
    deployMs: performance.now() - t0,
    probe: probeOut.trim().split('\n'),
  };
}

function readNextJsonLine(rl, label, timeoutMs = 45000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Timeout (${timeoutMs}ms) waiting for JSON line from ${label}`));
    }, timeoutMs);

    const onLine = (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      cleanup();
      try {
        resolve(JSON.parse(trimmed));
      } catch (err) {
        reject(new Error(`Invalid JSON from ${label}: ${trimmed.slice(0, 240)} (${err.message})`));
      }
    };

    const onClose = () => {
      cleanup();
      reject(new Error(`Stream closed before receiving JSON line from ${label}`));
    };

    const cleanup = () => {
      clearTimeout(timer);
      rl.off('line', onLine);
      rl.off('close', onClose);
    };

    rl.on('line', onLine);
    rl.on('close', onClose);
  });
}

function waitForExit(child, label, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    if (child.exitCode !== null) {
      if (child.exitCode === 0) return resolve();
      return reject(new Error(`${label} exited with code ${child.exitCode}`));
    }
    const timer = setTimeout(() => {
      reject(new Error(`Timeout waiting for ${label} to exit`));
    }, timeoutMs);
    child.once('exit', (code, signal) => {
      clearTimeout(timer);
      if (code === 0) resolve();
      else reject(new Error(`${label} exited abnormally (code=${code}, signal=${signal})`));
    });
  });
}

async function runDistributedPipeline(orchBin) {
  const orchStderr = [];
  const workerStderr = [];

  const orchProc = spawn(orchBin, ['-listen', QUIC_LISTEN_ADDR], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const workerProc = spawn('ssh', [
    ...SSH_BASE_ARGS,
    REMOTE_HOST,
    `${REMOTE_TMP_DIR}/puc-worker`,
  ], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  orchProc.stderr.on('data', (chunk) => orchStderr.push(chunk.toString('utf8')));
  workerProc.stderr.on('data', (chunk) => workerStderr.push(chunk.toString('utf8')));

  const orchRL = readline.createInterface({ input: orchProc.stdout });
  const workerRL = readline.createInterface({ input: workerProc.stdout });

  try {
    // 1. Read worker's PQ-MLS leaf public key and feed to atlas orchestrator.
    const workerLeaf = await readNextJsonLine(workerRL, 'old-donkey worker (worker_leaf)', 25000);
    assert.equal(workerLeaf.type, 'worker_leaf', 'expected worker_leaf message');
    orchProc.stdin.write(`${JSON.stringify(workerLeaf)}\n`);
    orchProc.stdin.end();

    // 2. Read atlas's PQ-MLS Welcome + InputMerkleRoot + QUIC address and feed to old-donkey worker.
    const jobWelcome = await readNextJsonLine(orchRL, 'atlas orchestrator (job_welcome)', 25000);
    assert.equal(jobWelcome.type, 'job_welcome', 'expected job_welcome message');
    workerProc.stdin.write(`${JSON.stringify(jobWelcome)}\n`);
    workerProc.stdin.end();

    // 3. Wait for full QUIC streaming + quantization + PQ signing + verification + ledger settlement.
    const report = await readNextJsonLine(orchRL, 'atlas orchestrator (final_report)', 60000);
    assert.equal(report.type, 'final_report', 'expected final_report message');

    await Promise.all([
      waitForExit(orchProc, 'atlas orchestrator', 15000),
      waitForExit(workerProc, 'old-donkey worker', 15000),
    ]);

    return {
      report,
      orchStderr: orchStderr.join('').trim(),
      workerStderr: workerStderr.join('').trim(),
    };
  } catch (err) {
    const details = [
      err.message,
      orchStderr.length ? `--- atlas stderr ---\n${orchStderr.join('').trim()}` : '',
      workerStderr.length ? `--- old-donkey stderr ---\n${workerStderr.join('').trim()}` : '',
    ].filter(Boolean).join('\n');
    try { orchProc.kill('SIGKILL'); } catch {}
    try { workerProc.kill('SIGKILL'); } catch {}
    throw new Error(details);
  } finally {
    orchRL.close();
    workerRL.close();
  }
}

async function postLivePucVerify(payload) {
  const t0 = performance.now();
  const res = await fetch(LIVE_VERIFY_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const latencyMs = performance.now() - t0;
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return {
    status: res.status,
    latencyMs,
    json,
    raw: text,
    cfRay: res.headers.get('cf-ray') || null,
    railwayReqId: res.headers.get('x-railway-request-id') || null,
  };
}

async function cleanupArtifacts() {
  const localResult = { path: LOCAL_TMP_DIR, cleaned: false, error: null };
  const remoteResult = { host: REMOTE_HOST, path: REMOTE_TMP_DIR, cleaned: false, error: null };

  try {
    fs.rmSync(LOCAL_TMP_DIR, { recursive: true, force: true });
    localResult.cleaned = !fs.existsSync(LOCAL_TMP_DIR);
  } catch (err) {
    localResult.error = err.message;
  }

  try {
    await execFileAsync('ssh', [
      ...SSH_BASE_ARGS,
      REMOTE_HOST,
      `rm -rf ${REMOTE_TMP_DIR} && test ! -e ${REMOTE_TMP_DIR}`,
    ]);
    remoteResult.cleaned = true;
  } catch (err) {
    remoteResult.error = err.message;
  }

  return { localResult, remoteResult };
}

async function main() {
  const pipelineStart = performance.now();

  console.log('========================================================================');
  console.log('WAVE 119B — LIVE GEOREFINE / PUC VERIFIABLE USEFUL COMPUTE DOGFOOD');
  console.log('========================================================================');
  console.log(`  Atlas QUIC Server : ${QUIC_LISTEN_ADDR} (macOS arm64)`);
  console.log(`  Remote Worker     : ${REMOTE_HOST} (${REMOTE_EXPECTED_IP}, Linux x86_64 via SSH)`);
  console.log(`  Live Verifier API : ${LIVE_VERIFY_URL}`);
  console.log(`  Temp Workspace    : ${LOCAL_TMP_DIR} (auto-cleaned on exit)`);
  console.log('');

  let cleanupDone = false;
  const ensureCleanup = async () => {
    if (cleanupDone) return null;
    cleanupDone = true;
    return cleanupArtifacts();
  };

  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, async () => {
      await ensureCleanup();
      process.exit(130);
    });
  }

  try {
    console.log('[1/4] Cross-compiling standalone Go worker (linux/amd64) & local orchestrator (darwin/arm64)...');
    const build = await prepareAndBuildBinaries();
    console.log(`      Built in ${build.buildMs.toFixed(1)} ms | orchestrator=${(build.orchSize / 1e6).toFixed(2)} MB | worker=${(build.workerSize / 1e6).toFixed(2)} MB`);

    console.log(`[2/4] Deploying worker binary to ${REMOTE_HOST}:${REMOTE_TMP_DIR}/puc-worker...`);
    const deploy = await deployWorkerToRemote(build.workerBin);
    console.log(`      Deployed in ${deploy.deployMs.toFixed(1)} ms | remote probe: ${deploy.probe.join(' | ')}`);

    console.log('[3/4] Running live Tailscale UDP/QUIC UFTv2 (0x04) + PQ-MLS + SwarmDAG + GeoRefine int8 + Triple-Family PQ PUC pipeline...');
    const { report, workerStderr } = await runDistributedPipeline(build.orchBin);

    assert.equal(report.worker.inputLeavesOk, 64, 'expected all 64 input SwarmDAG leaves Merkle-verified on old-donkey');
    assert.equal(report.transport.outputLeaves, 18, 'expected 18 output SwarmDAG leaves (288 KiB)');
    assert.equal(report.quantization.atlasBitExactMatch, true, 'expected bit-exact cross-arch arm64/amd64 quantization match');
    assert.equal(report.verification.verifyWithDagsOk, true, 'expected VerifyPUCReceiptWithDAGs == true');
    assert.equal(report.verification.ledgerCreditBalance, 2560, 'expected PUCReceiptLedger CreditBalance == 2560');
    assert.equal(report.verification.ledgerLocalReplayFail, true, 'expected local PUCReceiptLedger replay to fail closed');

    console.log('[4/4] Submitting real PUC receipt to LIVE production https://workbench.tsotchke.net/api/qveil/puc/verify...');
    const firstPost = await postLivePucVerify(report.liveVerifyPayload);
    assert.equal(firstPost.status, 200, `expected HTTP 200 on first POST, got ${firstPost.status}: ${firstPost.raw}`);
    assert.equal(firstPost.json?.ok, true, `expected ok:true, got ${firstPost.raw}`);
    assert.equal(firstPost.json?.jobClassName, 'georefine_quant', `expected jobClassName=georefine_quant, got ${firstPost.raw}`);
    assert.equal(firstPost.json?.reward, report.verification.ledgerRewardSettled, 'live reward must match Go PUCReceiptLedger reward');

    const replayPost = await postLivePucVerify(report.liveVerifyPayload);
    assert.equal(replayPost.status, 409, `expected HTTP 409 on nonce replay, got ${replayPost.status}: ${replayPost.raw}`);
    assert.equal(replayPost.json?.ok, false, `expected ok:false on replay, got ${replayPost.raw}`);

    const cleanup = await ensureCleanup();
    assert.equal(cleanup.localResult.cleaned, true, `failed to clean local /tmp dir: ${cleanup.localResult.error}`);
    assert.equal(cleanup.remoteResult.cleaned, true, `failed to clean remote /tmp dir: ${cleanup.remoteResult.error}`);

    const totalPipelineMs = performance.now() - pipelineStart;

    console.log('');
    console.log('========================================================================');
    console.log('LIVE GEOREFINE / PUC VERIFIABLE COMPUTE REPORT (ALL CHECKS PASSED)');
    console.log('========================================================================');
    console.log(`  Nodes`);
    console.log(`    Atlas (Orchestrator) : ${report.atlas.hostname} (${report.atlas.os}/${report.atlas.arch}) @ ${report.atlas.listenAddr}`);
    console.log(`    Worker (Compute)     : ${report.worker.hostname} (${report.worker.os}/${report.worker.arch}, ${report.worker.numCPU} CPUs)`);
    console.log(`    Worker PQ ID         : ${report.worker.workerIdHex}`);
    console.log('');
    console.log(`  Step 1 — Tailscale UDP/QUIC UFTv2ClassAIWeightDAG (0x04) + PQ-MLS SFrame`);
    console.log(`    Tensor Generation    : ${report.atlas.tensorGenMs.toFixed(2)} ms (${report.transport.inputBytes} B = 262,144 float32 weights)`);
    console.log(`    Input SwarmDAG Build : ${report.atlas.inputDagBuildMs.toFixed(2)} ms (${report.transport.inputLeaves} x 16 KiB BLAKE2b leaves)`);
    console.log(`    PQ-MLS TreeKEM Setup : ${report.atlas.mlsSetupMs.toFixed(2)} ms (epoch=${report.transport.mlsEpoch}, X25519 + ML-KEM-1024 -> SFrame)`);
    console.log(`    Input Merkle Root    : ${report.verification.inputMerkleRoot}`);
    console.log(`    Input QUIC Stream    : ${report.transport.inputTransferMs.toFixed(2)} ms | goodput=${report.transport.inputThroughputMbps.toFixed(2)} Mbps | wire=${report.transport.inputWireThroughputMbps.toFixed(2)} Mbps`);
    console.log(`    Input Datagrams      : tx=${report.transport.inputWireDatagrams} (retx=${report.transport.inputRetransmits}, nacks=${report.transport.inputNacksHandled}) | worker_rx=${report.worker.inputDatagramsRx}`);
    console.log(`    UFTQUICServer Stats  : rx=${report.transport.serverStats.ReceivedDatagrams} fwd=${report.transport.serverStats.ForwardedDatagrams} pruned=${report.transport.serverStats.PrunedDatagrams} malformed=${report.transport.serverStats.DroppedMalformed} oversize=${report.transport.serverStats.DroppedOversized} ratelim=${report.transport.serverStats.DroppedRateLimited} sendErr=${report.transport.serverStats.SendErrors}`);
    console.log('');
    console.log(`  Step 2 — old-donkey Merkle Verification, Deterministic int8 Quantization & Triple-Family PQ Signing`);
    console.log(`    Leaf Merkle Verify   : ${report.worker.inputLeavesOk}/64 leaves PASS in ${report.worker.inputVerifyMs.toFixed(2)} ms (BLAKE2b VerifyChunk)`);
    console.log(`    int8 Block32 Quant   : ${report.worker.quantComputeMs.toFixed(2)} ms on ${report.worker.hostname} (${report.quantization.blockCount} blocks -> ${report.quantization.outputBytes} B, ${report.quantization.compressionRatio.toFixed(3)}x)`);
    console.log(`    Quantization Quality : RMSE=${report.quantization.rmse.toExponential(4)} | MaxAbsErr=${report.quantization.maxAbsError.toExponential(4)} | SQNR=${report.quantization.sqnrDb.toFixed(2)} dB`);
    console.log(`    Input SHA-256        : ${report.quantization.inputSha256Hex}`);
    console.log(`    Quant Output SHA-256 : ${report.quantization.quantSha256Hex}`);
    console.log(`    Output SwarmDAG      : ${report.worker.outputDagBuildMs.toFixed(2)} ms (${report.transport.outputLeaves} x 16 KiB BLAKE2b leaves)`);
    console.log(`    Output Merkle Root   : ${report.verification.outputMerkleRoot}`);
    console.log(`    PQ Worker Identity   : ${report.worker.pqIdentityGenMs.toFixed(2)} ms | Triple-Family SignPUCReceipt: ${report.worker.pqReceiptSignMs.toFixed(2)} ms`);
    console.log(`    PQ Signature Sizes   : Ed25519=${report.verification.edSigBytes} B | ML-DSA-87=${report.verification.mldsa87SigBytes} B | SLH-DSA-SHA2-128f=${report.verification.slhDsaSigBytes} B`);
    console.log(`    Return QUIC Stream   : receipt=${report.transport.receiptRecvMs.toFixed(2)} ms | output_dag=${report.transport.outputTransferMs.toFixed(2)} ms (${report.transport.outputThroughputMbps.toFixed(2)} Mbps)`);
    console.log('');
    console.log(`  Step 3 — Atlas Independent Verification, PQ Quorum Ledger & LIVE workbench.tsotchke.net`);
    console.log(`    Cross-Arch Match     : ${report.quantization.atlasBitExactMatch ? 'BIT-EXACT MATCH (linux/amd64 == darwin/arm64)' : 'MISMATCH'} (atlas recompute ${report.quantization.atlasRecomputeMs.toFixed(2)} ms)`);
    console.log(`    VerifyPUCReceiptDAGs : PASS in ${report.verification.verifyWithDagsMs.toFixed(2)} ms`);
    console.log(`    PQ Verifier Quorum   : ${report.verification.attestationCount}/${report.verification.ledgerMinQuorum} Triple-Family attestations in ${report.verification.attestSignMs.toFixed(2)} ms`);
    console.log(`      Verifier 1         : ${report.verification.verifier1IdHex}`);
    console.log(`      Verifier 2         : ${report.verification.verifier2IdHex}`);
    console.log(`    Go PUCReceiptLedger  : settled=${report.verification.ledgerRewardSettled} | CreditBalance=${report.verification.ledgerCreditBalance} | localReplayBlocked=${report.verification.ledgerLocalReplayFail} (${report.verification.ledgerSettleMs.toFixed(2)} ms)`);
    console.log(`    Receipt Nonce        : ${report.liveVerifyPayload.nonce}`);
    console.log(`    LIVE POST #1 (Fresh) : HTTP ${firstPost.status} (${firstPost.latencyMs.toFixed(1)} ms) -> ${firstPost.raw} [cf-ray=${firstPost.cfRay}]`);
    console.log(`    LIVE POST #2 (Replay): HTTP ${replayPost.status} (${replayPost.latencyMs.toFixed(1)} ms) -> ${replayPost.raw} [cf-ray=${replayPost.cfRay}]`);
    console.log('');
    console.log(`  Cleanup & Wall-Clock`);
    console.log(`    Local /tmp Cleaned   : ${cleanup.localResult.cleaned} (${cleanup.localResult.path})`);
    console.log(`    Remote /tmp Cleaned  : ${cleanup.remoteResult.cleaned} (${cleanup.remoteResult.host}:${cleanup.remoteResult.path})`);
    console.log(`    Total Wall-Clock     : ${(totalPipelineMs / 1000).toFixed(2)} s (build=${build.buildMs.toFixed(0)} ms, deploy=${deploy.deployMs.toFixed(0)} ms)`);
    if (workerStderr) {
      console.log(`    Worker Log           : ${workerStderr}`);
    }
    console.log('========================================================================');
  } finally {
    const cleanup = await ensureCleanup();
    if (cleanup && (!cleanup.localResult.cleaned || !cleanup.remoteResult.cleaned)) {
      console.error('WARNING: cleanup incomplete:', JSON.stringify(cleanup));
    }
  }
}

main().catch((err) => {
  console.error('\nDOGFOOD PIPELINE FAILED:\n', err && err.stack ? err.stack : err);
  process.exit(1);
});
