package qveil

import (
	"context"
	"io"
	"net"
	"sync"
)

// ============================================================================
// Q-VEIL PQC-ENCRYPTED COMPUTE TUNNEL BRIDGE (FOR tensorcore TC_DIST_GLOO)
//
// Upgrades unencrypted TC_DIST_GLOO / tc_remote_tensor TCP traffic to full
// post-quantum ML-KEM-1024 + ChaCha20-Poly1305 encryption + NAT traversal
// without modifying a single line of Gloo:
//   local tensorcore rank -> 127.0.0.1:<localPort> -> ClientVPN (PQC QUIC/TCP) -> remote rank
// ============================================================================

type PQCComputeTunnel struct {
	ListenAddr string
	RemoteAddr string
	ln         net.Listener
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

// StartPQCComputeTunnel opens a local TCP listener that forwards every accepted
// connection bidirectionally through an active Q-Veil ClientVPN to remoteAddr.
func StartPQCComputeTunnel(ctx context.Context, listenAddr, remoteAddr string, vpn *ClientVPN) (*PQCComputeTunnel, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	tCtx, cancel := context.WithCancel(ctx)
	t := &PQCComputeTunnel{
		ListenAddr: ln.Addr().String(),
		RemoteAddr: remoteAddr,
		ln:         ln,
		cancel:     cancel,
	}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		for {
			localConn, err := ln.Accept()
			if err != nil {
				return
			}
			t.wg.Add(1)
			go func(c net.Conn) {
				defer t.wg.Done()
				defer c.Close()
				_ = tCtx
				remoteConn, err := vpn.Dial(remoteAddr)
				if err != nil {
					return
				}
				defer remoteConn.Close()
				var copyWG sync.WaitGroup
				copyWG.Add(2)
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(remoteConn, c)
					_ = remoteConn.Close()
				}()
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(c, remoteConn)
					_ = c.Close()
				}()
				copyWG.Wait()
			}(localConn)
		}
	}()
	return t, nil
}

func (t *PQCComputeTunnel) Close() error {
	if t.cancel != nil {
		t.cancel()
	}
	err := t.ln.Close()
	t.wg.Wait()
	return err
}
