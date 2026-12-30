package qveil

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave99MeshHTTPServerAndClient(t *testing.T) {
	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()
	rdvAddr := rdv.Listener.Addr().String()

	serverNode, err := NewMeshNode(MeshConfig{
		MeshName:       "alpha-http",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(server): %v", err)
	}
	defer serverNode.Close()

	ln, err := serverNode.Listen()
	if err != nil {
		t.Fatalf("serverNode.Listen: %v", err)
	}
	defer ln.Close()

	if ln.Addr().Network() != "qveil" || ln.Addr().String() != serverNode.Address() {
		t.Fatalf("unexpected listener addr: %s (%s)", ln.Addr().String(), ln.Addr().Network())
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Mesh-Node", serverNode.Address())
		_, _ = w.Write([]byte("pong-from-pq-mesh"))
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(body)
	})
	httpSrv := &http.Server{Handler: mux}
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- httpSrv.Serve(ln)
	}()
	defer func() {
		_ = httpSrv.Close()
		select {
		case err := <-srvDone:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("http.Serve unexpected error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("http.Serve did not exit after Close")
		}
	}()

	clientNode, err := NewMeshNode(MeshConfig{
		MeshName:       "alpha-http",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(client): %v", err)
	}
	defer clientNode.Close()

	httpClient := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return clientNode.Dial(ctx, addr)
			},
		},
	}

	// Real HTTP GET against self-authenticating `<idHex>.qveil` URL (http.Transport appends :80).
	baseURL := "http://" + serverNode.Address()
	resp, err := httpClient.Get(baseURL + "/ping")
	if err != nil {
		t.Fatalf("HTTP GET failed: %v", err)
	}
	gotGet, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotGet) != "pong-from-pq-mesh" {
		t.Fatalf("unexpected GET response: status=%d body=%q", resp.StatusCode, string(gotGet))
	}
	if resp.Header.Get("X-Mesh-Node") != serverNode.Address() {
		t.Fatalf("unexpected X-Mesh-Node header: %q", resp.Header.Get("X-Mesh-Node"))
	}

	// Real HTTP POST spanning multiple 3072-byte Q-Veil frames.
	payload := bytes.Repeat([]byte("QVEIL-MESH-POST-DATA-"), 600) // 12,600 bytes
	postResp, err := httpClient.Post(baseURL+"/echo", "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("HTTP POST failed: %v", err)
	}
	gotPost, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || !bytes.Equal(gotPost, payload) {
		t.Fatalf("unexpected POST echo: status=%d gotLen=%d wantLen=%d", postResp.StatusCode, len(gotPost), len(payload))
	}
}

func TestWave99MeshRawIRCProtocol(t *testing.T) {
	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()
	rdvAddr := rdv.Listener.Addr().String()

	ircNode, err := NewMeshNode(MeshConfig{
		MeshName:       "irc-overlay",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(irc): %v", err)
	}
	defer ircNode.Close()

	ln, err := ircNode.Listen()
	if err != nil {
		t.Fatalf("ircNode.Listen: %v", err)
	}
	defer ln.Close()

	ircDone := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			ircDone <- err
			return
		}
		defer conn.Close()
		sc := bufio.NewScanner(conn)
		var nick string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "NICK "):
				nick = strings.TrimSpace(strings.TrimPrefix(line, "NICK "))
				_, _ = fmt.Fprintf(conn, ":mesh.qveil 001 %s :Welcome to the PQ IRC mesh\r\n", nick)
			case strings.HasPrefix(line, "PRIVMSG "):
				rest := strings.TrimPrefix(line, "PRIVMSG ")
				parts := strings.SplitN(rest, " :", 2)
				if len(parts) == 2 {
					_, _ = fmt.Fprintf(conn, ":%s!pq@mesh.qveil PRIVMSG %s :ACK:%s\r\n", nick, parts[0], parts[1])
				}
			case strings.HasPrefix(line, "QUIT"):
				_, _ = fmt.Fprintf(conn, "ERROR :Closing Link: %s (mesh quit)\r\n", nick)
				ircDone <- nil
				return
			}
		}
		ircDone <- sc.Err()
	}()

	clientNode, err := NewMeshNode(MeshConfig{
		MeshName:       "irc-overlay",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(client): %v", err)
	}
	defer clientNode.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := clientNode.Dial(ctx, ircNode.Address())
	if err != nil {
		t.Fatalf("clientNode.Dial: %v", err)
	}
	defer conn.Close()
	if conn.RemoteAddr().Network() != "qveil" || conn.RemoteAddr().String() != ircNode.Address() {
		t.Fatalf("unexpected conn.RemoteAddr: %s (%s)", conn.RemoteAddr().String(), conn.RemoteAddr().Network())
	}

	br := bufio.NewReader(conn)
	if _, err := fmt.Fprintf(conn, "NICK alice\r\n"); err != nil {
		t.Fatalf("write NICK: %v", err)
	}
	welcome, err := br.ReadString('\n')
	if err != nil || !strings.Contains(welcome, "001 alice :Welcome to the PQ IRC mesh") {
		t.Fatalf("unexpected welcome=%q err=%v", welcome, err)
	}

	if _, err := fmt.Fprintf(conn, "PRIVMSG #quantum :post-quantum irc online\r\n"); err != nil {
		t.Fatalf("write PRIVMSG: %v", err)
	}
	reply, err := br.ReadString('\n')
	if err != nil || !strings.Contains(reply, "PRIVMSG #quantum :ACK:post-quantum irc online") {
		t.Fatalf("unexpected reply=%q err=%v", reply, err)
	}

	if _, err := fmt.Fprintf(conn, "QUIT :bye\r\n"); err != nil {
		t.Fatalf("write QUIT: %v", err)
	}
	quitLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(quitLine, "Closing Link: alice") {
		t.Fatalf("unexpected quitLine=%q err=%v", quitLine, err)
	}

	select {
	case err := <-ircDone:
		if err != nil {
			t.Fatalf("IRC server error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("IRC server did not complete")
	}
}

func TestWave99MeshPrivateACL(t *testing.T) {
	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()
	rdvAddr := rdv.Listener.Addr().String()

	authClient, err := NewMeshNode(MeshConfig{
		MeshName:       "private-lab",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(authClient): %v", err)
	}
	defer authClient.Close()

	unauthClient, err := NewMeshNode(MeshConfig{
		MeshName:       "private-lab",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(unauthClient): %v", err)
	}
	defer unauthClient.Close()

	serverNode, err := NewMeshNode(MeshConfig{
		MeshName:       "private-lab",
		RendezvousAddr: rdvAddr,
		AllowedPeers:   []string{authClient.Identity.IDHex},
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(server): %v", err)
	}
	defer serverNode.Close()

	ln, err := serverNode.Listen()
	if err != nil {
		t.Fatalf("serverNode.Listen: %v", err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var acceptedIDs []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mc := conn.(*MeshConn)
			mu.Lock()
			acceptedIDs = append(acceptedIDs, mc.RemotePeerID())
			mu.Unlock()
			_, _ = conn.Write([]byte("SECRET-OK"))
			_ = conn.Close()
		}
	}()

	// 1. Authorized peer MUST connect and receive secret payload.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	authConn, err := authClient.Dial(ctx, serverNode.Address())
	if err != nil {
		t.Fatalf("authClient.Dial failed: %v", err)
	}
	got, err := io.ReadAll(authConn)
	_ = authConn.Close()
	if err != nil || string(got) != "SECRET-OK" {
		t.Fatalf("authorized read got=%q err=%v", string(got), err)
	}

	// 2. Unauthorized peer MUST be rejected fail-closed before Accept() returns.
	unauthConn, err := unauthClient.Dial(ctx, serverNode.Address())
	if err == nil {
		_ = unauthConn.SetDeadline(time.Now().Add(3 * time.Second))
		unauthData, readErr := io.ReadAll(unauthConn)
		_ = unauthConn.Close()
		if len(unauthData) != 0 {
			t.Fatalf("FAIL-CLOSED VIOLATION: unauthorized peer received %q", string(unauthData))
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) && !strings.Contains(readErr.Error(), "closed") {
			t.Logf("unauthorized peer rejected with error: %v", readErr)
		}
	}

	// Wait briefly for server rejection counter to settle.
	deadline := time.Now().Add(2 * time.Second)
	for serverNode.RejectedPeers.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if serverNode.RejectedPeers.Load() != 1 {
		t.Fatalf("expected RejectedPeers=1, got %d", serverNode.RejectedPeers.Load())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(acceptedIDs) != 1 || acceptedIDs[0] != authClient.Identity.IDHex {
		t.Fatalf("expected only authClient in acceptedIDs, got %v", acceptedIDs)
	}
}

func TestWave99MeshOnionRendezvousDialer(t *testing.T) {
	// Fail-closed invariant: onion mode with nil Dialer must be rejected.
	if _, err := NewMeshNode(MeshConfig{
		RendezvousAddr: "127.0.0.1:9999",
		PrivacyMode:    MeshModeOnionRendezvous,
	}); err == nil {
		t.Fatal("expected NewMeshNode to fail closed when MeshModeOnionRendezvous has nil Dialer")
	}

	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()
	rdvAddr := rdv.Listener.Addr().String()

	var serverDials, clientDials atomic.Uint64
	makeSimOnionDialer := func(counter *atomic.Uint64) func(ctx context.Context, addr string) (net.Conn, error) {
		return func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != rdvAddr {
				return nil, fmt.Errorf("unexpected rendezvous target %q, want %q", addr, rdvAddr)
			}
			counter.Add(1)
			// Simulate a 2-hop anonymized Q-Veil tunnel delivering an opaque pipe to RendezvousServer.
			upstream, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			clientSide, relaySide := net.Pipe()
			go func() {
				defer upstream.Close()
				defer relaySide.Close()
				_, _ = io.Copy(upstream, relaySide)
			}()
			go func() {
				defer upstream.Close()
				defer relaySide.Close()
				_, _ = io.Copy(relaySide, upstream)
			}()
			return clientSide, nil
		}
	}

	serverNode, err := NewMeshNode(MeshConfig{
		MeshName:       "onion-mesh",
		RendezvousAddr: rdvAddr,
		PrivacyMode:    MeshModeOnionRendezvous,
		Dialer:         makeSimOnionDialer(&serverDials),
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(server): %v", err)
	}
	defer serverNode.Close()

	if serverNode.PrivacyMode() != MeshModeOnionRendezvous {
		t.Fatalf("expected MeshModeOnionRendezvous, got %s", serverNode.PrivacyMode())
	}

	ln, err := serverNode.Listen()
	if err != nil {
		t.Fatalf("serverNode.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err == nil && n > 0 {
			_, _ = conn.Write(append([]byte("onion-echo:"), buf[:n]...))
		}
	}()

	clientNode, err := NewMeshNode(MeshConfig{
		MeshName:       "onion-mesh",
		RendezvousAddr: rdvAddr,
		Dialer:         makeSimOnionDialer(&clientDials),
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(client): %v", err)
	}
	defer clientNode.Close()

	if clientNode.PrivacyMode() != MeshModeOnionRendezvous {
		t.Fatalf("expected MeshModeOnionRendezvous when Dialer is set, got %s", clientNode.PrivacyMode())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := clientNode.Dial(ctx, serverNode.Address())
	if err != nil {
		t.Fatalf("clientNode.Dial: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("stealth-ping")); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	got := make([]byte, 64)
	n, err := conn.Read(got)
	if err != nil || string(got[:n]) != "onion-echo:stealth-ping" {
		t.Fatalf("unexpected onion echo: got=%q err=%v", string(got[:n]), err)
	}

	// Server must have used custom Dialer for BOTH control registration and incoming join (>= 2).
	if serverDials.Load() < 2 {
		t.Fatalf("expected server custom dialer calls >= 2 (register+join), got %d", serverDials.Load())
	}
	// Client must have used custom Dialer for rendezvous connect (>= 1).
	if clientDials.Load() < 1 {
		t.Fatalf("expected client custom dialer calls >= 1, got %d", clientDials.Load())
	}
}
