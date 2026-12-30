package qveil

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

var validTunIfacePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,31}$`)

const (
	DesktopL3ClientIP   = "10.77.0.2"
	DesktopL3PeerIP     = "10.77.0.1"
	DesktopL3DefaultMTU = 1280
)

// DesktopL3RoutePlan holds exact, argument-vectorized OS commands (no shell interpolation)
// to configure a full-device Layer-3 TUN interface (macOS utun, Linux IFF_TUN, Windows Wintun)
// using split-default routes (0.0.0.0/1 + 128.0.0.0/1), a Guard host bypass route so encrypted
// outer tunnel packets never loop back into the TUN, and DNS leak pinning (1.1.1.1 / custom).
type DesktopL3RoutePlan struct {
	GOOS         string
	IfaceName    string
	GuardIP      string
	OrigGateway  string
	DNSServer    string
	MTU          int
	SetupCmds    [][]string
	TeardownCmds [][]string
}

// DefaultDesktopTUNName returns the conventional OS TUN name passed to OpenOSTunDevice.
func DefaultDesktopTUNName(goos string) string {
	switch goos {
	case "darwin":
		return "utun" // macOS kernel auto-assigns next free utunN
	case "windows":
		return "Q-Veil" // Wintun adapter name
	default:
		return "qveil0"
	}
}

// BuildDesktopL3RoutePlan constructs validated, shell-free OS route commands for darwin, linux, or windows.
func BuildDesktopL3RoutePlan(goos, ifaceName, guardHostOrAddr, origGateway string, mtu int) (*DesktopL3RoutePlan, error) {
	ifaceName = strings.TrimSpace(ifaceName)
	if !validTunIfacePattern.MatchString(ifaceName) {
		return nil, fmt.Errorf("invalid TUN interface name %q", ifaceName)
	}
	guardHost := strings.TrimSpace(guardHostOrAddr)
	if h, _, err := net.SplitHostPort(guardHost); err == nil {
		guardHost = h
	}
	guardIP := net.ParseIP(guardHost)
	if guardIP == nil || guardIP.To4() == nil {
		// Support DNS-named guards/bridges by resolving IPv4 before installing split-default routes.
		if ips, lErr := net.LookupIP(guardHost); lErr == nil {
			for _, candidate := range ips {
				if v4 := candidate.To4(); v4 != nil {
					guardIP = v4
					break
				}
			}
		}
	}
	if guardIP == nil || guardIP.To4() == nil {
		return nil, fmt.Errorf("guard IP must be a valid IPv4 address or resolvable host, got %q", guardHostOrAddr)
	}
	gwIP := net.ParseIP(strings.TrimSpace(origGateway))
	if gwIP == nil || gwIP.To4() == nil {
		return nil, fmt.Errorf("original gateway must be a valid IPv4 address, got %q", origGateway)
	}
	if mtu < 576 || mtu > 9000 {
		mtu = DesktopL3DefaultMTU
	}
	g4 := guardIP.To4().String()
	gw4 := gwIP.To4().String()
	mtuStr := strconv.Itoa(mtu)

	plan := &DesktopL3RoutePlan{
		GOOS:        goos,
		IfaceName:   ifaceName,
		GuardIP:     g4,
		OrigGateway: gw4,
		DNSServer:   "1.1.1.1",
		MTU:         mtu,
	}

	switch goos {
	case "darwin":
		plan.SetupCmds = [][]string{
			{"ifconfig", ifaceName, "inet", DesktopL3ClientIP, DesktopL3PeerIP, "mtu", mtuStr, "up"},
			{"route", "-n", "add", "-host", g4, gw4},
			{"route", "-n", "add", "-net", "0.0.0.0/1", "-interface", ifaceName},
			{"route", "-n", "add", "-net", "128.0.0.0/1", "-interface", ifaceName},
			// Fail-closed IPv6 blackhole so dual-stack ISP IPv6 traffic cannot leak outside utun.
			{"route", "-n", "add", "-inet6", "::/1", "::1", "-blackhole"},
			{"route", "-n", "add", "-inet6", "8000::/1", "::1", "-blackhole"},
			// Pin macOS Wi-Fi DNS to 1.1.1.1 (routed inside utun) so LAN ISP DNS cannot leak.
			{"networksetup", "-setdnsservers", "Wi-Fi", "1.1.1.1", "1.0.0.1"},
		}
		plan.TeardownCmds = [][]string{
			{"networksetup", "-setdnsservers", "Wi-Fi", "Empty"},
			{"route", "-n", "delete", "-inet6", "::/1"},
			{"route", "-n", "delete", "-inet6", "8000::/1"},
			{"route", "-n", "delete", "-net", "0.0.0.0/1", "-interface", ifaceName},
			{"route", "-n", "delete", "-net", "128.0.0.0/1", "-interface", ifaceName},
			{"route", "-n", "delete", "-host", g4, gw4},
			{"ifconfig", ifaceName, "down"},
		}
	case "linux":
		plan.SetupCmds = [][]string{
			{"ip", "addr", "replace", DesktopL3ClientIP + "/16", "dev", ifaceName},
			{"ip", "link", "set", "dev", ifaceName, "mtu", mtuStr, "up"},
			{"ip", "route", "replace", g4 + "/32", "via", gw4},
			{"ip", "route", "replace", "0.0.0.0/1", "dev", ifaceName},
			{"ip", "route", "replace", "128.0.0.0/1", "dev", ifaceName},
			// Fail-closed IPv6 blackhole so dual-stack IPv6 cannot leak in plaintext.
			{"ip", "-6", "route", "replace", "blackhole", "::/1"},
			{"ip", "-6", "route", "replace", "blackhole", "8000::/1"},
			{"resolvectl", "dns", ifaceName, "1.1.1.1", "1.0.0.1"},
			{"resolvectl", "domain", ifaceName, "~."},
		}
		plan.TeardownCmds = [][]string{
			{"resolvectl", "revert", ifaceName},
			{"ip", "-6", "route", "del", "blackhole", "::/1"},
			{"ip", "-6", "route", "del", "blackhole", "8000::/1"},
			{"ip", "route", "del", "0.0.0.0/1", "dev", ifaceName},
			{"ip", "route", "del", "128.0.0.0/1", "dev", ifaceName},
			{"ip", "route", "del", g4 + "/32", "via", gw4},
			{"ip", "link", "set", "dev", ifaceName, "down"},
		}
	case "windows":
		plan.SetupCmds = [][]string{
			{"netsh", "interface", "ip", "set", "address", "name=" + ifaceName, "static", DesktopL3ClientIP, "255.255.0.0", "none"},
			{"netsh", "interface", "ipv4", "set", "subinterface", ifaceName, "mtu=" + mtuStr, "store=active"},
			{"netsh", "interface", "ip", "set", "dns", "name=" + ifaceName, "static", "1.1.1.1"},
			{"route", "add", g4, "mask", "255.255.255.255", gw4, "metric", "5"},
			{"route", "add", "0.0.0.0", "mask", "128.0.0.0", DesktopL3PeerIP, "metric", "5"},
			{"route", "add", "128.0.0.0", "mask", "128.0.0.0", DesktopL3PeerIP, "metric", "5"},
			// Fail-closed IPv6 sinkhole into Wintun adapter (dropped by ClientTUNBridge).
			{"netsh", "interface", "ipv6", "add", "route", "::/1", ifaceName, "metric=5"},
			{"netsh", "interface", "ipv6", "add", "route", "8000::/1", ifaceName, "metric=5"},
		}
		plan.TeardownCmds = [][]string{
			{"netsh", "interface", "ipv6", "delete", "route", "::/1", ifaceName},
			{"netsh", "interface", "ipv6", "delete", "route", "8000::/1", ifaceName},
			{"netsh", "interface", "ip", "set", "dns", "name=" + ifaceName, "dhcp"},
			{"route", "delete", "0.0.0.0", "mask", "128.0.0.0", DesktopL3PeerIP},
			{"route", "delete", "128.0.0.0", "mask", "128.0.0.0", DesktopL3PeerIP},
			{"route", "delete", g4, "mask", "255.255.255.255", gw4},
		}
	default:
		return nil, fmt.Errorf("unsupported desktop L3 OS %q", goos)
	}
	return plan, nil
}

// ParseDefaultGatewayOutput extracts the IPv4 default gateway from OS routing output.
func ParseDefaultGatewayOutput(goos, output string) (string, error) {
	switch goos {
	case "darwin":
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "gateway:") {
				gw := strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
				if ip := net.ParseIP(gw); ip != nil && ip.To4() != nil {
					return ip.To4().String(), nil
				}
			}
		}
	case "linux":
		for _, line := range strings.Split(output, "\n") {
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "via" {
					if ip := net.ParseIP(fields[i+1]); ip != nil && ip.To4() != nil {
						return ip.To4().String(), nil
					}
				}
			}
		}
	case "windows":
		for _, line := range strings.Split(output, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
				if ip := net.ParseIP(fields[2]); ip != nil && ip.To4() != nil {
					return ip.To4().String(), nil
				}
			}
		}
	}
	return "", fmt.Errorf("could not parse IPv4 default gateway for %s", goos)
}

// DetectDefaultGateway queries the host OS for the current default IPv4 gateway.
func DetectDefaultGateway() (string, error) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("route", "-n", "get", "default")
	case "linux":
		cmd = exec.Command("ip", "route", "show", "default")
	case "windows":
		cmd = exec.Command("route", "print", "0.0.0.0")
	default:
		return "", fmt.Errorf("unsupported OS %s", runtime.GOOS)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("detect default gateway (%s): %w (%s)", runtime.GOOS, err, strings.TrimSpace(string(out)))
	}
	return ParseDefaultGatewayOutput(runtime.GOOS, string(out))
}

// ApplyDesktopL3Routes executes plan.SetupCmds, rolling back cleanly if any step fails.
func ApplyDesktopL3Routes(plan *DesktopL3RoutePlan) error {
	if plan == nil {
		return errors.New("nil DesktopL3RoutePlan")
	}
	for _, argv := range plan.SetupCmds {
		if len(argv) == 0 {
			continue
		}
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if err != nil {
			// Best-effort DNS pinning (e.g. Ethernet-only Mac without Wi-Fi or Linux without systemd-resolved)
			if argv[0] == "networksetup" || argv[0] == "resolvectl" {
				continue
			}
			_ = TeardownDesktopL3Routes(plan)
			return fmt.Errorf("L3 route setup %v failed: %w (%s)", argv, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// TeardownDesktopL3Routes best-effort reverses all routes installed by plan.
func TeardownDesktopL3Routes(plan *DesktopL3RoutePlan) error {
	if plan == nil {
		return nil
	}
	var firstErr error
	for _, argv := range plan.TeardownCmds {
		if len(argv) == 0 {
			continue
		}
		if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%v: %w (%s)", argv, err, strings.TrimSpace(string(out)))
		}
	}
	return firstErr
}

// DesktopL3RecoveryState persists active L3 routes + prior macOS DNS servers across
// unexpected crashes/SIGKILL so CleanupStaleDesktopL3Routes can always restore host networking.
type DesktopL3RecoveryState struct {
	Plan     *DesktopL3RoutePlan `json:"plan"`
	PriorDNS map[string][]string `json:"priorDns,omitempty"`
}

const desktopL3RecoveryPath = "/var/run/qveil-l3-recovery.json"

// ActiveDarwinNetworkServices enumerates all active macOS network services (Wi-Fi, Ethernet,
// USB-C, Thunderbolt, iPhone USB) excluding disabled (*), Bluetooth, and FireWire entries.
func ActiveDarwinNetworkServices() []string {
	if runtime.GOOS != "darwin" {
		return nil
	}
	out, err := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").CombinedOutput()
	if err != nil {
		return []string{"Wi-Fi"}
	}
	return ParseDarwinNetworkServices(string(out))
}

// ParseDarwinNetworkServices parses `networksetup -listallnetworkservices` output.
func ParseDarwinNetworkServices(output string) []string {
	var svcs []string
	for _, line := range strings.Split(output, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "An asterisk") || strings.HasPrefix(s, "*") {
			continue
		}
		if strings.Contains(s, "Bluetooth") || strings.Contains(s, "FireWire") {
			continue
		}
		svcs = append(svcs, s)
	}
	if len(svcs) == 0 {
		return []string{"Wi-Fi"}
	}
	return svcs
}

// SnapshotDarwinDNS captures current DNS servers for each macOS network service before pinning.
func SnapshotDarwinDNS(services []string) map[string][]string {
	snap := make(map[string][]string, len(services))
	for _, svc := range services {
		out, err := exec.Command("/usr/sbin/networksetup", "-getdnsservers", svc).CombinedOutput()
		if err != nil {
			continue
		}
		txt := strings.TrimSpace(string(out))
		if txt == "" || strings.Contains(txt, "There aren't any DNS Servers") {
			snap[svc] = nil
			continue
		}
		var ips []string
		for _, line := range strings.Split(txt, "\n") {
			ip := strings.TrimSpace(line)
			if net.ParseIP(ip) != nil {
				ips = append(ips, ip)
			}
		}
		snap[svc] = ips
	}
	return snap
}

// RestoreDarwinDNS restores previously snapshotted DNS servers (or DHCP "Empty") on each service.
func RestoreDarwinDNS(snap map[string][]string) {
	if runtime.GOOS != "darwin" || len(snap) == 0 {
		return
	}
	for svc, ips := range snap {
		if len(ips) == 0 {
			_ = exec.Command("/usr/sbin/networksetup", "-setdnsservers", svc, "Empty").Run()
		} else {
			args := append([]string{"-setdnsservers", svc}, ips...)
			_ = exec.Command("/usr/sbin/networksetup", args...).Run()
		}
	}
}

func saveDesktopL3RecoveryState(state *DesktopL3RecoveryState) {
	if state == nil || state.Plan == nil {
		return
	}
	if raw, err := json.Marshal(state); err == nil {
		_ = os.WriteFile(desktopL3RecoveryPath, raw, 0o600)
	}
}

// CleanupStaleDesktopL3Routes restores any routes and macOS DNS servers left behind
// by a previously crashed elevated L3 TUN session. Safe no-op if no recovery file exists.
func CleanupStaleDesktopL3Routes() bool {
	raw, err := os.ReadFile(desktopL3RecoveryPath)
	if err != nil || len(raw) == 0 {
		return false
	}
	var st DesktopL3RecoveryState
	if err := json.Unmarshal(raw, &st); err != nil || st.Plan == nil {
		_ = os.Remove(desktopL3RecoveryPath)
		return false
	}
	_ = TeardownDesktopL3Routes(st.Plan)
	if len(st.PriorDNS) > 0 {
		RestoreDarwinDNS(st.PriorDNS)
	}
	_ = os.Remove(desktopL3RecoveryPath)
	return true
}

// DesktopL3Session manages an active full-device OS TUN interface (macOS utun, Linux qveil0,
// or Windows Wintun), its split-default OS routes, and its ClientTUNBridge to ClientVPN.
type DesktopL3Session struct {
	DeviceName string
	Plan       *DesktopL3RoutePlan
	PriorDNS   map[string][]string
	dev        *OSTunDevice
	bridge     *ClientTUNBridge
	mu         sync.Mutex
	curGateway string
	stopMon    chan struct{}
	closeOnce  sync.Once
}

// BuildGatewayRefreshCmds returns the OS route commands to move the Guard /32 bypass host route
// from oldGW to newGW when a laptop roams between Wi-Fi and a phone hotspot while L3 TUN is up.
func BuildGatewayRefreshCmds(goos, guardIP, oldGW, newGW string) ([][]string, error) {
	if net.ParseIP(guardIP) == nil || net.ParseIP(newGW) == nil {
		return nil, errors.New("valid IPv4 guardIP and newGW required")
	}
	switch goos {
	case "darwin":
		return [][]string{
			{"route", "-n", "delete", "-host", guardIP, oldGW},
			{"route", "-n", "add", "-host", guardIP, newGW},
		}, nil
	case "linux":
		return [][]string{
			{"ip", "route", "replace", guardIP + "/32", "via", newGW},
		}, nil
	case "windows":
		return [][]string{
			{"route", "delete", guardIP, "mask", "255.255.255.255", oldGW},
			{"route", "add", guardIP, "mask", "255.255.255.255", newGW, "metric", "5"},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported OS %s", goos)
	}
}

func (s *DesktopL3Session) monitorGatewayChanges() {
	tk := time.NewTicker(5 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-s.stopMon:
			return
		case <-tk.C:
			gw, err := DetectDefaultGateway()
			if err != nil || gw == "" || gw == DesktopL3PeerIP || gw == DesktopL3ClientIP {
				continue
			}
			s.mu.Lock()
			oldGW := s.curGateway
			if gw == oldGW {
				s.mu.Unlock()
				continue
			}
			cmds, cErr := BuildGatewayRefreshCmds(runtime.GOOS, s.Plan.GuardIP, oldGW, gw)
			if cErr == nil {
				for _, argv := range cmds {
					_ = exec.Command(argv[0], argv[1:]...).Run()
				}
				s.curGateway = gw
				s.Plan.OrigGateway = gw
				saveDesktopL3RecoveryState(&DesktopL3RecoveryState{Plan: s.Plan, PriorDNS: s.PriorDNS})
			}
			s.mu.Unlock()
		}
	}
}

// StartDesktopL3TUN opens a real OS TUN device, configures split-default routes with Guard bypass,
// and bridges all device IPv4 traffic through vpn (including the 8 MiB raw-UDP L3 fast-path).
// Requires root (macOS/Linux) or Administrator (Windows).
func StartDesktopL3TUN(vpn *ClientVPN, guardAddr string, mtu int) (*DesktopL3Session, error) {
	if vpn == nil {
		return nil, errors.New("vpn is required")
	}
	if mtu <= 0 {
		mtu = DesktopL3DefaultMTU
	}
	gw, err := DetectDefaultGateway()
	if err != nil {
		return nil, err
	}
	dev, err := OpenOSTunDevice(DefaultDesktopTUNName(runtime.GOOS), mtu)
	if err != nil {
		return nil, fmt.Errorf("open desktop L3 TUN (requires root/Administrator): %w", err)
	}
	plan, err := BuildDesktopL3RoutePlan(runtime.GOOS, dev.Name(), guardAddr, gw, mtu)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	var priorDNS map[string][]string
	if runtime.GOOS == "darwin" {
		svcs := ActiveDarwinNetworkServices()
		priorDNS = SnapshotDarwinDNS(svcs)
		var setup, teardown [][]string
		for _, c := range plan.SetupCmds {
			if len(c) > 0 && c[0] == "networksetup" {
				continue
			}
			setup = append(setup, c)
		}
		for _, svc := range svcs {
			setup = append(setup, []string{"/usr/sbin/networksetup", "-setdnsservers", svc, "1.1.1.1", "1.0.0.1"})
		}
		for _, c := range plan.TeardownCmds {
			if len(c) > 0 && c[0] == "networksetup" {
				continue
			}
			teardown = append(teardown, c)
		}
		plan.SetupCmds = setup
		plan.TeardownCmds = teardown
	}
	saveDesktopL3RecoveryState(&DesktopL3RecoveryState{Plan: plan, PriorDNS: priorDNS})
	if err := ApplyDesktopL3Routes(plan); err != nil {
		RestoreDarwinDNS(priorDNS)
		_ = os.Remove(desktopL3RecoveryPath)
		_ = dev.Close()
		return nil, err
	}
	bridge := StartClientTUNBridge(dev, vpn)
	sess := &DesktopL3Session{
		DeviceName: dev.Name(),
		Plan:       plan,
		PriorDNS:   priorDNS,
		dev:        dev,
		bridge:     bridge,
		curGateway: gw,
		stopMon:    make(chan struct{}),
	}
	go sess.monitorGatewayChanges()
	return sess, nil
}

// Close tears down split-default routes first so host connectivity is restored immediately,
// then closes the ClientTUNBridge and OS TUN interface.
func (s *DesktopL3Session) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		if s.stopMon != nil {
			close(s.stopMon)
		}
		err = TeardownDesktopL3Routes(s.Plan)
		if len(s.PriorDNS) > 0 {
			RestoreDarwinDNS(s.PriorDNS)
		}
		_ = os.Remove(desktopL3RecoveryPath)
		if s.bridge != nil {
			_ = s.bridge.Close()
		}
		if s.dev != nil {
			_ = s.dev.Close()
		}
	})
	return err
}
