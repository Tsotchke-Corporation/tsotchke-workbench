package qveil

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// KillSwitchPlan holds validated, injection-free OS firewall commands for arming and
// disarming a strict fail-closed VPN kill-switch (blocks all non-loopback IPv4 & IPv6
// egress except the authenticated Q-Veil Guard IP).
type KillSwitchPlan struct {
	OS         string   `json:"os"`
	GuardIP    string   `json:"guardIp"`
	GuardPort  int      `json:"guardPort"`
	AnchorPath string   `json:"anchorPath,omitempty"`
	Rules      string   `json:"rules"`
	ApplyCmd   []string `json:"applyCmd"`
	RemoveCmd  []string `json:"removeCmd"`
}

// BuildKillSwitchPlan validates guardIP (strict net.ParseIP — zero command/rule injection)
// and produces an atomic OS-native firewall plan for macOS (pf), Linux (nftables), or Windows (WFP).
func BuildKillSwitchPlan(goos, guardIP string, guardPort int) (*KillSwitchPlan, error) {
	if guardIP == "" || guardIP != strings.TrimSpace(guardIP) {
		return nil, fmt.Errorf("invalid guard IP %q (whitespace forbidden)", guardIP)
	}
	ip := net.ParseIP(guardIP)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return nil, fmt.Errorf("invalid non-unspecified IPv4 guard IP %q", guardIP)
	}
	if guardPort < 1 || guardPort > 65535 {
		return nil, fmt.Errorf("invalid guard port %d", guardPort)
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	cleanIP := ip.To4().String()
	switch goos {
	case "darwin":
		// Loaded into the com.tsotchke.qveil pf anchor (requires `anchor "com.tsotchke.qveil"` in /etc/pf.conf).
		// Allow loopback and L3 utun+ interfaces BEFORE block drop out all so Kill-Switch + L3 TUN coexist cleanly.
		rules := fmt.Sprintf(
			"# Q-Veil Fail-Closed Kill-Switch (auto-managed in com.tsotchke.qveil anchor, Mullvad pf state-flush pattern)\n"+
				"pass quick on lo0 all\n"+
				"pass quick on utun all\n"+
				"block drop out all\n"+
				"block drop out inet6 all\n"+
				"pass out quick proto udp to 224.0.0.251 port 5353\n"+
				"pass out quick proto udp from any port 68 to any port 67\n"+
				"pass out quick proto { tcp, udp } to %s port %d keep state\n"+
				"pass out quick proto { tcp, udp } to %s port { 443, 8444 } keep state\n",
			cleanIP, guardPort, cleanIP,
		)
		return &KillSwitchPlan{
			OS:         "darwin",
			GuardIP:    cleanIP,
			GuardPort:  guardPort,
			AnchorPath: "/etc/pf.anchors/com.tsotchke.qveil",
			Rules:      rules,
			ApplyCmd:   []string{"pfctl", "-a", "com.tsotchke.qveil", "-f", "/etc/pf.anchors/com.tsotchke.qveil"},
			RemoveCmd:  []string{"pfctl", "-a", "com.tsotchke.qveil", "-F", "all"},
		}, nil

	case "linux":
		// Strict fail-closed nftables output chain: NO `ct state established` leak!
		// Only loopback, Q-Veil TUN interface (qveil0), DHCP renewal, and the authenticated
		// Guard IP (primary port + 443 anti-DPI + 8444 raw-UDP fast-path) may egress.
		rules := fmt.Sprintf(
			"table inet qveil_killswitch {\n"+
				"  chain output {\n"+
				"    type filter hook output priority 0; policy drop;\n"+
				"    oifname \"lo\" accept\n"+
				"    oifname \"qveil0\" accept\n"+
				"    udp sport 68 udp dport 67 accept\n"+
				"    ip daddr %s tcp dport { %d, 443 } accept\n"+
				"    ip daddr %s udp dport { %d, 443, 8444 } accept\n"+
				"  }\n"+
				"}\n",
			cleanIP, guardPort, cleanIP, guardPort,
		)
		return &KillSwitchPlan{
			OS:        "linux",
			GuardIP:   cleanIP,
			GuardPort: guardPort,
			Rules:     rules,
			ApplyCmd:  []string{"nft", "-f", "-"},
			RemoveCmd: []string{"nft", "delete", "table", "inet", "qveil_killswitch"},
		}, nil

	case "windows":
		portList := fmt.Sprintf("%d,443,8444", guardPort)
		return &KillSwitchPlan{
			OS:        "windows",
			GuardIP:   cleanIP,
			GuardPort: guardPort,
			Rules:     fmt.Sprintf("Allow interface=\"Q-Veil\" (Wintun), 127.0.0.1 loopback, and TCP/UDP %s:{%s}; block all other outbound", cleanIP, portList),
			ApplyCmd:  []string{"netsh", "advfirewall", "firewall", "add", "rule", "name=QVeilKillSwitchGuard", "dir=out", "action=allow", "remoteip=" + cleanIP, "remoteport=" + portList, "protocol=TCP"},
			RemoveCmd: []string{"netsh", "advfirewall", "firewall", "delete", "rule", "name=QVeilKillSwitchGuard"},
		}, nil

	default:
		return nil, fmt.Errorf("unsupported OS for automated kill-switch: %s", goos)
	}
}

// ApplyKillSwitch executes the validated OS firewall plan (requires root/Administrator privileges).
func ApplyKillSwitch(plan *KillSwitchPlan) error {
	if plan == nil || len(plan.ApplyCmd) == 0 {
		return errors.New("nil kill-switch plan")
	}
	if plan.OS == "darwin" && plan.AnchorPath != "" {
		if err := os.WriteFile(plan.AnchorPath, []byte(plan.Rules), 0o600); err != nil {
			return fmt.Errorf("write pf anchor (requires root): %w", err)
		}
	}
	cmd := exec.Command(plan.ApplyCmd[0], plan.ApplyCmd[1:]...)
	if plan.OS == "linux" {
		cmd.Stdin = bytes.NewBufferString(plan.Rules)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("apply kill-switch failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	// macOS: ensure pf is actively enabled and flush pre-VPN states (Mullvad flush_states pattern)
	if plan.OS == "darwin" {
		_ = exec.Command("pfctl", "-e").Run()
		_ = exec.Command("pfctl", "-F", "states").Run()
	}
	// Windows: allow Wintun ("Q-Veil"), loopback (127.0.0.1), and UDP to Guard (QUIC + :8444 raw-UDP fast-path),
	// before enforcing WFP default-outbound-block so L3 TUN and local UI keep working!
	if plan.OS == "windows" {
		portList := fmt.Sprintf("%d,443,8444", plan.GuardPort)
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=QVeilKillSwitchWintun", "dir=out", "action=allow", "localip=10.77.0.0/16").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=QVeilKillSwitchLoopback", "dir=out", "action=allow", "remoteip=127.0.0.1").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=QVeilKillSwitchGuardUDP", "dir=out", "action=allow", "remoteip="+plan.GuardIP, "remoteport="+portList, "protocol=UDP").Run()
		if wOut, wErr := exec.Command("netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound").CombinedOutput(); wErr != nil {
			return fmt.Errorf("enable Windows default-outbound-block failed: %w (%s)", wErr, strings.TrimSpace(string(wOut)))
		}
	}
	return nil
}

// RemoveKillSwitch tears down the OS firewall kill-switch cleanly on disconnect.
func RemoveKillSwitch(plan *KillSwitchPlan) error {
	if plan == nil || len(plan.RemoveCmd) == 0 {
		return nil
	}
	if plan.OS == "windows" {
		_ = exec.Command("netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=QVeilKillSwitchGuardUDP").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=QVeilKillSwitchWintun").Run()
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=QVeilKillSwitchLoopback").Run()
	}
	cmd := exec.Command(plan.RemoveCmd[0], plan.RemoveCmd[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("remove kill-switch failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultKillSwitchSocket() string {
	if p := os.Getenv("QVEIL_KILLSWITCH_SOCK"); p != "" {
		return p
	}
	if runtime.GOOS == "linux" {
		return "/run/qveil-killswitch.sock"
	}
	return "/var/run/qveil-killswitch.sock"
}

func callKillSwitchHelper(action, guardIP string, guardPort int) error {
	sock := defaultKillSwitchSocket()
	if _, err := os.Stat(sock); err != nil {
		return err
	}
	cli := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	body, _ := json.Marshal(map[string]any{"action": action, "guardIp": guardIP, "guardPort": guardPort})
	resp, err := cli.Post("http://unix/v1/killswitch", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("kill-switch helper HTTP %d", resp.StatusCode)
	}
	return nil
}

// ApplyKillSwitchViaHelperOrDirect tries the privileged qveil-killswitch Unix daemon first,
// then falls back to direct execution when running as root.
func ApplyKillSwitchViaHelperOrDirect(plan *KillSwitchPlan) error {
	if plan == nil {
		return errors.New("nil kill-switch plan")
	}
	if err := callKillSwitchHelper("apply", plan.GuardIP, plan.GuardPort); err == nil {
		return nil
	}
	return ApplyKillSwitch(plan)
}

// RemoveKillSwitchViaHelperOrDirect tries the privileged qveil-killswitch Unix daemon first,
// then falls back to direct execution when running as root.
func RemoveKillSwitchViaHelperOrDirect(plan *KillSwitchPlan) error {
	if err := callKillSwitchHelper("remove", "", 0); err == nil {
		return nil
	}
	return RemoveKillSwitch(plan)
}
