package qveil

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// KillSwitchConfig defines the exact allowed endpoints for an OS-level fail-closed firewall kill-switch.
// When armed, the OS firewall drops ALL outbound IPv4/IPv6 traffic except:
// 1. Loopback (lo0 / lo)
// 2. The Q-Veil TUN interface (utunN / qveil0)
// 3. The exact Guard relay IP + port (TCP/UDP)
type KillSwitchConfig struct {
	GuardIP      string
	GuardPort    int
	Transport    string // "udp" (QUIC) or "tcp"
	TunInterface string // e.g. "utun7" on macOS or "qveil0" on Linux
	AllowLAN     bool   // Optional: allow RFC 1918 local LAN devices
}

func (c KillSwitchConfig) Validate() error {
	if net.ParseIP(c.GuardIP) == nil {
		return fmt.Errorf("invalid GuardIP %q", c.GuardIP)
	}
	if c.GuardPort < 1 || c.GuardPort > 65535 {
		return fmt.Errorf("invalid GuardPort %d", c.GuardPort)
	}
	if c.Transport != "udp" && c.Transport != "tcp" {
		return fmt.Errorf("transport must be 'udp' or 'tcp', got %q", c.Transport)
	}
	if c.TunInterface == "" || strings.ContainsAny(c.TunInterface, " \t\n;\"'`$") {
		return errors.New("invalid TunInterface name")
	}
	return nil
}

// GenerateMacOSPFRules produces a strict, fail-closed macOS pf anchor ruleset (/etc/pf.anchors/qveil).
func GenerateMacOSPFRules(cfg KillSwitchConfig) (string, error) {
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# Q-Veil VPN Fail-Closed macOS pf Kill-Switch Anchor\n")
	// Use non-quick default block so subsequent `pass ... quick` rules for lo0, utun, and Guard match!
	b.WriteString("block drop out all\n")
	b.WriteString("block drop out inet6 all\n")
	b.WriteString("pass quick on lo0 all\n")
	b.WriteString(fmt.Sprintf("pass quick on %s all\n", cfg.TunInterface))
	if cfg.AllowLAN {
		b.WriteString("pass out quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } all\n")
	}
	b.WriteString(fmt.Sprintf("pass out quick proto %s to %s port %d keep state\n", cfg.Transport, cfg.GuardIP, cfg.GuardPort))
	return b.String(), nil
}

// GenerateLinuxNftablesRules produces a strict, fail-closed Linux nftables ruleset (table inet qveil_killswitch).
func GenerateLinuxNftablesRules(cfg KillSwitchConfig) (string, error) {
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	ipFamily := "ip"
	if strings.Contains(cfg.GuardIP, ":") {
		ipFamily = "ip6"
	}
	var b strings.Builder
	b.WriteString("# Q-Veil VPN Fail-Closed Linux nftables Kill-Switch\n")
	b.WriteString("table inet qveil_killswitch {\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority 0; policy drop;\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    iifname \"lo\" accept\n")
	b.WriteString(fmt.Sprintf("    iifname \"%s\" accept\n", cfg.TunInterface))
	b.WriteString("  }\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy drop;\n")
	b.WriteString("    oifname \"lo\" accept\n")
	b.WriteString(fmt.Sprintf("    oifname \"%s\" accept\n", cfg.TunInterface))
	if cfg.AllowLAN {
		b.WriteString("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n")
	}
	b.WriteString(fmt.Sprintf("    %s daddr %s %s dport %d accept\n", ipFamily, cfg.GuardIP, cfg.Transport, cfg.GuardPort))
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// GenerateWindowsFirewallRules produces a strict, fail-closed Windows Defender Firewall (PowerShell/netsh)
// kill-switch ruleset blocking all outbound traffic except the Q-Veil Guard IP/port and Wintun interface.
func GenerateWindowsFirewallRules(cfg KillSwitchConfig) (string, error) {
	if err := cfg.Validate(); err != nil {
		return "", err
	}
	proto := strings.ToUpper(cfg.Transport)
	var b strings.Builder
	b.WriteString("# Q-Veil VPN Fail-Closed Windows Firewall Kill-Switch (Run as Administrator in PowerShell)\n")
	b.WriteString("netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound\n")
	b.WriteString(fmt.Sprintf("netsh advfirewall firewall add rule name=\"Q-Veil Allow Guard\" dir=out action=allow protocol=%s remoteip=%s remoteport=%d\n", proto, cfg.GuardIP, cfg.GuardPort))
	b.WriteString(fmt.Sprintf("New-NetFirewallRule -DisplayName \"Q-Veil Allow TUN\" -Direction Outbound -Action Allow -InterfaceAlias \"%s\"\n", cfg.TunInterface))
	if cfg.AllowLAN {
		b.WriteString("netsh advfirewall firewall add rule name=\"Q-Veil Allow LAN\" dir=out action=allow remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16\n")
	}
	return b.String(), nil
}
