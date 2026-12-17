package qveil

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// OSNetworkPlan describes the exact OS-level commands to bring up and tear down a full-device
// Layer-3 TUN interface (client default route OR exit kernel NAT MASQUERADE).
type OSNetworkPlan struct {
	SetupCommands    [][]string
	TeardownCommands [][]string
}

func safeIfName(name string) error {
	if name == "" || len(name) > 15 || strings.ContainsAny(name, " \t\n;\"'`$|&<>") {
		return fmt.Errorf("invalid interface name %q", name)
	}
	return nil
}

// PlanClientL3Network builds the exact OS interface + routing commands for full-device L3 VPN on macOS or Linux.
func PlanClientL3Network(goos, tunIf, clientIP, gatewayIP, guardIP string) (*OSNetworkPlan, error) {
	if err := safeIfName(tunIf); err != nil {
		return nil, err
	}
	if net.ParseIP(clientIP) == nil || net.ParseIP(gatewayIP) == nil || net.ParseIP(guardIP) == nil {
		return nil, errors.New("clientIP, gatewayIP, and guardIP must be valid IP addresses")
	}

	switch goos {
	case "darwin":
		return &OSNetworkPlan{
			SetupCommands: [][]string{
				{"ifconfig", tunIf, "inet", clientIP, gatewayIP, "mtu", "1380", "up"},
				{"route", "-n", "add", "-net", "0.0.0.0/1", gatewayIP},
				{"route", "-n", "add", "-net", "128.0.0.0/1", gatewayIP},
			},
			TeardownCommands: [][]string{
				{"route", "-n", "delete", "-net", "0.0.0.0/1"},
				{"route", "-n", "delete", "-net", "128.0.0.0/1"},
				{"ifconfig", tunIf, "down"},
			},
		}, nil

	case "linux":
		return &OSNetworkPlan{
			SetupCommands: [][]string{
				{"ip", "addr", "add", clientIP + "/24", "dev", tunIf},
				{"ip", "link", "set", "dev", tunIf, "mtu", "1380", "up"},
				{"ip", "route", "replace", "0.0.0.0/1", "via", gatewayIP, "dev", tunIf},
				{"ip", "route", "replace", "128.0.0.0/1", "via", gatewayIP, "dev", tunIf},
			},
			TeardownCommands: [][]string{
				{"ip", "route", "del", "0.0.0.0/1", "dev", tunIf},
				{"ip", "route", "del", "128.0.0.0/1", "dev", tunIf},
				{"ip", "link", "set", "dev", tunIf, "down"},
			},
		}, nil

	default:
		return nil, fmt.Errorf("unsupported OS for L3 route plan: %s", goos)
	}
}

// PlanLinuxExitNATMasquerade generates the exact Linux kernel IP forwarding + nftables MASQUERADE rules
// for a commercial Exit relay terminating full-device Layer-3 TUN traffic (TCP + UDP + ICMP at wire speed).
func PlanLinuxExitNATMasquerade(tunIf, wanIf, subnetCIDR string) (nftRules string, setupCmds [][]string, err error) {
	if err := safeIfName(tunIf); err != nil {
		return "", nil, err
	}
	if err := safeIfName(wanIf); err != nil {
		return "", nil, err
	}
	if _, _, err := net.ParseCIDR(subnetCIDR); err != nil {
		return "", nil, fmt.Errorf("invalid subnetCIDR %q: %w", subnetCIDR, err)
	}
	rules := fmt.Sprintf(`# Q-Veil Commercial Exit Kernel Layer-3 NAT Masquerade (TCP + UDP + ICMP)
table ip qveil_exit_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr %s oifname "%s" masquerade
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "%s" oifname "%s" tcp dport 25 drop
    iifname "%s" oifname "%s" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } drop
    iifname "%s" oifname "%s" accept
    iifname "%s" oifname "%s" ct state established,related accept
  }
}
`, subnetCIDR, wanIf, tunIf, wanIf, tunIf, wanIf, tunIf, wanIf, wanIf, tunIf)

	cmds := [][]string{
		{"sysctl", "-w", "net.ipv4.ip_forward=1"},
		{"ip", "addr", "add", "10.77.0.1/24", "dev", tunIf},
		{"ip", "link", "set", "dev", tunIf, "mtu", "1380", "up"},
	}
	return rules, cmds, nil
}
