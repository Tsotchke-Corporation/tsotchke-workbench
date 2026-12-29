package qveil

import (
	"strings"
	"testing"
)

func TestWave88DesktopL3RoutePlansAllOS(t *testing.T) {
	cases := []struct {
		goos      string
		iface     string
		guardAddr string
		gw        string
		wantSetup string
		wantTear  string
	}{
		{
			goos:      "darwin",
			iface:     "utun7",
			guardAddr: "145.225.90.111:8443",
			gw:        "192.168.1.1",
			wantSetup: "route -n add -net 0.0.0.0/1 -interface utun7",
			wantTear:  "route -n delete -host 145.225.90.111 192.168.1.1",
		},
		{
			goos:      "linux",
			iface:     "qveil0",
			guardAddr: "209.151.146.28:443",
			gw:        "10.0.0.1",
			wantSetup: "ip route replace 209.151.146.28/32 via 10.0.0.1",
			wantTear:  "ip route del 128.0.0.0/1 dev qveil0",
		},
		{
			goos:      "windows",
			iface:     "Q-Veil",
			guardAddr: "89.46.232.63:8443",
			gw:        "192.168.0.1",
			wantSetup: "route add 89.46.232.63 mask 255.255.255.255 192.168.0.1 metric 5",
			wantTear:  "route delete 0.0.0.0 mask 128.0.0.0 10.77.0.1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.goos, func(t *testing.T) {
			plan, err := BuildDesktopL3RoutePlan(tc.goos, tc.iface, tc.guardAddr, tc.gw, 1280)
			if err != nil {
				t.Fatalf("BuildDesktopL3RoutePlan(%s): %v", tc.goos, err)
			}
			var setupJoined, tearJoined []string
			for _, cmd := range plan.SetupCmds {
				setupJoined = append(setupJoined, strings.Join(cmd, " "))
			}
			for _, cmd := range plan.TeardownCmds {
				tearJoined = append(tearJoined, strings.Join(cmd, " "))
			}
			if !strings.Contains(strings.Join(setupJoined, "\n"), tc.wantSetup) {
				t.Fatalf("%s setup missing %q:\n%s", tc.goos, tc.wantSetup, strings.Join(setupJoined, "\n"))
			}
			if !strings.Contains(strings.Join(tearJoined, "\n"), tc.wantTear) {
				t.Fatalf("%s teardown missing %q:\n%s", tc.goos, tc.wantTear, strings.Join(tearJoined, "\n"))
			}
		})
	}
}

func TestWave88DesktopL3RouteInjectionRejected(t *testing.T) {
	if _, err := BuildDesktopL3RoutePlan("darwin", "utun0; rm -rf /", "145.225.90.111:8443", "192.168.1.1", 1280); err == nil {
		t.Fatal("expected shell metacharacter interface name to be rejected")
	}
	if _, err := BuildDesktopL3RoutePlan("linux", "qveil0", "evil.com; id", "192.168.1.1", 1280); err == nil {
		t.Fatal("expected non-IPv4 guard address to be rejected")
	}
	if _, err := BuildDesktopL3RoutePlan("windows", "Q-Veil", "145.225.90.111", "not-an-ip", 1280); err == nil {
		t.Fatal("expected invalid gateway IP to be rejected")
	}
}

func TestWave88ParseDefaultGatewayAllOS(t *testing.T) {
	darwinOut := "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.50.1\n  interface: en0\n"
	if gw, err := ParseDefaultGatewayOutput("darwin", darwinOut); err != nil || gw != "192.168.50.1" {
		t.Fatalf("darwin parse failed: gw=%q err=%v", gw, err)
	}
	linuxOut := "default via 10.20.0.1 dev eth0 proto dhcp src 10.20.0.42 metric 100\n"
	if gw, err := ParseDefaultGatewayOutput("linux", linuxOut); err != nil || gw != "10.20.0.1" {
		t.Fatalf("linux parse failed: gw=%q err=%v", gw, err)
	}
	winOut := "Active Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.25     25\n"
	if gw, err := ParseDefaultGatewayOutput("windows", winOut); err != nil || gw != "192.168.1.1" {
		t.Fatalf("windows parse failed: gw=%q err=%v", gw, err)
	}
}
