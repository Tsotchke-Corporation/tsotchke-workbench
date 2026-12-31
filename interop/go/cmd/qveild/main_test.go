package main

import (
	"testing"
	"time"
)

func TestWave129B_UFTDescriptorRefreshIntervalDefault60s(t *testing.T) {
	if defaultUFTDescriptorRefreshInterval != 60*time.Second {
		t.Fatalf("expected defaultUFTDescriptorRefreshInterval=60s, got %v", defaultUFTDescriptorRefreshInterval)
	}

	if got := resolveUFTDescriptorRefreshInterval(defaultUFTDescriptorRefreshInterval, ""); got != 60*time.Second {
		t.Fatalf("default resolution = %v, want 60s", got)
	}
	if got := resolveUFTDescriptorRefreshInterval(defaultUFTDescriptorRefreshInterval, "30s"); got != 30*time.Second {
		t.Fatalf("env override resolution = %v, want 30s", got)
	}
	if got := resolveUFTDescriptorRefreshInterval(45*time.Second, "30s"); got != 45*time.Second {
		t.Fatalf("explicit flag override resolution = %v, want 45s", got)
	}
	if got := resolveUFTDescriptorRefreshInterval(0, ""); got != 60*time.Second {
		t.Fatalf("zero duration fallback = %v, want 60s", got)
	}
	if got := resolveUFTDescriptorRefreshInterval(-5*time.Second, "not-a-duration"); got != 60*time.Second {
		t.Fatalf("invalid duration fallback = %v, want 60s", got)
	}
}
