package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func defaultRootPath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ".qveil/machine-root.enc"
	}
	return filepath.Join(home, ".qveil", "machine-root.enc")
}

func resolvePassphrase(flagVal string) string {
	if strings.TrimSpace(flagVal) != "" {
		return flagVal
	}
	return os.Getenv("QVEIL_MACHINE_ROOT_PASSPHRASE")
}

func printUsageAndExit() {
	fmt.Fprintln(os.Stderr, "usage: qveil-agent <command> [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "commands:")
	fmt.Fprintln(os.Stderr, "  init     [-root ~/.qveil/machine-root.enc] [-passphrase <pass>] [-force]")
	fmt.Fprintln(os.Stderr, "  approve  [-root ~/.qveil/machine-root.enc] [-passphrase <pass>] -agent-id <id> [-name <name>] -pubkey <hex> -scopes <s1,s2> [-ttl 24h]")
	fmt.Fprintln(os.Stderr, "  verify   [-root ~/.qveil/machine-root.enc] [-passphrase <pass>] -token <QVEIL-AGENT-CERT-V1:...> [-scope <scope>]")
	fmt.Fprintln(os.Stderr, "  list     [-root ~/.qveil/machine-root.enc] [-passphrase <pass>]")
	fmt.Fprintln(os.Stderr, "  revoke   [-root ~/.qveil/machine-root.enc] [-passphrase <pass>] -agent-id <id>")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Passphrase can also be supplied via QVEIL_MACHINE_ROOT_PASSPHRASE.")
	os.Exit(2)
}

func failf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "qveil-agent: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		printUsageAndExit()
	}
	switch os.Args[1] {
	case "init":
		runInit(os.Args[2:])
	case "approve":
		runApprove(os.Args[2:])
	case "verify":
		runVerify(os.Args[2:])
	case "list":
		runList(os.Args[2:])
	case "revoke":
		runRevoke(os.Args[2:])
	default:
		printUsageAndExit()
	}
}

func runInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to seal the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	force := fs.Bool("force", false, "Overwrite existing machine root file")
	_ = fs.Parse(args)

	pass := resolvePassphrase(*passphrase)
	if strings.TrimSpace(pass) == "" {
		failf("passphrase is required (-passphrase or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	}
	if !*force {
		if _, err := os.Stat(*rootPath); err == nil {
			failf("machine root already exists at %s (pass -force to overwrite)", *rootPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			failf("stat %s: %v", *rootPath, err)
		}
	}

	auth, err := qveil.NewMachineRootAuthority()
	if err != nil {
		failf("init machine root: %v", err)
	}
	defer auth.Close()

	if err := auth.SaveMachineRoot(*rootPath, pass); err != nil {
		failf("save machine root: %v", err)
	}
	out := map[string]any{
		"machineId":       auth.MachineID(),
		"revocationEpoch": auth.RevocationEpoch(),
		"rootPath":        *rootPath,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func runApprove(args []string) {
	fs := flag.NewFlagSet("approve", flag.ExitOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	agentID := fs.String("agent-id", "", "Unique agent identifier")
	agentName := fs.String("name", "", "Human-readable agent name")
	pubKeyHex := fs.String("pubkey", "", "Hex-encoded agent public key (>= 32 bytes)")
	scopesCSV := fs.String("scopes", "", "Comma-separated scopes (drop:listen,whisper:read,whisper:send,mesh:expose,swarm:seed,stream:view)")
	ttl := fs.Duration("ttl", 24*time.Hour, "Certificate validity duration")
	_ = fs.Parse(args)

	pass := resolvePassphrase(*passphrase)
	if strings.TrimSpace(pass) == "" {
		failf("passphrase is required (-passphrase or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	}
	if strings.TrimSpace(*agentID) == "" || strings.TrimSpace(*pubKeyHex) == "" || strings.TrimSpace(*scopesCSV) == "" {
		failf("-agent-id, -pubkey, and -scopes are required")
	}

	var scopes []string
	for _, s := range strings.Split(*scopesCSV, ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			scopes = append(scopes, trimmed)
		}
	}

	auth, err := qveil.LoadMachineRoot(*rootPath, pass)
	if err != nil {
		failf("load machine root: %v", err)
	}
	defer auth.Close()

	token, cert, err := auth.ApproveAgent(*agentID, *agentName, *pubKeyHex, scopes, *ttl)
	if err != nil {
		failf("approve agent: %v", err)
	}
	if err := auth.SaveMachineRoot(*rootPath, pass); err != nil {
		failf("save updated machine root: %v", err)
	}

	out := map[string]any{
		"token": token,
		"cert":  cert,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func runVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	token := fs.String("token", "", "QVEIL-AGENT-CERT-V1:... certificate token")
	scope := fs.String("scope", "", "Optional required capability scope")
	_ = fs.Parse(args)

	pass := resolvePassphrase(*passphrase)
	if strings.TrimSpace(pass) == "" {
		failf("passphrase is required (-passphrase or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	}
	if strings.TrimSpace(*token) == "" {
		failf("-token is required")
	}

	auth, err := qveil.LoadMachineRoot(*rootPath, pass)
	if err != nil {
		failf("load machine root: %v", err)
	}
	defer auth.Close()

	cert, err := auth.VerifyAgentCert(*token, *scope, time.Now().UTC())
	if err != nil {
		failf("verify failed: %v", err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(cert)
}

func runList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	_ = fs.Parse(args)

	pass := resolvePassphrase(*passphrase)
	if strings.TrimSpace(pass) == "" {
		failf("passphrase is required (-passphrase or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	}

	auth, err := qveil.LoadMachineRoot(*rootPath, pass)
	if err != nil {
		failf("load machine root: %v", err)
	}
	defer auth.Close()

	out := map[string]any{
		"machineId":       auth.MachineID(),
		"revocationEpoch": auth.RevocationEpoch(),
		"approvedAgents":  auth.ListApprovedAgents(),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func runRevoke(args []string) {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	agentID := fs.String("agent-id", "", "Agent identifier to revoke")
	_ = fs.Parse(args)

	pass := resolvePassphrase(*passphrase)
	if strings.TrimSpace(pass) == "" {
		failf("passphrase is required (-passphrase or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	}
	if strings.TrimSpace(*agentID) == "" {
		failf("-agent-id is required")
	}

	auth, err := qveil.LoadMachineRoot(*rootPath, pass)
	if err != nil {
		failf("load machine root: %v", err)
	}
	defer auth.Close()

	newEpoch := auth.RevokeAgent(*agentID)
	if err := auth.SaveMachineRoot(*rootPath, pass); err != nil {
		failf("save updated machine root: %v", err)
	}

	out := map[string]any{
		"machineId":       auth.MachineID(),
		"revokedAgentId":  *agentID,
		"revocationEpoch": newEpoch,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}
