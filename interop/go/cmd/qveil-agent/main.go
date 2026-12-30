package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

const maxDefaultApproveTTL = 30 * 24 * time.Hour

func defaultRootPath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ".qveil/machine-root.enc"
	}
	return filepath.Join(home, ".qveil", "machine-root.enc")
}

func resolvePassphrase(flagVal string, fromStdin bool) (string, error) {
	if fromStdin {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return "", fmt.Errorf("read passphrase from stdin: %w", err)
		}
		pass := strings.TrimRight(string(data), "\r\n")
		if strings.TrimSpace(pass) == "" {
			return "", errors.New("passphrase read from stdin is empty")
		}
		return pass, nil
	}
	if strings.TrimSpace(flagVal) != "" {
		return flagVal, nil
	}
	pass := os.Getenv("QVEIL_MACHINE_ROOT_PASSPHRASE")
	if strings.TrimSpace(pass) == "" {
		return "", errors.New("passphrase is required (-passphrase, -passphrase-stdin, or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	}
	return pass, nil
}

func withRootFileLock(rootPath string, fn func() error) error {
	dir := filepath.Dir(rootPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create root dir: %w", err)
	}
	lockPath := rootPath + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	defer lockFile.Close()

	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("acquire lock on %s: %w", lockPath, err)
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	}()

	return fn()
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "usage: qveil-agent <command> [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "commands:")
	fmt.Fprintln(os.Stderr, "  init       [-root ~/.qveil/machine-root.enc] [-passphrase <pass> | -passphrase-stdin] [-force]")
	fmt.Fprintln(os.Stderr, "  export-pub [-root ~/.qveil/machine-root.enc] [-passphrase <pass> | -passphrase-stdin] [-out <pub.json>]")
	fmt.Fprintln(os.Stderr, "  approve    [-root ~/.qveil/machine-root.enc] [-passphrase <pass> | -passphrase-stdin] -agent-id <id> [-name <name>] -pubkey <hex> -scopes <s1,s2> [-ttl 24h] [-allow-long-ttl]")
	fmt.Fprintln(os.Stderr, "  verify     [-pubkey-file <pub.json> | -root ~/.qveil/machine-root.enc [-passphrase <pass> | -passphrase-stdin]] -token <QVEIL-AGENT-CERT-V1:...> [-scope <scope>]")
	fmt.Fprintln(os.Stderr, "  list       [-root ~/.qveil/machine-root.enc] [-passphrase <pass> | -passphrase-stdin]")
	fmt.Fprintln(os.Stderr, "  revoke     [-root ~/.qveil/machine-root.enc] [-passphrase <pass> | -passphrase-stdin] (-agent-id <id> | -all)")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Passphrase can also be supplied via QVEIL_MACHINE_ROOT_PASSPHRASE.")
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = runInit(os.Args[2:])
	case "export-pub":
		err = runExportPub(os.Args[2:])
	case "approve":
		err = runApprove(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "list":
		err = runList(os.Args[2:])
	case "revoke":
		err = runRevoke(os.Args[2:])
	default:
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "qveil-agent: %v\n", err)
		os.Exit(1)
	}
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to seal the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	passStdin := fs.Bool("passphrase-stdin", false, "Read passphrase from stdin")
	force := fs.Bool("force", false, "Overwrite existing machine root file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pass, err := resolvePassphrase(*passphrase, *passStdin)
	if err != nil {
		return err
	}

	return withRootFileLock(*rootPath, func() error {
		if !*force {
			if _, err := os.Stat(*rootPath); err == nil {
				return fmt.Errorf("machine root already exists at %s (pass -force to overwrite)", *rootPath)
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("stat %s: %w", *rootPath, err)
			}
		}

		auth, err := qveil.NewMachineRootAuthority()
		if err != nil {
			return fmt.Errorf("init machine root: %w", err)
		}
		defer auth.Close()

		if err := auth.SaveMachineRoot(*rootPath, pass); err != nil {
			return fmt.Errorf("save machine root: %w", err)
		}
		out := map[string]any{
			"machineId":       auth.MachineID(),
			"revocationEpoch": auth.RevocationEpoch(),
			"rootPath":        *rootPath,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	})
}

func runExportPub(args []string) error {
	fs := flag.NewFlagSet("export-pub", flag.ContinueOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	passStdin := fs.Bool("passphrase-stdin", false, "Read passphrase from stdin")
	outPath := fs.String("out", "", "Optional output file path for public key bundle JSON (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pass, err := resolvePassphrase(*passphrase, *passStdin)
	if err != nil {
		return err
	}

	auth, err := qveil.LoadMachineRoot(*rootPath, pass)
	if err != nil {
		return fmt.Errorf("load machine root: %w", err)
	}
	defer auth.Close()

	bundle, err := auth.ExportPublicBundle()
	if err != nil {
		return fmt.Errorf("export public bundle: %w", err)
	}
	encoded, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	if strings.TrimSpace(*outPath) != "" {
		dir := filepath.Dir(*outPath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		if err := os.WriteFile(*outPath, encoded, 0644); err != nil {
			return fmt.Errorf("write public bundle %s: %w", *outPath, err)
		}
		return nil
	}
	_, err = os.Stdout.Write(encoded)
	return err
}

func runApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	passStdin := fs.Bool("passphrase-stdin", false, "Read passphrase from stdin")
	agentID := fs.String("agent-id", "", "Unique agent identifier")
	agentName := fs.String("name", "", "Human-readable agent name")
	pubKeyHex := fs.String("pubkey", "", "Hex-encoded agent public key (>= 32 bytes)")
	scopesCSV := fs.String("scopes", "", "Comma-separated scopes (drop:listen,whisper:read,whisper:send,mesh:expose,swarm:seed,stream:view)")
	ttl := fs.Duration("ttl", 24*time.Hour, "Certificate validity duration (max 720h unless -allow-long-ttl)")
	allowLongTTL := fs.Bool("allow-long-ttl", false, "Allow -ttl longer than 30 days")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pass, err := resolvePassphrase(*passphrase, *passStdin)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*agentID) == "" || strings.TrimSpace(*pubKeyHex) == "" || strings.TrimSpace(*scopesCSV) == "" {
		return errors.New("-agent-id, -pubkey, and -scopes are required")
	}
	if *ttl <= 0 {
		return errors.New("-ttl must be positive")
	}
	if *ttl > maxDefaultApproveTTL && !*allowLongTTL {
		return fmt.Errorf("-ttl %v exceeds maximum 30d (%v); pass -allow-long-ttl to override", *ttl, maxDefaultApproveTTL)
	}

	var scopes []string
	for _, s := range strings.Split(*scopesCSV, ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			scopes = append(scopes, trimmed)
		}
	}

	return withRootFileLock(*rootPath, func() error {
		auth, err := qveil.LoadMachineRoot(*rootPath, pass)
		if err != nil {
			return fmt.Errorf("load machine root: %w", err)
		}
		defer auth.Close()

		token, cert, err := auth.ApproveAgent(*agentID, *agentName, *pubKeyHex, scopes, *ttl)
		if err != nil {
			return fmt.Errorf("approve agent: %w", err)
		}
		if err := auth.SaveMachineRoot(*rootPath, pass); err != nil {
			return fmt.Errorf("save updated machine root: %w", err)
		}

		out := map[string]any{
			"token": token,
			"cert":  cert,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	})
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	passStdin := fs.Bool("passphrase-stdin", false, "Read passphrase from stdin")
	pubkeyFile := fs.String("pubkey-file", "", "Path to exported public key bundle JSON (verifies without unlocking private root key)")
	token := fs.String("token", "", "QVEIL-AGENT-CERT-V1:... certificate token")
	scope := fs.String("scope", "", "Optional required capability scope")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*token) == "" {
		return errors.New("-token is required")
	}

	if strings.TrimSpace(*pubkeyFile) != "" {
		raw, err := os.ReadFile(*pubkeyFile)
		if err != nil {
			return fmt.Errorf("read pubkey file %s: %w", *pubkeyFile, err)
		}
		var bundle qveil.MachineRootPublicBundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return fmt.Errorf("parse pubkey file %s: %w", *pubkeyFile, err)
		}
		cert, err := qveil.VerifyAgentCertWithPublicBundle(bundle, *token, *scope, time.Now().UTC())
		if err != nil {
			return fmt.Errorf("verify failed: %w", err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(cert)
	}

	pass, err := resolvePassphrase(*passphrase, *passStdin)
	if err != nil {
		return err
	}

	auth, err := qveil.LoadMachineRoot(*rootPath, pass)
	if err != nil {
		return fmt.Errorf("load machine root: %w", err)
	}
	defer auth.Close()

	cert, err := auth.VerifyAgentCert(*token, *scope, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("verify failed: %w", err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(cert)
}

func runList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	passStdin := fs.Bool("passphrase-stdin", false, "Read passphrase from stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pass, err := resolvePassphrase(*passphrase, *passStdin)
	if err != nil {
		return err
	}

	auth, err := qveil.LoadMachineRoot(*rootPath, pass)
	if err != nil {
		return fmt.Errorf("load machine root: %w", err)
	}
	defer auth.Close()

	out := map[string]any{
		"machineId":       auth.MachineID(),
		"revocationEpoch": auth.RevocationEpoch(),
		"approvedAgents":  auth.ListApprovedAgents(),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func runRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	rootPath := fs.String("root", defaultRootPath(), "Path to encrypted machine root file")
	passphrase := fs.String("passphrase", "", "Passphrase to unlock the machine root (or QVEIL_MACHINE_ROOT_PASSPHRASE)")
	passStdin := fs.Bool("passphrase-stdin", false, "Read passphrase from stdin")
	agentID := fs.String("agent-id", "", "Agent identifier to revoke")
	revokeAll := fs.Bool("all", false, "Revoke all agents globally by incrementing revocationEpoch")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pass, err := resolvePassphrase(*passphrase, *passStdin)
	if err != nil {
		return err
	}
	if !*revokeAll && strings.TrimSpace(*agentID) == "" {
		return errors.New("-agent-id or -all is required")
	}

	return withRootFileLock(*rootPath, func() error {
		auth, err := qveil.LoadMachineRoot(*rootPath, pass)
		if err != nil {
			return fmt.Errorf("load machine root: %w", err)
		}
		defer auth.Close()

		var newEpoch uint64
		if *revokeAll {
			newEpoch = auth.RevokeAllAgents()
		} else {
			newEpoch = auth.RevokeAgent(*agentID)
		}
		if err := auth.SaveMachineRoot(*rootPath, pass); err != nil {
			return fmt.Errorf("save updated machine root: %w", err)
		}

		out := map[string]any{
			"machineId":       auth.MachineID(),
			"revokedAgentId":  *agentID,
			"revokedAll":      *revokeAll,
			"revocationEpoch": newEpoch,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	})
}
