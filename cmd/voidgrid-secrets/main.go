package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/crypto"
	"github.com/voidgrid/voidgrid-secrets/internal/storage"
	"github.com/voidgrid/voidgrid-secrets/internal/version"
)

func main() {
	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "keygen":
		err = runKeygen(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "run":
		err = runInject(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "agent":
		err = runAgent(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "backup":
		err = runBackup(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "recover":
		err = runRecover(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "healthcheck":
		err = runHealthcheck(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "export":
		err = runExport(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "check-db":
		err = runCheckDB(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "check-audit":
		err = runCheckAudit(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "rotate-root-key":
		err = runRotateRootKey(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "recovery-file":
		err = runRecoveryFile(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "certificate":
		err = runCertificate(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "version":
		err = runVersion(os.Args[2:])
	default:
		err = run()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// runVersion prints this program's version, or with -sqlite that of the
// SQLite built into it, which image scanners can't see.
func runVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	sqlite := fs.Bool("sqlite", false, "print the version of the built-in SQLite instead")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*sqlite {
		fmt.Println(version.Version)
		return nil
	}
	v, err := storage.SQLiteVersion(context.Background())
	if err != nil {
		return err
	}
	fmt.Println(v)
	return nil
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return runServer(cfg)
}

// runKeygen implements the "voidgrid-secrets keygen" subcommand, which
// generates the root encryption key file with correct permissions.
func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	path := fs.String("path", "", "path to write the root key file (defaults to VOIDGRID_ROOT_KEY_PATH / its default)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	keyPath := *path
	if keyPath == "" {
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		keyPath = cfg.RootKeyPath
	}

	if err := crypto.GenerateRootKeyFile(keyPath); err != nil {
		return err
	}

	fmt.Printf("generated root key: %s\n", keyPath)
	return nil
}
