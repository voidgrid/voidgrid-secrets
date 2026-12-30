package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/voidgrid/voidgrid-secrets/internal/selfexport"
)

// runExport implements "voidgrid-secrets export DIR": it copies this
// executable into DIR for other containers to use, so a helper service
// needs no cp in the image.
func runExport(args []string) error {
	fset := flag.NewFlagSet("export", flag.ContinueOnError)
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() != 1 || fset.Arg(0) == "" {
		return errors.New("export: give the directory to copy this program into, for example: voidgrid-secrets export /export")
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("export: find this executable: %w", err)
	}
	res, err := selfexport.Publish(exe, fset.Arg(0))
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	if res.Updated {
		fmt.Printf("exported %s\n", res.Path)
	} else {
		fmt.Printf("%s is already up to date\n", res.Path)
	}
	return nil
}
