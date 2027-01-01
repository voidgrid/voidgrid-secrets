package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/voidgrid/voidgrid-secrets/internal/apiclient"
	"github.com/voidgrid/voidgrid-secrets/internal/config"
	"github.com/voidgrid/voidgrid-secrets/internal/runenv"
)

// connectFlags are the options `run` and `agent` share for reaching the
// server.
type connectFlags struct {
	url, caFile *string
	allowHTTP   *bool
	envErr      error
}

func addConnectFlags(fset *flag.FlagSet) *connectFlags {
	allow, err := config.AllowHTTP()
	return &connectFlags{
		url:       fset.String("url", os.Getenv("VOIDGRID_URL"), "voidgrid-secrets server URL, starting with https:// (default $VOIDGRID_URL)"),
		caFile:    fset.String("ca-file", os.Getenv("VOIDGRID_CA_FILE"), "the server's published voidgrid-ca.crt (default $VOIDGRID_CA_FILE, then the one beside this program)"),
		allowHTTP: fset.Bool("allow-http", allow, "allow an http:// URL, which sends the token and the secrets unencrypted (default $VOIDGRID_ALLOW_HTTP)"),
		envErr:    err,
	}
}

// client checks the address before anything is read or sent.
func (f *connectFlags) client(warn io.Writer, command string) (*http.Client, error) {
	if f.envErr != nil {
		return nil, f.envErr
	}
	if *f.url == "" {
		return nil, fmt.Errorf("no server URL - set --url or VOIDGRID_URL")
	}
	if err := apiclient.CheckURL(*f.url, *f.allowHTTP); err != nil {
		return nil, err
	}
	if strings.HasPrefix(strings.ToLower(*f.url), "http:") {
		_, _ = fmt.Fprintf(warn, "voidgrid-secrets %s: WARNING: plain HTTP is allowed here, so the token and the secrets cross the network unencrypted. Change the URL to https:// and remove VOIDGRID_ALLOW_HTTP\n", command)
	}
	return apiclient.New(apiclient.Options{CAFile: *f.caFile, AllowHTTP: *f.allowHTTP, Timeout: runenv.RequestTimeout}), nil
}
