package api

import (
	"bytes"
	"errors"
	"testing"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	commoncli "github.com/spiffe/spire/pkg/common/cli"
	"github.com/spiffe/spire/test/testca"
	"github.com/stretchr/testify/require"
)

func TestWatcherPrintsHint(t *testing.T) {
	td := spiffeid.RequireTrustDomainFromString("example.org")
	ca := testca.New(t, td)
	svid := ca.CreateX509SVID(spiffeid.RequireFromString("spiffe://example.org/foo"))
	svid.Hint = "external"

	stdout := new(bytes.Buffer)
	w := newWatcher(&commoncli.Env{Stdout: stdout, Stderr: new(bytes.Buffer)})
	w.OnX509ContextUpdate(&workloadapi.X509Context{
		SVIDs:   []*x509svid.SVID{svid},
		Bundles: x509bundle.NewSet(ca.X509Bundle()),
	})

	require.Contains(t, stdout.String(), "SPIFFE ID:\t\tspiffe://example.org/foo\nHint:\t\t\texternal\n")
}

func TestWatcherWritesErrorsToEnvStderr(t *testing.T) {
	stderr := new(bytes.Buffer)
	w := newWatcher(&commoncli.Env{Stdout: new(bytes.Buffer), Stderr: stderr})
	w.OnX509ContextWatchError(errors.New("watch failed"))

	require.Equal(t, "watch failed\n", stderr.String())
}
