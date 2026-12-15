package nativeworkloadissuer

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDeployedWrongPeer(t *testing.T) {
	if os.Getenv("WI11_PEER_MODE") != "wrong-peer" {
		t.Skip("requires the WI11 unlisted local peer container")
	}
	if os.Geteuid() != 10003 {
		t.Fatalf("unexpected test peer UID: %d", os.Geteuid())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	// The listener filters SO_PEERCRED before admitting a gRPC transport.
	// Neither a missing/unreachable socket nor a hanging listener is a denial.
	path, ok := strings.CutPrefix(os.Getenv("SPIFFE_ENDPOINT_SOCKET"), "unix://")
	if !ok {
		t.Fatal("missing Unix Workload API endpoint")
	}
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		t.Fatalf("wrong peer could not connect to the socket: %v", err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var first [1]byte
	if n, err := conn.Read(first[:]); n != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
		t.Fatalf("expected listener to close without sending data: bytes=%d err=%v", n, err)
	}
	client := func() *workloadapi.Client {
		t.Helper()
		c, err := workloadapi.New(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	denied := func(method string, hasResult bool, err error) {
		t.Helper()
		if hasResult || status.Code(err) != codes.Unavailable {
			t.Fatalf("%s: result present=%t, status=%s; expected closed transport", method, hasResult, status.Code(err))
		}
	}
	x, err := client().FetchX509SVID(ctx)
	denied("FetchX509SVID", x != nil, err)
	j, err := client().FetchJWTSVID(ctx, jwtsvid.Params{Audience: "ledger"})
	denied("FetchJWTSVID", j != nil, err)
	xb, err := client().FetchX509Bundles(ctx)
	denied("FetchX509Bundles", xb != nil, err)
	jb, err := client().FetchJWTBundles(ctx)
	denied("FetchJWTBundles", jb != nil, err)
	// Admission precedes token parsing. No credential is shared with the unlisted peer.
	v, err := client().ValidateJWTSVID(ctx, "", "ledger")
	denied("ValidateJWTSVID", v != nil, err)
}
