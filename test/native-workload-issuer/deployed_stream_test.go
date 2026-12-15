package nativeworkloadissuer

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The harness withdraws the Auth service endpoints only after the SDK has received a bundle.
func TestDeployedStream(t *testing.T) {
	if os.Getenv("WI11_STREAM") != "payments-api" {
		t.Skip("requires the deployed payments-api sidecar")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client, err := workloadapi.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	payments := spiffeid.RequireFromString("spiffe://wi11.test/payments-api")
	fetch := func(audience string) (*jwtsvid.SVID, error) {
		attempt, stop := context.WithTimeout(ctx, 4*time.Second)
		defer stop()
		return client.FetchJWTSVID(attempt, jwtsvid.Params{Audience: audience})
	}
	for _, audience := range []string{"ledger", "other"} {
		if s, err := fetch(audience); err != nil || s.ID != payments {
			t.Fatalf("missing initial grant for %s", audience)
		}
	}
	watch := &jwtWatch{updates: make(chan *jwtbundle.Set, 4), errors: make(chan error, 4)}
	go func() { _ = client.WatchJWTBundles(ctx, watch) }()
	bundle := func(set *jwtbundle.Set) {
		t.Helper()
		b, err := set.GetJWTBundleForTrustDomain(payments.TrustDomain())
		if err != nil || len(b.JWTAuthorities()) == 0 {
			t.Fatal("missing workload verification keys")
		}
	}
	select {
	case set := <-watch.updates:
		bundle(set)
	case <-watch.errors:
		t.Fatal("watch failed before partition")
	case <-ctx.Done():
		t.Fatal("no authorized watch")
	}
	fmt.Println("stream-ready")
loss:
	for {
		select {
		case <-watch.errors:
			break loss
		case <-watch.updates:
		case <-ctx.Done():
			t.Fatal("watch never reported loss")
		}
	}
	fmt.Println("stream-lost")
	attempt, stop := context.WithTimeout(ctx, 4*time.Second)
	x, xerr := client.FetchX509Context(attempt)
	stop()
	if xerr == nil || x != nil {
		t.Fatal("fresh X.509 credential delivered during partition")
	}
	if j, err := fetch("ledger"); err == nil || j != nil {
		t.Fatal("fresh JWT credential delivered during partition")
	}
	fmt.Println("fresh-credentials-withheld")
	// The same SDK watch must reacquire a bundle; do not restart the client or the sidecar.
	for {
		select {
		case set := <-watch.updates:
			bundle(set)
			if s, err := fetch("ledger"); err != nil || s.ID != payments {
				t.Fatal("permitted issuance did not resume")
			}
			if s, err := fetch("other"); s != nil || status.Code(err) != codes.PermissionDenied {
				t.Fatalf("withdrawn audience: expected permission denied, got %v", status.Code(err))
			}
			return
		case <-watch.errors: // SDK reconnect attempts while the endpoints are absent.
		case <-ctx.Done():
			t.Fatal("watch did not reauthorize")
		}
	}
}
