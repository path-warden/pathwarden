package nativeworkloadissuer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDeployedLockedRefresh(t *testing.T) {
	if os.Getenv("WI11_PEER_MODE") != "lock" {
		t.Skip("requires an operator lock after the initial payments credentials")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	api, err := workloadapi.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	const payments = "spiffe://wi11.test/payments-api"
	aud := jwtsvid.Params{Audience: "ledger"}
	j, err := api.FetchJWTSVID(ctx, aud)
	if err != nil || j.ID.String() != payments {
		t.Fatal("missing positive payments JWT control")
	}
	w := &x509Watch{updates: make(chan *workloadapi.X509Context, 2), errors: make(chan error, 4)}
	watchCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { _ = api.WatchX509Context(watchCtx, w) }()
	select {
	case x := <-w.updates:
		if len(x.SVIDs) != 1 || x.SVIDs[0].ID.String() != payments {
			t.Fatal("missing positive payments X.509 control")
		}
	case err := <-w.errors:
		t.Fatalf("watch failed before lock: %v", err)
	case <-ctx.Done():
		t.Fatal("no initial X.509 result")
	}
	fmt.Println("payments-ready")
	var barrier string
	if _, err := fmt.Fscanln(os.Stdin, &barrier); err != nil || barrier != "locked" {
		t.Fatal("missing committed lock barrier")
	}
	refused := func(method string, delivered bool, err error) {
		t.Helper()
		code := status.Code(err)
		if delivered || (code != codes.PermissionDenied && code != codes.Unavailable) {
			t.Fatalf("%s after lock: result present=%t code=%s", method, delivered, code)
		}
		fmt.Printf("%s=%s\n", method, code)
	}
	xctx, finishX := context.WithTimeout(ctx, 5*time.Second)
	x, err := api.FetchX509Context(xctx)
	finishX()
	refused("x509", x != nil, err)
	jctx, finishJ := context.WithTimeout(ctx, 5*time.Second)
	j, err = api.FetchJWTSVID(jctx, aud)
	finishJ()
	refused("jwt", j != nil, err)
	select {
	case x := <-w.updates:
		if len(x.SVIDs) != 0 {
			t.Fatal("watch delivered another X.509 credential")
		}
		fmt.Println("watch=withdrawn")
	case err := <-w.errors:
		if !errors.Is(err, io.EOF) && status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unavailable {
			t.Fatalf("unexpected watch termination: %v", err)
		}
		fmt.Println("watch=closed")
	case <-time.After(30 * time.Second):
		t.Fatal("existing X.509 watch did not report withdrawal")
	}
}

// Check both methods independently; a failed X.509 request must not hide the JWT result.
func TestDeployedLockControl(t *testing.T) {
	if os.Getenv("WI11_PEER_MODE") != "lock-control" {
		t.Skip("requires the unlocked ledger consumer")
	}
	ctx := context.Background()
	api, err := workloadapi.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	const ledger = "spiffe://wi11.test/ledger"
	xctx, finishX := context.WithTimeout(ctx, 5*time.Second)
	x, err := api.FetchX509SVID(xctx)
	finishX()
	if err != nil || x == nil || x.ID.String() != ledger {
		t.Errorf("ledger X.509: code=%s expected identity=%t", status.Code(err), x != nil && x.ID.String() == ledger)
	}
	jctx, finishJ := context.WithTimeout(ctx, 5*time.Second)
	j, err := api.FetchJWTSVID(jctx, jwtsvid.Params{Audience: "ledger"})
	finishJ()
	if err != nil || j == nil || j.ID.String() != ledger {
		t.Errorf("ledger JWT: code=%s expected identity=%t", status.Code(err), j != nil && j.ID.String() == ledger)
	}
}
