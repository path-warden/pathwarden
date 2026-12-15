package nativeworkloadissuer

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type x509Watch struct {
	updates chan *workloadapi.X509Context
	errors  chan error
}

func (w *x509Watch) OnX509ContextUpdate(ctx *workloadapi.X509Context) { w.updates <- ctx }
func (w *x509Watch) OnX509ContextWatchError(err error)                { w.errors <- err }

type jwtWatch struct {
	updates chan *jwtbundle.Set
	errors  chan error
}

func (w *jwtWatch) OnJWTBundlesUpdate(set *jwtbundle.Set) { w.updates <- set }
func (w *jwtWatch) OnJWTBundlesWatchError(err error)      { w.errors <- err }
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Run by qualify-enrollment.sh --socket, against the real connector and authenticated Rust Auth.
func TestLiveRustEndpoint(t *testing.T) {
	path, ok := os.LookupEnv("PATHWARD_WI08_SOCKET")
	if !ok {
		t.Skip("requires the live connector qualification fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	client, err := workloadapi.New(ctx, workloadapi.WithAddr("unix://"+path))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// Wait for the first real authorized response, not just the pathname after a restart.
	var xbErr error
	for {
		attempt, finish := context.WithTimeout(ctx, time.Second)
		_, xbErr = client.FetchX509Bundles(attempt)
		finish()
		if xbErr == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("no authorized X.509 bundle: %v", xbErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	domain := spiffeid.RequireTrustDomainFromString("test")
	bundles, err := client.FetchJWTBundles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bundles.GetJWTBundleForTrustDomain(domain); err != nil {
		t.Fatal(err)
	}
	aud := jwtsvid.Params{Audience: "ledger"}
	root := os.Getenv("PATHWARD_WI08_FIXTURE")
	previous := filepath.Join(root, "fixture-svid.jwt")
	denied := func(err error) {
		t.Helper()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PERMISSION_DENIED, got %v", err)
		}
	}
	if os.Getenv("PATHWARD_WI08_MODE") == "receiver" {
		_, err = client.FetchJWTSVID(ctx, aud)
		denied(err)
		_, err = client.FetchX509SVID(ctx)
		denied(err)
		token, err := os.ReadFile(previous)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := client.ValidateJWTSVID(ctx, string(token), "ledger")
		if err != nil {
			t.Fatal(err)
		}
		if verified.ID.String() != "spiffe://test/live" {
			t.Fatal("unexpected receive-only subject")
		}
		jw := &jwtWatch{updates: make(chan *jwtbundle.Set, 2), errors: make(chan error, 2)}
		watchCtx, stopWatch := context.WithCancel(ctx)
		defer stopWatch()
		go func() { _ = client.WatchJWTBundles(watchCtx, jw) }()
		select {
		case <-jw.updates:
		case err := <-jw.errors:
			t.Fatalf("JWT bundle watch failed before blackhole: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("JWT bundle watch produced no initial update")
		}
		started := time.Now()
		if err := os.WriteFile(filepath.Join(root, "blackhole-auth"), []byte("block"), 0600); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-jw.errors:
			if err == nil || ctx.Err() != nil || !fileExists(filepath.Join(root, "blackhole-observed")) {
				t.Fatalf("closure was not a live-client Auth partition: %v", err)
			}
		case <-jw.updates:
			t.Fatal("JWT bundle watch delivered data during Auth blackhole")
		case <-time.After(32 * time.Second):
			t.Fatal("JWT bundle watch did not fail within freshness bound")
		}
		t.Logf("Auth partition closed stock SDK bundle stream after %v", time.Since(started))
		if _, err := client.FetchJWTBundles(ctx); err == nil {
			t.Fatal("new bundle delivered during Auth blackhole")
		}
		if _, err := client.ValidateJWTSVID(ctx, string(token), "ledger"); err == nil {
			t.Fatal("JWT validation succeeded during Auth blackhole")
		}
		_ = os.Remove(filepath.Join(root, "blackhole-auth"))
		return
	}
	xs, err := client.FetchX509Context(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(xs.SVIDs) != 1 || xs.SVIDs[0].ID.String() != "spiffe://test/live" {
		t.Fatal("unexpected peer identities")
	}
	if err := runMutualTLS(t, xs.SVIDs[0], xs.SVIDs[0], xs.Bundles); err != nil {
		t.Fatal(err)
	}
	token, err := client.FetchJWTSVID(ctx, aud)
	if err != nil {
		t.Fatal(err)
	}
	if token.ID.String() != "spiffe://test/live" {
		t.Fatal("incorrect JWT-SVID subject")
	}
	if _, err = client.ValidateJWTSVID(ctx, token.Marshal(), "ledger"); err != nil {
		t.Fatal(err)
	}
	_, err = client.ValidateJWTSVID(ctx, token.Marshal(), "payroll")
	denied(err)
	if err := os.WriteFile(previous, []byte(token.Marshal()), 0600); err != nil {
		t.Fatal(err)
	}
	// A valid projection for another pod must not mint. Restore it before the next enrollment renewal.
	issuePath := filepath.Join(root, "issue.jwt")
	original, err := os.ReadFile(issuePath)
	if err != nil {
		t.Fatal(err)
	}
	other, err := os.ReadFile(filepath.Join(root, "second-issue.jwt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.WriteFile(issuePath, original, 0600); err != nil {
			t.Error(err)
		}
	}()
	if err := os.WriteFile(issuePath, other, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = client.FetchJWTSVID(ctx, aud)
	if err == nil {
		t.Fatal("minted for another pod's proof")
	}
	if err := os.WriteFile(issuePath, original, 0600); err != nil {
		t.Fatal(err)
	}
	watch := &x509Watch{updates: make(chan *workloadapi.X509Context, 2), errors: make(chan error, 2)}
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	go func() {
		_ = client.WatchX509Context(watchCtx, watch)
	}()
	select {
	case update := <-watch.updates:
		if len(update.SVIDs) != 1 || update.SVIDs[0].ID.String() != "spiffe://test/live" {
			t.Fatal("watch returned unexpected initial identity")
		}
	case err := <-watch.errors:
		t.Fatalf("watch failed before removal: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("watch produced no initial update")
	}
	if err := os.WriteFile(filepath.Join(root, "remove-definition"), []byte("remove"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case update := <-watch.updates:
		if len(update.SVIDs) != 0 {
			t.Fatal("watch retained removed identity")
		}
	case err := <-watch.errors:
		if err != io.EOF && status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unavailable {
			t.Fatalf("expected removal denial/stream cancellation, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("watch did not report removed identity")
	}
	if _, err := client.FetchX509Context(ctx); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unavailable {
		t.Fatalf("expected removed X.509 identity to be denied, got %v", err)
	}
	if _, err := client.FetchJWTSVID(ctx, aud); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unavailable {
		t.Fatalf("expected removed JWT identity to be denied, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "replacement-definition"), []byte("replace"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 80 && !fileExists(filepath.Join(root, "replacement-definition.done")); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !fileExists(filepath.Join(root, "replacement-definition.done")) {
		t.Fatal("replacement definition was not published")
	}
	deadline := time.Now().Add(12 * time.Second)
	var lastErr error
	var replaced *workloadapi.X509Context
	for time.Now().Before(deadline) {
		attempt, finish := context.WithTimeout(ctx, time.Second)
		replaced, lastErr = client.FetchX509Context(attempt)
		finish()
		if lastErr == nil {
			if len(replaced.SVIDs) != 1 || replaced.SVIDs[0].ID.String() != "spiffe://test/replaced" {
				t.Fatalf("post-reconnect delivered stale identity")
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("no replacement identity after 12s: %v", lastErr)
	}
	replacedJwt, err := client.FetchJWTSVID(ctx, aud)
	if err != nil || replacedJwt.ID.String() != "spiffe://test/replaced" {
		t.Fatalf("post-reconnect JWT identity mismatch: %v", err)
	}
}
