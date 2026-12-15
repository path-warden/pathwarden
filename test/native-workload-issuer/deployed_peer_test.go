package nativeworkloadissuer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
)

func ledgerJWT(token string, bundles jwtbundle.Source, payments spiffeid.ID) (*jwtsvid.SVID, int) {
	s, err := jwtsvid.ParseAndValidate(token, bundles, []string{"ledger"})
	if err != nil || !time.Now().Before(s.Expiry) {
		return nil, http.StatusUnauthorized
	}
	if s.ID != payments {
		return nil, http.StatusForbidden
	}
	return s, http.StatusOK
}

// Run inside the two non-root application containers, using only the chart's private socket.
func TestDeployedPeer(t *testing.T) {
	mode := os.Getenv("WI11_PEER_MODE")
	if mode == "" {
		t.Skip("requires deployed WI11 peers")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	payments := spiffeid.RequireFromString("spiffe://wi11.test/payments-api")
	ledger := spiffeid.RequireFromString("spiffe://wi11.test/ledger")
	name := os.Getenv("WI11_APP")
	self, other := payments, ledger
	uid := 10001
	if name == "ledger" {
		self, other, uid = ledger, payments, 10002
	} else if name != "payments-api" {
		t.Fatal("unknown receiver")
	}
	if os.Geteuid() != uid {
		t.Fatal("unexpected peer UID")
	}
	var opts []workloadapi.ClientOption
	if mode == "serve" && self == ledger {
		// Invalidation withdraws the socket. Queue on transport readiness, not
		// on an RPC result: a rejected bundle request must still fail closed.
		opts = append(opts, workloadapi.WithDialOptions(grpc.WithDefaultCallOptions(grpc.WaitForReady(true))))
	}
	api, err := workloadapi.New(ctx, opts...)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	if mode == "drained" {
		// Use new requests, not the application's last in-memory SVID. The
		// connector may either reject gRPC or withdraw the socket entirely.
		xctx, stopX := context.WithTimeout(ctx, 4*time.Second)
		x, xerr := api.FetchX509Context(xctx)
		stopX()
		jctx, stopJ := context.WithTimeout(ctx, 4*time.Second)
		j, jerr := api.FetchJWTSVID(jctx, jwtsvid.Params{Audience: "ledger"})
		stopJ()
		if xerr == nil || x != nil || jerr == nil || j != nil {
			t.Fatal("delivered a workload credential while drained")
		}
		return
	}
	// Multiplex the X.509 watch and JWT requests on one socket per process.
	source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClient(api))
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	own, err := source.GetX509SVID()
	if err != nil || own.ID != self {
		t.Fatal("incorrect socket identity")
	}
	if mode == "fresh-credentials" {
		token, err := api.FetchJWTSVID(ctx, jwtsvid.Params{Audience: "ledger"})
		if err != nil || token.ID != self {
			t.Fatal("missing local ledger-audience JWT")
		}
		fmt.Printf("public-key-sha256=%x\n", sha256.Sum256(own.Certificates[0].RawSubjectPublicKeyInfo))
		return
	}
	if mode == "serve" {
		// Ledger also admits its own identity at TLS to test a valid but unlisted JWT caller.
		allowed := []spiffeid.ID{other}
		if self == ledger {
			allowed = append(allowed, ledger)
		}
		listener, err := net.Listen("tcp", ":9443")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if self == ledger {
				bundleCtx, stop := context.WithTimeout(r.Context(), 8*time.Second)
				bundles, err := api.FetchJWTBundles(bundleCtx)
				stop()
				if err != nil {
					fmt.Printf("ledger JWT bundle fetch: grpc=%s\n", status.Code(err))
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if _, code := ledgerJWT(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), bundles, payments); code != http.StatusOK {
					w.WriteHeader(code)
					return
				}
			}
			_, _ = io.CopyN(w, r.Body, 32)
		})
		s := http.Server{Handler: handler, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
		t.Fatal(s.Serve(tls.NewListener(listener, tlsconfig.MTLSServerConfig(source, source, tlsconfig.AuthorizeOneOf(allowed...)))))
	}
	if mode != "call" {
		t.Fatal("unknown probe mode")
	}
	// A ready Pod is not yet a routed Service: wait only for TCP reachability.
	// No credential request, TLS handshake or application assertion is retried.
	for _, host := range []string{"payments-api", "ledger"} {
		dial := net.Dialer{Timeout: time.Second}
		addr := net.JoinHostPort(host, "9443")
		for {
			conn, err := dial.DialContext(ctx, "tcp", addr)
			if err == nil {
				conn.Close()
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("service %s not reachable: %v", host, err)
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	call := func(host string, id spiffeid.ID, audience string, want int) {
		t.Helper()
		data := make([]byte, 32)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+":9443/", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if audience != "" {
			token, err := api.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience})
			if err != nil || token.ID != self {
				t.Fatal("could not obtain expected caller JWT")
			}
			req.Header.Set("Authorization", "Bearer "+token.Marshal())
		}
		transport := &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(source, source, tlsconfig.AuthorizeID(id))}
		defer transport.CloseIdleConnections()
		client := http.Client{Transport: transport, Timeout: 10 * time.Second}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 33))
		if err != nil || res.StatusCode != want || (want == http.StatusOK) != bytes.Equal(data, body) {
			t.Fatalf("%s to %s: status %d, expected %d; echo matched: %t", name, host, res.StatusCode, want, bytes.Equal(data, body))
		}
	}
	if self == payments {
		call("ledger", ledger, "ledger", http.StatusOK)
		call("ledger", ledger, "other", http.StatusUnauthorized)
	} else {
		call("payments-api", payments, "", http.StatusOK)
		call("ledger", ledger, "ledger", http.StatusForbidden)
	}
}
