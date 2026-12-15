package nativeworkloadissuer

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

func TestDeployedExpiry(t *testing.T) {
	if os.Getenv("WI11_EXPIRY") == "" {
		t.Skip("requires the deployed expiry lane")
	}
	payments := spiffeid.RequireFromString("spiffe://wi11.test/payments-api")
	ledger := spiffeid.RequireFromString("spiffe://wi11.test/ledger")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	api, err := workloadapi.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	x, err := api.FetchX509Context(ctx)
	if err != nil {
		t.Fatal(err)
	}
	self := x.DefaultSVID()
	if os.Getenv("WI11_APP") == "payments-api" {
		defer api.Close()
		if self.ID != payments {
			t.Fatal("wrong presenter")
		}
		s, err := api.FetchJWTSVID(ctx, jwtsvid.Params{Audience: "ledger"})
		if err != nil || s.ID != payments {
			t.Fatal("missing payments JWT")
		}
		config := tlsconfig.MTLSClientConfig(staticSVID{self}, x.Bundles, tlsconfig.AuthorizeID(ledger))
		dialer := tls.Dialer{Config: config}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(os.Getenv("WI11_LEDGER_IP"), "9444"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, s.Marshal()); err != nil {
			t.Fatal("JWT presentation failed")
		}
		return
	}
	if self.ID != ledger {
		t.Fatal("wrong verifier")
	}
	bundles, err := api.FetchJWTBundles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := api.Close(); err != nil {
		t.Fatal(err)
	}
	// Only frozen public trust and the credentials from this peer presentation are used below.
	listener, err := net.Listen("tcp", ":9444")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fmt.Println("expiry-listening")
	raw, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Server(raw, tlsconfig.MTLSServerConfig(staticSVID{self}, x.Bundles, tlsconfig.AuthorizeID(payments)))
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(io.LimitReader(conn, 8193))
	chain := conn.ConnectionState().PeerCertificates
	conn.Close()
	if err != nil || len(chain) == 0 || len(wire) > 8192 {
		t.Fatal("invalid mTLS presentation")
	}
	token := string(wire)
	s, code := ledgerJWT(token, bundles, payments)
	if code != http.StatusOK {
		t.Fatal("ledger rejected the presented JWT before drain")
	}
	jwtEnd, x509End := s.Expiry, chain[0].NotAfter
	if !jwtEnd.Before(x509End) || time.Until(jwtEnd) > 25*time.Second || time.Until(x509End) > 45*time.Second {
		t.Fatal("expected distinct deadlines within the configured profile limits")
	}
	fmt.Println("expiry-captured")
	if line, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil || line != "drained\n" {
		t.Fatal("missing confirmed two-replica drain")
	}
	start := time.Now()
	validLeaf := func() {
		t.Helper()
		if id, _, err := x509svid.Verify(chain, x.Bundles); err != nil || id != payments {
			t.Fatal("retained payments leaf failed before NotAfter")
		}
	}
	validLeaf()
	if _, code := ledgerJWT(token, bundles, payments); code != http.StatusOK {
		t.Fatal("drain prematurely invalidated retained payments JWT")
	}
	time.Sleep(time.Until(jwtEnd.Add(-300 * time.Millisecond)))
	if _, code := ledgerJWT(token, bundles, payments); code != http.StatusOK {
		t.Fatal("retained payments JWT failed before exp")
	}
	time.Sleep(time.Until(jwtEnd.Add(20 * time.Millisecond)))
	if _, code := ledgerJWT(token, bundles, payments); code != http.StatusUnauthorized {
		t.Fatal("ledger accepted expired payments JWT")
	}
	jwtWait := time.Since(start)
	validLeaf()
	time.Sleep(time.Until(x509End.Add(-300 * time.Millisecond)))
	validLeaf()
	time.Sleep(time.Until(x509End.Add(20 * time.Millisecond)))
	_, _, err = x509svid.Verify(chain, x.Bundles)
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) || invalid.Reason != x509.Expired || !invalid.Cert.Equal(chain[0]) {
		t.Fatal("expected expiration of the presented leaf")
	}
	fmt.Printf("expiry-result jwt_wait_ms=%d x509_wait_ms=%d\n", jwtWait.Milliseconds(), time.Since(start).Milliseconds())
}
