package nativeworkloadissuer

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// Loopback receiver qualification with Rust-issued credentials. This verifies application
// policy independently of Auth; it is not evidence of two Kubernetes recipients.
func checkApplicationTraffic(t *testing.T, payments, ledger *x509svid.SVID, bundle *spiffebundle.Bundle, paymentsJWT, ledgerJWT string) {
	t.Helper()
	paymentsID := spiffeid.RequireFromString("spiffe://test/payments/api")
	ledgerID := spiffeid.RequireFromString("spiffe://test/ledger")
	const payload = "authorized application response"
	jwtStatus := func(token, audience string, allowed spiffeid.ID) int {
		s, err := jwtsvid.ParseAndValidate(token, bundle, []string{audience})
		if err != nil || !time.Now().Before(s.Expiry) {
			return http.StatusUnauthorized
		}
		if s.ID != allowed {
			return http.StatusForbidden
		}
		return http.StatusOK
	}
	exchange := func(t *testing.T, server, caller *x509svid.SVID, expectedServer, allowedCaller spiffeid.ID, audience, token string, want int) {
		t.Helper()
		receiver := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if audience != "" {
				credential := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				if status := jwtStatus(credential, audience, allowedCaller); status != http.StatusOK {
					w.WriteHeader(status)
					return
				}
			}
			_, _ = io.WriteString(w, payload)
		}))
		// StartTLS injects httptest's own leaf. Let only the SPIFFE source select it.
		receiver.Listener = tls.NewListener(receiver.Listener, tlsconfig.MTLSServerConfig(staticSVID{server}, bundle, tlsconfig.AuthorizeID(allowedCaller)))
		receiver.Start()
		defer receiver.Close()
		transport := &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(staticSVID{caller}, bundle, tlsconfig.AuthorizeID(expectedServer))}
		defer transport.CloseIdleConnections()
		client := http.Client{Transport: transport, Timeout: 5 * time.Second}
		req, err := http.NewRequest(http.MethodGet, "https://"+receiver.Listener.Addr().String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != want || (string(body) == payload) != (want == http.StatusOK) {
			t.Fatalf("unexpected response: status=%d want=%d read-error=%v", response.StatusCode, want, err)
		}
	}
	t.Run("payments-to-ledger", func(t *testing.T) {
		exchange(t, ledger, payments, ledgerID, paymentsID, "ledger", paymentsJWT, http.StatusOK)
	})
	t.Run("ledger-to-payments", func(t *testing.T) {
		exchange(t, payments, ledger, paymentsID, ledgerID, "", "", http.StatusOK)
	})
	t.Run("wrong-audience", func(t *testing.T) {
		exchange(t, ledger, payments, ledgerID, paymentsID, "not-ledger", paymentsJWT, http.StatusUnauthorized)
	})
	t.Run("valid-signature-wrong-caller", func(t *testing.T) {
		exchange(t, ledger, payments, ledgerID, paymentsID, "ledger", ledgerJWT, http.StatusForbidden)
	})
	if os.Getenv("PATHWARD_WI11_CHECK_EXPIRY") != "" {
		t.Run("offline-absolute-expiry", func(t *testing.T) {
			s, err := jwtsvid.ParseAndValidate(paymentsJWT, bundle, []string{"ledger"})
			if err != nil {
				t.Fatal(err)
			}
			deadline := payments.Certificates[0].NotAfter
			if s.Expiry.After(deadline) {
				deadline = s.Expiry
			}
			delay := time.Until(deadline)
			if delay <= 0 || delay > 10*time.Second {
				t.Fatalf("unexpected live credential window: %v", delay)
			}
			// No refetch, online validation, simulated clock or bundle change.
			time.Sleep(delay + 20*time.Millisecond)
			if _, _, err := x509svid.Verify(payments.Certificates, bundle); err == nil {
				t.Fatal("offline verifier accepted expired X.509-SVID")
			}
			if jwtStatus(paymentsJWT, "ledger", paymentsID) != http.StatusUnauthorized {
				t.Fatal("offline receiver accepted expired JWT-SVID")
			}
			_, err = jwtsvid.ParseAndValidate(paymentsJWT, bundle, []string{"ledger"})
			t.Logf("retained SVIDs rejected at absolute expiry; waited=%s SDK-only JWT accepted=%t", delay.Round(time.Millisecond), err == nil)
		})
	}
}
