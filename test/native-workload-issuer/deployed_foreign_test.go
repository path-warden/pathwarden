package nativeworkloadissuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// Independent test authorities live only in the caller; never add them to ledger's bundles.
func foreignCredentials(t *testing.T, id spiffeid.ID) (*x509svid.SVID, string) {
	t.Helper()
	now := time.Now()
	key := func() *mldsa.PrivateKey {
		k, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(template, parent *x509.Certificate, subject, signer *mldsa.PrivateKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, template, parent, subject.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	rootKey, leafKey := key(), key()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "WI11 foreign CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root = issue(root, root, rootKey, rootKey)
	leaf := issue(&x509.Certificate{SerialNumber: big.NewInt(2), URIs: []*url.URL{id.URL()}, NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(5 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}, root, leafKey, rootKey)
	svid := &x509svid.SVID{ID: id, Certificates: []*x509.Certificate{leaf}, PrivateKey: leafKey}
	verified, _, err := x509svid.Verify(svid.Certificates, x509bundle.FromX509Authorities(id.TrustDomain(), []*x509.Certificate{root}))
	if err != nil || verified != id {
		t.Fatalf("foreign X.509 positive control: %v", err)
	}
	jwtKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "wi11-foreign"
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jwtKey}, (&jose.SignerOptions{}).WithHeader("kid", kid))
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(jwt.Claims{Subject: id.String(), Audience: jwt.Audience{"ledger"}, Expiry: jwt.NewNumericDate(leaf.NotAfter)}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, code := ledgerJWT(token, jwtbundle.FromJWTAuthorities(id.TrustDomain(), map[string]crypto.PublicKey{kid: jwtKey.Public()}), id); code != http.StatusOK {
		t.Fatalf("foreign JWT positive control: HTTP %d", code)
	}
	return svid, token
}

func TestDeployedForeignDomain(t *testing.T) {
	if os.Getenv("WI11_PEER_MODE") != "foreign" {
		t.Skip("requires a deployed payments caller and ledger receiver")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	api, err := workloadapi.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	local, err := workloadapi.NewX509Source(ctx, workloadapi.WithClient(api))
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	localJWT, err := api.FetchJWTSVID(ctx, jwtsvid.Params{Audience: "ledger"})
	if err != nil || localJWT.ID.String() != "spiffe://wi11.test/payments-api" {
		t.Fatal("missing local payments JWT")
	}
	foreign, foreignJWT := foreignCredentials(t, spiffeid.RequireFromString("spiffe://foreign.test/payments-api"))
	client := func(identity x509svid.Source) *http.Client {
		transport := &http.Transport{TLSClientConfig: tlsconfig.MTLSClientConfig(identity, local, tlsconfig.AuthorizeID(spiffeid.RequireFromString("spiffe://wi11.test/ledger")))}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 5 * time.Second}
	}
	call := func(c *http.Client, token string, want int) {
		t.Helper()
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://ledger:9443/", bytes.NewReader(challenge[:]))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		r, err := c.Do(req)
		if want == 0 && err != nil && r == nil {
			return // The driver also requires ledger's matching domain-specific TLS rejection log.
		}
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		body, err := io.ReadAll(io.LimitReader(r.Body, 33))
		if err != nil || r.StatusCode != want || (want == http.StatusOK && !bytes.Equal(body, challenge[:])) || (want != http.StatusOK && len(body) != 0) {
			t.Fatalf("ledger: HTTP %d (want %d), body length %d", r.StatusCode, want, len(body))
		}
	}
	trusted := client(local)
	call(trusted, localJWT.Marshal(), http.StatusOK)
	call(client(foreign), "", 0)
	call(trusted, foreignJWT, http.StatusUnauthorized)
	call(trusted, localJWT.Marshal(), http.StatusOK)
}
