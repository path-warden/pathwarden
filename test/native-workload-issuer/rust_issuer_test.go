package nativeworkloadissuer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// The Kubernetes qualification script supplies only endpoint responses and the caller's keys.
func TestRustIssuer(t *testing.T) {
	dir := os.Getenv("PATHWARD_WI06_FIXTURE_DIR")
	if dir == "" {
		t.Skip("requires Auth endpoint fixture from qualify-enrollment.sh")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	domain := spiffeid.RequireTrustDomainFromString("test")
	bundle, err := spiffebundle.Parse(domain, read("bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.X509Authorities()) != 1 || len(bundle.JWTAuthorities()) != 1 {
		t.Fatal("expected both workload authorities")
	}
	payments := "spiffe://test/payments/api"
	ledger := "spiffe://test/ledger"
	token := string(read("jwt.txt"))
	svid, err := jwtsvid.ParseAndValidate(token, bundle, []string{"ledger"})
	if err != nil {
		t.Fatal(err)
	}
	if svid.ID.String() != payments {
		t.Fatalf("unexpected JWT subject: %s", svid.ID)
	}
	if len(svid.Claims) != 3 {
		t.Fatalf("unexpected JWT claims beyond sub, aud, exp")
	}
	foreign := spiffeid.RequireTrustDomainFromString("foreign.test")
	foreignBundle, err := spiffebundle.Parse(foreign, read("bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jwtsvid.ParseAndValidate(token, foreignBundle, []string{"ledger"}); err == nil {
		t.Fatal("foreign-domain trust source accepted JWT")
	}
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	kid := parsed.Headers[0].KeyID
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []crypto.PublicKey{&wrongKey.PublicKey, bundle.X509Authorities()[0].PublicKey} {
		wrongSigner := spiffebundle.FromJWTAuthorities(domain, map[string]crypto.PublicKey{kid: wrong})
		if _, err := jwtsvid.ParseAndValidate(token, wrongSigner, []string{"ledger"}); err == nil {
			t.Fatal("wrong signing key accepted under correct kid")
		}
	}
	var claims jwt.Claims
	if err := parsed.Claims(bundle.JWTAuthorities()[kid], &claims); err != nil {
		t.Fatal(err)
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{Time: svid.Expiry.Add(time.Second)}, 0); err != jwt.ErrExpired {
		t.Fatalf("expired JWT not rejected: %v", err)
	}
	if _, err := jwtsvid.ParseAndValidate(token, bundle, []string{"unrelated"}); err == nil {
		t.Fatal("wrong audience accepted")
	}
	if _, err := jwtsvid.ParseAndValidate(token, spiffebundle.New(domain), []string{"ledger"}); err == nil {
		t.Fatal("untrusted JWT accepted")
	}
	cluster, err := x509bundle.Parse(domain, read("cluster-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	resp := new(workload.X509SVIDResponse)
	var peers []*x509svid.SVID
	for _, peer := range []struct{ name, id string }{{"payments", payments}, {"ledger", ledger}} {
		leaf := pemDER(t, filepath.Join(dir, peer.name+".pem"))
		key := pemDER(t, filepath.Join(dir, peer.name+"-key.pem"))
		s, err := x509svid.ParseRaw(leaf, key)
		if err != nil {
			t.Fatalf("Rust PKCS#8 or leaf rejected: %v", err)
		}
		id, _, err := x509svid.Verify(s.Certificates, bundle)
		if err != nil || id.String() != peer.id {
			t.Fatalf("unexpected identity: %s, %v", id, err)
		}
		if _, _, err := x509svid.Verify(s.Certificates, foreignBundle); err == nil {
			t.Fatal("foreign-domain trust source accepted workload credential")
		}
		if _, _, err := x509svid.Verify(s.Certificates, cluster); err == nil {
			t.Fatal("cluster CA accepted workload credential")
		}
		if _, _, err := x509svid.Verify(s.Certificates, bundle, x509svid.WithTime(s.Certificates[0].NotAfter.Add(time.Second))); err == nil {
			t.Fatal("expired credential accepted")
		}
		peers = append(peers, s)
		resp.Svids = append(resp.Svids, &workload.X509SVID{SpiffeId: peer.id, X509Svid: leaf, X509SvidKey: key, Bundle: bundle.X509Authorities()[0].Raw})
	}
	checkWorkloadAPI(t, resp, payments, ledger)
	checkApplicationTraffic(t, peers[0], peers[1], bundle, token, string(read("ledger.jwt")))
}
