package nativeworkloadissuer

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc"
)

const testSPIFFEID = "spiffe://prod.example.org/payments/api"
const ledgerSPIFFEID = "spiffe://prod.example.org/ledger"

type workloadServer struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	response *workload.X509SVIDResponse
}

func (s *workloadServer) FetchX509SVID(_ *workload.X509SVIDRequest, stream workload.SpiffeWorkloadAPI_FetchX509SVIDServer) error {
	return stream.Send(s.response)
}

func TestMLDSA87WorkloadAPIInterop(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatalf("WI01 requires openssl: %v", err)
	}
	t.Logf("stage=toolchain go=%s openssl=%s sdk=github.com/spiffe/go-spiffe/v2@v2.10.0", runtimeVersion(t), commandVersion(t, "openssl", "version"))
	material := generateMaterial(t)

	// This is the real Workload API protobuf response consumed by the unmodified
	// SDK, not a direct certificate parser or an SDK test double.
	response := &workload.X509SVIDResponse{Svids: []*workload.X509SVID{
		{SpiffeId: testSPIFFEID, X509Svid: material.paymentLeafDER, X509SvidKey: material.paymentKeyDER, Bundle: material.caDER},
		{SpiffeId: ledgerSPIFFEID, X509Svid: material.ledgerLeafDER, X509SvidKey: material.ledgerKeyDER, Bundle: material.caDER},
	}}
	checkWorkloadAPI(t, response, testSPIFFEID, ledgerSPIFFEID)
}

func checkWorkloadAPI(t *testing.T, response *workload.X509SVIDResponse, paymentID, ledgerID string) {
	t.Helper()
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "workload.sock"))
	if err != nil {
		t.Fatalf("stage=wapi-listen: %v", err)
	}
	server := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(server, &workloadServer{response: response})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := workloadapi.New(ctx, workloadapi.WithAddr("unix://"+listener.Addr().String()))
	if err != nil {
		t.Fatalf("stage=wapi-connect: %v", err)
	}
	defer func() { _ = client.Close() }()
	x509Context, err := client.FetchX509Context(ctx)
	if err != nil {
		t.Fatalf("stage=wapi-parse: %v", err)
	}
	if len(x509Context.SVIDs) != 2 {
		t.Fatalf("stage=svid-count: got %d", len(x509Context.SVIDs))
	}
	t.Logf("stage=wapi-parse status=pass svids=%d bundle=pass", len(x509Context.SVIDs))
	payment, ledger := x509Context.SVIDs[0], x509Context.SVIDs[1]
	if payment.ID.String() != paymentID || ledger.ID.String() != ledgerID {
		t.Fatalf("stage=svid-identity: got %s and %s", payment.ID, ledger.ID)
	}
	for _, svid := range x509Context.SVIDs {
		key, ok := svid.Certificates[0].PublicKey.(*mldsa.PublicKey)
		if !ok || key.Parameters() != mldsa.MLDSA87() {
			t.Fatalf("stage=svid-key: %s does not have the ML-DSA-87 key required for TLS scheme 0x0906", svid.ID)
		}
	}
	if err := runMutualTLS(t, payment, ledger, x509Context.Bundles); err != nil {
		t.Fatalf("stage=tls-handshake: %v", err)
	}
}

type material struct {
	caDER, paymentLeafDER, paymentKeyDER, ledgerLeafDER, ledgerKeyDER []byte
}

func generateMaterial(t *testing.T) material {
	t.Helper()
	d := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
			t.Fatalf("stage=material: openssl %v: %v (%s)", args, err, out)
		}
	}
	caKey, caPEM := filepath.Join(d, "ca.key"), filepath.Join(d, "ca.pem")
	run("genpkey", "-algorithm", "ML-DSA-87", "-out", caKey)
	run("req", "-new", "-x509", "-key", caKey, "-subj", "/CN=Pathwarden Workload CA", "-days", "1", "-out", caPEM,
		"-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
	leaf := func(id, name string) ([]byte, []byte) {
		key, csr, pemPath, ext := filepath.Join(d, name+".key"), filepath.Join(d, name+".csr"), filepath.Join(d, name+".pem"), filepath.Join(d, name+".cnf")
		run("genpkey", "-algorithm", "ML-DSA-87", "-out", key)
		run("req", "-new", "-key", key, "-subj", "/", "-out", csr)
		if err := os.WriteFile(ext, []byte("[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth,serverAuth\nsubjectAltName=critical,URI:"+id+"\n"), 0600); err != nil {
			t.Fatalf("stage=material-config: %v", err)
		}
		run("x509", "-req", "-in", csr, "-CA", caPEM, "-CAkey", caKey, "-CAcreateserial", "-days", "1", "-out", pemPath, "-extfile", ext, "-extensions", "v3")
		return pemDER(t, pemPath), keyDER(t, key)
	}
	paymentLeaf, paymentKey := leaf(testSPIFFEID, "payment")
	ledgerLeaf, ledgerKey := leaf(ledgerSPIFFEID, "ledger")
	return material{caDER: pemDER(t, caPEM), paymentLeafDER: paymentLeaf, paymentKeyDER: paymentKey, ledgerLeafDER: ledgerLeaf, ledgerKeyDER: ledgerKey}
}

func pemDER(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("stage=material-read: %v", err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatalf("stage=material-pem: %s", path)
	}
	return block.Bytes
}
func keyDER(t *testing.T, path string) []byte {
	t.Helper()
	out, err := exec.Command("openssl", "pkey", "-provparam", "ml-dsa.output_formats=seed-only", "-in", path, "-outform", "DER").Output()
	if err != nil {
		t.Fatalf("stage=pkcs8: %v", err)
	}
	return out
}

func runMutualTLS(t *testing.T, payment, ledger *x509svid.SVID, bundles *x509bundle.Set) error {
	t.Helper()
	paymentSource := staticSVID{payment}
	ledgerSource := staticSVID{ledger}
	paymentID := payment.ID
	ledgerID := ledger.ID
	exchange := func(serverAuthorizer tlsconfig.Authorizer, expectSuccess bool) error {
		serverConfig := tlsconfig.MTLSServerConfig(ledgerSource, bundles, serverAuthorizer)
		clientConfig := tlsconfig.MTLSClientConfig(paymentSource, bundles, tlsconfig.AuthorizeID(ledgerID))
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer raw.Close()
		done := make(chan error, 1)
		go func() {
			conn, err := raw.Accept()
			if err != nil {
				done <- err
				return
			}
			tlsConn := tls.Server(conn, serverConfig)
			err = tlsConn.Handshake()
			state := tlsConn.ConnectionState()
			if err == nil {
				t.Logf("stage=mutual-tls peer-key=%T version=%x cipher=%x", state.PeerCertificates[0].PublicKey, state.Version, state.CipherSuite)
			}
			done <- err
			_ = tlsConn.Close()
		}()
		conn, err := tls.Dial("tcp", raw.Addr().String(), clientConfig)
		if err == nil {
			err = conn.Handshake()
			_ = conn.Close()
		}
		serverErr := <-done
		if expectSuccess {
			return combineHandshakeErrors(err, serverErr)
		}
		if serverErr == nil || !strings.Contains(serverErr.Error(), fmt.Sprintf("unexpected ID %q", paymentID.String())) {
			return fmt.Errorf("expected server SPIFFE ID rejection, got client=%v server=%v", err, serverErr)
		}
		t.Logf("stage=wrong-id-rejection status=pass error=%v", serverErr)
		return nil
	}
	if err := exchange(tlsconfig.AuthorizeID(paymentID), true); err != nil {
		return fmt.Errorf("authorized exchange: %w", err)
	}
	return exchange(tlsconfig.AuthorizeID(spiffeid.RequireFromString("spiffe://prod.example.org/not-ledger")), false)
}

type staticSVID struct{ svid *x509svid.SVID }

func (s staticSVID) GetX509SVID() (*x509svid.SVID, error) { return s.svid, nil }
func combineHandshakeErrors(client, server error) error {
	if client == nil && server == nil {
		return nil
	}
	if client != nil {
		return fmt.Errorf("client: %v (server: %v)", client, server)
	}
	return fmt.Errorf("server: %v", server)
}
func runtimeVersion(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(string(mustCommand(t, "go", "version")))
}
func commandVersion(t *testing.T, args ...string) string {
	t.Helper()
	return strings.TrimSpace(string(mustCommand(t, args[0], args[1:]...)))
}
func mustCommand(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("stage=toolchain: %s: %v", name, err)
	}
	return out
}
