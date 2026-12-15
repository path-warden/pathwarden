package nativeworkloadissuer

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// Invoked inside each deployed container by qualify-sidecars.py; never export a token or key.
func TestSidecarPackaging(t *testing.T) {
	mode := os.Getenv("WI10_CONTAINER")
	if mode == "" {
		t.Skip("requires kubelet-mounted sidecars")
	}
	socket := os.Getenv("WI10_SOCKET")
	state := "/var/lib/pathwarden/identity"
	proof := "/var/run/pathwarden-agent/tokens"
	endpoint := os.Getenv("SPIFFE_ENDPOINT_SOCKET")
	absent := func(path string) {
		t.Helper()
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s not isolated: %v", path, err)
		}
	}
	absent("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if mode == "agent" {
		if endpoint != "" || os.Geteuid() != 65532 {
			t.Fatal("invalid agent environment or UID")
		}
		for file, aud := range map[string]string{"join.jwt": "pathwarden-workload-enroll-v1", "issue.jwt": "pathwarden-workload-issue-v1"} {
			path := filepath.Join(proof, file)
			st, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if !st.Mode().IsRegular() || st.Mode().Perm()&0037 != 0 {
				t.Fatalf("unsafe %s permissions %o", file, st.Mode().Perm())
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(string(raw), ".")
			if len(parts) != 3 {
				t.Fatal("invalid projection")
			}
			payload, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatal("invalid projection encoding")
			}
			var claims struct {
				Aud []string `json:"aud"`
				K   struct {
					Pod struct {
						UID string `json:"uid"`
					} `json:"pod"`
				} `json:"kubernetes.io"`
			}
			if json.Unmarshal(payload, &claims) != nil || len(claims.Aud) != 1 || claims.Aud[0] != aud || claims.K.Pod.UID != os.Getenv("WI10_POD_UID") {
				t.Fatalf("%s: wrong audience or pod UID", file)
			}
		}
		if _, err := os.ReadDir(state); err != nil {
			t.Fatal(err)
		}
		return
	}
	absent(proof)
	absent("/etc/pathwarden/workload/config.yaml")
	absent(state)
	if os.Geteuid() != 10001 {
		t.Fatal("expected application UID")
	}
	if mode == "sibling" {
		if endpoint != "" {
			t.Fatal("sibling received SPIFFE endpoint")
		}
		absent(socket)
		c, err := net.DialTimeout("unix", socket, time.Second)
		if err == nil {
			c.Close()
			t.Fatal("sibling connected without socket mount")
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return
	}
	if mode != "consumer" || endpoint != "unix://"+socket {
		t.Fatal("missing consumer-only SPIFFE endpoint")
	}
	st, err := os.Stat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0660 {
		t.Fatalf("bad socket permissions: %v", st.Mode())
	}
	parent, err := os.Stat(filepath.Dir(socket))
	if err != nil {
		t.Fatal(err)
	}
	owner := parent.Sys().(*syscall.Stat_t)
	if owner.Uid != 65532 || parent.Mode().Perm()&0022 != 0 {
		t.Fatal("unsafe socket directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	client, err := workloadapi.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cert, err := client.FetchX509SVID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cert.ID.String() != os.Getenv("WI10_EXPECT_ID") || len(cert.Certificates) == 0 || cert.PrivateKey == nil {
		t.Fatal("wrong or missing workload identity")
	}
	pub, err := x509.MarshalPKIXPublicKey(cert.Certificates[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := client.FetchJWTSVID(ctx, jwtsvid.Params{Audience: "ledger"})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := client.ValidateJWTSVID(ctx, token.Marshal(), "ledger")
	if err != nil || verified.ID != cert.ID {
		t.Fatal("JWT audience or subject validation failed")
	}
	fmt.Printf("WI10_PUBLIC_KEY_SHA256=%x\n", sha256.Sum256(pub))
}
