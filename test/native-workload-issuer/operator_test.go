package nativeworkloadissuer

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"testing"
	"time"
)

// Drive the normal local web/device flow inside the disposable authority pod. No session,
// device token, password or private key is logged or transferred out of that pod.
func TestApproveQualificationOperator(t *testing.T) {
	if os.Getenv("WI10_OPERATOR") != "yes" {
		t.Skip("disposable pod fixture only")
	}
	var form struct{ Password, OperatorPassword, DeviceID, WebCert string }
	if err := json.NewDecoder(os.Stdin).Decode(&form); err != nil {
		t.Fatal("incomplete operator request")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(form.WebCert)) {
		t.Fatal("missing public ingress cert")
	}
	origin := "https://authority.wi10.test:8443"
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := http.Client{Jar: jar, Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}}}
	call := func(method, path string, data any) {
		t.Helper()
		var body bytes.Buffer
		if data != nil {
			if err := json.NewEncoder(&body).Encode(data); err != nil {
				t.Fatal("invalid body")
			}
		}
		req, err := http.NewRequest(method, origin+path, &body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("Idempotency-Key", "wi10-"+method+"-"+path)
		for _, k := range jar.Cookies(u) {
			if k.Name == "csrf" {
				req.Header.Set("X-CSRF-Token", k.Value)
			}
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		if r.StatusCode/100 != 2 {
			t.Fatalf("%s %s: HTTP %d", method, path, r.StatusCode)
		}
		_, err = io.Copy(io.Discard, r.Body)
		if err != nil {
			t.Fatal(err)
		}
	}
	call("POST", "/web/auth/login", map[string]string{"username": "admin", "password": form.Password})
	call("GET", "/admin/v1/session", nil)
	call("POST", "/admin/v1/webusers", map[string]any{"username": "wi10-operator", "password": form.OperatorPassword, "roles": []string{"admin", "payments-definitions"}})
	call("POST", "/web/auth/logout", nil)
	c.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	call("POST", "/web/auth/login", map[string]string{"username": "wi10-operator", "password": form.OperatorPassword, "login_token_id": form.DeviceID})
}
