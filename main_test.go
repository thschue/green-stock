package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testIssuer = "https://keycloak.example/realms/beanscale"

func newTestServer(t *testing.T) (*server, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newServer(true, testIssuer, base64.StdEncoding.EncodeToString(der))
	if err != nil {
		t.Fatal(err)
	}
	return srv, key
}

func token(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss":                testIssuer,
		"azp":                serviceName,
		"exp":                time.Now().Add(time.Minute).Unix(),
		"preferred_username": "roaster",
	}
}

func get(t *testing.T, h http.Handler, path, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHelloWithoutLogin(t *testing.T) {
	srv, err := newServer(false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if rec := get(t, srv.routes(), "/api/hello", ""); rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
}

func TestPageAndHealth(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/", "/app.js", "/healthz", "/api/config"} {
		if rec := get(t, srv.routes(), path, ""); rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, want 200", path, rec.Code)
		}
	}
}

func TestHelloChecksToken(t *testing.T) {
	srv, key := newTestServer(t)
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	expired := validClaims()
	expired["exp"] = time.Now().Add(-time.Minute).Unix()
	wrongIssuer := validClaims()
	wrongIssuer["iss"] = "https://evil.example/realms/beanscale"
	wrongClient := validClaims()
	wrongClient["azp"] = "some-other-service"

	tests := []struct {
		name   string
		bearer string
		want   int
	}{
		{"valid token", token(t, key, validClaims()), http.StatusOK},
		{"no token", "", http.StatusUnauthorized},
		{"expired", token(t, key, expired), http.StatusUnauthorized},
		{"wrong issuer", token(t, key, wrongIssuer), http.StatusUnauthorized},
		{"issued to another client", token(t, key, wrongClient), http.StatusUnauthorized},
		{"signed with another key", token(t, otherKey, validClaims()), http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if rec := get(t, srv.routes(), "/api/hello", tt.bearer); rec.Code != tt.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tt.want, rec.Body)
			}
		})
	}
}
