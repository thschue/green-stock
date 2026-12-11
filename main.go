// green-stock: Tracks the green coffee in BeanScale storage
//
// The page in web/ logs people in with Keycloak (Authorization Code + PKCE, all in the
// browser). The service itself never talks to Keycloak: it checks the signature of the
// access token against the realm's public key, which the platform hands in as an
// environment variable.
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

const serviceName = "green-stock"

// Set at build time: -ldflags "-X main.version=v1.2.3"
var version = "dev"

//go:embed web
var webFiles embed.FS

type config struct {
	AuthEnabled bool   `json:"authEnabled"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"clientId"`
	Service     string `json:"service"`
	Version     string `json:"version"`
}

type server struct {
	cfg config
	key *rsa.PublicKey
}

func main() {
	srv, err := newServer(
		os.Getenv("AUTH_REQUIRED") == "true",
		os.Getenv("OIDC_ISSUER"),
		os.Getenv("OIDC_PUBLIC_KEY"),
	)
	if err != nil {
		log.Fatal(err)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Printf("%s %s listening on :%s (login enabled: %t)", serviceName, version, port, srv.cfg.AuthEnabled)
	log.Fatal(http.ListenAndServe(":"+port, srv.routes()))
}

func newServer(authEnabled bool, issuer, publicKey string) (*server, error) {
	s := &server{cfg: config{
		AuthEnabled: authEnabled,
		Issuer:      issuer,
		ClientID:    serviceName,
		Service:     serviceName,
		Version:     version,
	}}
	if !authEnabled {
		return s, nil
	}
	if issuer == "" || publicKey == "" {
		return nil, errors.New("AUTH_REQUIRED=true needs OIDC_ISSUER and OIDC_PUBLIC_KEY")
	}
	key, err := parsePublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("OIDC_PUBLIC_KEY: %w", err)
	}
	s.key = key
	return s, nil
}

// parsePublicKey reads the key in the format Keycloak publishes it (realm endpoint,
// field public_key): base64-encoded DER, without PEM header.
func parsePublicKey(b64 string) (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return rsaKey, nil
}

func (s *server) routes() http.Handler {
	web, _ := fs.Sub(webFiles, "web")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(web))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.cfg)
	})
	mux.HandleFunc("GET /api/hello", s.hello)
	return mux
}

func (s *server) hello(w http.ResponseWriter, r *http.Request) {
	name := "coffee lover"
	if s.cfg.AuthEnabled {
		claims, err := s.verify(r.Header.Get("Authorization"))
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
			return
		}
		if user, ok := claims["preferred_username"].(string); ok {
			name = user
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"message": fmt.Sprintf("Hello %s, welcome to %s", name, serviceName),
		"name":    name,
		"service": serviceName,
		"version": version,
	})
}

// verify checks the bearer token offline: RS256 signature against the realm key, the
// issuer, the expiry, and that the token was issued to this service's client (azp).
func (s *server) verify(header string) (jwt.MapClaims, error) {
	raw, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || raw == "" {
		return nil, errors.New("missing bearer token")
	}
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims,
		func(*jwt.Token) (any, error) { return s.key, nil },
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(s.cfg.Issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, err
	}
	if azp, _ := claims["azp"].(string); azp != s.cfg.ClientID {
		return nil, fmt.Errorf("token was issued to %q, not %q", azp, s.cfg.ClientID)
	}
	return claims, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
