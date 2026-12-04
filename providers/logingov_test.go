package providers

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/encryption"
	"github.com/stretchr/testify/require"
)

func loginGovTestProvider(t *testing.T) (*LoginGovProvider, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	issuer := "https://idp.int.identitysandbox.gov/"
	config, err := prepareLoginGovConfig(options.Provider{
		ClientID:   "test-client",
		Type:       options.LoginGovProvider,
		OIDCConfig: options.OIDCOptions{IssuerURL: issuer},
		LoginGovConfig: options.LoginGovOptions{
			PrivateKey: string(pem.EncodeToMemory(&pem.Block{
				Type:  "RSA PRIVATE KEY",
				Bytes: x509.MarshalPKCS1PrivateKey(key),
			})),
		},
	})
	require.NoError(t, err)
	login, err := url.Parse(strings.TrimSuffix(issuer, "/") + "/openid_connect/authorize")
	require.NoError(t, err)
	token, err := url.Parse(strings.TrimSuffix(issuer, "/") + "/api/openid_connect/token")
	require.NoError(t, err)
	profile, err := url.Parse(strings.TrimSuffix(issuer, "/") + "/api/openid_connect/userinfo")
	require.NoError(t, err)
	p, err := NewLoginGovProvider(&ProviderData{
		ClientID:   config.ClientID,
		LoginURL:   login,
		RedeemURL:  token,
		ProfileURL: profile,
		Scope:      config.Scope,
	}, config)
	require.NoError(t, err)
	return p, key
}

func TestLoginGovClientAssertion(t *testing.T) {
	p, key := loginGovTestProvider(t)
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		raw, err := p.clientAssertion()
		require.NoError(t, err)
		signed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
		require.NoError(t, err)
		var claims jwt.Claims
		require.NoError(t, signed.Claims(&key.PublicKey, &claims))
		require.Equal(t, p.ClientID, claims.Issuer)
		require.Equal(t, p.ClientID, claims.Subject)
		require.Equal(t, jwt.Audience{p.RedeemURL.String()}, claims.Audience)
		require.NotNil(t, claims.Expiry)
		require.NotNil(t, claims.IssuedAt)
		require.Equal(t, time.Minute, claims.Expiry.Time().Sub(claims.IssuedAt.Time()))
		require.GreaterOrEqual(t, len(claims.ID), 32)
		require.False(t, seen[claims.ID])
		seen[claims.ID] = true
	}
}

func TestLoginGovInvalidPrivateKeys(t *testing.T) {
	for _, value := range []string{"", "not a PEM key", string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: []byte("invalid"),
	}))} {
		_, err := parseLoginGovPrivateKey(value)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "CERTIFICATE")
	}
}

func TestLoginGovConcurrentLoginURLs(t *testing.T) {
	p, _ := loginGovTestProvider(t)
	params := url.Values{"nonce": {"untrusted"}, "prompt": {"none"}}
	var wg sync.WaitGroup
	for _, nonce := range []string{strings.Repeat("a", 32), strings.Repeat("b", 32)} {
		wg.Add(1)
		go func(nonce string) {
			defer wg.Done()
			u, err := url.Parse(p.GetLoginURL("https://client.example/callback", "state", nonce, params))
			if err != nil {
				t.Error(err)
				return
			}
			if u.Query().Get("nonce") != nonce || len(u.Query()["nonce"]) != 1 {
				t.Error("per-login nonce was not isolated")
			}
			if u.Query().Get("prompt") != "select_account" {
				t.Error("unexpected prompt")
			}
		}(nonce)
	}
	wg.Wait()
	require.Equal(t, "untrusted", params.Get("nonce"))
}

func TestLoginGovUserInfoVerification(t *testing.T) {
	p, _ := loginGovTestProvider(t)
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{name: "verified", body: `{"iss":"https://idp.int.identitysandbox.gov/","sub":"subject","email":" USER@EXAMPLE.COM ","email_verified":true}`, valid: true},
		{name: "missing verification", body: `{"iss":"https://idp.int.identitysandbox.gov/","sub":"subject","email":"user@example.com"}`},
		{name: "false verification", body: `{"iss":"https://idp.int.identitysandbox.gov/","sub":"subject","email":"user@example.com","email_verified":false}`},
		{name: "subject mismatch", body: `{"iss":"https://idp.int.identitysandbox.gov/","sub":"other","email":"user@example.com","email_verified":true}`},
		{name: "issuer mismatch", body: `{"iss":"https://secure.login.gov","sub":"subject","email":"user@example.com","email_verified":true}`},
		{name: "trailing data", body: `{} {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("missing Bearer token")
				}
				_, err := w.Write([]byte(tc.body))
				if err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			var err error
			p.ProfileURL, err = url.Parse(server.URL)
			require.NoError(t, err)
			session := &sessions.SessionState{User: "subject", AccessToken: "test-token"}
			err = p.EnrichSession(context.Background(), session)
			if tc.valid {
				require.NoError(t, err)
				require.Equal(t, "user@example.com", session.Email)
				require.Equal(t, "subject", session.PreferredUsername)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestLoginGovNeverRefreshes(t *testing.T) {
	p, _ := loginGovTestProvider(t)
	refreshed, err := p.RefreshSession(context.Background(), &sessions.SessionState{RefreshToken: "unexpected"})
	require.NoError(t, err)
	require.False(t, refreshed)
	_, err = p.CreateSessionFromToken(context.Background(), "token")
	require.Error(t, err)
	require.False(t, p.ValidateSession(context.Background(), nil))
}

func TestLoginGovTokenExchangeErrorDoesNotRetryOrLeak(t *testing.T) {
	p, _ := loginGovTestProvider(t)
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		if r.Header.Get("Authorization") != "" || r.Form.Get("client_secret") != "" {
			t.Error("unexpected client-secret authentication")
		}
		if r.Form.Get("client_assertion") == "" || r.Form.Get("code_verifier") != "pkce-verifier" {
			t.Error("missing assertion or PKCE verifier")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		if _, err := w.Write([]byte(`{"error":"invalid_grant","error_description":"sensitive-token"}`)); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	var err error
	p.RedeemURL, err = url.Parse(server.URL)
	require.NoError(t, err)
	_, err = p.Redeem(context.Background(), "https://client.example/callback", "code", "pkce-verifier")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "sensitive-token")
	require.Equal(t, 1, requests)
}

func TestLoginGovConfigurationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config options.Provider
	}{
		{name: "unapproved issuer", config: options.Provider{OIDCConfig: options.OIDCOptions{IssuerURL: "https://example.com"}}},
		{name: "application keys", config: options.Provider{OIDCConfig: options.OIDCOptions{IssuerURL: "https://secure.login.gov/", JwksURL: "https://app.example/keys"}}},
		{name: "client secret", config: options.Provider{ClientSecret: "secret", OIDCConfig: options.OIDCOptions{IssuerURL: "https://secure.login.gov/"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := prepareLoginGovConfig(tc.config)
			require.Error(t, err)
		})
	}
}

func TestLoginGovCanonicalIssuerAndEndpointBase(t *testing.T) {
	for _, issuer := range []string{"https://idp.int.identitysandbox.gov/", "https://secure.login.gov/"} {
		base := strings.TrimSuffix(issuer, "/")
		config, err := prepareLoginGovConfig(options.Provider{
			OIDCConfig: options.OIDCOptions{IssuerURL: issuer, JwksURL: base + "/api/openid_connect/certs"},
		})
		require.NoError(t, err)
		require.Equal(t, issuer, config.OIDCConfig.IssuerURL)
		config.OIDCConfig.IssuerURL = base
		_, err = prepareLoginGovConfig(config)
		require.Error(t, err, "slash-free issuer must not bypass canonical matching")
		config.OIDCConfig.IssuerURL = issuer
		config.OIDCConfig.JwksURL = issuer + "/api/openid_connect/certs"
		_, err = prepareLoginGovConfig(config)
		require.Error(t, err, "double-slash JWKS must be rejected")
	}
	p, _ := loginGovTestProvider(t)
	require.Equal(t, "/openid_connect/authorize", p.LoginURL.Path)
	require.Equal(t, "/api/openid_connect/token", p.RedeemURL.Path)
	require.Equal(t, "/api/openid_connect/userinfo", p.ProfileURL.Path)
}

// Use the maintained verifier with real RSA signatures, not mockJWKS, which
// decodes claims without cryptographically checking the signature.
func loginGovSignedSession(t *testing.T, key *rsa.PrivateKey, issuer, audience, nonce string, expiry time.Time) *sessions.SessionState {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:   issuer,
		Subject:  "subject",
		Audience: jwt.Audience{audience},
		Expiry:   jwt.NewNumericDate(expiry),
	}).Claims(map[string]interface{}{"nonce": encryption.HashNonce([]byte(nonce))}).Serialize()
	require.NoError(t, err)
	return &sessions.SessionState{
		IDToken:   raw,
		User:      "subject",
		Nonce:     []byte(nonce),
		ExpiresOn: &expiry,
	}
}

func TestLoginGovSignedSessionRejection(t *testing.T) {
	p, key := loginGovTestProvider(t)
	p.Verifier = oidc.NewVerifier(p.issuer, &oidc.StaticKeySet{
		PublicKeys: []crypto.PublicKey{&key.PublicKey},
	}, &oidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: []string{"RS256"}})
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	future := time.Now().Add(time.Minute)
	for _, tc := range []struct {
		name   string
		mutate func(*sessions.SessionState)
		valid  bool
	}{
		{name: "valid", valid: true},
		{name: "issuer", mutate: func(s *sessions.SessionState) {
			s.IDToken = loginGovSignedSession(t, key, "https://other.example", p.ClientID, "nonce", future).IDToken
		}},
		{name: "audience", mutate: func(s *sessions.SessionState) {
			s.IDToken = loginGovSignedSession(t, key, p.issuer, "other-client", "nonce", future).IDToken
		}},
		{name: "signature", mutate: func(s *sessions.SessionState) {
			s.IDToken = loginGovSignedSession(t, otherKey, p.issuer, p.ClientID, "nonce", future).IDToken
		}},
		{name: "nonce", mutate: func(s *sessions.SessionState) { s.Nonce = []byte("different") }},
		{name: "expired ID token", mutate: func(s *sessions.SessionState) {
			s.IDToken = loginGovSignedSession(t, key, p.issuer, p.ClientID, "nonce", time.Now().Add(-time.Minute)).IDToken
		}},
		{name: "expired session", mutate: func(s *sessions.SessionState) { expired := time.Now().Add(-time.Minute); s.ExpiresOn = &expired }},
		{name: "missing expiry", mutate: func(s *sessions.SessionState) { s.ExpiresOn = nil }},
		{name: "refresh bypass", mutate: func(s *sessions.SessionState) { s.Refreshed = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := loginGovSignedSession(t, key, p.issuer, p.ClientID, "nonce", future)
			if tc.mutate != nil {
				tc.mutate(session)
			}
			require.Equal(t, tc.valid, p.ValidateSession(context.Background(), session))
		})
	}
}

func TestLoginGovConcurrentSignedSessionNonceIsolation(t *testing.T) {
	p, key := loginGovTestProvider(t)
	p.Verifier = oidc.NewVerifier(p.issuer, &oidc.StaticKeySet{
		PublicKeys: []crypto.PublicKey{&key.PublicKey},
	}, &oidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: []string{"RS256"}})
	future := time.Now().Add(time.Minute)
	first := loginGovSignedSession(t, key, p.issuer, p.ClientID, "first-login-nonce", future)
	second := loginGovSignedSession(t, key, p.issuer, p.ClientID, "second-login-nonce", future)
	var wg sync.WaitGroup
	for _, session := range []*sessions.SessionState{first, second} {
		wg.Add(1)
		go func(session *sessions.SessionState) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if !p.ValidateSession(context.Background(), session) {
					t.Error("valid isolated session rejected")
				}
			}
		}(session)
	}
	wg.Wait()
	first.Nonce = second.Nonce
	require.False(t, p.ValidateSession(context.Background(), first))
}

func TestLoginGovJWKSRotation(t *testing.T) {
	p, oldKey := loginGovTestProvider(t)
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	var rotated atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys := []jose.JSONWebKey{{Key: &oldKey.PublicKey, KeyID: "old", Algorithm: "RS256", Use: "sig"}}
		if rotated.Load() {
			// Deliberately keep the old key first: verification must not select
			// only the first key when the token identifies the new key.
			keys = append(keys, jose.JSONWebKey{Key: &newKey.PublicKey, KeyID: "new", Algorithm: "RS256", Use: "sig"})
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: keys}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	p.Verifier = oidc.NewVerifier(p.issuer, oidc.NewRemoteKeySet(context.Background(), server.URL),
		&oidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: []string{"RS256"}})
	for _, tc := range []struct {
		key *rsa.PrivateKey
		kid string
	}{
		{key: oldKey, kid: "old"}, {key: newKey, kid: "new"},
	} {
		if tc.kid == "new" {
			rotated.Store(true)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: tc.key},
			(&jose.SignerOptions{}).WithHeader("kid", tc.kid))
		require.NoError(t, err)
		expiry := time.Now().Add(time.Minute)
		raw, err := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer: p.issuer, Subject: "subject", Audience: jwt.Audience{p.ClientID}, Expiry: jwt.NewNumericDate(expiry),
		}).Claims(map[string]interface{}{"nonce": encryption.HashNonce([]byte("rotation-nonce"))}).Serialize()
		require.NoError(t, err)
		require.True(t, p.ValidateSession(context.Background(), &sessions.SessionState{
			IDToken: raw, Nonce: []byte("rotation-nonce"), ExpiresOn: &expiry,
		}), "rotated key must be discovered and verified")
	}
}

func TestLoginGovPrivateKeyFormats(t *testing.T) {
	_, key := loginGovTestProvider(t)
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	parsed, err := parseLoginGovPrivateKey(string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: encoded,
	})))
	require.NoError(t, err)
	require.Equal(t, key.N, parsed.N)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	_, err = parseLoginGovPrivateKey(string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(weak),
	})))
	require.Error(t, err)
	_, err = parseLoginGovPrivateKey(string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})) + "trailing-data")
	require.Error(t, err)
}

func TestLoginGovUserInfoDecodeErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "malformed", body: `{`},
		{name: "wrong verification type", body: `{"email_verified":"true"}`},
		{name: "trailing JSON", body: `{} {}`},
		{name: "oversized", body: `{"email":"` + strings.Repeat("x", (1<<20)+1) + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeLoginGovUserInfo(io.NopCloser(strings.NewReader(tc.body)))
			require.Error(t, err)
		})
	}
}

func TestLoginGovUserInfoHTTPFailures(t *testing.T) {
	p, _ := loginGovTestProvider(t)
	for _, status := range []int{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/redirect-must-not-be-followed")
				w.WriteHeader(status)
			}))
			defer server.Close()
			var err error
			p.ProfileURL, err = url.Parse(server.URL)
			require.NoError(t, err)
			err = p.EnrichSession(context.Background(), &sessions.SessionState{
				User:        "subject",
				AccessToken: "test-token",
			})
			require.Error(t, err)
			require.NotContains(t, err.Error(), "test-token")
		})
	}
}

func TestLoginGovTokenBindingExpiryAndRefresh(t *testing.T) {
	p, key := loginGovTestProvider(t)
	p.Verifier = oidc.NewVerifier(p.issuer, &oidc.StaticKeySet{
		PublicKeys: []crypto.PublicKey{&key.PublicKey},
	}, &oidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: []string{"RS256"}})
	idExpiry := time.Now().Add(time.Minute).Truncate(time.Second)
	for _, accessExpiry := range []time.Time{idExpiry.Add(time.Minute), idExpiry.Add(-30 * time.Second)} {
		session := loginGovSignedSession(t, key, p.issuer, p.ClientID, "nonce", idExpiry)
		session.AccessToken = "test-access"
		session.RefreshToken = "unexpected-refresh"
		session.ExpiresOn = &accessExpiry
		bound, err := p.bindLoginGovTokens(context.Background(), session)
		require.NoError(t, err)
		want := accessExpiry
		if idExpiry.Before(want) {
			want = idExpiry
		}
		require.Equal(t, want, *bound.ExpiresOn)
		require.Empty(t, bound.RefreshToken)
		require.Equal(t, "subject", bound.User)
	}
}

func TestLoginGovTokenBindingRejectsInvalidAccessHash(t *testing.T) {
	p, key := loginGovTestProvider(t)
	p.Verifier = oidc.NewVerifier(p.issuer, &oidc.StaticKeySet{
		PublicKeys: []crypto.PublicKey{&key.PublicKey},
	}, &oidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: []string{"RS256"}})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	require.NoError(t, err)
	expiry := time.Now().Add(time.Minute)
	raw, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:   p.issuer,
		Subject:  "subject",
		Audience: jwt.Audience{p.ClientID},
		Expiry:   jwt.NewNumericDate(expiry),
	}).Claims(map[string]interface{}{"at_hash": "invalid-hash"}).Serialize()
	require.NoError(t, err)
	_, err = p.bindLoginGovTokens(context.Background(), &sessions.SessionState{
		IDToken:     raw,
		AccessToken: "test-access",
		ExpiresOn:   &expiry,
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "test-access")
}
