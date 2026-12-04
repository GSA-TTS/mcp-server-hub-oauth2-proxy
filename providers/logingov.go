package providers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/requests"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/util/ptr"
	"golang.org/x/oauth2"
)

const loginGovAssertionLifetime = time.Minute

// LoginGovProvider reuses maintained OIDC verification and per-session nonces.
type LoginGovProvider struct {
	*OIDCProvider
	signer    jose.Signer
	issuer    string
	acrValues string
}

var _ Provider = (*LoginGovProvider)(nil)

func prepareLoginGovConfig(config options.Provider) (options.Provider, error) {
	issuer := config.OIDCConfig.IssuerURL
	if issuer != "https://idp.int.identitysandbox.gov/" && issuer != "https://secure.login.gov/" {
		return config, errors.New("login.gov requires an approved sandbox or production issuer")
	}
	if config.ClientSecret != "" || config.ClientSecretFile != "" || config.BackendLogoutURL != "" {
		return config, errors.New("login.gov does not support client secrets or backend logout")
	}
	if config.OIDCConfig.JwksURL != "" && config.OIDCConfig.JwksURL != strings.TrimSuffix(issuer, "/")+"/api/openid_connect/certs" {
		return config, errors.New("login.gov JWKS must belong to the selected issuer")
	}
	if len(config.OIDCConfig.PublicKeyFiles) != 0 || len(config.OIDCConfig.ExtraAudiences) != 0 {
		return config, errors.New("login.gov does not support verification key files or extra audiences")
	}
	config.OIDCConfig.SkipDiscovery = ptr.To(false)
	config.OIDCConfig.InsecureSkipIssuerVerification = ptr.To(false)
	config.OIDCConfig.InsecureSkipNonce = ptr.To(false)
	config.OIDCConfig.InsecureAllowUnverifiedEmail = ptr.To(false)
	config.OIDCConfig.EnabledSigningAlgs = []string{"RS256"}
	config.OIDCConfig.AudienceClaims = []string{"aud"}
	config.OIDCConfig.EmailClaim = options.OIDCEmailClaim
	config.SkipClaimsFromProfileURL = ptr.To(true)
	config.Scope = "openid email"
	return config, nil
}

// NewLoginGovProvider accepts only discovery endpoints on the configured issuer.
func NewLoginGovProvider(data *ProviderData, config options.Provider) (*LoginGovProvider, error) {
	issuer := config.OIDCConfig.IssuerURL
	for _, endpoint := range []struct {
		actual *url.URL
		path   string
	}{
		{actual: data.LoginURL, path: "/openid_connect/authorize"},
		{actual: data.RedeemURL, path: "/api/openid_connect/token"},
		{actual: data.ProfileURL, path: "/api/openid_connect/userinfo"},
	} {
		if endpoint.actual == nil || endpoint.actual.String() != strings.TrimSuffix(issuer, "/")+endpoint.path {
			return nil, errors.New("login.gov discovery returned an unexpected endpoint")
		}
	}
	key, err := parseLoginGovPrivateKey(config.LoginGovConfig.PrivateKey)
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		return nil, errors.New("failed to initialize Login.gov assertion signer")
	}
	data.UserClaim = "sub"
	data.EmailClaim = options.OIDCEmailClaim
	data.SkipClaimsFromProfileURL = true
	acr := config.LoginGovConfig.AcrValues
	if strings.TrimSpace(acr) == "" {
		acr = "urn:acr.login.gov:auth-only"
	}
	return &LoginGovProvider{
		OIDCProvider: NewOIDCProvider(data, options.OIDCOptions{InsecureSkipNonce: ptr.To(false)}),
		signer:       signer,
		issuer:       issuer,
		acrValues:    acr,
	}, nil
}

func parseLoginGovPrivateKey(value string) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode([]byte(value))
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("login.gov requires a single RSA PEM private key")
	}
	var key *rsa.PrivateKey
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	default:
		return nil, errors.New("login.gov requires an unencrypted RSA private key")
	}
	if err != nil || key == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, errors.New("login.gov requires a valid RSA private key of at least 2048 bits")
	}
	return key, nil
}

func (p *LoginGovProvider) clientAssertion() (string, error) {
	identifier := make([]byte, 32)
	if _, err := rand.Read(identifier); err != nil {
		return "", errors.New("failed to generate Login.gov assertion identifier")
	}
	now := time.Now()
	assertion, err := jwt.Signed(p.signer).Claims(jwt.Claims{
		Issuer:   p.ClientID,
		Subject:  p.ClientID,
		Audience: jwt.Audience{p.RedeemURL.String()},
		ID:       base64.RawURLEncoding.EncodeToString(identifier),
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(loginGovAssertionLifetime)),
	}).Serialize()
	if err != nil {
		return "", errors.New("failed to sign Login.gov client assertion")
	}
	return assertion, nil
}

func (p *LoginGovProvider) GetLoginURL(redirectURI, state, nonce string, extraParams url.Values) string {
	params := make(url.Values, len(extraParams)+3)
	for key, values := range extraParams {
		params[key] = append([]string(nil), values...)
	}
	params.Set("prompt", "select_account")
	params.Set("acr_values", p.acrValues)
	params.Del("nonce")
	return p.OIDCProvider.GetLoginURL(redirectURI, state, nonce, params)
}

func (p *LoginGovProvider) Redeem(ctx context.Context, redirectURL, code, codeVerifier string) (*sessions.SessionState, error) {
	if code == "" {
		return nil, errors.New("login.gov authorization code is missing")
	}
	assertion, err := p.clientAssertion()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ctx = oidc.ClientContext(ctx, loginGovHTTPClient())
	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("client_assertion", assertion),
		oauth2.SetAuthURLParam("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
	}
	if codeVerifier != "" {
		opts = append(opts, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
	}
	session, err := p.exchangeCode(ctx, oidcCodeExchange{
		redirectURL: redirectURL,
		code:        code,
		authStyle:   oauth2.AuthStyleInParams,
	}, opts...)
	if err != nil {
		return nil, errors.New("login.gov token exchange or verification failed")
	}
	return p.bindLoginGovTokens(ctx, session)
}

func (p *LoginGovProvider) bindLoginGovTokens(ctx context.Context, session *sessions.SessionState) (*sessions.SessionState, error) {
	if session.AccessToken == "" || session.ExpiresOn == nil || session.IsExpired() {
		return nil, errors.New("login.gov returned an unusable access token")
	}
	token, err := p.Verifier.Verify(ctx, session.IDToken)
	if err != nil || token.Subject == "" {
		return nil, errors.New("login.gov ID token verification failed")
	}
	if token.AccessTokenHash != "" {
		if err := token.VerifyAccessToken(session.AccessToken); err != nil {
			return nil, errors.New("login.gov access token does not match ID token")
		}
	}
	if token.Expiry.Before(*session.ExpiresOn) {
		session.SetExpiresOn(token.Expiry)
	}
	session.User = token.Subject
	session.PreferredUsername = token.Subject
	session.RefreshToken = ""
	return session, nil
}

func loginGovHTTPClient() *http.Client {
	client := *requests.DefaultHTTPClient
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &client
}

func (p *LoginGovProvider) EnrichSession(ctx context.Context, session *sessions.SessionState) error {
	if session == nil || session.AccessToken == "" || session.User == "" {
		return errors.New("login.gov session identity is missing")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.ProfileURL.String(), nil)
	if err != nil {
		return errors.New("failed to create Login.gov userinfo request")
	}
	req.Header.Set("Authorization", "Bearer "+session.AccessToken)
	resp, err := loginGovHTTPClient().Do(req)
	if err != nil {
		return errors.New("login.gov userinfo request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("login.gov userinfo returned an unsuccessful status")
	}
	profile, err := decodeLoginGovUserInfo(resp.Body)
	if err != nil {
		return err
	}
	if profile.Issuer != p.issuer || profile.Subject != session.User || !profile.EmailVerified {
		return errors.New("login.gov userinfo identity is not verified")
	}
	email := strings.ToLower(strings.TrimSpace(profile.Email))
	if email == "" {
		return errors.New("login.gov userinfo email is missing")
	}
	session.Email = email
	session.PreferredUsername = session.User
	return nil
}

type loginGovUserInfo struct {
	Issuer        string `json:"iss"`
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

func decodeLoginGovUserInfo(reader io.ReadCloser) (loginGovUserInfo, error) {
	var profile loginGovUserInfo
	body := http.MaxBytesReader(nil, reader, 1<<20)
	decoder := json.NewDecoder(body)
	if err := decoder.Decode(&profile); err != nil {
		return profile, errors.New("login.gov userinfo is invalid")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return profile, errors.New("login.gov userinfo contains trailing data")
	}
	return profile, nil
}

func (p *LoginGovProvider) ValidateSession(ctx context.Context, session *sessions.SessionState) bool {
	return session != nil && !session.Refreshed && session.ExpiresOn != nil &&
		!session.IsExpired() && p.OIDCProvider.ValidateSession(ctx, session)
}

// RefreshSession never sends a refresh-token request, even for legacy sessions.
func (p *LoginGovProvider) RefreshSession(_ context.Context, _ *sessions.SessionState) (bool, error) {
	return false, nil
}

// CreateSessionFromToken is not a Login.gov browser login and has no callback nonce.
func (p *LoginGovProvider) CreateSessionFromToken(_ context.Context, _ string) (*sessions.SessionState, error) {
	return nil, errors.New("login.gov requires a fresh authorization flow")
}
