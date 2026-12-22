// Package oidc signs users in at an external OpenID Connect provider
// (authorization code flow with PKCE).
//
// Security: like LDAP and passkeys this is login only. It never unlocks the
// vault and never grants roles.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/teamvault/teamvault/internal/tlsutil"
)

const (
	googleIssuer   = "https://accounts.google.com"
	requestTimeout = 10 * time.Second
	maxResponse    = 1 << 20
	clockSkew      = time.Minute
	maxUsername    = 128
)

// Config is the single sign-on connection of one tenant.
type Config struct {
	Enabled      bool   `json:"enabled"`
	Label        string `json:"label"` // text on the login button
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// UsernameClaim names the claim for new accounts (default: preferred_username, then email).
	UsernameClaim string `json:"username_claim"`
	// AutoProvision creates an account at the first login of an unknown person.
	AutoProvision bool `json:"auto_provision"`
	// AllowedDomains limits logins to verified e-mail addresses of these domains.
	AllowedDomains []string `json:"allowed_domains"`
}

// Identity is what the provider vouches for after a successful login.
type Identity struct {
	Subject     string // issuer and subject; the only stable key of a person
	Username    string
	DisplayName string
	Email       string
	AuthTime    time.Time // zero if the provider does not say
}

var ErrDomain = errors.New("e-mail domain not allowed")

// Normalize trims the input of the admin form.
func (c *Config) Normalize() {
	for _, s := range []*string{&c.Label, &c.Issuer, &c.ClientID, &c.UsernameClaim} {
		*s = strings.TrimSpace(*s)
	}
	domains := []string{}
	for _, d := range c.AllowedDomains {
		if d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@")); d != "" && !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	c.AllowedDomains = domains
}

func (c Config) Validate() error {
	if c.Issuer == "" || c.ClientID == "" {
		return errors.New("issuer and client_id required")
	}
	if err := checkURL(c.Issuer); err != nil {
		return fmt.Errorf("issuer: %w", err)
	}
	if strings.TrimSuffix(c.Issuer, "/") == googleIssuer && len(c.AllowedDomains) == 0 {
		return errors.New("accounts.google.com accepts every Google account: allowed_domains required")
	}
	return nil
}

// checkURL allows plain http only for a provider on the same machine.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("must be an absolute URL")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return nil
	}
	return errors.New("must use https")
}

// Client talks to one provider. Use it only within the request of its context.
type Client struct {
	cfg      Config
	http     *http.Client
	provider *gooidc.Provider
	oauth    oauth2.Config
}

type limitedTransport struct{ next http.RoundTripper }

func (t limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := checkURL(r.URL.String()); err != nil {
		return nil, err
	}
	res, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	res.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(res.Body, maxResponse), res.Body}
	return res, nil
}

// Connect reads the provider's published settings. caPEM is the company CA.
func Connect(ctx context.Context, cfg Config, caPEM string) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	tlsCfg, err := tlsutil.ClientConfig("", caPEM, false)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	tr.DisableKeepAlives = true
	hc := &http.Client{
		Timeout: requestTimeout, Transport: limitedTransport{tr},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	provider, err := gooidc.NewProvider(gooidc.ClientContext(ctx, hc), cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("provider unavailable: %w", err)
	}
	if err := checkURL(provider.Endpoint().AuthURL); err != nil {
		return nil, fmt.Errorf("authorization endpoint: %w", err)
	}
	return &Client{cfg: cfg, http: hc, provider: provider, oauth: oauth2.Config{
		ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, Endpoint: provider.Endpoint(),
		Scopes: []string{gooidc.ScopeOpenID, "profile", "email"},
	}}, nil
}

// AuthURL is where the browser goes. fresh asks the provider to check the
// person again instead of reusing its own session.
func (c *Client) AuthURL(redirect, state, nonce, verifier string, fresh bool) string {
	o := c.oauth
	o.RedirectURL = redirect
	opts := []oauth2.AuthCodeOption{gooidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if fresh {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	return o.AuthCodeURL(state, opts...)
}

// Exchange turns the code of the callback into a verified identity.
func (c *Client) Exchange(ctx context.Context, redirect, code, verifier, nonce string) (*Identity, error) {
	ctx = gooidc.ClientContext(ctx, c.http)
	o := c.oauth
	o.RedirectURL = redirect
	tok, err := o.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("code exchange: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, errors.New("provider sent no id_token")
	}
	idt, err := c.provider.VerifierContext(ctx, &gooidc.Config{ClientID: c.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("id_token: %w", err)
	}
	if nonce == "" || idt.Nonce != nonce {
		return nil, errors.New("id_token: nonce mismatch")
	}
	if idt.Subject == "" {
		return nil, errors.New("id_token: no subject")
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return nil, err
	}
	if azp := text(claims, "azp"); azp != "" && azp != c.cfg.ClientID {
		return nil, errors.New("id_token: issued to another client")
	}
	// Some providers put only the subject into the id_token.
	if c.username(claims) == "" || len(c.cfg.AllowedDomains) > 0 && text(claims, "email") == "" {
		if info, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil && info.Subject == idt.Subject {
			more := map[string]any{}
			if info.Claims(&more) == nil {
				for k, v := range more {
					if claims[k] == nil {
						claims[k] = v
					}
				}
			}
		}
	}
	if !c.domainAllowed(claims) {
		return nil, ErrDomain
	}
	id := &Identity{
		Subject: idt.Issuer + "|" + idt.Subject, Username: c.username(claims),
		DisplayName: text(claims, "name"), Email: text(claims, "email"),
	}
	if sec, ok := claims["auth_time"].(float64); ok {
		id.AuthTime = time.Unix(int64(sec), 0)
	}
	return id, nil
}

// FreshSince reports whether the person proved who they are after start.
func (i Identity) FreshSince(start time.Time) bool {
	return !i.AuthTime.IsZero() && i.AuthTime.After(start.Add(-clockSkew))
}

func (c *Client) username(claims map[string]any) string {
	names := []string{"preferred_username", "email"}
	if c.cfg.UsernameClaim != "" {
		names = []string{c.cfg.UsernameClaim}
	}
	for _, n := range names {
		if v := text(claims, n); v != "" && len(v) <= maxUsername {
			return v
		}
	}
	return ""
}

func (c *Client) domainAllowed(claims map[string]any) bool {
	if len(c.cfg.AllowedDomains) == 0 {
		return true
	}
	verified := claims["email_verified"]
	_, domain, ok := strings.Cut(strings.ToLower(text(claims, "email")), "@")
	return ok && (verified == true || verified == "true") && slices.Contains(c.cfg.AllowedDomains, domain)
}

// text returns a string claim, or "" if it is missing or has control characters.
func text(claims map[string]any, name string) string {
	s, _ := claims[name].(string)
	if s = strings.TrimSpace(s); strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}
