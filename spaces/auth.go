package spaces

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atclient"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/auth"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/golang-jwt/jwt/v5"
)

// ErrMissingCredential indicates an authenticated operation on a resolution-only handle.
var ErrMissingCredential = errors.New("space operation requires a credential")

// ErrInvalidCredentialResponse reports an empty or header-invalid issued token.
var ErrInvalidCredentialResponse = errors.New("space authority returned an invalid credential")

// Credential is an immutable issued token and its bound P-256 signer. The signer
// may be opaque/nonexportable and must remain usable for the credential's lifetime.
// Construction does not validate the issuer's JWT signature or contact a service.
type Credential struct {
	token    string
	signer   atcrypto.PrivateKey
	spaceRev *syntax.TID
}

// NewCredential creates a credential from an issued token and its bound P-256 signer.
// It does not verify the token signature or contact a service.
func NewCredential(token string, signer atcrypto.PrivateKey) (*Credential, error) {
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return nil, fmt.Errorf("space credential token is empty or contains a newline")
	}
	_, err := credentialKeyID(signer)
	if err != nil {
		return nil, err
	}
	return &Credential{token: token, signer: signer}, nil
}

func (cred *Credential) Token() string {
	return cred.token
}

// SpaceRevision is the authority revision returned at authorization, or nil
// before the first update. The returned pointer is a copy.
func (cred *Credential) SpaceRevision() *syntax.TID {
	if cred.spaceRev == nil {
		return nil
	}
	return new(*cred.spaceRev)
}

func credentialKeyID(signer atcrypto.PrivateKey) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("space credential requires a P-256 signer")
	}
	pub, err := signer.PublicKey()
	if err != nil {
		return "", fmt.Errorf("getting credential public key: %w", err)
	}
	if pub == nil {
		return "", fmt.Errorf("space credential requires a P-256 public key")
	}
	// Inspect the public encoding, not the concrete private key type: hardware
	// signers and other opaque PrivateKey implementations work the same way.
	keyID := pub.DIDKey()
	parsed, err := atcrypto.ParsePublicDIDKey(keyID)
	if err != nil {
		return "", fmt.Errorf("parsing credential public key: %w", err)
	}
	if _, ok := parsed.(*atcrypto.PublicKeyP256); !ok {
		return "", fmt.Errorf("space credential requires a P-256 signer")
	}
	return keyID, nil
}

// credentialAuth is request-scoped. It never replaces the handle's credential.
type credentialAuth struct {
	credential *Credential
	audience   syntax.DID
}

var _ atclient.AuthMethod = (*credentialAuth)(nil)

// DoWithAuth implements [atclient.AuthMethod] for a space credential. It signs
// the authorization value and audience with the protocol's required tag.
func (a *credentialAuth) DoWithAuth(c *http.Client, req *http.Request, endpoint syntax.NSID) (*http.Response, error) {
	authorization := "Atproto-Space-Credential " + a.credential.token
	const params = `("authorization" "atproto-space-audience");tag="atproto-space-credential"`
	base := "\"authorization\": " + authorization + "\n\"atproto-space-audience\": " + a.audience.String() + "\n\"@signature-params\": " + params
	sig, err := a.credential.signer.HashAndSign([]byte(base))
	if err != nil {
		return nil, fmt.Errorf("signing space authorization: %w", err)
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("space HTTP signature must be 64 bytes, got %d", len(sig))
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Atproto-Space-Audience", a.audience.String())
	req.Header.Set("Signature-Input", "atproto-space-credential="+params)
	req.Header.Set("Signature", "atproto-space-credential=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return c.Do(req)
}

// GetDelegationToken explicitly obtains a short-lived delegation through an
// existing OAuth-authenticated PDS client. It does not create a space handle.
func GetDelegationToken(ctx context.Context, pds lexutil.LexClient, ref syntax.SpaceRef) (string, error) {
	out, err := atproto.SpaceGetDelegationToken(ctx, pds, ref.String())
	if err != nil {
		return "", err
	}
	return out.Token, nil
}

// ExchangeCredential issues a new credential using the caller's fresh signer.
// Existing credentials and handles are unchanged. No renewal is scheduled.
func (c *Client) ExchangeCredential(ctx context.Context, ref syntax.SpaceRef, delegationToken string, signer atcrypto.PrivateKey, opts CredentialExchangeOptions) (*Credential, error) {
	if strings.ContainsAny(delegationToken, "\r\n") {
		return nil, fmt.Errorf("delegation token contains a newline")
	}
	keyID, err := credentialKeyID(signer)
	if err != nil {
		return nil, err
	}
	host, err := c.ResolveSpaceHost(ctx, ref)
	if err != nil {
		return nil, err
	}
	rpc := c.apiClient(host, nil)
	// Issuance is unauthenticated at the HTTP layer. Assertions and the key to
	// bind are explicit body fields, including when no assertion is required.
	rpc.Headers = rpc.Headers.Clone()
	rpc.Headers.Del("Authorization")
	rpc.Headers.Del("Signature-Input")
	rpc.Headers.Del("Signature")
	rpc.Headers.Del("Atproto-Space-Audience")
	var delegation *string
	if delegationToken != "" {
		delegation = &delegationToken
	}
	var notify *atproto.SpaceAuthorizeSpaceSync_Notify
	if opts.Notify != nil {
		endpoint, err := url.Parse(opts.Notify.Endpoint)
		if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
			return nil, fmt.Errorf("notification endpoint must be a base HTTPS URL")
		}
		if opts.Notify.Token == "" || len(opts.Notify.Token) > 512 {
			return nil, fmt.Errorf("notification token must contain 1 to 512 bytes")
		}
		notify = &atproto.SpaceAuthorizeSpaceSync_Notify{Endpoint: opts.Notify.Endpoint, Token: opts.Notify.Token}
	}
	out, err := atproto.SpaceAuthorizeSpaceSync(ctx, rpc, &atproto.SpaceAuthorizeSpaceSync_Input{
		Space:             ref.String(),
		CredentialKey:     keyID,
		DelegationToken:   delegation,
		ClientAttestation: opts.ClientAttestation,
		Notify:            notify,
	})
	if err != nil {
		return nil, err
	}
	if out.Credential == "" || strings.ContainsAny(out.Credential, "\r\n") {
		return nil, ErrInvalidCredentialResponse
	}
	var revision *syntax.TID
	if out.SpaceRev != nil {
		parsed, err := syntax.ParseTID(*out.SpaceRev)
		if err != nil {
			return nil, fmt.Errorf("invalid authorization spaceRev: %w", err)
		}
		revision = &parsed
	}
	return &Credential{token: out.Credential, signer: signer, spaceRev: revision}, nil
}

// PublicRead reports whether ref's host serves a member policy that lets
// anyone read the space, so ExchangeCredential needs no delegation token.
// Hosts may refuse getSpace to anyone but the space authority; the error is
// then the host's (e.g. 401 AuthMissing), and the policy is unknown.
func (c *Client) PublicRead(ctx context.Context, ref syntax.SpaceRef) (bool, error) {
	host, err := c.ResolveSpaceHost(ctx, ref)
	if err != nil {
		return false, err
	}
	out, err := atproto.SpaceGetSpace(ctx, c.apiClient(host, nil), ref.String())
	if err != nil {
		return false, err
	}
	policy := out.Policy
	return policy != nil && policy.MemberspacePolicy != nil && policy.MemberspacePolicy.PublicRead != nil && *policy.MemberspacePolicy.PublicRead, nil
}

// NewSpaceURI constructs a complete record address from validated components.
func NewSpaceURI(space syntax.SpaceRef, repo syntax.DID, collection syntax.NSID, rkey syntax.RecordKey) syntax.SpaceURI {
	return syntax.SpaceURI(fmt.Sprintf("%s/%s/%s/%s", space, repo, collection, rkey))
}

type atprotoES256Method struct{}

func (atprotoES256Method) Alg() string { return "ES256" }

func (atprotoES256Method) Verify(string, []byte, any) error {
	return errors.ErrUnsupported
}

func (atprotoES256Method) Sign(signingString string, key any) ([]byte, error) {
	priv, ok := key.(atcrypto.PrivateKey)
	if !ok {
		return nil, jwt.ErrInvalidKeyType
	}
	return priv.HashAndSign([]byte(signingString))
}

// NewClientAttestation signs a fresh, single-use proof of a confidential OAuth
// client's identity for a space authority. The KeyID must remain published in
// the client's JWKS for as long as tokens bound to that key remain valid.
func NewClientAttestation(cfg *oauth.ClientConfig, authority syntax.DID) (string, error) {
	if cfg == nil || !cfg.IsConfidential() || cfg.ClientID == "" || cfg.KeyID == nil || *cfg.KeyID == "" {
		return "", fmt.Errorf("client attestation requires a confidential client and key ID")
	}
	if _, err := syntax.ParseDID(authority.String()); err != nil {
		return "", fmt.Errorf("invalid space authority DID: %w", err)
	}
	if _, err := credentialKeyID(cfg.PrivateKey); err != nil {
		return "", fmt.Errorf("client attestation requires a P-256 private key: %w", err)
	}
	var jtiBytes [16]byte
	if _, err := rand.Read(jtiBytes[:]); err != nil {
		return "", fmt.Errorf("generating attestation jti: %w", err)
	}
	now := time.Now()
	token := jwt.NewWithClaims(atprotoES256Method{}, jwt.RegisteredClaims{
		Issuer:    cfg.ClientID,
		Subject:   cfg.ClientID,
		Audience:  jwt.ClaimStrings{authority.String() + "#atproto_pds"},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(60 * time.Second)),
		ID:        base64.RawURLEncoding.EncodeToString(jtiBytes[:]),
	})
	token.Header["typ"] = "atproto-client-attestation+jwt"
	token.Header["kid"] = *cfg.KeyID
	return token.SignedString(cfg.PrivateKey)
}

// ScopeAllowsSpaceRead reports whether an expanded OAuth scope set covers
// whole-space reads (and getDelegationToken). This is a selection hint, not an
// authorization decision: the PDS remains authoritative. Unknown or malformed
// scopes are ignored. Permission-set references must first be expanded by the
// authorization server; they do not themselves establish a read grant here.
func ScopeAllowsSpaceRead(scopes []string, accountDID syntax.DID, space syntax.SpaceRef) bool {
	if _, err := syntax.ParseSpaceRef(space.String()); err != nil {
		return false
	}
	for _, scope := range scopes {
		p, err := auth.ParsePermissionString(scope)
		if err != nil || p.Resource != "space" {
			continue
		}
		if p.SpaceType != "*" && p.SpaceType != space.SpaceType().String() {
			continue
		}
		authority := p.Authority
		if authority == "" || authority == "self" {
			authority = accountDID.String()
		}
		if authority != "*" && authority != space.SpaceAuthority().String() {
			continue
		}
		if p.SpaceKey != "" && p.SpaceKey != "*" && p.SpaceKey != space.SpaceKey().String() {
			continue
		}
		// Read grants deliberately ignore collection and manage constraints.
		if len(p.Action) == 0 || slices.Contains(p.Action, "read") {
			return true
		}
	}
	return false
}
