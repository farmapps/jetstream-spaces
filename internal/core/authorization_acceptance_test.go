package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/api/agnostic"
	"github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/spaces/lthash"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/jetstream-spaces/appclient"
	jetstreamspacesapi "github.com/bluesky-social/jetstream-spaces/internal/api/jetstreamspaces"
	"github.com/bluesky-social/jetstream-spaces/internal/testhttp"
	jetstream "github.com/bluesky-social/jetstream-spaces/jetstream"
	"github.com/bluesky-social/jetstream-spaces/jetstream/archive"
	"github.com/bluesky-social/jetstream-spaces/protocol"
	"github.com/bluesky-social/jetstream-spaces/spaces"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type authorizationFixtureLog struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (l *authorizationFixtureLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.Write(p)
}
func (l *authorizationFixtureLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.data.String()
}

type authorizationFixtureRepo struct {
	did             syntax.DID
	key             atcrypto.PrivateKey
	car, record     []byte
	rev, collection string
	hash            [32]byte
	present         bool
}

type authorizationFixture struct {
	t                                                  *testing.T
	mu                                                 sync.Mutex
	logs                                               authorizationFixtureLog
	secrets                                            []string
	server                                             *httptest.Server
	host                                               *fixtureHost
	directory                                          *identity.MockDirectory
	userKey, authorityKey                              atcrypto.PrivateKey
	config                                             oauth.ClientConfig
	confidential                                       bool
	refs                                               []syntax.SpaceRef
	repos                                              map[syntax.SpaceRef]*authorizationFixtureRepo
	grants                                             []string
	allowedClient                                      string
	allowedClients                                     map[syntax.SpaceRef]string
	providerStatus                                     int
	maxAcquisitionsPerSecond                           int
	providerTimes                                      []time.Time
	providerError                                      string
	providerFailures                                   map[syntax.SpaceRef]string
	invalidResponses                                   int
	shortDelegations                                   int
	authorityErrors                                    []string
	authorityMessage                                   string
	authorityStatus                                    int
	credentialLifetime                                 time.Duration
	credentialOverride                                 *string
	rejectReads                                        bool
	publicRead                                         bool
	getSpaceStatus                                     int // getSpace refuses unauthenticated callers with this status
	app                                                appCaller
	serial                                             int
	delegations                                        map[string]bool
	credentialKeys                                     map[string]atcrypto.PublicKey
	exchangeKeys                                       map[string]bool
	attestations                                       map[string]bool
	exchanges, providerCalls, repoCalls, registrations int
	exclusions                                         [][]string
	relayOnly                                          bool
	listCalls                                          map[syntax.SpaceRef]int
	extraRepos                                         map[syntax.SpaceRef][]fixtureWriter
	repoOps                                            map[syntax.SpaceRef]any
}

func newAuthorizationFixture(t *testing.T, types ...string) *authorizationFixture {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyP256()
	require.NoError(t, err)
	authorityKey, err := atcrypto.GeneratePrivateKeyP256()
	require.NoError(t, err)
	clientKey, err := atcrypto.GeneratePrivateKeyP256()
	require.NoError(t, err)
	f := &authorizationFixture{t: t, host: newFixtureHost(t), directory: identity.NewMockDirectory(), userKey: key, authorityKey: authorityKey,
		config:       oauth.ClientConfig{ClientID: "https://host.example/client-metadata.json", PrivateKey: clientKey, KeyID: new("app-key")},
		confidential: true, repos: make(map[syntax.SpaceRef]*authorizationFixtureRepo), grants: []string{"grant-one", "grant-two"},
		maxAcquisitionsPerSecond: 1000,
		credentialLifetime:       time.Hour, delegations: make(map[string]bool), credentialKeys: make(map[string]atcrypto.PublicKey), exchangeKeys: make(map[string]bool), attestations: make(map[string]bool),
		listCalls: make(map[syntax.SpaceRef]int), extraRepos: make(map[syntax.SpaceRef][]fixtureWriter), repoOps: make(map[syntax.SpaceRef]any)}
	f.server = httptest.NewServer(f.host.handler(http.HandlerFunc(f.serveHTTP)))
	t.Cleanup(f.server.Close)
	f.directory.Insert(identity.Identity{DID: "did:web:authority.example", Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: f.server.URL}}})
	for i, typ := range types {
		ref := syntax.NewSpaceRef("did:web:authority.example", syntax.NSID(typ), syntax.RecordKey(fmt.Sprintf("board-%d", i)))
		did := syntax.DID(fmt.Sprintf("did:web:writer-%d.example", i))
		writerKey, err := atcrypto.GeneratePrivateKeyP256()
		require.NoError(t, err)
		f.directory.Insert(f.host.identity(did, f.server.URL, writerKey))
		collection := fmt.Sprintf("org.future.unknown%d", i)
		record, err := atdata.MarshalCBOR(map[string]any{"$type": collection, "unknown": []any{true, "kept"}, "integer": int64(9007199254740993)})
		require.NoError(t, err)
		car, rev := snapshotFixture(t, ref, did, writerKey, []fixtureRecord{{syntax.NSID(collection), "same", record}})
		digest := lthash.New()
		digest.Add(indexElement(collection+"/same", fixtureCID(t, record, 0x71)))
		f.refs = append(f.refs, ref)
		f.repos[ref] = &authorizationFixtureRepo{did: did, key: writerKey, car: car, rev: rev, record: record, collection: collection, hash: digest.Sum256(), present: true}
	}
	slices.Sort(f.refs)
	return f
}

func (f *authorizationFixture) signedToken(key atcrypto.PrivateKey, claims jwt.MapClaims) string {
	f.t.Helper()
	token, err := jwt.NewWithClaims(jwt.GetSigningMethod("ES256"), claims).SignedString(key)
	if err != nil {
		f.t.Error(err)
		return ""
	}
	f.secrets = append(f.secrets, token)
	return token
}

func authorizationFixtureError(w http.ResponseWriter, status int, name string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": name})
}

func verifyAuthorizationFixtureSignature(r *http.Request, public atcrypto.PublicKey) error {
	params := strings.TrimPrefix(r.Header.Get("Signature-Input"), "atproto-space-credential=")
	expected := `("authorization" "atproto-space-audience");tag="atproto-space-credential"`
	if params != expected {
		return errors.New("incorrect HTTP signature components")
	}
	base := "\"authorization\": " + r.Header.Get("Authorization")
	base += "\n\"atproto-space-audience\": " + r.Header.Get("Atproto-Space-Audience")
	base += "\n\"@signature-params\": " + params
	encoded := strings.TrimPrefix(r.Header.Get("Signature"), "atproto-space-credential=:")
	if encoded == r.Header.Get("Signature") || !strings.HasSuffix(encoded, ":") {
		return errors.New("missing HTTP signature")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(encoded, ":"))
	if err != nil {
		return err
	}
	return public.HashAndVerifyLenient([]byte(base), signature)
}

func (f *authorizationFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/_test/app.listManagedSpaces":
		refs := make([]string, len(f.refs))
		for i, ref := range f.refs {
			refs[i] = ref.String()
		}
		_ = json.NewEncoder(w).Encode(protocol.ListManagedSpacesResult{Spaces: refs, Revision: "1"})
	case "/_test/app.getAuthorization":
		w.Header().Set("Cache-Control", "no-store")
		f.providerCalls++
		f.providerTimes = append(f.providerTimes, time.Now())
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer fixture-broker" {
			authorizationFixtureError(w, 401, "AuthenticationRequired")
			return
		}
		var input protocol.GetAuthorizationParams
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, (16 << 10))).Decode(&input); err != nil {
			authorizationFixtureError(w, 400, "InvalidRequest")
			return
		}
		f.exclusions = append(f.exclusions, slices.Clone(input.ExcludeGrantIDs))
		if f.providerStatus != 0 {
			authorizationFixtureError(w, f.providerStatus, f.providerError)
			return
		}
		if failure := f.providerFailures[syntax.SpaceRef(input.Space)]; failure != "" {
			authorizationFixtureError(w, 400, failure)
			return
		}
		if f.invalidResponses > 0 {
			f.invalidResponses--
			_, _ = io.WriteString(w, `{"space":`)
			return
		}
		grant := ""
		for _, candidate := range f.grants {
			if !slices.Contains(input.ExcludeGrantIDs, candidate) {
				grant = candidate
				break
			}
		}
		if grant == "" {
			authorizationFixtureError(w, 400, "NoEligibleGrant")
			return
		}
		f.serial++
		lifetime := time.Minute
		if f.shortDelegations > 0 {
			f.shortDelegations--
			lifetime = 5 * time.Second
		}
		delegation := f.signedToken(f.userKey, jwt.MapClaims{"iss": "did:web:user.example", "aud": "did:web:authority.example", "space": input.Space, "exp": time.Now().Add(lifetime).Unix(), "jti": fmt.Sprint(f.serial)})
		out := protocol.GetAuthorizationResult{Space: input.Space, DelegationToken: delegation, GrantID: grant}
		if f.confidential {
			attestation, err := spaces.NewClientAttestation(&f.config, "did:web:authority.example")
			if err != nil {
				f.t.Error(err)
				authorizationFixtureError(w, 500, "InternalError")
				return
			}
			out.ClientAttestation = &attestation
			f.secrets = append(f.secrets, attestation)
		}
		_ = json.NewEncoder(w).Encode(out)
	case "/xrpc/com.atproto.space.authorizeSpaceSync":
		f.exchanges++
		if r.Header.Get("Authorization") != "" || r.Header.Get("Signature-Input") != "" || r.Header.Get("Signature") != "" {
			f.t.Error("credential issuance used HTTP authentication")
			authorizationFixtureError(w, 400, "InvalidRequest")
			return
		}
		var input atproto.SpaceAuthorizeSpaceSync_Input
		err := json.NewDecoder(r.Body).Decode(&input)
		if err == nil && input.DelegationToken == nil && f.publicRead {
			credential := f.signedToken(f.authorityKey, jwt.MapClaims{"exp": time.Now().Add(f.credentialLifetime).Unix(), "jti": fmt.Sprint(f.exchanges), "space": input.Space})
			f.credentialKeys[credential], _ = atcrypto.ParsePublicDIDKey(input.CredentialKey)
			_ = json.NewEncoder(w).Encode(atproto.SpaceAuthorizeSpaceSync_Output{Credential: credential})
			return
		}
		if err == nil && input.DelegationToken == nil && f.getSpaceStatus != 0 {
			// The policy was hidden, so the daemon tried without a delegation.
			authorizationFixtureError(w, 403, "NotAuthorized")
			return
		}
		if err != nil || input.DelegationToken == nil {
			f.t.Error("credential issuance omitted delegation body")
			authorizationFixtureError(w, 400, "InvalidRequest")
			return
		}
		if input.Notify == nil || input.Notify.Token == "" || input.Notify.Endpoint != "https://host.example" {
			f.t.Error("missing notification registration")
		} else {
			f.registrations++
			f.secrets = append(f.secrets, input.Notify.Token)
		}
		token := *input.DelegationToken
		public, _ := f.userKey.PublicKey()
		claims := jwt.MapClaims{}
		if _, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) { return public, nil }, jwt.WithValidMethods([]string{"ES256"}), jwt.WithAudience("did:web:authority.example")); err != nil {
			f.t.Errorf("invalid delegation sent: %v", err)
			authorizationFixtureError(w, 400, "InvalidDelegationToken")
			return
		}
		if f.delegations[token] {
			f.t.Error("delegation token sent more than once")
			authorizationFixtureError(w, 400, "InvalidDelegationToken")
			return
		}
		f.delegations[token] = true
		keyID := input.CredentialKey
		boundKey, err := atcrypto.ParsePublicDIDKey(keyID)
		if err != nil {
			f.t.Error("credential issuance did not bind a valid holder key")
			authorizationFixtureError(w, 400, "InvalidRequest")
			return
		}
		if f.exchangeKeys[keyID] {
			f.t.Error("credential exchange reused a holder key")
			authorizationFixtureError(w, 400, "InvalidRequest")
			return
		}
		f.exchangeKeys[keyID] = true
		if input.Space != claims["space"] {
			f.t.Error("delegation targets another space")
			authorizationFixtureError(w, 400, "InvalidDelegationToken")
			return
		}
		allowedClient := f.allowedClient
		if f.allowedClients != nil {
			allowedClient = f.allowedClients[syntax.SpaceRef(input.Space)]
		}
		if input.ClientAttestation != nil {
			clientPublic, _ := f.config.PrivateKey.PublicKey()
			attestation, err := jwt.Parse(*input.ClientAttestation, func(*jwt.Token) (any, error) { return clientPublic, nil }, jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer(f.config.ClientID), jwt.WithSubject(f.config.ClientID), jwt.WithAudience("did:web:authority.example#atproto_pds"))
			if err != nil || attestation.Header["typ"] != "atproto-client-attestation+jwt" || attestation.Header["kid"] != *f.config.KeyID {
				authorizationFixtureError(w, 400, "InvalidClientAttestation")
				return
			}
			if f.attestations[*input.ClientAttestation] {
				f.t.Error("client attestation sent more than once")
				authorizationFixtureError(w, 400, "InvalidClientAttestation")
				return
			}
			f.attestations[*input.ClientAttestation] = true
		}
		if allowedClient != "" && (input.ClientAttestation == nil || f.config.ClientID != allowedClient) {
			authorizationFixtureError(w, 403, "AppNotAuthorized")
			return
		}
		if len(f.authorityErrors) > 0 {
			name := f.authorityErrors[0]
			f.authorityErrors = f.authorityErrors[1:]
			status := f.authorityStatus
			if status == 0 {
				status = 403
			}
			if f.authorityMessage != "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": name, "message": f.authorityMessage})
				return
			}
			authorizationFixtureError(w, status, name)
			return
		}
		if f.credentialOverride != nil {
			f.secrets = append(f.secrets, *f.credentialOverride)
			_ = json.NewEncoder(w).Encode(atproto.SpaceAuthorizeSpaceSync_Output{Credential: *f.credentialOverride})
			return
		}
		credential := f.signedToken(f.authorityKey, jwt.MapClaims{"exp": time.Now().Add(f.credentialLifetime).Unix(), "jti": fmt.Sprint(f.exchanges), "space": input.Space})
		f.credentialKeys[credential] = boundKey
		_ = json.NewEncoder(w).Encode(atproto.SpaceAuthorizeSpaceSync_Output{Credential: credential})
	case "/xrpc/com.atproto.space.getSpace":
		if f.getSpaceStatus != 0 {
			authorizationFixtureError(w, f.getSpaceStatus, "AuthMissing")
			return
		}
		_ = json.NewEncoder(w).Encode(atproto.SpaceGetSpace_Output{Space: r.URL.Query().Get("space"), Policy: &atproto.SpaceGetSpace_Output_Policy{MemberspacePolicy: &atproto.MemberspacePolicy{PublicRead: &f.publicRead}}})
	case "/xrpc/com.atproto.space.listWriters", "/xrpc/com.atproto.space.getRepo", "/xrpc/com.atproto.space.listRepoOps":
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Atproto-Space-Credential ") {
			f.t.Error("wrong credential authorization scheme")
			authorizationFixtureError(w, 401, "AuthenticationRequired")
			return
		}
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Atproto-Space-Credential ")
		key := f.credentialKeys[token]
		if key == nil || verifyAuthorizationFixtureSignature(r, key) != nil {
			f.t.Error("unverified credential read")
			authorizationFixtureError(w, 401, "AuthenticationRequired")
			return
		}
		pub, _ := f.authorityKey.PublicKey()
		claims := jwt.MapClaims{}
		if _, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) { return pub, nil }, jwt.WithValidMethods([]string{"ES256"})); err != nil {
			f.t.Error("expired credential used")
			authorizationFixtureError(w, 401, "AuthenticationRequired")
			return
		}
		ref := syntax.SpaceRef(r.URL.Query().Get("space"))
		if _, err := syntax.ParseSpaceRef(ref.String()); err != nil || claims["space"] != ref.String() {
			f.t.Error("credential read crossed space boundary")
			authorizationFixtureError(w, 401, "AuthenticationRequired")
			return
		}
		audience := ref.SpaceAuthority().String()
		if r.URL.Path == "/xrpc/com.atproto.space.getRepo" || r.URL.Path == "/xrpc/com.atproto.space.listRepoOps" {
			repo := f.repos[ref]
			if repo == nil || r.URL.Query().Get("repo") != repo.did.String() {
				f.t.Error("credential read targeted another repo")
				authorizationFixtureError(w, 401, "AuthenticationRequired")
				return
			}
			audience = repo.did.String()
		}
		if r.Header.Get("Atproto-Space-Audience") != audience {
			f.t.Error("credential read used wrong resource audience")
			authorizationFixtureError(w, 401, "AuthenticationRequired")
			return
		}
		if f.rejectReads {
			authorizationFixtureError(w, 401, "AuthenticationRequired")
			return
		}
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.listWriters":
			ref := syntax.SpaceRef(r.URL.Query().Get("space"))
			f.listCalls[ref]++
			entries := []fixtureWriter{}
			if repo := f.repos[ref]; repo != nil && repo.present {
				entries = append(entries, fixtureWriter{Did: repo.did.String(), RepoRev: repo.rev, SpaceRev: repo.rev, Data: repo.hash[:]})
			}
			entries = append(entries, f.extraRepos[ref]...)
			_ = json.NewEncoder(w).Encode(fixtureWriterPage{Repos: entries})
		case "/xrpc/com.atproto.space.getRepo":
			f.repoCalls++
			repo := f.repos[syntax.SpaceRef(r.URL.Query().Get("space"))]
			if repo == nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(repo.car)
		case "/xrpc/com.atproto.space.listRepoOps":
			f.repoCalls++
			if ops := f.repoOps[syntax.SpaceRef(r.URL.Query().Get("space"))]; ops != nil {
				_ = json.NewEncoder(w).Encode(ops)
				return
			}
			_ = json.NewEncoder(w).Encode(agnostic.SpaceListRepoOps_Output{Ops: []*agnostic.SpaceListRepoOps_OpEntry{}})
		}
	default:
		http.NotFound(w, r)
	}
}

func startAuthorizationFixture(t *testing.T, ctx context.Context, f *authorizationFixture, dir, broker string) (*Manager, *archive.Runtime, func()) {
	t.Helper()
	f.mu.Lock()
	f.secrets = append(f.secrets, broker)
	f.mu.Unlock()
	public, _, _ := launchWithdrawalRuntime(t, ctx, t.TempDir(), nil, testSource{start: func(*archive.State) error { return nil }, bootstrap: func(context.Context, *archive.Sink) error { return nil }})
	require.NoError(t, public.WaitReady(ctx))
	root, _ := url.Parse(f.server.URL)
	authorization, err := testHTTPAuthorizationSource(root, broker)
	require.NoError(t, err)
	var app appCaller = testAppCaller{root: f.server.URL}
	if f.app != nil {
		app, authorization = f.app, nil
	}
	manager, err := New(Options{PublicOrigin: "https://host.example", Authorization: authorization, Directory: f.directory, Client: spaces.NewClient(spaces.ClientOptions{Directory: f.directory, HTTPClient: DefaultHTTPClient(true)}), App: app, PublicJetstreamURL: publicAccountFeedFixture(t, public), DataDir: dir, AllowLoopback: true, Diagnostics: &f.logs, ReconcileInterval: time.Hour, MaxConcurrentSpaces: 4, MaxAcquisitionsPerSecond: f.maxAcquisitionsPerSecond, RelayOnly: f.relayOnly})
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	runtime, err := archive.New(archive.Config{DataDir: dir, Listener: listener, Upstream: manager, Routes: append(manager.Routes(), manager.PublicRoutes()...), LogOutput: &f.logs, MaxEventsPerBlock: 1})
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- runtime.Run(runCtx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			assert.NoError(t, runtime.Close())
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
			f.assertRedacted(t, "")
		})
	}
	t.Cleanup(stop)
	if err := runtime.WaitReady(ctx); err != nil {
		t.Fatalf("authorization failure blocked daemon bootstrap: %v", err)
	}
	return manager, runtime, stop
}

func authorizationStatus(t *testing.T, ctx context.Context, runtime *archive.Runtime) jetstreamspacesapi.GetStatus_Output {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+runtime.Addr()+"/xrpc/network.bsky.jetstream.spaces.getStatus?limit=1000", nil)
	require.NoError(t, err)
	response, err := testhttp.Client(t).Do(req)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	var status jetstreamspacesapi.GetStatus_Output
	if response.StatusCode != 200 {
		t.Fatalf("status HTTP %d", response.StatusCode)
	}
	require.NoError(t, json.NewDecoder(response.Body).Decode(&status))
	return status
}

func waitAuthorizationState(t *testing.T, ctx context.Context, runtime *archive.Runtime, expected string) jetstreamspacesapi.GetStatus_Output {
	t.Helper()
	for {
		status := authorizationStatus(t, ctx, runtime)
		if len(status.Sources) > 0 {
			matched := true
			for _, source := range status.Sources {
				if source.Authorization == nil || *source.Authorization != expected {
					matched = false
				}
			}
			if matched {
				return status
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("authorization did not reach %s: %+v", expected, status)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestAuthorizationAcceptanceBackfillAndRestart(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board", "org.unrelated.community")
	dir := t.TempDir()
	manager, runtime, stop := startAuthorizationFixture(t, ctx, f, dir, "fixture-broker")
	status := waitAuthorizationState(t, ctx, runtime, "authorized")
	require.False(t, status.KnownSpaces != 2 || status.CompletedSpaces != 2, "unrelated space types not covered: %+v", status)
	for _, source := range status.Sources {
		require.NotNil(t, source.CredentialExpiresAt, "valid credential expiry not reported")
	}
	client, err := jetstream.Subscribe("http://"+runtime.Addr(), jetstream.WithSpaces(), jetstream.WithAfterSeq(0), jetstream.WithBatchSize(1))
	require.NoError(t, err)
	seen := make(map[string]bool)
	for batch, err := range client.Events(ctx) {
		require.NoError(t, err)
		for _, event := range batch.Events() {
			if event.Commit == nil {
				continue
			}
			f.mu.Lock()
			repo := f.repos[syntax.SpaceRef(event.Space)]
			valid := repo != nil && event.DID == repo.did.String() && event.Commit.Collection == repo.collection && event.Commit.Rkey == "same" && bytes.Equal(event.Commit.RecordCBOR, repo.record)
			f.mu.Unlock()
			require.True(t, valid, "unknown record changed in standard client: %+v", event)
			seen[event.Space] = true
		}
		if len(seen) == 2 {
			break
		}
	}
	_ = client.Close()
	require.Len(t, seen, 2, "standard client received %d spaces", len(seen))
	f.mu.Lock()
	before := f.repoCalls
	f.mu.Unlock()
	// Real reconcile traverses the authority inventory but skips unchanged hosts.
	manager.signal()
	stop()
	_, runtime, _ = startAuthorizationFixture(t, ctx, f, dir, "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "authorized")
	f.mu.Lock()
	after := f.repoCalls
	exchanges := f.exchanges
	f.mu.Unlock()
	require.False(t, after != before || exchanges < 4, "restart did not acquire fresh credentials or skipped unchanged state: repo calls=%d->%d exchanges=%d", before, after, exchanges)
}

func TestAuthorizationAcceptanceAppIsolation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, client, allowed string
		confidential          bool
		expected              string
	}{
		{"listed-confidential", "https://host.example/client-metadata.json", "https://host.example/client-metadata.json", true, "authorized"},
		{"other-app", "https://other.example/client-metadata.json", "https://host.example/client-metadata.json", true, "appNotAuthorized"},
		{"public-app", "https://host.example/client-metadata.json", "https://host.example/client-metadata.json", false, "appNotAuthorized"},
		{"public-open", "https://host.example/client-metadata.json", "", false, "authorized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			f := newAuthorizationFixture(t, "com.example.board")
			f.allowedClient = tc.allowed
			f.config.ClientID = tc.client
			f.confidential = tc.confidential
			_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
			status := waitAuthorizationState(t, ctx, runtime, tc.expected)
			f.mu.Lock()
			calls := f.repoCalls
			exchanges := f.exchanges
			f.mu.Unlock()
			require.False(t, tc.expected != "authorized" && (calls != 0 || exchanges != 1 || status.CompletedSpaces != 0), "app rejection cycled users or read data: calls=%d exchanges=%d status=%+v", calls, exchanges, status)
		})
	}
}

func TestAuthorizationAcceptanceAuthorityErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		failures []string
		status   int
		state    string
		attempts int
		excluded bool
	}{
		{"user-retry", []string{"AccountNotAuthorized"}, 403, "authorized", 2, true},
		{"app-stop", []string{"AppNotAuthorized"}, 403, "appNotAuthorized", 1, false},
		{"legacy-once", []string{"NotAuthorized"}, 403, "authorized", 2, true},
		{"legacy-stop", []string{"NotAuthorized", "NotAuthorized"}, 403, "notAuthorized", 2, true},
		{"delegation-once", []string{"InvalidDelegationToken"}, 400, "authorized", 2, false},
		{"delegation-stop", []string{"InvalidDelegationToken", "InvalidDelegationToken"}, 400, "delegationInvalid", 2, false},
		{"attestation", []string{"InvalidClientAttestation"}, 400, "attestationInvalid", 1, false},
		{"not-found", []string{"SpaceNotFound"}, 404, "spaceNotFound", 1, false},
		{"rate", []string{"RateLimitExceeded"}, 429, "authorityUnavailable", 1, false},
		{"server", []string{"InternalError"}, 500, "authorityUnavailable", 1, false},
		{"unknown", []string{"FutureAuthorityError"}, 403, "authorityRefused", 1, false},
		{"deletion-refresh", []string{"SpaceDeleted"}, 400, "authorized", 2, false},
		{"user-limit", []string{"AccountNotAuthorized", "AccountNotAuthorized", "AccountNotAuthorized", "AccountNotAuthorized", "AccountNotAuthorized"}, 403, "userNotAuthorized", 5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			f := newAuthorizationFixture(t, "com.example.board")
			f.grants = []string{"grant-one", "grant-two", "grant-three", "grant-four", "grant-five", "grant-six"}
			f.authorityErrors = slices.Clone(tc.failures)
			f.authorityStatus = tc.status
			_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
			waitAuthorizationState(t, ctx, runtime, tc.state)
			f.mu.Lock()
			attempts := f.exchanges
			exclusions := slices.Clone(f.exclusions)
			f.mu.Unlock()
			if attempts != tc.attempts {
				t.Fatalf("exchange attempts=%d want=%d", attempts, tc.attempts)
			}
			require.Len(t, exclusions, tc.attempts, "provider attempts did not match exchanges: %v", exclusions)
			for i, excluded := range exclusions {
				expected := []string(nil)
				if tc.excluded {
					expected = f.grants[:i]
				}
				if !slices.Equal(excluded, expected) {
					t.Fatalf("cumulative exclusions at attempt%d: got=%v want=%v", i+1, excluded, expected)
				}
			}
		})
	}
}

// An operator must see why the host refused (here an expired client
// attestation), not only the state; a token the host echoes stays out.
func TestAuthorizationAcceptanceLogsHostCause(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	token := "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJodHRwczovL2FwcC5leGFtcGxlIn0.c2lnbmF0dXJlLXZhbHVlLWhlcmU"
	f := newAuthorizationFixture(t, "com.example.board")
	f.authorityErrors = []string{"InvalidClientAttestation"}
	f.authorityStatus = 400
	f.authorityMessage = "client attestation expired at 2026-12-18T10:00:00Z\n(attestation " + token + ")"
	f.secrets = append(f.secrets, token)
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	status := waitAuthorizationState(t, ctx, runtime, "attestationInvalid")
	logs := f.logs.String()
	require.Contains(t, logs, "space authorization stopped")
	require.Contains(t, logs, "InvalidClientAttestation")
	require.Contains(t, logs, "client attestation expired at 2026-12-18T10:00:00Z (attestation [redacted])")
	encoded, _ := json.Marshal(status)
	f.assertRedacted(t, string(encoded))
}

func TestRedactHostText(t *testing.T) {
	t.Parallel()

	require.Equal(t, "bad proof [redacted] here", redactHostText("bad proof   aaaaaaaa.bbbbbbbb.cccccccc\nhere"))
	require.Equal(t, "opaque [redacted]", redactHostText("opaque "+strings.Repeat("Ab0+", 12)))
	require.Equal(t, "clock skew of 301s", redactHostText("clock skew of 301s"))
	long := redactHostText(strings.Repeat("word ", 100))
	require.Equal(t, 201, utf8.RuneCountInString(long))
}

func TestAuthorizationAcceptanceInvalidProofsAndBroker(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name             string
		invalid, short   int
		broker, state    string
		calls, exchanges int
	}{
		{"malformed-three", 3, 0, "fixture-broker", "providerInvalidResponse", 3, 0},
		{"aging-three", 0, 3, "fixture-broker", "providerInvalidResponse", 3, 0},
		{"aging-recovery", 0, 2, "fixture-broker", "authorized", 3, 1},
		{"wrong-broker", 0, 0, "wrong-secret", "providerInvalidResponse", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			f := newAuthorizationFixture(t, "com.example.board")
			f.invalidResponses = tc.invalid
			f.shortDelegations = tc.short
			_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), tc.broker)
			status := waitAuthorizationState(t, ctx, runtime, tc.state)
			encoded, _ := json.Marshal(status)
			f.assertRedacted(t, string(encoded))
			f.mu.Lock()
			calls, exchanges := f.providerCalls, f.exchanges
			f.mu.Unlock()
			require.False(t, calls != tc.calls || exchanges != tc.exchanges, "invalid proofs retried incorrectly: provider=%d exchanges=%d", calls, exchanges)
		})
	}
}

func TestAuthorizationAcceptanceProviderStopsAreIsolated(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int
		state  string
	}{
		{"NoEligibleGrant", 400, "noEligibleGrant"},
		{"InsufficientScope", 400, "insufficientScope"},
		{"SpaceNotManaged", 400, "spaceNotManaged"},
		{"AuthenticationRequired", 401, "providerInvalidResponse"},
		{"MissingProvider", 404, "providerUnavailable"},
		{"RateLimitExceeded", 429, "providerUnavailable"},
		{"InternalError", 500, "providerUnavailable"},
		{"UnknownProviderError", 400, "providerInvalidResponse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			f := newAuthorizationFixture(t, "com.example.board")
			f.providerStatus = tc.status
			f.providerError = tc.name
			manager, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
			status := waitAuthorizationState(t, ctx, runtime, tc.state)
			manager.mu.Lock()
			deleted := manager.deletedSpaces[f.refs[0]]
			manager.mu.Unlock()
			require.False(t, deleted || status.CompletedSpaces != 0, "provider stop fabricated deletion or progress: %+v", status)
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board", "org.unrelated.community")
	f.providerFailures = map[syntax.SpaceRef]string{f.refs[0]: "NoEligibleGrant"}
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	status := authorizationStatus(t, ctx, runtime)
	require.False(t, status.KnownSpaces != 2 || status.CompletedSpaces != 1, "unavailable space blocked unrelated bootstrap: %+v", status)
	states := make(map[string]bool)
	for _, source := range status.Sources {
		if source.Authorization != nil {
			states[*source.Authorization] = true
		}
	}
	require.False(t, !states["authorized"] || !states["noEligibleGrant"], "per-space authorization not isolated: %+v", status)
}

func TestAuthorizationAcceptanceProviderRecovery(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board")
	f.providerStatus = 503
	f.providerError = "Unavailable"
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "providerUnavailable")
	f.mu.Lock()
	f.providerStatus = 0
	f.mu.Unlock()
	status := waitAuthorizationState(t, ctx, runtime, "authorized")
	for status.CompletedSpaces != 1 {
		select {
		case <-ctx.Done():
			t.Fatal("provider recovered but backfill did not resume")
		case <-time.After(time.Millisecond):
		}
		status = authorizationStatus(t, ctx, runtime)
	}
}

func TestAuthorizationAcceptanceCredentialRejectedAndInvalid(t *testing.T) {
	t.Parallel()

	for _, invalid := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%t", invalid), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			f := newAuthorizationFixture(t, "com.example.board")
			state, expectedExchanges := "credentialRejected", 2
			if invalid {
				f.credentialLifetime = -time.Minute
				state = "credentialInvalid"
				expectedExchanges = 1
			} else {
				f.rejectReads = true
			}
			_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
			waitAuthorizationState(t, ctx, runtime, state)
			f.mu.Lock()
			exchanges := f.exchanges
			f.mu.Unlock()
			require.Equal(t, expectedExchanges, exchanges, "rejected/invalid credential looped: exchanges=%d", exchanges)
		})
	}
}

func TestAuthorizationAcceptanceRevokedGrantExpiresWithoutPurging(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board")
	f.credentialLifetime = 3 * time.Second
	manager, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	status := waitAuthorizationState(t, ctx, runtime, "authorized")
	expires, err := time.Parse(time.RFC3339Nano, *status.Sources[0].CredentialExpiresAt)
	require.NoError(t, err)
	f.mu.Lock()
	f.grants = nil
	before := f.repoCalls
	repo := f.repos[f.refs[0]]
	f.mu.Unlock()
	timer := time.NewTimer(max(time.Duration(0), time.Until(expires)+10*time.Millisecond))
	select {
	case <-ctx.Done():
		timer.Stop()
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	require.NoError(t, manager.receipt(sourceReceipt{Space: f.refs[0], Repo: repo.did}))
	status = waitAuthorizationState(t, ctx, runtime, "noEligibleGrant")
	require.Nil(t, status.Sources[0].CredentialExpiresAt, "expired credential remains advertised")
	if head, err := manager.loadHead(f.refs[0], repo.did); err != nil || head == nil {
		t.Fatalf("revoked grant purged data: head=%v err=%v", head, err)
	}
	f.mu.Lock()
	after := f.repoCalls
	f.mu.Unlock()
	require.Equal(t, before, after, "repo read after credential expiry: calls=%d->%d", before, after)
}

func TestAuthorizationAcceptanceOnlyCurrentAuthorityDeletes(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board")
	dir := t.TempDir()
	_, runtime, stop := startAuthorizationFixture(t, ctx, f, dir, "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "authorized")
	stop()
	f.mu.Lock()
	f.providerStatus = 400
	f.providerError = "NoEligibleGrant"
	repo := f.repos[f.refs[0]]
	f.mu.Unlock()
	manager, runtime, stop := startAuthorizationFixture(t, ctx, f, dir, "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "noEligibleGrant")
	if head, err := manager.loadHead(f.refs[0], repo.did); err != nil || head == nil {
		t.Fatalf("provider error purged retained data: head=%v err=%v", head, err)
	}
	stop()
	f.mu.Lock()
	f.providerStatus = 0
	f.authorityErrors = []string{"SpaceDeleted", "SpaceDeleted"}
	f.authorityStatus = 400
	f.mu.Unlock()
	manager, runtime, _ = startAuthorizationFixture(t, ctx, f, dir, "fixture-broker")
	for {
		head, err := manager.loadHead(f.refs[0], repo.did)
		require.NoError(t, err)
		if head == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("current authority deletion did not purge retained head")
		case <-time.After(time.Millisecond):
		}
	}
	manager.mu.Lock()
	deleted := manager.deletedSpaces[f.refs[0]]
	manager.mu.Unlock()
	require.True(t, deleted, "purge lacked confirmed authority deletion")
	status := authorizationStatus(t, ctx, runtime)
	require.Equal(t, int64(1), status.KnownSpaces, "confirmed deleted space disappeared from status: %+v", status)
}

func (f *authorizationFixture) assertRedacted(t *testing.T, status string) {
	t.Helper()
	f.mu.Lock()
	secrets := slices.Clone(f.secrets)
	f.mu.Unlock()
	logs := f.logs.String()
	for _, secret := range secrets {
		require.False(t, secret != "" && (strings.Contains(status, secret) || strings.Contains(logs, secret)), "authorization material leaked into status or diagnostics")
	}
}

func TestAuthorizationAcceptanceTwoDeploymentsKeepPerSpaceAppIsolation(t *testing.T) {
	t.Parallel()

	for _, client := range []string{"https://one.example/client.json", "https://two.example/client.json"} {
		t.Run(client, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			f := newAuthorizationFixture(t, "com.example.board", "org.unrelated.community")
			f.config.ClientID = client
			f.allowedClients = map[syntax.SpaceRef]string{f.refs[0]: "https://one.example/client.json", f.refs[1]: "https://two.example/client.json"}
			_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
			status := authorizationStatus(t, ctx, runtime)
			require.False(t, status.KnownSpaces != 2 || status.CompletedSpaces != 1, "app denial blocked admitted space or completed forbidden space: %+v", status)
			for _, source := range status.Sources {
				expected := "appNotAuthorized"
				if f.allowedClients[syntax.SpaceRef(source.Space)] == client {
					expected = "authorized"
				}
				require.False(t, source.Authorization == nil || *source.Authorization != expected, "deployment crossed app admission boundary: %+v", source)
			}
		})
	}
}

func TestAuthorizationAcceptanceGrantExclusionsResetAfterStop(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board")
	f.grants = []string{"one", "two", "three", "four", "five"}
	f.authorityErrors = []string{"AccountNotAuthorized", "AccountNotAuthorized", "AccountNotAuthorized", "AccountNotAuthorized", "AccountNotAuthorized"}
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "userNotAuthorized")
	waitAuthorizationState(t, ctx, runtime, "authorized")
	f.mu.Lock()
	exclusions := slices.Clone(f.exclusions)
	f.mu.Unlock()
	require.False(t, len(exclusions) != 6 || len(exclusions[5]) != 0, "stopped acquisition exclusions leaked into recovery: %v", exclusions)
}

func TestAuthorizationAcceptanceAcquisitionRateBoundsBoot(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	types := make([]string, 6)
	for i := range types {
		types[i] = "com.example.board"
	}
	f := newAuthorizationFixture(t, types...)
	f.maxAcquisitionsPerSecond = 5
	f.providerStatus = http.StatusBadRequest
	f.providerError = "NoEligibleGrant"
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	status := waitAuthorizationState(t, ctx, runtime, "noEligibleGrant")
	require.False(t, status.KnownSpaces != 6 || status.CompletedSpaces != 0, "boot admission lost unavailable spaces: %+v", status)
	f.mu.Lock()
	times := slices.Clone(f.providerTimes)
	f.mu.Unlock()
	require.Len(t, times, 6, "unexpected boot acquisition retries: %d", len(times))
	// Arrival timestamps can differ slightly from the admission boundary through
	// loopback scheduling. An unbounded boot burst violates this by about a second.
	if elapsed := times[5].Sub(times[0]); elapsed < time.Second-20*time.Millisecond {
		t.Fatalf("configured five acquisitions/sec was exceeded at boot: six calls in %s", elapsed)
	}
}

func TestAuthorizationAcceptanceMalformedCredentialResponse(t *testing.T) {
	t.Parallel()

	for i, token := range []string{"", "not-a-jwt", "invalid\r\ncredential"} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			f := newAuthorizationFixture(t, "com.example.board")
			f.credentialOverride = &token
			_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
			status := authorizationStatus(t, ctx, runtime)
			require.False(t, len(status.Sources) != 1 || status.Sources[0].Authorization == nil || *status.Sources[0].Authorization != "credentialInvalid", "malformed issued credential misclassified: %+v", status)
			f.mu.Lock()
			exchanges, reads := f.exchanges, f.repoCalls
			f.mu.Unlock()
			require.False(t, exchanges != 1 || reads != 0, "invalid credential was retried or used: exchanges=%d reads=%d", exchanges, reads)
		})
	}
}

func TestAuthorizationAcceptancePublicReadSkipsDelegation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board")
	f.publicRead = true
	f.providerStatus = 500
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "authorized")
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Zero(t, f.providerCalls, "app was asked for a delegation for a public space")
}

// Hosts may serve getSpace only to the space authority: with the policy
// hidden, the daemon tries without a delegation first.
func TestAuthorizationAcceptancePublicReadHiddenPolicy(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board")
	f.publicRead = true
	f.getSpaceStatus = 401
	f.providerStatus = 500
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "authorized")
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Zero(t, f.providerCalls, "app was asked for a delegation for a public space")
}

// A hidden policy of a space that is not public: the host refuses the
// exchange without a delegation, and the daemon asks the app.
func TestAuthorizationAcceptanceHiddenPolicyFallsBack(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board")
	f.getSpaceStatus = 401
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "authorized")
	f.mu.Lock()
	defer f.mu.Unlock()
	require.NotZero(t, f.providerCalls, "app was not asked for a delegation")
	require.Equal(t, 2, f.exchanges, "want one exchange without and one with a delegation")
}

type publicReadBackend struct {
	t      *testing.T
	spaces []syntax.SpaceRef
}

func (b publicReadBackend) ListManagedSpaces(context.Context) ([]syntax.SpaceRef, error) {
	return b.spaces, nil
}

func (b publicReadBackend) Authorize(context.Context, appclient.AuthorizationRequest, func(appclient.Authorization) error) error {
	b.t.Error("appclient was asked to authorize a public space")
	return appclient.ErrNoEligibleGrant
}

func TestAuthorizationAcceptancePublicReadOverAppclient(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f := newAuthorizationFixture(t, "com.example.board")
	f.publicRead = true
	connected := make(chan struct{}, 1)
	broker, err := newAppBroker("fixture-broker", nil, func() {
		select {
		case connected <- struct{}{}:
		default:
		}
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = broker.Close() })
	server := httptest.NewServer(broker)
	t.Cleanup(server.Close)
	client, err := appclient.New(appclient.Config{SyncURL: server.URL, BrokerSecret: "fixture-broker", Backend: publicReadBackend{t: t, spaces: f.refs}})
	require.NoError(t, err)
	go func() { _ = client.Run(ctx) }()
	select {
	case <-connected:
	case <-ctx.Done():
		t.Fatal("appclient did not connect")
	}
	f.app = broker
	_, runtime, _ := startAuthorizationFixture(t, ctx, f, t.TempDir(), "fixture-broker")
	waitAuthorizationState(t, ctx, runtime, "authorized")
}
