package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	jetstream "github.com/bluesky-social/jetstream-spaces/jetstream"
	"github.com/bluesky-social/jetstream-spaces/jetstream/archive"
	"github.com/bluesky-social/jetstream-spaces/spaces"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWorkerInventoryCoalescesNewestOpaquePagedReports(t *testing.T) {
	t.Parallel()

	ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "inventory")
	did := syntax.DID("did:web:writer.example")
	other := syntax.DID("did:web:other.example")
	signer, err := atcrypto.GeneratePrivateKeyP256()
	require.NoError(t, err)
	entry := func(author syntax.DID, rev uint64, hash byte) fixtureWriter {
		return fixtureWriter{Did: author.String(), RepoRev: syntax.NewTIDFromInteger(rev).String(), SpaceRev: syntax.NewTIDFromInteger(rev).String(), Data: bytes.Repeat([]byte{hash}, 32)}
	}
	var requests atomic.Int32
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, ref.SpaceAuthority().String(), r.Header.Get("Atproto-Space-Audience"), "inventory lost authority audience")
		switch requests.Add(1) {
		case 1:
			if _, present := r.URL.Query()["cursor"]; present {
				t.Error("initial inventory unexpectedly resumed a cursor")
			}
			_ = json.NewEncoder(w).Encode(fixtureWriterPage{Repos: []fixtureWriter{entry(did, 100, 1)}, Cursor: new("opaque:not-a-TID")})
		case 2:
			assert.Equal(t, "opaque:not-a-TID", r.URL.Query().Get("cursor"), "inventory reinterpreted opaque cursor")
			_ = json.NewEncoder(w).Encode(fixtureWriterPage{Repos: []fixtureWriter{entry(did, 200, 2), entry(other, 300, 3)}, Cursor: new("final-page")})
		case 3:
			assert.Equal(t, "final-page", r.URL.Query().Get("cursor"), "inventory lost continuation cursor")
			_ = json.NewEncoder(w).Encode(fixtureWriterPage{Repos: []fixtureWriter{entry(did, 150, 4)}})
		default:
			t.Error("inventory exceeded clean EOF")
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer authority.Close()
	worker := fixtureWorker(t, ref, did, signer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	worker.manager.opts.Directory.(*identity.MockDirectory).Insert(identity.Identity{DID: ref.SpaceAuthority(), Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: authority.URL}}})
	inventory, err := worker.inventory(context.Background())
	if err != nil || len(inventory) != 2 || requests.Load() != 3 {
		t.Fatalf("opaque inventory did not reach clean EOF: repos=%d requests=%d err=%v", len(inventory), requests.Load(), err)
	}
	if got := inventory[did]; got.SpaceRev != syntax.NewTIDFromInteger(200) || got.RepoRev != syntax.NewTIDFromInteger(200) || got.Data != [32]byte(bytes.Repeat([]byte{2}, 32)) {
		t.Fatalf("later stale discovery replaced newer writer state: %+v", got)
	}
	if got := inventory[other]; got.Author != other || got.SpaceRev != syntax.NewTIDFromInteger(300) {
		t.Fatalf("inventory lost another writer: %+v", got)
	}
}

func TestWorkerInventoryCompletenessControlsReplicaWithdrawal(t *testing.T) {
	t.Parallel()

	for _, scenario := range []string{"repeated-cursor", "later-http-failure", "missing-repos", "null-repos", "empty-repos"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "partial-inventory")
			did := syntax.DID("did:web:writer.example")
			signer, err := atcrypto.GeneratePrivateKeyP256()
			require.NoError(t, err)
			record, err := atdata.MarshalCBOR(map[string]any{"$type": "com.example.record", "value": "retained"})
			require.NoError(t, err)
			carData, rev := snapshotFixture(t, ref, did, signer, []fixtureRecord{{"com.example.record", "same", record}})
			worker := fixtureWorker(t, ref, did, signer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(carData) }))
			var requests atomic.Int32
			authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := requests.Add(1)
				switch scenario {
				case "missing-repos":
					_, _ = w.Write([]byte(`{}`))
				case "null-repos":
					_, _ = w.Write([]byte(`{"repos":null}`))
				case "empty-repos":
					_, _ = w.Write([]byte(`{"repos":[]}`))
				default:
					if call == 1 || scenario == "repeated-cursor" {
						_ = json.NewEncoder(w).Encode(fixtureWriterPage{Repos: []fixtureWriter{}, Cursor: new("opaque")})
					} else {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
				}
			}))
			t.Cleanup(authority.Close)
			worker.manager.opts.Directory.(*identity.MockDirectory).Insert(identity.Identity{DID: ref.SpaceAuthority(), Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: authority.URL}}})
			var runtime *archive.Runtime
			_, sink, stop := launchWithdrawalRuntime(t, ctx, worker.manager.opts.DataDir, nil, testSource{
				start:     func(state *archive.State) error { worker.manager.state = state; return nil },
				bootstrap: func(ctx context.Context, sink *archive.Sink) error { return worker.refresh(ctx, sink, did, nil) },
			})
			err = worker.reconcile(ctx, sink)
			if scenario == "empty-repos" {
				require.NoError(t, err, "complete empty inventory did not withdraw replica: %v", err)
				if head, err := worker.head(did); err != nil || head != nil {
					t.Fatalf("complete empty inventory retained applied replica: head=%+v err=%v", head, err)
				}
			} else {
				require.False(t, err == nil || !retryableSourceFailure(err), "malformed or incomplete inventory became authoritative absence: %v", err)
				if head, err := worker.head(did); err != nil || head == nil || head.Rev != rev {
					t.Fatalf("incomplete inventory destroyed applied replica: head=%+v err=%v", head, err)
				}
			}
			wantRequests := int32(2)
			if scenario == "missing-repos" || scenario == "null-repos" || scenario == "empty-repos" {
				wantRequests = 1
			}
			if requests.Load() != wantRequests {
				t.Fatalf("failed inventory did not stop promptly: requests=%d", requests.Load())
			}
			stop()
			runtime, _, _ = launchWithdrawalRuntime(t, ctx, worker.manager.opts.DataDir, nil, testSource{
				start:     func(state *archive.State) error { worker.manager.state = state; return nil },
				bootstrap: func(context.Context, *archive.Sink) error { return nil },
			})
			client, err := jetstream.Subscribe("http://"+runtime.Addr(), jetstream.WithSpaces(), jetstream.WithAfterSeq(0), jetstream.WithSnapshotOnly(), jetstream.WithDID(did.String()), jetstream.WithCollection("com.example.record"), jetstream.WithHTTPClient(DefaultHTTPClient(true)))
			require.NoError(t, err)
			defer func() { _ = client.Close() }()
			retained, withdrawals := 0, 0
			for batch, err := range client.Events(ctx) {
				require.NoError(t, err)
				for _, event := range batch.Events() {
					if event.Scope != nil {
						require.False(t, scenario != "empty-repos" || event.Space != ref.String() || event.DID != did.String() || event.Scope.Operation != "repoRemoved" || event.Scope.Cause != "authorityInventoryWithdrawn" || event.Scope.LastKnownRev != rev, "inventory fabricated scope withdrawal: %+v", event)
						withdrawals++
					}
					if event.Commit != nil {
						require.False(t, event.Space != ref.String() || event.DID != did.String() || event.Commit.Rev != rev || !bytes.Equal(event.Commit.RecordCBOR, record), "incomplete inventory changed original replayed record")
						retained++
					}
				}
			}
			wantRetained := 1
			if scenario == "empty-repos" {
				wantRetained = 0
			}
			require.Equal(t, wantRetained, retained, "inventory replica visibility: retained=%d want=%d", retained, wantRetained)
			wantWithdrawals := 0
			if scenario == "empty-repos" {
				wantWithdrawals = 1
			}
			require.Equal(t, wantWithdrawals, withdrawals, "inventory withdrawal transition: got=%d want=%d", withdrawals, wantWithdrawals)
		})
	}
}

func TestWorkerRenewsRegistrationAndCredentialWithoutReplacingInFlightHandle(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "renewal")
	endpoint := "https://app.example"
	var delegationCalls, exchanges, registrations atomic.Int32
	var failAuthorization, rejectReads atomic.Bool
	issued := make([]string, 3)
	for i := range issued {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{ID: string(rune('a' + i)), ExpiresAt: jwt.NewNumericDate(time.Now().Add(2 * time.Hour))})
		var err error
		issued[i], err = token.SignedString([]byte("authority-fixture-key"))
		require.NoError(t, err)
	}
	provider := func(ctx context.Context, req AuthorizationRequest) (*Authorization, error) {
		assert.False(t, req.Space != ref || len(req.ExcludeGrantIDs) != 0, "renewal changed provider request")
		if failAuthorization.Load() {
			return nil, &AuthorizationError{State: "noEligibleGrant"}
		}
		call := delegationCalls.Add(1)
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{ID: fmt.Sprint(call), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))}).SignedString([]byte("provider-fixture-key"))
		return &Authorization{Space: req.Space, GrantID: "grant", DelegationToken: token}, err
	}
	authorizations := make(chan string, 4)
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xrpc/com.atproto.space.authorizeSpaceSync":
			var input atproto.SpaceAuthorizeSpaceSync_Input
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Space != ref.String() || input.DelegationToken == nil || input.CredentialKey == "" {
				t.Errorf("invalid renewal credential body: %+v %v", input, err)
			}
			assert.False(t, r.Header.Get("Authorization") != "" || r.Header.Get("Signature") != "" || r.Header.Get("Signature-Input") != "", "credential issuance used HTTP authentication")
			registrations.Add(1)
			if input.Notify == nil || input.Notify.Endpoint != endpoint || input.Notify.Token == "" {
				t.Error("missing notification registration")
			}
			call := exchanges.Add(1)
			if call > int32(len(issued)) {
				t.Error("registration retry unnecessarily exchanged a credential")
				w.WriteHeader(500)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"credential": issued[call-1]})
		case "/xrpc/com.atproto.space.listWriters":
			authorizations <- r.Header.Get("Authorization")
			if rejectReads.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"repos":[]}`))
		case "/xrpc/com.atproto.space.getSpace":
			w.WriteHeader(404)
		default:
			t.Errorf("unexpected renewal operation %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer authority.Close()
	directory := identity.NewMockDirectory()
	directory.Insert(identity.Identity{DID: ref.SpaceAuthority(), Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: authority.URL}}})
	m, err := New(Options{PublicOrigin: "https://app.example", Directory: directory, Authorization: provider, Client: spaces.NewClient(spaces.ClientOptions{Directory: directory, HTTPClient: DefaultHTTPClient(true)}), App: testAppCaller{root: authority.URL}, PublicJetstreamURL: authority.URL, DataDir: t.TempDir(), AllowLoopback: true})
	require.NoError(t, err)
	workerCtx, stop := context.WithCancel(ctx)
	defer stop()
	w := &worker{manager: m, ref: ref, ctx: workerCtx, cancel: stop}
	require.NoError(t, w.maintain())
	old, oldCtx, cancelOld, err := w.operationContext(ctx)
	require.NoError(t, err)
	defer cancelOld()
	require.EqualValues(t, 1, registrations.Load())
	// Failed acquisitions retain the immutable handle already held by a download.
	w.mu.Lock()
	w.registered.renewAt = time.Now().Add(-time.Minute)
	w.mu.Unlock()
	failAuthorization.Store(true)
	if err := w.maintain(); !authorizationStop(err) {
		t.Fatalf("failed acquisition hid stop: %v", err)
	}
	w.mu.Lock()
	retained := w.registered.space
	w.retry = time.Time{}
	w.mu.Unlock()
	require.Same(t, old, retained, "failed acquisition discarded an in-flight handle")
	failAuthorization.Store(false)
	require.NoError(t, w.maintain())
	fresh, freshCtx, cancelFresh, err := w.operationContext(ctx)
	require.False(t, err != nil || fresh == old, "successful renewal did not replace aging handle: %v", err)
	defer cancelFresh()
	if _, err := old.ListWriters(oldCtx, spaces.ListWritersOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.ListWriters(freshCtx, spaces.ListWritersOptions{}); err != nil {
		t.Fatal(err)
	}
	if oldAuthorization, newAuthorization := <-authorizations, <-authorizations; oldAuthorization != "Atproto-Space-Credential "+issued[0] || newAuthorization != "Atproto-Space-Credential "+issued[1] {
		t.Fatal("renewal mutated in-flight credential")
	}
	if delegationCalls.Load() != 2 || exchanges.Load() != 2 || registrations.Load() != 2 {
		t.Fatalf("credential renewal repeated registration: delegations=%d exchanges=%d registrations=%d", delegationCalls.Load(), exchanges.Load(), registrations.Load())
	}
	rejectReads.Store(true)
	if _, err := w.inventory(ctx); err == nil || !authorizationStop(err) {
		t.Fatalf("two rejected handles did not stop: %v", err)
	}
	w.mu.Lock()
	rejectedState := w.authorization
	w.mu.Unlock()
	if rejectedState != "credentialRejected" || exchanges.Load() != 3 {
		t.Fatalf("revocation did not retire/replace exactly once: state=%s exchanges=%d", rejectedState, exchanges.Load())
	}
	select {
	case <-freshCtx.Done():
	case <-ctx.Done():
		t.Fatal("revocation did not cancel captured handle requests across hosts")
	}
	select {
	case <-oldCtx.Done():
		t.Fatal("revoking the replacement canceled an unrelated older in-flight handle")
	default:
	}
	stop()
	select {
	case <-oldCtx.Done():
	case <-ctx.Done():
		t.Fatal("worker shutdown failed to cancel captured request context")
	}
}

func TestManagerCloseCancelsCredentialMaintenanceAndWaitingWork(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	started := make(chan struct{})
	provider := func(ctx context.Context, _ AuthorizationRequest) (*Authorization, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	m, err := New(Options{PublicOrigin: "https://app.example", Authorization: provider, App: testAppCaller{root: "http://127.0.0.1:1"}, PublicJetstreamURL: "http://127.0.0.1:1", DataDir: t.TempDir(), AllowLoopback: true})
	require.NoError(t, err)
	m.ctx, m.cancel = context.WithCancel(ctx)
	t.Cleanup(func() { _ = m.Close() })
	w := m.ensureWorker(syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "cancelled"))
	operation := make(chan error, 1)
	go func() { _, _, _, err := w.operationContext(ctx); operation <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("work did not begin authorization")
	}
	require.NoError(t, m.Close())
	select {
	case err := <-operation:
		require.ErrorIs(t, err, context.Canceled, "waiting work did not observe shutdown: %v", err)
	case <-ctx.Done():
		t.Fatal("worker shutdown leaked waiting work")
	}
	if err := m.Close(); err != nil {
		t.Fatalf("idempotent Close: %v", err)
	}
}

func TestIncrementalInventorySkipsUnchangedWritersAndFullInventoryWithdraws(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "incremental")
	did := syntax.DID("did:web:writer.example")
	signer, err := atcrypto.GeneratePrivateKeyP256()
	require.NoError(t, err)
	record, err := atdata.MarshalCBOR(map[string]any{"$type": "com.example.record", "value": "retained"})
	require.NoError(t, err)
	carData, _ := snapshotFixture(t, ref, did, signer, []fixtureRecord{{"com.example.record", "same", record}})
	var repoCalls atomic.Int32
	w := fixtureWorker(t, ref, did, signer, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		repoCalls.Add(1)
		if request.URL.Path != "/xrpc/com.atproto.space.getRepo" {
			t.Errorf("unchanged writer received %s", request.URL.Path)
			response.WriteHeader(500)
			return
		}
		_, _ = response.Write(carData)
	}))
	_, sink, _ := launchWithdrawalRuntime(t, ctx, w.manager.opts.DataDir, nil, testSource{
		start:     func(state *archive.State) error { w.manager.state = state; return nil },
		bootstrap: func(ctx context.Context, sink *archive.Sink) error { return w.refresh(ctx, sink, did, nil) },
	})
	head, err := w.head(did)
	require.False(t, err != nil || head == nil, "missing verified initial head: %v", err)
	before, writes := marshalRepoHead(*head), w.manager.headWrites.Load()
	spaceRev := syntax.NewTIDNow(0).String()
	var listings atomic.Int32
	authority := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		assert.Equal(t, "1000", request.URL.Query().Get("limit"), "inventory did not use maximum page size")
		switch listings.Add(1) {
		case 1:
			if _, present := request.URL.Query()["cursor"]; present {
				t.Error("initial full inventory used an incremental cursor")
			}
			_ = json.NewEncoder(response).Encode(fixtureWriterPage{Repos: []fixtureWriter{{Did: did.String(), RepoRev: head.Rev, SpaceRev: spaceRev, Data: head.Hash[:]}}})
		case 2:
			assert.Equal(t, spaceRev, request.URL.Query().Get("cursor"), "incremental inventory did not resume its processed spaceRev")
			_, _ = response.Write([]byte(`{"repos":[]}`))
		case 3:
			if _, present := request.URL.Query()["cursor"]; present {
				t.Error("daily full inventory retained an incremental cursor")
			}
			_, _ = response.Write([]byte(`{"repos":[]}`))
		default:
			t.Error("unexpected authority listing")
			response.WriteHeader(500)
		}
	}))
	defer authority.Close()
	w.manager.opts.Directory.(*identity.MockDirectory).Insert(identity.Identity{DID: ref.SpaceAuthority(), Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: authority.URL}}})
	require.NoError(t, w.reconcile(ctx, sink))
	require.NoError(t, w.reconcile(ctx, sink))
	retained, err := w.head(did)
	if err != nil || retained == nil || !bytes.Equal(before, marshalRepoHead(*retained)) || repoCalls.Load() != 1 || w.manager.headWrites.Load() != writes {
		t.Fatalf("unchanged incremental cycle touched repo/head: repoCalls=%d headWrites=%d err=%v", repoCalls.Load(), w.manager.headWrites.Load(), err)
	}
	w.manager.opts.FullInventoryInterval = time.Nanosecond
	require.NoError(t, w.reconcile(ctx, sink))
	if withdrawn, err := w.head(did); err != nil || withdrawn != nil {
		t.Fatalf("full inventory failed to withdraw missing writer: head=%v err=%v", withdrawn, err)
	}
	if repoCalls.Load() != 1 || listings.Load() != 3 {
		t.Fatalf("inventory made unnecessary upstream requests: repos=%d listings=%d", repoCalls.Load(), listings.Load())
	}
}
