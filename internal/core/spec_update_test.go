package core

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/jetstream-spaces/jetstream/archive"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNotificationTokensRemainPrivateDistinctAndStableAcrossRestart(t *testing.T) {
	t.Parallel()
	ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "tokens")
	other := syntax.NewSpaceRef(ref.SpaceAuthority(), ref.SpaceType(), "other")
	dir := t.TempDir()
	var previous string
	for run := 0; run < 2; run++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		m, err := New(Options{PublicOrigin: "https://app.example", App: testAppCaller{root: "http://127.0.0.1:1"}, PublicJetstreamURL: "http://127.0.0.1:1", DataDir: dir, AllowLoopback: true})
		require.NoError(t, err)
		runtime, _, stop := launchWithdrawalRuntime(t, ctx, dir, nil, testSource{start: func(state *archive.State) error { m.state = state; return m.restoreNotificationSecret(state) }, bootstrap: func(context.Context, *archive.Sink) error { return nil }})
		require.NoError(t, runtime.WaitReady(ctx))
		token := m.notificationToken(ref)
		require.Len(t, token, 43)
		require.NotEqual(t, token, m.notificationToken(other))
		if run > 0 {
			require.Equal(t, previous, token)
		}
		previous = token
		stop()
		cancel()
	}
}

func TestDeletionHintRequiresAuthorityConfirmationWithoutOAuthGrant(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "delete-confirm")
	var deleted atomic.Bool
	var probes atomic.Int32
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/xrpc/com.atproto.space.getSpace" {
			w.WriteHeader(404)
			return
		}
		assert.Equal(t, "/xrpc/com.atproto.space.authorizeSpaceSync", r.URL.Path)
		var input map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&input))
		assert.NotContains(t, input, "delegationToken")
		probes.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		if deleted.Load() {
			_, _ = w.Write([]byte(`{"error":"SpaceDeleted"}`))
		} else {
			_, _ = w.Write([]byte(`{"error":"AccountNotAuthorized"}`))
		}
	}))
	defer authority.Close()
	directory := identity.NewMockDirectory()
	directory.Insert(identity.Identity{DID: ref.SpaceAuthority(), Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: authority.URL}}})
	m, err := New(Options{PublicOrigin: "https://app.example", Directory: directory, Authorization: fixtureAuthorization(), App: testAppCaller{root: authority.URL}, PublicJetstreamURL: authority.URL, DataDir: t.TempDir(), AllowLoopback: true})
	require.NoError(t, err)
	m.catalogue = catalogue{spaces: map[syntax.SpaceRef]struct{}{ref: {}}}
	runtime, sink, _ := launchWithdrawalRuntime(t, ctx, m.opts.DataDir, append(m.Routes(), m.PublicRoutes()...), testSource{start: func(state *archive.State) error { m.state = state; return m.restoreNotificationSecret(state) }, bootstrap: func(context.Context, *archive.Sink) error { return nil }})
	key := []byte(spacePrefix(ref) + "test-retained-data")
	require.NoError(t, m.state.Journal([]archive.Mutation{{Key: key, Value: []byte("retained")}}))
	body, _ := json.Marshal(map[string]any{"space": ref.String(), "token": m.notificationToken(ref), "update": map[string]string{"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+runtime.Addr()+"/xrpc/com.atproto.space.notifySpaceUpdate", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	response, err := DefaultHTTPClient(true).Do(req)
	require.NoError(t, err)
	require.Equal(t, 204, response.StatusCode)
	require.NoError(t, response.Body.Close())
	require.False(t, m.deletedSpaces[ref], "a token callback is only a hint")
	require.Error(t, m.drainReceipts(ctx, sink), "no user grant remains available")
	_, exists, err := m.state.Get(key)
	require.NoError(t, err)
	require.True(t, exists, "an authorization refusal is not deletion proof")
	deleted.Store(true)
	require.NoError(t, m.drainReceipts(ctx, sink))
	require.True(t, m.deletedSpaces[ref])
	_, exists, err = m.state.Get(key)
	require.NoError(t, err)
	require.False(t, exists)
	require.GreaterOrEqual(t, probes.Load(), int32(3), "confirm deletion after refreshing authority identity")
}

func TestWriterRemovalHintConfirmsCurrentAuthorityInventory(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "writer-removal")
	did := syntax.DID("did:web:writer.example")
	signer, err := atcrypto.GeneratePrivateKeyP256()
	require.NoError(t, err)
	record, err := atdata.MarshalCBOR(map[string]any{"$type": "com.example.record", "value": int64(1)})
	require.NoError(t, err)
	snapshot, rev := snapshotFixture(t, ref, did, signer, []fixtureRecord{{"com.example.record", "one", record}})
	commit, err := fixtureSTARCommit(snapshot)
	require.NoError(t, err)
	worker := fixtureWorker(t, ref, did, signer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(snapshot) }))
	m := worker.manager
	m.catalogue = catalogue{spaces: map[syntax.SpaceRef]struct{}{ref: {}}}
	var removed atomic.Bool
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/xrpc/com.atproto.space.listWriters", r.URL.Path)
		assert.False(t, r.URL.Query().Has("cursor"), "a removal hint requires complete confirmation")
		_ = json.NewEncoder(w).Encode(fixtureWriterPage{Repos: []fixtureWriter{{Did: did.String(), RepoRev: rev, SpaceRev: syntax.NewTIDNow(0).String(), Data: commit.Data[:], Removed: removed.Load()}}})
	}))
	defer authority.Close()
	m.opts.Directory.(*identity.MockDirectory).Insert(identity.Identity{DID: ref.SpaceAuthority(), Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: authority.URL}}})
	runtime, sink, _ := launchWithdrawalRuntime(t, ctx, m.opts.DataDir, append(m.Routes(), m.PublicRoutes()...), testSource{start: func(state *archive.State) error { m.state = state; return nil }, bootstrap: func(ctx context.Context, sink *archive.Sink) error { return worker.refresh(ctx, sink, did, nil) }})
	for _, remove := range []bool{false, true} {
		removed.Store(remove)
		body, _ := json.Marshal(map[string]any{"space": ref.String(), "token": m.notificationToken(ref), "update": map[string]string{"$type": "com.atproto.space.defs#repoRemoved", "repo": did.String(), "spaceRev": syntax.NewTIDNow(0).String()}})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+runtime.Addr()+"/xrpc/com.atproto.space.notifySpaceUpdate", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		response, err := DefaultHTTPClient(true).Do(req)
		require.NoError(t, err)
		require.Equal(t, 204, response.StatusCode)
		require.NoError(t, response.Body.Close())
		require.NoError(t, m.drainReceipts(ctx, sink))
		head, err := worker.head(did)
		require.NoError(t, err)
		if remove {
			require.Nil(t, head)
		} else {
			require.NotNil(t, head, "a forged removal hint cannot withdraw a current writer")
		}
	}
}

func TestGarbageCollectedRepoIsEmptyAfterCurrentHostConfirmation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "empty-repo")
	did := syntax.DID("did:web:writer.example")
	signer, err := atcrypto.GeneratePrivateKeyP256()
	require.NoError(t, err)
	record, err := atdata.MarshalCBOR(map[string]any{"$type": "com.example.record", "value": int64(1)})
	require.NoError(t, err)
	snapshot, _ := snapshotFixture(t, ref, did, signer, []fixtureRecord{{"com.example.record", "one", record}})
	var absent atomic.Bool
	var confirmations atomic.Int32
	worker := fixtureWorker(t, ref, did, signer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if absent.Load() {
			confirmations.Add(1)
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"RepoNotFound"}`))
			return
		}
		_, _ = w.Write(snapshot)
	}))
	m := worker.manager
	_, sink, _ := launchWithdrawalRuntime(t, ctx, m.opts.DataDir, nil, testSource{start: func(state *archive.State) error { m.state = state; return nil }, bootstrap: func(ctx context.Context, sink *archive.Sink) error { return worker.refresh(ctx, sink, did, nil) }})
	absent.Store(true)
	require.NoError(t, worker.refresh(ctx, sink, did, nil))
	head, err := worker.head(did)
	require.NoError(t, err)
	require.Nil(t, head)
	require.GreaterOrEqual(t, confirmations.Load(), int32(2))
	rows, err := m.state.Scan([]byte(repoPrefix(ref, did) + "index/"))
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestOldSpaceRevisionForcesFullWriterInventory(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ref := syntax.NewSpaceRef("did:web:authority.example", "com.example.space", "old-inventory")
	did := syntax.DID("did:web:writer.example")
	signer, err := atcrypto.GeneratePrivateKeyP256()
	require.NoError(t, err)
	worker := fixtureWorker(t, ref, did, signer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("empty inventory must not read a repo") }))
	m := worker.manager
	m.opts.FullInventoryInterval = 365 * 24 * time.Hour
	var listings atomic.Int32
	authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		listings.Add(1)
		assert.False(t, r.URL.Query().Has("cursor"))
		_, _ = w.Write([]byte(`{"repos":[]}`))
	}))
	defer authority.Close()
	m.opts.Directory.(*identity.MockDirectory).Insert(identity.Identity{DID: ref.SpaceAuthority(), Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: authority.URL}}})
	_, sink, _ := launchWithdrawalRuntime(t, ctx, m.opts.DataDir, nil, testSource{start: func(state *archive.State) error { m.state = state; return nil }, bootstrap: func(context.Context, *archive.Sink) error { return nil }})
	checkpoint := inventoryCheckpoint{Full: time.Now(), Revision: syntax.NewTIDFromTime(time.Now().Add(-73*time.Hour), 0).String()}
	require.NoError(t, m.state.Journal([]archive.Mutation{{Key: []byte(spacePrefix(ref) + "inventory"), Value: checkpoint.encode()}}))
	require.NoError(t, worker.reconcile(ctx, sink))
	require.EqualValues(t, 1, listings.Load())
}
