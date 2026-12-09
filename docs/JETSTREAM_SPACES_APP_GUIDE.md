# Build an app with jetstream-spaces

This guide explains how to connect an app to the jetstream-spaces daemon in this checkout. It targets the draft Spaces APIs, not ordinary public repository indexing. Your users' Personal Data Servers (PDSes) and the space authority, which controls admission to a space, must support those APIs.

The app tells the daemon which spaces to follow and supplies authorization to read them. The daemon fetches and verifies records, retains them in its archive, and combines changes into a private, Jetstream-shaped event stream. An app can use those events without a database, but this guide focuses on maintaining a projection: a local, queryable view of the records.

For an introductory walkthrough, read [how jetstream-spaces fits into your app](HOW_JETSTREAM_SPACES_FITS.md). It follows trailfeed through activities, cross-space cheers, and viewer permissions, with sequence diagrams. This guide is the developer reference for the broader integration contract, including authorization races, recovery, deployment, and readiness.

This checkout follows the [November 12 Spaces proposal](https://github.com/bluesky-social/proposals/blob/2755e73a31511c54729921b50340944ba8b02c93/0016-permissioned-data/README.md). It uses STAR repository snapshots and HTTP Message Signatures for response authentication. Each request derives a shared secret with HPKE export-only P-256.

Each writer must publish a dedicated P-256 `#atproto_kem` key with type `Multikey` and the writer DID as its controller. Repository commits contain their data digest, not embedded signatures or response secrets. Each operation-log page carries an authenticated commit. These requirements depend on the protocol version, so use PDS and authority services that support it.

The generic examples below use an app that hosts boards with the space type `com.example.board` and stores `com.example.note` records. The app maintains its UI database from the daemon's verified records. These identifiers illustrate the integration contract; they are not trailfeed's schemas.

The [app WebSocket protocol](APP_WEBSOCKET_PROTOCOL.md) defines the control connection. The [README](../README.md#run) explains daemon startup, and the [Spaces proposal](https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data) describes the underlying protocol.

## Go integration with appclient

Go apps can import `github.com/bluesky-social/jetstream-spaces/appclient` for the control connection. The package supplies catalogue pagination, authorization responses, and a reconnecting WebSocket client. Read the [app WebSocket protocol](APP_WEBSOCKET_PROTOCOL.md) for the exact wire format and connection rules. There are no app-side HTTP catalogue or authorization routes.

The catalogue is the app's saved list of spaces that it wants the daemon to follow. A grant is one instance of a user's OAuth consent and saved session; its generation identifies that consent and its current scope version. A delegation is a short-lived, single-use proof that lets the daemon obtain its own space credential. The app keeps its OAuth sessions, grant selection, and access policy; `appclient` connects those app-owned decisions to the daemon.

App control and event consumption use separate clients, WebSocket paths, and protocols. Both connect to the daemon's private `--addr` root, which defaults to `127.0.0.1:3002`. Record events do not travel over the control connection.

The public [`protocol`](../protocol) package holds the shared Go protocol structs, envelopes, `Error`, method and error codes, and connection limits and constants used by both the daemon and app client. Use [`appclient`](../appclient) for app-side convenience; it does not replace the language-independent wire contract. Backend policy errors such as `appclient.ErrNoEligibleGrant` remain signals within the app. Errors returned by `NotifySpaceAvailable` use `*protocol.Error`; inspect its `Code`, for example `protocol.CodeUnavailable`.

In your startup function, create the client with your backend and the shared broker secret. The backend supplies catalogue and authorization decisions, while the broker secret authenticates the control connection:

```go
// Import github.com/bluesky-social/jetstream-spaces/appclient.
appClient, err := appclient.New(appclient.Config{
	SyncURL:      "http://127.0.0.1:3002",
	BrokerSecret: brokerSecret,
	Backend:      backend,
})
if err != nil {
	return err
}
// Run blocks until cancellation. Start it alongside your projection consumer.
return appClient.Run(ctx)
```

Use your application's task group to run `Run` alongside the projection consumer and HTTP server, and cancel their shared context during shutdown. Do not register public or private appclient HTTP routes: the app opens the control WebSocket to the daemon instead.

The backend implements two methods:

```go
ListManagedSpaces(context.Context) ([]syntax.SpaceRef, error)
Authorize(context.Context, appclient.AuthorizationRequest, func(appclient.Authorization) error) error
```

`ListManagedSpaces` returns a consistent snapshot of the catalogue. The package calls the backend once per traversal, sorts a copy, validates the space references, and creates a revision and page cursors. It serves all pages from that retained snapshot, even if catalogue membership changes during the traversal. The next traversal reads current membership.

The Go client retains at most one catalogue snapshot per connection. Completion, a new traversal, disconnect, or one minute without valid page requests releases that snapshot. Rejected requests do not extend its lifetime. A retired cursor returns `InvalidRequest`, so the daemon can restart pagination. Authorization requests still check current membership and grants under the app's policy guard. The daemon owns the notification endpoint and the tokens for each space. The backend does not supply them.

`Authorize` selects a saved grant for the requested managed space and honors `ExcludeGrantIDs` for the current credential-acquisition attempt only. Before obtaining a fresh delegation, check that the actual granted scope covers whole-space reads. A confidential OAuth client must also supply a fresh `ClientAttestation`.

Before responding, recheck the grant generation, granted scope, and exact catalogue membership under your policy guard. The guard coordinates the response with logout and local access-policy changes, so they cannot invalidate a decision before its response is written. Call the response function exactly once while holding the guard, then return its error. The function serializes and writes the response before returning, so keep the guard until it finishes. Do not retain the function or introduce asynchronous work after the final policy decision.

Return `ErrSpaceNotManaged`, `ErrNoEligibleGrant`, `ErrInsufficientScope`, or `ErrUnavailable` for the corresponding protocol failures. The package hides other failures behind `InternalServerError`. OAuth tokens, private client keys, and sessions remain in the app; none belong in the authorization response.

After committing a new space to the catalogue, call `appClient.NotifySpaceAvailable(ctx, space)`. This sends a hint over the current connection, or returns `Unavailable` when disconnected. A failed hint does not undo the catalogue commit: periodic reconciliation lets the daemon discover it later.

`NotifySpaceAvailable` makes one submission attempt. The package reconnects its control connection, but it does not queue or retry failed hints. Apps own the retry policy. Inspect submission errors as `*protocol.Error`, rather than the backend sentinel `appclient.ErrUnavailable`.

If the daemon or connection reaches capacity, retry `protocol.CodeUnavailable` with exponential backoff and jitter. Backoff increases the delay after each failure. Jitter adds random variation to spread concurrent retries. Use one total deadline for calls and waits, and limit concurrent submissions. Stop on cancellation or permanent errors. If one attempt times out while the total budget remains active, submitting the same space again is safe.

Release authorization and membership guards before hint submission and retry waits. Keep the committed catalogue entry if submission fails or the budget expires. Report the failure locally and let periodic reconciliation recover discovery. Do not repeat space creation or replay authorization proofs as part of a hint retry. A successful hint response confirms durable acceptance, but synchronization can still be incomplete.

Trailfeed's [hint helper](../demo/trailfeed/sync_hints.go) retries for at most three seconds, including calls and waits. It releases its policy guard first. Signup and manual space creation can take up to three additional seconds before the browser receives the redirect. The helper logs submission failures and preserves successful signup and catalogue commits.

The helper keeps its retry state in memory. After an app restart, catalogue reconciliation remains the recovery path. Recovery time depends on catalogue availability and pending work, in addition to the configured reconciliation interval.

`SyncURL` is the daemon's shared private root for app control, the archive, and the event stream. Use localhost or a supported literal private address. The control client appends `/app` and converts HTTP to WebSocket. It does not use environment proxies or follow redirects. Read the protocol specification before choosing remote addresses or TLS.

Trailfeed's [control adapter](../demo/trailfeed/sync.go) and [startup code](../demo/trailfeed/main.go) show how to connect the client to OAuth and SQLite. The sections below explain the app-owned rules that remain necessary when using the package.


## 1. Divide the work between the app and daemon

Backfill imports existing records before the daemon follows live changes. The app's catalogue determines which spaces the daemon follows; it is not a list of people who can read those spaces. Reader membership is a separate decision made under each space's access policy.

A blob contains image or attachment bytes, and a record that uses a blob stores its reference. The daemon archives the record, not the blob bytes, so the app needs a separate authorized path for fetching and serving those bytes.

The app owns:

- User login, OAuth consent, saved sessions, refresh, and logout.
- Its catalogue of managed spaces and normal user access policy.
- A delegation provider over the authenticated WebSocket.
- Its projection, UI updates, viewer authorization, and protected images.

The daemon owns:

- Space credential acquisition through the app's provider.
- Authority discovery, writer inventories, backfill, and notification registration.
- Signed reads, record verification, retained archive data, and account lifecycle handling.
- A private, Jetstream-shaped endpoint for archive replay and live updates.
- Direct callbacks with per-space tokens on a separate public notification listener.

```text
User <---- OAuth ----> App <---- OAuth ----> User's PDS
                       ^                       |
                       | fresh delegation      |
                       |                       |
                    jetstream-spaces <----> Space authority and writer PDSes
                       |
                       | private Spaces Jetstream API
                       v
                App projection ----> Viewer-authorized UI

Space authority -- per-space token callback ----------------> jetstream-spaces
Public account Jetstream ------------------------------> jetstream-spaces
```

The daemon obtains read credentials through the app's saved grants, so it does not need a dedicated reader account or an account password. It does not store user OAuth sessions or app client keys. Do not give it OAuth access tokens, refresh tokens, or DPoP private keys.

Permission to synchronize a space does not authorize a browser to read its archived data. The app must enforce viewer access on every serving path, including images and event subscriptions. Keep the aggregate archive private.

## 2. Choose identifiers and space policy

A DID is a stable identifier for an Atmosphere account or a service. A space reference identifies its authority, type, and key. A record address adds the record's author, collection, and record key, so it identifies a record within that particular space.

Use the full scoped address as the projection key:

```text
Space:
at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.board/self

Record:
at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.board/self/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/com.example.note/note-1

Database key:
(space, authorDid, collection, rkey)
```

Do not key records by their author and record path alone: an author can use the same path in multiple spaces. Keep the authority and author distinct as well. The authority controls the space, but is not necessarily the author of a record in it.

The app's OAuth client ID identifies the app that receives user consent. A managed space can also name an external policy service with a DID and service fragment. The daemon's notification endpoint is a base HTTPS URL.

Set `--public-origin https://sync-notify.boards.example` or `JETSTREAM_SPACES_PUBLIC_ORIGIN` to that URL. Route `com.atproto.space.confirmRegistration` and `com.atproto.space.notifySpaceUpdate` to the public listener. The daemon includes this endpoint and a separate secret token for each space when it calls `authorizeSpaceSync`. Keep this origin stable across restarts.

Authorities receive the notification endpoint directly during authorization. A shared app origin needs only the two callback routes forwarded to the daemon. A dedicated callback origin can use the proxy example in [suggested deployment](SECURITY_BOUNDARY.md#suggested-deployment).

Use public HTTPS for callback registration, including development against a remote authority. `--allow-loopback-upstreams` permits local fixture traffic. It does not make plain HTTP a valid production callback endpoint. Keep app control, archive access, and metrics on private listeners.

Personal spaces authorize the owner. Memberspaces use a member list and can restrict apps through `allowedApps`. Managed spaces delegate decisions to `com.atproto.managedspace.checkAccess`, which returns independent `read` and `write` values for an account. Keep the app's viewer rules independent from permission to synchronize. Trailfeed uses private memberspaces.

## 3. Keep durable OAuth grants

The authorization provider uses the app's OAuth SDK to obtain a delegation from the granting user's PDS. Keep the session in durable storage so the provider can work without an open browser.

Request whole-space `read` access for each space type that your app synchronizes. For the board example, a direct scope is:

```text
atproto space:com.example.board?authority=*&skey=self&action=read
```

Request write and space-creation permissions separately when your app needs them. The daemon reads the whole space, including other authors' records, so `read_self` is not sufficient. One eligible reader can authorize that synchronization; the daemon does not need a grant from every author.

Inspect the scopes that the authorization server actually grants rather than assuming that it granted everything requested at login. Resolve `authority=self` against the granting user's DID before deciding whether the scope covers a space.

If you use included permission sets, resolve their granted include values with the SDK's scope APIs. Unknown or unverifiable includes must not count as read permission. Collection restrictions on writes do not automatically restrict whole-space reads; evaluate the granted read scope on its own terms.

One possible durable model keeps these responsibilities separate:

| Data | Fields | Purpose |
| --- | --- | --- |
| Current grant | `did`, `grantId`, `version`, SDK session data | Stores consent and refreshable credentials |
| Managed space | `spaceUri`, app ownership metadata | Defines the daemon's allowed catalogue |
| Reader candidate | `spaceUri`, `did`, selection order | Records users with observed read access |
| Projection checkpoint | `source`, `cursor` | Binds projection progress to its archive |
| Author visibility | `did`, active state, lifecycle sequence, recovery state | Hides contributions and controls historical recovery |

Keep browser session cookies separate from saved grants. Cookie expiry does not necessarily end consent or invalidate the saved session, so background synchronization can continue without a browser cookie until the grant or session ends.

Use an opaque `grantId` for each consent instance. Preserve it across ordinary token refresh and process restart, but replace it after new consent. Also advance an internal version when granted scope changes. The grant ID and version together identify the grant generation used for an operation.

Bind SDK operations to the captured grant ID and version. Conditional reads, saves, and deletes must reject stale operations, so an old refresh cannot overwrite a replacement login or restore a logged-out session.

Invalidate the local grant before waiting for remote logout work, and discard delegations produced by in-flight work after logout or replacement. This closes the app's local authorization path, but does not guarantee immediate upstream revocation of every credential already issued.

Start with one OAuth runtime for a shared session store. Before adding app replicas, coordinate refresh and conditional grant writes across processes. A process-local singleton only coordinates one process and cannot prevent another replica from performing a stale write.

## 4. Implement the managed-space catalogue

Handle the daemon's `listManagedSpaces` request over the authenticated control WebSocket. This catalogue defines which spaces the app manages and asks the daemon to follow. It does not describe reader membership within a space, and the daemon does not discover every user's spaces on the app's behalf.

```json
{"id":"1","method":"listManagedSpaces","params":{"limit":1000}}
```

```json
{"id":"1","result":{"spaces":["at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.board/self"],"revision":"catalogue-42"}}
```

The result has no `service` field because the daemon owns the notification endpoint.

Support limits from 1 through 1000, with a default of 100. Return an opaque `cursor` only when another page exists, and keep one revision across all pages of the snapshot. Space references must be strictly sorted across the entire result, with no duplicates, not merely sorted within each page.

Change the revision when catalogue membership changes, and never combine pages from different revisions. Reject stale or invalid cursors with `InvalidRequest` so the daemon can restart pagination instead of accepting a catalogue assembled from inconsistent snapshots.

After successful upstream creation, commit the space to your catalogue before sending `notifySpaceAvailable` over the same WebSocket:

```json
{"id":"1","method":"notifySpaceAvailable","params":{"space":"at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.board/self"}}
```

```json
{"id":"1","result":{}}
```

The two directions have independent request IDs, so the app's hint can use the same ID as a daemon request. A hint prompts catalogue reconciliation; it cannot enroll an uncatalogued space or prove that import finished. If the hint fails, keep the catalogue commit. Periodic reconciliation recovers missed hints.

Do not remove catalogue entries because a grant expires or a provider request fails. Those failures concern the ability to read a space, not whether the space exists. Treat an uncatalogued space as unknown until your app explicitly registers it.

### Removing and re-adding a space

To stop syncing a space, remove it from your catalogue and change its `revision`. Leave the space out of every page of the new snapshot. There is no removal method, and no hint is needed. Do not send `notifySpaceAvailable` for the removed space.

The daemon applies withdrawal during a full catalogue reconciliation. This runs at startup, after app connection or reconnection, and every `--reconcile-interval`, which defaults to one minute. A long reconciliation pass can delay the next pass, so the interval is not a withdrawal deadline. Until withdrawal takes effect, the daemon can still send `getAuthorization` for the removed space. Return `SpaceNotManaged` for these requests. Refusing authorization alone leaves the space enrolled and does not replace catalogue removal.

When the daemon observes the removal, it cancels synchronization and retires the space's source state. It emits one scope `repoRemoved` event with `cause: "catalogueWithdrawn"` for each author with an imported repository. There is no space-level withdrawal event. A space with no imported authors produces no event. Your app must remove its own metadata for the withdrawn space without waiting for a stream event. The space also leaves the daemon's `getStatus` catalogue.

Withdrawal retains previously accepted write notifications and the marker that identifies a previously known space. The daemon defers those writes while the space is outside the catalogue and refuses new write notifications for it. A `notifySpaceUpdate` deletion hint can still trigger an authority check after withdrawal. The daemon deletes retained data only after `authorizeSpaceSync` returns `SpaceDeleted`. Catalogue removal does not delete the space at its authority.

With default backfill enabled, re-adding a withdrawn space starts a full inventory and fresh author snapshots. Each snapshot emits a scoped `sync` followed by replacement records. `--relay-only` still omits historical backfill. The daemon also processes retained write notifications. If removal and re-addition both occur between catalogue reconciliations, the daemon can miss the removal and continue without withdrawal or re-import.

## 5. Implement the authorization provider

Handle `getAuthorization` over the same authenticated control WebSocket. Its handshake uses the broker secret, which authenticates the app-daemon connection. User OAuth tokens authorize work at a user's PDS, and per-space body tokens authenticate public callbacks; neither replaces the broker secret.

```json
{"id":"2","method":"getAuthorization","params":{"space":"at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.board/self","excludeGrantIds":["previously-tried-grant"]}}
```

```json
{"id":"2","result":{"space":"at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.board/self","delegationToken":"<fresh delegation JWT>","grantId":"<opaque consent identifier>"}}
```

Require a DID authority in `space` and an exact match in the catalogue. Accept at most eight excluded grant IDs, with at most 256 characters per ID. Authenticate the WebSocket upgrade before handling any application request. Browser cookies and forwarded IP headers do not authenticate this connection.

The daemon requests authorization for a managed space, not for an arbitrary user or service. Select the user and upstream targets from the app's saved grants. Do not let the daemon choose a user DID, PDS URL, or arbitrary signing input, because that would turn the provider into a general signing or fetch service.

One conservative candidate-selection policy is:

1. Try the space owner when its current grant is eligible and not excluded.
2. Select known readers through a per-space index.
3. Rotate reader selection so stale candidates cannot starve other readers.

Record reader candidates after normal, successful access decisions. Remove a candidate hint after an observed denial, and join candidates to current grants during selection. The hint records a past observation, not proof of current membership. A reader can authorize synchronization without owning any records in the space.

Do not scan every saved OAuth session or discover every follower for each provider request. With the indexed policy above, the provider can return `NoEligibleGrant` even when an unobserved follower is signed in. Document that availability boundary for users: the app chooses among known candidates rather than exhaustively discovering everyone who might have access.

For the selected candidate, the provider must:

1. Capture its current grant ID and internal version.
2. Restore the generation-bound SDK session without a browser cookie.
3. Verify that the actual granted scope covers the requested space.
4. Call `com.atproto.space.getDelegationToken` with that space.
5. Read the PDS response's `token` field as the returned `delegationToken`.
6. Recheck that scope, grant generation, and exact catalogue membership remain valid under the app's policy guard.
7. Construct and write the response while holding that guard, without another asynchronous gap after the final decision.

Keep the guard until serialization and the response write finish. A WebSocket library accepting a message into its queue is not the same as completing the write. This boundary applies to clients in every language, not only the Go callback API.

Delegations are single-use proofs, so generate a fresh one on every attempt, including retries after a timeout or uncertain delivery. Never cache or replay an authorization response: the previous proof might already have been exchanged. Delegation tokens must be nonempty UTF-8 with at most 8192 bytes. Grant IDs must be nonempty UTF-8 with at most 256 Unicode code points. Optional client attestations must be UTF-8 with at most 8192 bytes.

Do not exchange the delegation inside this provider. The daemon generates its own bound key and calls `com.atproto.space.authorizeSpaceSync`, then handles credential replacement and signed protected reads. The provider supplies the proof for that exchange, not the resulting credential.

Keep total provider work below the 12-second transport deadline, which includes the response write. Propagate cancellation to upstream work so a cancelled request does not continue OAuth or network operations unnecessarily. Authorization parameters cannot exceed 16 KiB, results cannot exceed 64 KiB, and the whole WebSocket message cannot exceed 4 MiB.

Report an authorization refusal as a string error in the response envelope, rather than an HTTP status or nested XRPC error:

```json
{"id":"2","error":"NoEligibleGrant"}
```

Use `InvalidRequest` for invalid parameters and `SpaceNotManaged` for a valid space outside the catalogue. Return `NoEligibleGrant` when no unexcluded grant is usable, or `InsufficientScope` when candidate grants lack whole-space read scope. Return `Unavailable` for temporary upstream failures without deleting consent. Hide internal failures behind `InternalServerError`, and never include backend messages or secrets in the response.

An exclusion applies only to the current credential-acquisition attempt. Do not permanently disable the grant or deny it for other spaces. Likewise, selecting a candidate does not establish membership: the authority makes the final membership decision when it exchanges the delegation.

Public clients omit `clientAttestation`. Confidential clients publish their public signing keys in their OAuth metadata and include a fresh attestation for the space authority. Trailfeed's [OAuth client modes](../demo/trailfeed/README.md#oauth-client-modes) show how to select either mode. Keep the private signing key in the host app; do not send it to jetstream-spaces.

Choose the OAuth profile that fits the app rather than switching profiles just to run jetstream-spaces. Neither profile guarantees indefinite synchronization: the authorization server controls session lifetimes, and user revocation still ends access.

### Publicly readable spaces

Before each credential acquisition or renewal, the daemon calls `com.atproto.space.getSpace` on the space host without authentication. If the space uses a `com.atproto.memberspace.policy` with `publicRead: true`, the daemon calls `authorizeSpaceSync` without a delegation token and does not send `getAuthorization` to the app. Hosts may serve `getSpace` only to the space authority (the lexicon requires it); when `getSpace` is refused for lack of authentication (401, 403, `AuthMissing`, `AuthenticationRequired` or `NotAuthorized`), the policy is unknown and the daemon also tries `authorizeSpaceSync` without a delegation first. If the host refuses that exchange (401, 403, `AccountNotAuthorized`, `AppNotAuthorized`, `NotAuthorized`, `InvalidDelegationToken` or `SpaceNotFound`), or `getSpace` fails otherwise or reports another policy, the daemon requests authorization from the app as usual.

For a publicly readable space, the catalogue is therefore the only app-side control over synchronization. Logout, grant revocation, scope narrowing, and provider refusals do not stop it. To stop following a public space, remove it from the catalogue. The daemon checks the policy again at every renewal, so a space that stops being publicly readable returns to delegated authorization.

## 6. Receive authority notifications directly

The daemon exposes `com.atproto.space.confirmRegistration` and `com.atproto.space.notifySpaceUpdate` on its public listener. The app does not forward these callbacks. Configure public HTTPS routing before authorization so that the authority can confirm registration.

Each `authorizeSpaceSync` call sends a `notify` object with the endpoint and token. The authority calls `confirmRegistration` with that token, the space, and a challenge. The daemon returns the challenge only when it recognizes the space and token. The same endpoint/token pair renews the registration until the new credential expires.

`notifySpaceUpdate` carries a write, writer removal, space deletion hint, or registration-expiry notice. Each body includes the secret token for that space. These callbacks use body tokens rather than authority service JWTs. The daemon stores the token seed in its data directory and keeps tokens stable across restarts. Keep callback bodies and tokens out of proxy logs.

Notifications prompt checks against repo hosts or the authority. New writers must appear in `listWriters` before import. Removal hints trigger writer-set reconciliation. A deletion hint triggers `authorizeSpaceSync`, even if no user grant remains. Only an explicit `SpaceDeleted` response confirms deletion. Other authorization failures retain the data.

The authority sends `spaceRev` and `prevSpaceRev` with updates. Authorization also returns the current revision. The daemon uses writer-set reconciliation to catch up, and lists the full set when its saved revision is older than 72 hours. A registration-expiry notice prompts reauthorization. An authority host change also requires reauthorization.

A successful callback means that the daemon retained the notification for processing. It does not mean that record import or the app's projection already finished. Keep Lexicon byte encoding intact: a write update encodes `data` as `{"$bytes":"..."}`. The broker secret authenticates the private app connection and does not replace callback tokens.

## 7. Consume the private archive into a projection

Configure the [Go client](../jetstream/doc.go) with `jetstream.WithSpaces()` to consume the private archive. The event consumer uses the `network.bsky.jetstream.spaces` API and must handle scope events alongside record changes. The endpoints below define that API.

In the Go client, `WithSpaces()` selects the private provider factory during `Subscribe`. It does not switch modes inside the replay engine. The default factory keeps the fixed public Jetstream contract without discovery. Both providers share replay, downloads, decoding, batching, and recovery. Existing `errors.Is` checks for `ErrFatal` and `ErrLiveCursorTooOld` still work. `errors.As` still finds `*CursorTooOldError` and underlying `*xrpc.Error` values, including HTTP status and host attribution.

The private listener serves these Spaces endpoints:

| Method | Path | Purpose |
| --- | --- | --- |
| GET (WebSocket) | `/xrpc/network.bsky.jetstream.spaces.subscribeEvents` | Replay recent events and follow live events. |
| POST | `/xrpc/network.bsky.jetstream.spaces.planSnapshot` | Plan sealed archive downloads. |
| GET | `/xrpc/network.bsky.jetstream.spaces.listSegments` | List sealed segments. |
| GET, HEAD | `/xrpc/network.bsky.jetstream.spaces.getSegment` | Download a sealed segment or inspect its headers. |
| GET, HEAD | `/xrpc/network.bsky.jetstream.spaces.getBlock` | Download one block or inspect its headers. |
| GET | `/xrpc/network.bsky.jetstream.spaces.getZstdDictionary` | Fetch the stream compression dictionary. |
| GET | `/xrpc/network.bsky.jetstream.spaces.getStatus` | Read source synchronization status. |

These routes do not alias the public `network.bsky.jetstream.*` routes. Event payloads keep their `network.bsky.jetstream.subscribeEvents#...` `$type` identifiers. Request and event fields, `xrpc.v1.json` framing, dictionary compression, and archive cursors retain their existing contracts. The `/app` control connection and public authority callbacks do not change.

The archive retains records from all managed spaces. To select event delivery by space type, add repeated `spaceTypes` parameters to the Spaces subscription:

```text
/xrpc/network.bsky.jetstream.spaces.subscribeEvents?spaceTypes=rehab.syndrome.trailfeed
```

A space type is the schema name inside a space reference. This selector matches every authority and space key with that type, including spaces added later. Multiple values select any listed type. Type selection combines with the existing kind, author DID, and collection filters.

Go consumers use `WithSpaceTypes` together with `WithSpaces`:

```go
client, err := jetstream.Subscribe(syncURL,
    jetstream.WithSpaces(),
    jetstream.WithSpaceTypes([]string{"rehab.syndrome.trailfeed"}),
)
```

Use exact type names, with at most 100 values. Empty values, wildcards, and invalid names fail before connection. Omit the selector to receive all types. The public Jetstream endpoint does not accept `spaceTypes`.

Matching scoped sync and removal events remain in the feed under the existing kind and author filters. Space-wide deletion markers still bypass author filtering. Unscoped account and identity events bypass type selection because they can affect records in several spaces. Other unscoped events do not match an explicit type selection.

The Go client preserves the selector across reconnects and applies it to decoded archive rows during replay and recovery. Download plans and stored segments remain shared across types. This filter selects event delivery and does not restrict access to archive bytes. A quiet filtered feed can require archive recovery if its saved cursor falls below the live retention window.

Keep each scoped event's original `space` and `did` fields. The DID identifies the author. Replacing it with the space authority merges distinct authors' contributions.

A fold is the operation that applies one stream event to local state. For an authoritative projection, consume raw events sequentially and parse record puts inside the fold. Typed record filtering can hide a replacement record that is invalid for your app. If the fold never sees that replacement, it can leave the previous, valid value visible even though it is no longer current.

When a raw replacement is invalid for your app, remove its old projected value rather than keeping the previous valid value. Validation determines whether the new value belongs in the app's view, not whether the replacement happened.

### Save progress and apply lifecycle events

A stream cursor records progress within one archive. It is unrelated to a catalogue page cursor or a cursor from the public account feed. A durable consumer resumes from its committed stream cursor instead of zero.

Bind the cursor to the source archive's identity and reject a checkpoint from a different source. A replacement archive can have a different sequence history even at the same URL. Process events in order, and commit each fold and its cursor in the same database transaction. Otherwise, a crash can leave changes without their checkpoint, or advance the checkpoint past changes that never committed.

Use the full scoped key from section 2, and make repeated puts and deletes safe to apply again. A crash can cause the same content to arrive under a higher sequence even when its CID, the content identifier, is unchanged. Sequence progress alone does not make a repeated change a new record.

Lifecycle events change which records exist or can be shown, so the projection must apply them as well as record commits:

| Event | Projection effect |
| --- | --- |
| Scoped commit create or update | Replace that scoped record, or remove its previous value if the new value is invalid |
| Scoped commit delete | Remove that scoped record |
| Scoped `sync` | Reset only that `(space, authorDid)` before its replacement records arrive |
| Scope `repoRemoved` | Remove that author from that space, not from other spaces |
| Scope `spaceDeleted` | Remove that space and its catalogue metadata |
| Unscoped account with `active: false`, `status: "deleted"` | Purge the author's contributions across spaces |
| Unscoped inactive, non-deleted account | Hide the author's contributions without treating the account as deleted |
| Unscoped account reactivation | Recover historical state before releasing visibility |
| Identity | Update identity metadata without treating it as deletion |

Keep the scope of each lifecycle event intact. A reset for one `(space, authorDid)` must not become a global author deletion, and `repoRemoved` must not remove that author's records in other spaces. Collection filters must retain the lifecycle events that affect their records; subscribing only to commits leaves the projection unable to apply these changes.

Scope events also include a `cause` field that explains the removal:

| Operation | Current `cause` | Meaning |
| --- | --- | --- |
| `repoRemoved` | `catalogueWithdrawn` | The app removed the space from its catalogue. |
| `repoRemoved` | `authorityInventoryWithdrawn` | The authority's complete inventory no longer lists that author. |
| `spaceDeleted` | `authenticatedAuthority` | The authority authenticated the space deletion. |

Use `operation` to apply the projection change. Use `cause` for context, and accept unknown cause values without skipping the operation. Withdrawal does not produce individual record deletes. Replay can deliver older records before a `repoRemoved` event, so apply the removal in sequence. Archive compaction, which rewrites stored segments, removes older record events for that author in that space.

Keep the projection writer separate from mutations made through OAuth. Send `com.atproto.space.createRecord`, `putRecord`, and `deleteRecord` through the authenticated user's PDS, then let committed stream events update the projection. Notify the UI only after the local transaction commits. This gives live writes and replay the same path into local state.

Retry temporary source outages without advancing the committed cursor, so consumption can resume from the last successful transaction. Stop and report malformed protocol or local persistence failures instead of treating them as endlessly retryable outages. Retrying does not repair corrupt input or a failed local write.

## 8. Recover visibility without losing private data

The archive retains canonical data while an author is deactivated. Here, canonical data means retained source records, as distinct from the filtered view currently served to consumers. Reactivation can make old records available again at their original sequence numbers rather than emitting each one as a new write.

A consumer that starts while an author is inactive can therefore advance its cursor beyond records it never received. A later active account event changes the visibility state, but cannot by itself restore that missing history. Recovery must retrieve those historical records before the app shows the author's contributions again.

A visibility fence blocks serving while recovery is incomplete. A shadow is a disposable projection built for recovery without replacing the serving projection yet. Persist author visibility and recovery state, including the lifecycle sequence and the author generation being recovered. This generation identifies the account state being rebuilt; it is separate from the OAuth grant generation used for authorization.

Apply visibility rules to every author whose records contribute to the view, including authors of moderation or position records that affect what appears or how it is ordered. Apply the same rules to protected blobs. Keep each author's fence until recovery for that author succeeds, so an image or a derived contribution cannot bypass the hidden state.

One safe recovery design uses a fixed replay boundary and checks the author state again before publication:

1. Keep the reactivated author hidden and capture the serving cursor C, the last committed projection position.
2. Capture only recovering author generations whose lifecycle sequence is at or below C, so the shadow does not recover a state beyond its replay boundary.
3. Build a disposable shadow from sequence zero through C without holding a database write transaction across network work, so replay does not hold write locks while waiting for downloads.
4. Observe newer account fences durably while keeping any normal-stream backlog bounded. New deactivations must remain effective while the shadow is being built.
5. Replace the captured authors' projected state with shadow state only if they remain active at the same captured generation. A newer lifecycle change must not be overwritten by older replay state.
6. Fold the queued events above C in order and commit their changes and cursor atomically.
7. Resume normal consumption and notify affected viewers after publication and the queued changes commit.

Leave other authors' canonical rows and blob references untouched. They can deactivate while replay is in progress, causing their records to disappear from the archive's serving view without becoming deleted data. A partial shadow must not discard their latest records or cached image bytes merely because it did not recover them.

If a persisted author generation has a lifecycle sequence ahead of C, keep its fence and consume normally until the cursor reaches that sequence. Reevaluate recovery eligibility after committed events rather than repeatedly starting an empty recovery that cannot yet reach the generation.

If recovery fails, discard the shadow while retaining the committed projection and its fences. Preserve catalogue metadata except where authoritative lifecycle changes require removal. A projection replay rebuilds record state; it must not replace user sessions, grants, or identity data.

Record deferred cleanup of dereferenced blob files durably, and keep files that surviving canonical rows or an active shadow still need. Retry cleanup after publication and at startup, even if no new stream event arrives. This separates safe publication from file deletion without losing cleanup work after a crash.

The archive delivers events at least once, and its live tail can expose an ordinary write before that write is durable in the archive. After a crash, the same content can arrive at a new sequence. The fold must handle that duplicate without creating a second visible record or skipping a required reset.

## 9. Serve viewers and protected blobs

The aggregate projection is backend data, not a viewer authorization decision. Apply the normal space policy to board pages, API reads, event subscriptions, and images. Never expose the archive directly as a browser endpoint: it combines data from spaces that a particular viewer may not be allowed to read.

Because the daemon archives record bytes but not blob bytes, the app fetches missing protected images separately. Obtain a viewer-authorized space credential and fetch through the viewer's access path. Keep that path separate from the backend delegation provider, whose authority to synchronize a space does not establish the viewer's access.

Before returning cached or fetched bytes, verify that a live record still references the CID and that author visibility permits serving it. After asynchronous work, repeat the applicable grant and reference decisions before publishing the response. Access or the reference can change while a download is in flight.

Use the requested space and author when checking the reference. A global CID-only lookup cannot authorize cached bytes, because finding those bytes elsewhere does not prove that this viewer can read them through this record. A cache hit changes where bytes come from, not who may receive them.

Suspension and deactivation are not confirmed deletion. Retain the canonical state required by the lifecycle and recovery rules, and delete unreferenced files only when no surviving reference or recovery state still protects them.

## 10. Start the app and daemon

Use Go 1.27.3 for this checkout, along with a compatible OAuth SDK and Spaces services for the app. Run the commands below from the repository root.

For a new installation, choose new data paths rather than reusing another installation's state. After deployment, retain the app projection and its matching archive across restarts. An old cursor belongs to that archive's sequence history, so do not attach it to a replacement archive. Do not delete existing data as an installation step.

Create the broker file once on a trusted host. The command preserves an existing file and restricts permissions when creating a new one:

```sh
(umask 077; test -e .jetstream-spaces-broker-token || openssl rand -hex 32 > .jetstream-spaces-broker-token)
export JETSTREAM_SPACES_BROKER_TOKEN_FILE="$PWD/.jetstream-spaces-broker-token"
export JETSTREAM_SPACES_PUBLIC_JETSTREAM_URL=https://jetstream.us-east.bsky.network/
```

Configure the app control client with the same trimmed secret bytes and `SyncURL: "http://127.0.0.1:3002"`. Configure the separate archive client to use that same private root. The broker secret must be a nonempty ASCII token whose bytes range from 33 through 126 inclusive. The daemon reads its secret file once at startup and rejects invalid secrets.

Start the daemon with its public origin. Configure the HTTPS proxy for both callback routes before authorization, so authorities can confirm registration:

```sh
go run ./cmd/jetstream-spaces \
  --notification-listen :3004 \
  --public-origin https://sync-notify.boards.example \
  --addr 127.0.0.1:3002 \
  --broker-token-file "$JETSTREAM_SPACES_BROKER_TOKEN_FILE" \
  --data-dir ./data/jetstream-spaces-example
```

The public account stream supplies account lifecycle events, not private space records. Protected reads use credentials obtained through the app's provider, so do not configure a daemon account password or `--pds` login.

Keep default backfill enabled when the UI needs existing records. `--relay-only` registers for notifications but omits historical backfill. Its first notified write starts that writer's retained history; it does not import every writer's current state. Notification registration alone is therefore not proof that an existing space's records are available.

Start the app's `Run` loop with the same shared secret. It reconnects if the daemon is not yet available. Use an HTTP or HTTPS root URL without credentials, paths, queries, or fragments for the app connection (for example `http://127.0.0.1:3002` on the same host, or `http://jetstream-spaces:3002` on a private container network). Keep the public notification root separate from the private root used for app control and archive access.

The WebSocket client does not follow redirects or use environment proxies, so configure its direct private target rather than relying on either mechanism. Of the daemon's listeners, publish only the notification listener through an HTTPS reverse proxy. For local HTTP upstream fixtures, use the explicit development-only `--allow-loopback-upstreams` flag, not a production configuration.

Protect the broker file and saved OAuth sessions. Do not log secrets, delegations, attestations, tokens, callback query parameters, or private keys, and never commit the broker file. Coordinate secret rotation and restart both processes after changing their secrets. Updating the file alone does not replace a secret already held in memory.


## 11. Report progress and test failure paths

Read `GET /xrpc/network.bsky.jetstream.spaces.getStatus` on the private daemon. Paginate with `limit` and the returned opaque `cursor` to inspect all sources. `knownSpaces` and `completedSpaces` are totals across sources, not counts for the current page.

Source import, authorization, account processing, and app consumption describe different kinds of progress. Keep these signals separate:

| Signal | Meaning |
| --- | --- |
| `archiveId` | Durable identity of this archive, available after source startup |
| Source `complete` | Default: the daemon backfilled current state. Relay-only: it registered for notifications. Deleted spaces also count as complete. |
| Source `authorization` | Current credential acquisition state or refusal |
| Source `credentialExpiresAt` | Expiry of a credential that is still held |
| Account `connected`, `receivedCursor`, `appliedCursor` | Public account connection and processing progress |
| Account `replayGapAt` | A gap whose recovery required checking accounts' present status |
| App projection cursor and error | The app consumer's local progress and failure state |

Keep account cursors as strings when reading status. A completed backfill describes an import, not current access. Similarly, failed credential acquisition does not mean that every credential is already unusable: a credential still held by the daemon can remain usable until expiry.

For a Go consumer, apply each batch and save `Batch.LastCursor()` in the same database transaction. Bind the saved cursor to `archiveId`. If the archive identity changes, rebuild the projection from the new archive. A saved event cursor records what the app applied. It does not prove that the app received all current source data.

Keep the app-wide status response private. Continue to authorize record access and blob downloads with the signed-in user's current permissions.

Before deployment, exercise the following cases to test the boundaries that normal startup and a successful write do not cover:

1. Refuse missing or incorrect broker credentials during the WebSocket upgrade.
2. Reject unmanaged spaces and malformed provider inputs.
3. Obtain fresh delegations without browser cookies and honor acquisition-local exclusions.
4. Exercise refresh, replacement consent, scope narrowing, logout, and stale save/delete races.
5. If your policy permits reader grants, end the owner's grant and continue through an eligible known reader.
6. End all eligible grants and retain data while authorization becomes unavailable.
7. Backfill an existing record and project a live update from a token-authenticated callback.
8. Restart the app and daemon without losing grants, data, or cursor progress.
9. Replay duplicate writes/deletes and interrupted reset replacements without cross-space damage.
10. Deactivate an author and verify that all contribution and blob effects are hidden from viewers without deleting state needed for recovery.
11. Start a fresh projection while inactive, then reactivate without another authored write.
12. Exercise deactivation during paused recovery without losing canonical state or cached bytes.
13. Apply confirmed account deletion and authority-confirmed space deletion without confusing them with authorization failure.

Use controlled OAuth, PDS, and authority fixtures with the real archive for repeatable integration tests. Exercise the actual WebSocket and callback listeners, not only mocks that replay copied messages, so the tests cover authentication and delivery as well as projection logic. Keep performance tests separate from correctness scenarios.

## Reference implementations

The [trailfeed demo](../demo/trailfeed/README.md) shows the current Go integration. Its [control adapter](../demo/trailfeed/sync.go) connects saved OAuth grants to `appclient`, and its [consumer](../demo/trailfeed/projection.go) maintains the activity projection. Treat its product policies as examples, not protocol requirements. The [app WebSocket protocol](APP_WEBSOCKET_PROTOCOL.md) specifies the contract for other languages, while the [Go runtime](../internal/core) and [Jetstream protocol documentation](../jetstream/README.md) describe archive behavior.

Every implementation still needs grant-generation checks, scoped projection keys, viewer access checks, and recovery fences. Changing the transport or client library does not replace those application policies.
