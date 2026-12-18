package core

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/atclient"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/jetstream-spaces/jetstream/archive"
	"github.com/bluesky-social/jetstream-spaces/protocol"
	"github.com/bluesky-social/jetstream-spaces/spaces"
	"github.com/golang-jwt/jwt/v5"
)

const (
	errUserNotAuthorized  = "AccountNotAuthorized"
	errAppNotAuthorized   = "AppNotAuthorized"
	errNotAuthorized      = "NotAuthorized"
	errInvalidDelegation  = "InvalidDelegationToken"
	errInvalidAttestation = "InvalidClientAttestation"
	errSpaceNotFound      = "SpaceNotFound"
	errSpaceDeleted       = "SpaceDeleted"
)

type registeredCredential struct {
	space                               *spaces.Space
	expiresAt, renewAt, notifyExpiresAt time.Time
}

type credentialLifetime struct {
	space  *spaces.Space
	ctx    context.Context
	retire context.CancelFunc
}

type worker struct {
	manager                     *Manager
	ref                         syntax.SpaceRef
	ctx                         context.Context
	cancel                      context.CancelFunc
	mu                          sync.Mutex
	acquiring                   sync.Mutex
	exchange                    sync.Mutex
	reconciling                 sync.Mutex
	registered                  registeredCredential
	lifetime                    *credentialLifetime
	maintenanceError            error
	authorization               string
	stops                       uint
	retry                       time.Time
	rejectedReplacement         bool
	forceFull                   bool
	authorityHost               string
	hintGeneration, appliedHint uint64
}

func jitteredDuration(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + rand.Float64()*0.4))
}

func renewalTime(now, expiry time.Time) time.Time {
	margin := min(expiry.Sub(now)/2, time.Minute)
	return expiry.Add(-jitteredDuration(margin))
}

func credentialExpiry(token string) (time.Time, error) {
	claims := &jwt.RegisteredClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil || claims.ExpiresAt == nil || !claims.ExpiresAt.After(time.Now()) {
		return time.Time{}, errors.New("issued credential JWT has no valid future exp")
	}
	return claims.ExpiresAt.Time, nil
}

func spaceDeleted(err error) bool { return apiErrorName(err) == errSpaceDeleted }
func apiErrorName(err error) string {
	if failure, ok := errors.AsType[*atclient.APIError](err); ok {
		return failure.Name
	}
	return ""
}
func httpStatus(err error) int {
	if failure, ok := errors.AsType[*atclient.APIError](err); ok {
		return failure.StatusCode
	}
	return 0
}
func minTime(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func authorizationStop(err error) bool {
	_, ok := errors.AsType[*AuthorizationError](err)
	return ok
}

func (m *Manager) providerResult(state string, start time.Time) {
	m.metrics.observeProvider(state, start)
}

func (w *worker) stop(state string) error {
	return w.stopFor(state, nil)
}

// hostCause describes why the space host refused: its error name, HTTP status
// and message, so an operator sees the cause (an expired client attestation, a
// clock skew, ...) and not only the state. The message is the host's text:
// shortened, on one line, and with anything shaped like a token (a JWT, a long
// opaque string) replaced, so no authorization material reaches the logs.
func hostCause(err error) []any {
	failure, ok := errors.AsType[*atclient.APIError](err)
	if !ok {
		if err == nil {
			return nil
		}
		return []any{"error", redactHostText(err.Error())}
	}
	attrs := []any{"host_error", failure.Name, "host_status", failure.StatusCode}
	if failure.Message != "" {
		attrs = append(attrs, "host_message", redactHostText(failure.Message))
	}
	return attrs
}

var tokenLike = regexp.MustCompile(`[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|[A-Za-z0-9_+/=-]{40,}`)

func redactHostText(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	text = tokenLike.ReplaceAllString(text, "[redacted]")
	if r := []rune(text); len(r) > 200 {
		text = string(r[:200]) + "…"
	}
	return text
}

// stopFor stops authorization in state; cause is the host's refusal, if any.
func (w *worker) stopFor(state string, cause error) error {
	failure := &AuthorizationError{State: state}
	w.mu.Lock()
	previous := w.authorization
	w.authorization = state
	w.maintenanceError = sourceFailure(failure)
	delay := min(5*time.Second<<min(w.stops, 7), 10*time.Minute)
	w.stops++
	w.retry = time.Now().Add(jitteredDuration(delay))
	due := minTime(w.retry, w.registered.expiresAt)
	retry := w.retry
	w.mu.Unlock()
	if previous == state || state == authStateProviderUnavailable || state == authStateAuthorityUnavailable {
		w.manager.log.Debug("space authorization failing", append([]any{"space", w.ref.String(), "state", state, "retry_at", retry}, hostCause(cause)...)...)
	} else {
		w.manager.log.Warn("space authorization stopped", append([]any{"space", w.ref.String(), "from", previous, "state", state, "retry_at", retry}, hostCause(cause)...)...)
	}
	w.manager.sourceError(w.ref, failure)
	w.manager.schedule(w.ref, due)
	return sourceFailure(failure)
}

// policyHidden reports whether getSpace failed because the host serves the
// policy only to authenticated callers (the lexicon requires auth as the space
// authority), so whether the space is publicly readable is unknown.
func policyHidden(err error) bool {
	switch status := httpStatus(err); {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return true
	}
	switch apiErrorName(err) {
	case "AuthMissing", "AuthenticationRequired", errNotAuthorized:
		return true
	}
	return false
}

func validAuthorization(value *Authorization, ref syntax.SpaceRef, excluded []string) bool {
	if value == nil || value.Space != ref || value.GrantID == "" || !utf8.ValidString(value.GrantID) || utf8.RuneCountInString(value.GrantID) > 256 || len(value.DelegationToken) > 8192 || len(value.ClientAttestation) > 8192 {
		return false
	}
	if slices.Contains(excluded, value.GrantID) {
		return false
	}
	expiry, err := credentialExpiry(value.DelegationToken)
	return err == nil && time.Until(expiry) >= 10*time.Second
}

// acquire owns each proof for exactly one exchange. No token or key survives a
// failed attempt; even a DID-refresh restart asks the app for fresh proofs.
func (w *worker) acquire(parent context.Context) (retErr error) {
	start := time.Now()
	attempted := false
	defer func() {
		if attempted {
			w.manager.metrics.observeAuthorization(start, retErr)
		}
	}()
	parent, cancelParent := context.WithCancel(parent)
	stopParent := context.AfterFunc(w.ctx, cancelParent)
	defer func() { stopParent(); cancelParent() }()
	w.exchange.Lock()
	defer w.exchange.Unlock()
	if err := parent.Err(); err != nil {
		return err
	}
	w.mu.Lock()
	current, failure, retry := w.registered, w.maintenanceError, w.retry
	w.mu.Unlock()
	now := time.Now()
	if now.Before(retry) && failure != nil {
		return failure
	}
	if current.space != nil && now.Before(current.renewAt) && now.Before(current.expiresAt) && failure == nil {
		return nil
	}
	attempted = true
	if err := w.manager.limitAcquisition(parent); err != nil {
		return err
	}
	w.mu.Lock()
	if w.registered.space != nil && time.Now().Before(w.registered.expiresAt) {
		w.authorization = authStateRenewing
	} else {
		w.authorization = authStatePending
	}
	w.mu.Unlock()
	// A publicly readable space needs no delegation, so the app is not asked.
	// Hosts may serve getSpace only to the space authority: when the policy is
	// hidden, try without a delegation first and fall back to the app if the
	// host refuses.
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	public, policyErr := w.manager.opts.Client.PublicRead(ctx, w.ref)
	cancel()
	if policyErr != nil && policyHidden(policyErr) {
		public = true
	}
	excluded := make([]string, 0, 5)
	invalid, notAuthorized, invalidDelegation, deleted, exchanges := 0, 0, 0, 0, 0
	for {
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		providerStart := time.Now()
		proof, err := &Authorization{Space: w.ref}, error(nil)
		if !public {
			proof, err = w.manager.opts.Authorization(ctx, AuthorizationRequest{Space: w.ref, ExcludeGrantIDs: slices.Clone(excluded)})
		}
		if err == nil {
			err = ctx.Err()
		}
		cancel()
		if parent.Err() != nil {
			return parent.Err()
		}
		if err != nil {
			if errors.Is(err, ErrInvalidProviderResponse) {
				invalid++
				if invalid < 3 {
					continue
				}
				return w.stop(authStateProviderInvalidResponse)
			}
			state := authStateProviderUnavailable
			if failure, ok := errors.AsType[*AuthorizationError](err); ok {
				switch failure.State {
				case authStateNoEligibleGrant, authStateInsufficientScope, authStateSpaceNotManaged, authStateProviderUnavailable, authStateProviderInvalidResponse:
					state = failure.State
				default:
					state = authStateProviderInvalidResponse
				}
			} else if apiFailure, ok := errors.AsType[*atclient.APIError](err); ok {
				switch {
				case apiFailure.StatusCode == http.StatusNotFound || apiFailure.StatusCode == http.StatusTooManyRequests || apiFailure.StatusCode >= 500:
					state = authStateProviderUnavailable
				default:
					switch apiFailure.Name {
					case protocol.CodeNoEligibleGrant:
						state = authStateNoEligibleGrant
					case protocol.CodeInsufficientScope:
						state = authStateInsufficientScope
					case protocol.CodeSpaceNotManaged:
						state = authStateSpaceNotManaged
					default:
						state = authStateProviderInvalidResponse
					}
				}
			}
			w.manager.providerResult(state, providerStart)
			return w.stop(state)
		}
		if !public {
			w.manager.providerResult("", providerStart)
		}
		if !public && (!validAuthorization(proof, w.ref, excluded) || !w.manager.consumeProof(proof)) {
			invalid++
			if invalid < 3 {
				continue
			}
			return w.stop(authStateProviderInvalidResponse)
		}
		key, err := atcrypto.GeneratePrivateKeyP256()
		if err != nil {
			return localFailureOf(err)
		}
		ctx, cancel = context.WithTimeout(parent, 30*time.Second)
		release, err := w.manager.authorityPermit(ctx, w.ref)
		if err != nil {
			cancel()
			if parent.Err() != nil {
				return parent.Err()
			}
			return w.stop(authStateAuthorityUnavailable)
		}
		authorityHost, hostErr := w.manager.opts.Client.ResolveSpaceHost(ctx, w.ref)
		if hostErr != nil {
			release()
			cancel()
			return w.stop(authStateAuthorityUnavailable)
		}
		exchangeStart := time.Now()
		credential, err := w.manager.opts.Client.ExchangeCredential(ctx, w.ref, proof.DelegationToken, key, spaces.CredentialExchangeOptions{ClientAttestation: optionalString(proof.ClientAttestation), Notify: &spaces.NotifyRegistration{Endpoint: w.manager.notification.origin, Token: w.manager.notificationToken(w.ref)}})
		w.manager.metrics.observeCredentialExchange(exchangeStart, err)
		w.manager.metrics.observeNotificationRegistration(exchangeStart, err)
		release()
		if err == nil {
			err = ctx.Err()
		}
		cancel()
		exchanges++
		if parent.Err() != nil {
			return parent.Err()
		}
		if err == nil {
			expiry, parseErr := credentialExpiry(credential.Token())
			if parseErr != nil {
				return w.stop(authStateCredentialInvalid)
			}
			w.mu.Lock()
			if err := w.ctx.Err(); err != nil {
				w.mu.Unlock()
				return err
			}
			renewal := w.registered.space != nil
			if renewal {
				w.rejectedReplacement = false
			}
			w.registered.space = w.manager.opts.Client.Space(w.ref, credential)
			lifetimeCtx, retire := context.WithCancel(context.Background())
			w.lifetime = &credentialLifetime{space: w.registered.space, ctx: lifetimeCtx, retire: retire}
			w.authorityHost = authorityHost
			w.registered.expiresAt = expiry
			w.registered.notifyExpiresAt = expiry
			if revision := credential.SpaceRevision(); revision != nil {
				w.hintGeneration++
			}
			renewAt := renewalTime(time.Now(), expiry)
			w.registered.renewAt = renewAt
			w.authorization = authStateAuthorized
			w.maintenanceError = nil
			w.retry = time.Time{}
			w.stops = 0
			w.mu.Unlock()
			if renewal {
				w.manager.log.Debug("space credential renewed", "space", w.ref.String(), "expires_at", expiry, "renew_at", renewAt)
			} else {
				w.manager.log.Debug("space credential acquired", "space", w.ref.String(), "expires_at", expiry, "renew_at", renewAt)
			}
			w.manager.sourceError(w.ref, nil)
			w.manager.schedule(w.ref, expiry)
			return nil
		}
		if errors.Is(err, spaces.ErrInvalidCredentialResponse) {
			return w.stop(authStateCredentialInvalid)
		}
		if public {
			// The host wants a delegation after all: fall back to app grants.
			// SpaceNotFound may stand in for a refusal.
			public = false
			switch status := httpStatus(err); {
			case status == http.StatusUnauthorized || status == http.StatusForbidden:
				continue
			}
			switch apiErrorName(err) {
			case errUserNotAuthorized, errAppNotAuthorized, errNotAuthorized, errInvalidDelegation, errSpaceNotFound:
				continue
			}
		}
		state, again := authStateAuthorityRefused, false
		switch apiErrorName(err) {
		case errUserNotAuthorized:
			state, again = authStateUserNotAuthorized, true
			excluded = append(excluded, proof.GrantID)
		case errAppNotAuthorized:
			state = authStateAppNotAuthorized
		case errNotAuthorized:
			state = authStateNotAuthorized
			notAuthorized++
			again = notAuthorized < 2
			excluded = append(excluded, proof.GrantID)
		case errInvalidDelegation:
			state = authStateDelegationInvalid
			invalidDelegation++
			again = invalidDelegation < 2
		case errInvalidAttestation:
			state = authStateAttestationInvalid
		case errSpaceNotFound:
			state = authStateSpaceNotFound
		case errSpaceDeleted:
			state = authStateSpaceDeleted
			deleted++
			if deleted == 1 {
				if err := w.manager.refreshDID(parent, w.ref.SpaceAuthority()); err != nil {
					return w.stop(authStateAuthorityUnavailable)
				}
				again = true
			} else {
				if err := w.manager.receipt(sourceReceipt{Space: w.ref, Deleted: true}); err != nil {
					return localFailureOf(err)
				}
			}
		default:
			status := httpStatus(err)
			if status == 0 || status == http.StatusTooManyRequests || status >= 500 {
				state = authStateAuthorityUnavailable
			}
		}
		if !again || exchanges >= 5 {
			return w.stopFor(state, err)
		}
	}
}

func (w *worker) maintain() (retErr error) {
	start := time.Now()
	defer func() { w.manager.metrics.observeMaintenance(start, retErr) }()
	return w.maintainContext(w.ctx)
}
func (w *worker) maintainContext(parent context.Context) error {
	w.acquiring.Lock()
	defer w.acquiring.Unlock()
	w.mu.Lock()
	current, retry, failure := w.registered, w.retry, w.maintenanceError
	w.mu.Unlock()
	now := time.Now()
	if now.Before(retry) {
		if current.space != nil && now.Before(current.renewAt) {
			return nil
		}
		return failure
	}
	if current.space == nil || !now.Before(current.renewAt) || failure != nil {
		if err := w.acquire(parent); err != nil {
			return err
		}
	}
	w.mu.Lock()
	due := w.registered.renewAt
	registered := w.registered.notifyExpiresAt.After(time.Now())
	w.mu.Unlock()
	w.manager.schedule(w.ref, due)
	if registered && w.manager.opts.RelayOnly {
		w.manager.relayRegistered(w)
	}

	return nil
}

// relayRegistered records relay-only source completion: notification
// registration with the space authority succeeded during this run. Like a
// finished backfill in full mode, it records past progress, not current access.
func (m *Manager) relayRegistered(w *worker) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.workers[w.ref] == w && !m.deletedSpaces[w.ref] {
		m.setCompleteLocked(w.ref, true)
	}
}

// operationContext is synchronous and single-flight, not a goroutine per space.
// Aging handles stop new work; captured requests retain their actual expiry.
func (w *worker) operationContext(parent context.Context) (*spaces.Space, context.Context, context.CancelFunc, error) {
	if err := w.prepareOperation(parent); err != nil {
		return nil, nil, nil, err
	}
	w.mu.Lock()
	current, lifetime := w.registered, w.lifetime
	w.mu.Unlock()
	ctx, cancel := w.requestContext(parent, current, lifetime)
	return current.space, ctx, cancel, nil
}

func (w *worker) prepareOperation(parent context.Context) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if err := w.ctx.Err(); err != nil {
		return err
	}
	w.mu.Lock()
	previousHost := w.authorityHost
	w.mu.Unlock()
	if previousHost != "" {
		host, err := w.manager.opts.Client.ResolveSpaceHost(parent, w.ref)
		if err != nil {
			return sourceFailure(err)
		}
		if host != previousHost {
			w.mu.Lock()
			w.registered.renewAt = time.Time{}
			w.forceFull = true
			w.mu.Unlock()
		}
	}
	w.mu.Lock()
	current := w.registered
	w.mu.Unlock()
	now := time.Now()
	if current.space == nil || !now.Before(current.renewAt) {
		if err := w.maintainContext(parent); err != nil {
			return err
		}
		w.mu.Lock()
		current = w.registered
		w.mu.Unlock()
	}
	if current.space == nil || !time.Now().Before(current.expiresAt) {
		return sourceFailure(&AuthorizationError{State: authStateCredentialInvalid})
	}
	return nil
}

func (w *worker) requestContext(parent context.Context, current registeredCredential, lifetime *credentialLifetime) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithDeadline(parent, minTime(time.Now().Add(time.Minute), current.expiresAt))
	stopWorker := context.AfterFunc(w.ctx, cancel)
	var stopHandle func() bool
	if lifetime != nil && lifetime.space == current.space {
		if lifetime.ctx.Err() != nil {
			cancel()
		} else {
			stopHandle = context.AfterFunc(lifetime.ctx, cancel)
		}
	}
	return ctx, func() {
		stopWorker()
		if stopHandle != nil {
			stopHandle()
		}
		cancel()
	}
}

// readCredential also serves registration, while acquire is already locked, so
// it captures a published handle without recursively entering maintenance.
func readCredential[T any](w *worker, parent context.Context, did syntax.DID, call func(*spaces.Space, context.Context) (T, error)) (T, error) {
	var zero T
	refreshed := false
	for {
		w.mu.Lock()
		current, lifetime := w.registered, w.lifetime
		w.mu.Unlock()
		if current.space == nil {
			if err := w.acquire(parent); err != nil {
				return zero, err
			}
			continue
		}
		ctx, cancel := w.requestContext(parent, current, lifetime)
		release, err := w.manager.readPermit(ctx, w.ref, did)
		if err != nil {
			cancel()
			return zero, err
		}
		value, err := call(current.space, ctx)
		if err == nil {
			err = ctx.Err()
		}
		release()
		cancel()
		if did == "" && spaceDeleted(err) {
			if !refreshed {
				if err := w.manager.refreshDID(parent, w.ref.SpaceAuthority()); err != nil {
					return zero, err
				}
				refreshed = true
				continue
			}
			if err := w.manager.receipt(sourceReceipt{Space: w.ref, Deleted: true}); err != nil {
				return zero, localFailureOf(err)
			}
		}
		if httpStatus(err) != http.StatusUnauthorized {
			if failure, ok := errors.AsType[*atclient.APIError](err); ok {
				name := ""
				if failure.Name == errSpaceDeleted || failure.Name == "RepoNotFound" {
					name = failure.Name
				}
				err = &atclient.APIError{StatusCode: failure.StatusCode, Name: name}
			}
			return value, err
		}
		if lifetime != nil && lifetime.space == current.space {
			lifetime.retire()
		}
		if err := w.reject(parent, current.space); err != nil {
			return zero, err
		}
	}
}

func (w *worker) reject(ctx context.Context, handle *spaces.Space) error {
	w.mu.Lock()
	if w.registered.space != handle {
		w.mu.Unlock()
		return nil
	}
	w.manager.metrics.credentialRejected()
	second := w.rejectedReplacement
	if w.lifetime != nil {
		w.lifetime.retire()
		w.lifetime = nil
	}
	w.registered.space = nil
	w.registered.expiresAt = time.Time{}
	w.registered.renewAt = time.Time{}
	w.rejectedReplacement = !second
	if !second {
		w.maintenanceError = nil
		w.retry = time.Time{}
	}
	w.mu.Unlock()
	w.manager.log.Warn("space credential rejected", "space", w.ref.String(), "replacement", second)
	if second {
		return w.stop(authStateCredentialRejected)
	}
	// Called from maintainContext for registration too; its acquisition lock is
	// already held. All callers serialize reject through the handle generation.
	return w.acquire(ctx)
}

func (w *worker) inventory(parent context.Context) (map[syntax.DID]spaces.WriterInfo, error) {
	repos, _, err := w.inventorySince(parent, nil)
	return repos, err
}
func (w *worker) inventorySince(parent context.Context, since *string) (result map[syntax.DID]spaces.WriterInfo, revision string, retErr error) {
	defer func() { retErr = sourceFailure(retErr) }()
	repos := make(map[syntax.DID]spaces.WriterInfo)
	seen := make(map[string]bool)
	cursor := since
	limit := int64(1000)
	for {
		if err := w.prepareOperation(parent); err != nil {
			return nil, "", err
		}
		page, err := readCredential(w, parent, "", func(space *spaces.Space, ctx context.Context) (*spaces.WriterPage, error) {
			return space.ListWriters(ctx, spaces.ListWritersOptions{Cursor: cursor, Limit: &limit})
		})
		if err != nil {
			return nil, "", err
		}
		w.manager.metrics.inventoryPage(len(page.Repos))
		for _, repo := range page.Repos {
			previous, exists := repos[repo.Author]
			if !exists || repo.SpaceRev > previous.SpaceRev {
				repos[repo.Author] = repo
			}
			if repo.SpaceRev.String() > revision {
				revision = repo.SpaceRev.String()
			}
		}
		if page.Cursor == nil {
			return repos, revision, nil
		}
		if seen[*page.Cursor] {
			return nil, "", errors.New("authority repeated opaque pagination cursor")
		}
		seen[*page.Cursor] = true
		cursor = page.Cursor
	}
}

func (w *worker) reconcile(parent context.Context, sink *archive.Sink) error {
	w.reconciling.Lock()
	defer w.reconciling.Unlock()
	relay := w.manager.opts.RelayOnly
	if relay {
		// Every relayed space keeps its registration current, but a current
		// registration needs no credential. Only spaces that already relay a
		// writer need inventory or any further credential use.
		w.mu.Lock()
		renew := w.registered.renewAt
		w.mu.Unlock()
		if !time.Now().Before(renew) {
			if err := w.maintainContext(parent); err != nil {
				return err
			}
		}
		heads, err := w.manager.state.Scan([]byte(spacePrefix(w.ref) + "heads/"))
		if err != nil {
			return localFailureOf(err)
		}
		if len(heads) == 0 {
			return nil
		}
	}
	var since *string
	full := true
	if w.manager.state != nil {
		raw, exists, err := w.manager.state.Get([]byte(spacePrefix(w.ref) + "inventory"))
		if err != nil {
			return localFailureOf(err)
		}
		if exists {
			var checkpoint inventoryCheckpoint
			if err := checkpoint.decode(raw); err != nil {
				return localFailureOf(err)
			}
			w.mu.Lock()
			forceFull := w.forceFull
			w.mu.Unlock()
			if !forceFull && time.Since(checkpoint.Full) < min(w.manager.opts.FullInventoryInterval, 72*time.Hour) && checkpoint.Revision != "" && time.Since(syntax.TID(checkpoint.Revision).Time()) < 72*time.Hour {
				full = false
				since = &checkpoint.Revision
			}
		}
	}
	inventoryStart := time.Now()
	current, revision, err := w.inventorySince(parent, since)
	w.manager.metrics.observeInventory(full, inventoryStart, err)
	if err != nil {
		return err
	}
	w.manager.log.Debug("space inventory complete", "space", w.ref.String(), "full", full, "repos", len(current), "revision", revision, "duration", time.Since(inventoryStart))
	if full {
		prior, err := w.manager.state.Scan([]byte(spacePrefix(w.ref) + "heads/"))
		if err != nil {
			return err
		}
		for _, row := range prior {
			did, err := syntax.ParseDID(string(row.Value))
			if err != nil {
				return err
			}
			head, err := w.head(did)
			if err != nil {
				return err
			}
			if head == nil {
				return errors.New("author lookup index has no applied head")
			}
			if info, present := current[head.Author]; !present || info.Removed {
				if err := w.manager.removeRepo(parent, sink, w.ref, head.Author, "authorityInventoryWithdrawn", head.Rev, nil); err != nil {
					return err
				}
			}
		}
	}
	var failures []error
	for did, info := range current {
		if info.Removed {
			head, err := w.head(did)
			if err != nil {
				return err
			}
			if head != nil {
				if err := w.manager.removeRepo(parent, sink, w.ref, did, "authorityInventoryWithdrawn", head.Rev, nil); err != nil {
					return err
				}
			}
			continue
		}
		if !w.manager.allowed(w.ref, did, w) {
			continue
		}
		head, err := w.head(did)
		if err != nil {
			return err
		}
		if head != nil && head.Rev == info.RepoRev.String() && head.Hash == info.Data {
			continue
		}
		if head == nil && relay {
			// Relay-only never snapshots a writer proactively; its first
			// token callback and authority writer-set check do.
			continue
		}
		if err := w.refresh(parent, sink, did, nil); err != nil {
			failures = append(failures, err)
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if err := w.saveInventory(parent, sink, full, revision); err != nil {
		return err
	}
	if full {
		w.mu.Lock()
		w.forceFull = false
		w.mu.Unlock()
	}
	return nil
}

// A deletion answer is available even without a user's OAuth session. A token
// callback alone cannot authorize deleting retained records.
func (w *worker) confirmSpaceDeletion(ctx context.Context) (bool, error) {
	for attempt := range 2 {
		key, err := atcrypto.GeneratePrivateKeyP256()
		if err != nil {
			return false, localFailureOf(err)
		}
		request, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, err = w.manager.opts.Client.ExchangeCredential(request, w.ref, "", key, spaces.CredentialExchangeOptions{})
		cancel()
		if !spaceDeleted(err) {
			switch apiErrorName(err) {
			case errUserNotAuthorized, errAppNotAuthorized, errNotAuthorized, errInvalidDelegation, errInvalidAttestation, errSpaceNotFound:
				return false, nil
			}
			if err != nil {
				return false, sourceFailure(err)
			}
			return false, nil
		}
		if attempt == 0 {
			if err := w.manager.refreshDID(ctx, w.ref.SpaceAuthority()); err != nil {
				return false, err
			}
			continue
		}
		if err := w.manager.receipt(sourceReceipt{Space: w.ref, Deleted: true}); err != nil {
			return false, localFailureOf(err)
		}
		return true, nil
	}
	return false, nil
}
