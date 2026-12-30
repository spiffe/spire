package manager

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/cryptoutil"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/server/ca"
	"github.com/spiffe/spire/pkg/server/catalog"
	"github.com/spiffe/spire/proto/private/server/journal"
	"github.com/spiffe/spire/proto/spire/common"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type SlotPosition int

const (
	CurrentX509CASlot SlotPosition = iota
	NextX509CASlot
	CurrentJWTKeySlot
	NextJWTKeySlot
	CurrentWITKeySlot
	NextWITKeySlot
)

type Slot interface {
	KmKeyID() string
	IsEmpty() bool
	Reset()
	ShouldPrepareNext(now time.Time) bool
	ShouldActivateNext(now time.Time) bool
	Status() journal.Status
	UpstreamAuthorityID() string
	AuthorityID() string
	// TODO: This will be removed as part of #5390
	PublicKey() crypto.PublicKey
	NotAfter() time.Time
}

type SlotLoader struct {
	TrustDomain spiffeid.TrustDomain

	Log            logrus.FieldLogger
	Dir            string
	Catalog        catalog.Catalog
	UpstreamClient *ca.UpstreamClient
}

func (s *SlotLoader) load(ctx context.Context) (*Journal, map[SlotPosition]Slot, error) {
	log := s.Log

	jc := &journalConfig{
		cat: s.Catalog,
		log: log,
	}

	// Load the journal and see if we can figure out the next and current
	// X509CA and JWTKey entries, if any.
	loadedJournal, err := LoadJournal(ctx, jc)
	if err != nil {
		return nil, nil, err
	}

	entries := loadedJournal.getEntries()

	log.WithFields(logrus.Fields{
		telemetry.X509CAs: len(entries.X509CAs),
		telemetry.JWTKeys: len(entries.JwtKeys),
		telemetry.WITKeys: len(entries.WitKeys),
	}).Info("Journal loaded")

	// filter out local JwtKeys and X509CAs that do not exist in the database bundle
	entries.JwtKeys, entries.X509CAs, entries.WitKeys, err = s.filterInvalidEntries(ctx, entries)
	if err != nil {
		return nil, nil, err
	}

	currentX509CA, nextX509CA, migratedX509CAExpirations, err := s.getX509CASlots(ctx, entries.X509CAs)
	if err != nil {
		return nil, nil, err
	}

	if len(migratedX509CAExpirations) > 0 {
		if err := loadedJournal.UpdateX509CAExpirations(ctx, migratedX509CAExpirations); err != nil {
			return nil, nil, fmt.Errorf("unable to persist effective X509 CA expirations: %w", err)
		}
	}

	currentJWTKey, nextJWTKey, err := s.getJWTKeysSlots(ctx, entries.JwtKeys)
	if err != nil {
		return nil, nil, err
	}

	currentWITKey, nextWITKey, err := s.getWITKeysSlots(ctx, entries.WitKeys)
	if err != nil {
		return nil, nil, err
	}

	slots := make(map[SlotPosition]Slot)
	if currentX509CA != nil {
		slots[CurrentX509CASlot] = currentX509CA
	}

	if nextX509CA != nil {
		slots[NextX509CASlot] = nextX509CA
	}

	if currentJWTKey != nil {
		slots[CurrentJWTKeySlot] = currentJWTKey
	}

	if nextJWTKey != nil {
		slots[NextJWTKeySlot] = nextJWTKey
	}

	if currentWITKey != nil {
		slots[CurrentWITKeySlot] = currentWITKey
	}

	if nextWITKey != nil {
		slots[NextWITKeySlot] = nextWITKey
	}

	return loadedJournal, slots, nil
}

// getX509CASlots returns X509CA slots based on the status of the slots.
// - If all the statuses are unknown, the two most recent slots are returned.
// - Active entry is returned on current slot if set.
// - The most recent Prepared or Old entry is returned on next slot.
func (s *SlotLoader) getX509CASlots(ctx context.Context, entries []*journal.X509CAEntry) (*x509CASlot, *x509CASlot, map[string]time.Time, error) {
	var current *x509CASlot
	var next *x509CASlot
	migratedExpirations := make(map[string]time.Time)

	// Search from oldest
	for _, entry := range slices.Backward(entries) {
		wasEffective := entry.NotAfterIsEffective
		slot, err := s.tryLoadX509CASlotFromEntry(ctx, entry)
		if err != nil {
			return nil, nil, nil, err
		}
		if !wasEffective && entry.NotAfterIsEffective {
			migratedExpirations[string(entry.Certificate)] = time.Unix(entry.NotAfter, 0).UTC()
		}

		// Unable to load slot
		// TODO: the previous implementation analyzed only the last two entries,
		// and if those slots were empty, we created new slots.
		// Now we iterate through all the file, to try to get a useful slot.
		// Maybe there is room for improvement here, by just verifying if the
		// bundle is not expired?
		if slot == nil {
			continue
		}

		switch slot.Status() {
		// ACTIVE entry must go into current slot
		case journal.Status_ACTIVE:
			current = slot

		// Set OLD or PREPARED as next slot
		// Get the newest, since Prepared entry must always be located before an Old entry
		default:
			if next == nil {
				next = slot
			}
		}

		// If both are set finish iteration
		if next != nil && current != nil {
			break
		}
	}

	switch {
	case current != nil:
		// current is set, complete next if required
		if next == nil {
			next = newX509CASlot(otherSlotID(current.id))
		}
	case next != nil:
		// next is set but not current. swap them and initialize next with an empty slot.
		current, next = next, newX509CASlot(otherSlotID(next.id))
	default:
		// neither are set. initialize them with empty slots.
		current = newX509CASlot("A")
		next = newX509CASlot("B")
	}

	return current, next, migratedExpirations, nil
}

// getJWTKeysSlots returns JWTKey slots based on the status of the slots.
// - If all status are unknown, choose the two newest on the list
// - Active entry is returned on current if set
// - Newest Prepared or Old entry is returned on next
func (s *SlotLoader) getJWTKeysSlots(ctx context.Context, entries []*journal.JWTKeyEntry) (*jwtKeySlot, *jwtKeySlot, error) {
	var current *jwtKeySlot
	var next *jwtKeySlot

	// Search from oldest
	for _, entry := range slices.Backward(entries) {
		slot, err := s.tryLoadJWTKeySlotFromEntry(ctx, entry)
		if err != nil {
			return nil, nil, err
		}

		// Unable to load slot
		// TODO: the previous implementation analyzed only the last two entries,
		// and if those slots were empty, we created new slots.
		// Now we iterate through all the file, to try to get a useful slot.
		// Maybe there is room for improvement here, by just verifying if the
		// bundle is not expired?
		if slot == nil {
			continue
		}

		switch slot.Status() {
		// ACTIVE entry must go into current slot
		case journal.Status_ACTIVE:
			current = slot

		// Set OLD or PREPARED as next slot
		// Get the newest, since Prepared entry must always be located before an Old entry
		default:
			if next == nil {
				next = slot
			}
		}

		// If both are set finish iteration
		if next != nil && current != nil {
			break
		}
	}

	switch {
	case current != nil:
		// current is set, complete next if required
		if next == nil {
			next = newJWTKeySlot(otherSlotID(current.id))
		}
	case next != nil:
		// next is set but not current. swap them and initialize next with an empty slot.
		current, next = next, newJWTKeySlot(otherSlotID(next.id))
	default:
		// neither are set. initialize them with empty slots.
		current = newJWTKeySlot("A")
		next = newJWTKeySlot("B")
	}

	return current, next, nil
}

// getWITKeysSlots returns WITKey slots based on the status of the slots.
// - If all status are unknown, choose the two newest on the list
// - Active entry is returned on current if set
// - Newest Prepared or Old entry is returned on next
func (s *SlotLoader) getWITKeysSlots(ctx context.Context, entries []*journal.WITKeyEntry) (*witKeySlot, *witKeySlot, error) {
	var current *witKeySlot
	var next *witKeySlot

	// Search from oldest
	for _, entry := range slices.Backward(entries) {
		slot, err := s.tryLoadWITKeySlotFromEntry(ctx, entry)
		if err != nil {
			return nil, nil, err
		}

		// Unable to load slot
		// TODO: the previous implementation analyzed only the last two entries,
		// and if those slots were empty, we created new slots.
		// Now we iterate through all the file, to try to get a useful slot.
		// Maybe there is room for improvement here, by just verifying if the
		// bundle is not expired?
		if slot == nil {
			continue
		}

		switch slot.Status() {
		// ACTIVE entry must go into current slot
		case journal.Status_ACTIVE:
			current = slot

		// Set OLD or PREPARED as next slot
		// Get the newest, since Prepared entry must always be located before an Old entry
		default:
			if next == nil {
				next = slot
			}
		}

		// If both are set finish iteration
		if next != nil && current != nil {
			break
		}
	}

	switch {
	case current != nil:
		// current is set, complete next if required
		if next == nil {
			next = newWITKeySlot(otherSlotID(current.id))
		}
	case next != nil:
		// next is set but not current. swap them and initialize next with an empty slot.
		current, next = next, newWITKeySlot(otherSlotID(next.id))
	default:
		// neither are set. initialize them with empty slots.
		current = newWITKeySlot("A")
		next = newWITKeySlot("B")
	}

	return current, next, nil
}

// filterInvalidEntries takes in a set of journal entries, and removes entries that represent signing keys
// that do not appear in the bundle from the datastore. This prevents SPIRE from entering strange
// and inconsistent states as a result of key mismatch following things like database restore,
// disk/journal manipulation, etc.
//
// If we find such a discrepancy, removing the entry from the journal prior to beginning signing
// operations prevents us from using a signing key that consumers may not be able to validate.
// Instead, we'll rotate into a new one.
func (s *SlotLoader) filterInvalidEntries(ctx context.Context, entries *journal.Entries) ([]*journal.JWTKeyEntry, []*journal.X509CAEntry, []*journal.WITKeyEntry, error) {
	bundle, err := s.fetchOptionalBundle(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	if bundle == nil {
		return entries.JwtKeys, entries.X509CAs, entries.WitKeys, nil
	}

	filteredEntriesJwtKeys := []*journal.JWTKeyEntry{}
	for _, entry := range entries.GetJwtKeys() {
		if containsJwkSigningKeyID(bundle.JwtSigningKeys, entry.Kid) {
			filteredEntriesJwtKeys = append(filteredEntriesJwtKeys, entry)
			continue
		}
	}

	filteredEntriesWitKeys := []*journal.WITKeyEntry{}
	for _, entry := range entries.GetWitKeys() {
		if containsJwkSigningKeyID(bundle.WitSigningKeys, entry.Kid) {
			filteredEntriesWitKeys = append(filteredEntriesWitKeys, entry)
			continue
		}
	}

	// If we have an upstream authority then we're not recovering a root CA, so we do
	// not expect to find our CA certificate in the bundle. Simply proceed.
	if s.UpstreamClient != nil {
		return filteredEntriesJwtKeys, entries.X509CAs, filteredEntriesWitKeys, nil
	}

	filteredEntriesX509CAs := []*journal.X509CAEntry{}

	for _, entry := range entries.GetX509CAs() {
		if containsX509CA(bundle.RootCas, entry.Certificate) {
			filteredEntriesX509CAs = append(filteredEntriesX509CAs, entry)
			continue
		}
	}

	return filteredEntriesJwtKeys, filteredEntriesX509CAs, filteredEntriesWitKeys, nil
}

func (s *SlotLoader) fetchOptionalBundle(ctx context.Context) (*common.Bundle, error) {
	ds := s.Catalog.GetDataStore()
	bundle, err := ds.FetchBundle(ctx, s.TrustDomain.IDString())
	if err != nil {
		return nil, err
	}
	return bundle, nil
}

func (s *SlotLoader) tryLoadX509CASlotFromEntry(ctx context.Context, entry *journal.X509CAEntry) (*x509CASlot, error) {
	slot, badReason, err := s.loadX509CASlotFromEntry(ctx, entry)
	if err != nil {
		s.Log.WithError(err).WithFields(logrus.Fields{
			telemetry.Slot:                entry.SlotId,
			telemetry.IssuedAt:            time.Unix(entry.IssuedAt, 0),
			telemetry.Status:              entry.Status,
			telemetry.LocalAuthorityID:    entry.AuthorityId,
			telemetry.UpstreamAuthorityID: entry.UpstreamAuthorityId,
		}).Error("X509CA slot failed to load")
		return nil, err
	}
	if badReason != "" {
		s.Log.WithError(errors.New(badReason)).WithFields(logrus.Fields{
			telemetry.Slot:                entry.SlotId,
			telemetry.IssuedAt:            time.Unix(entry.IssuedAt, 0),
			telemetry.Status:              entry.Status,
			telemetry.LocalAuthorityID:    entry.AuthorityId,
			telemetry.UpstreamAuthorityID: entry.UpstreamAuthorityId,
		}).Warn("X509CA slot unusable")
		return nil, nil
	}
	return slot, nil
}

func (s *SlotLoader) loadX509CASlotFromEntry(ctx context.Context, entry *journal.X509CAEntry) (*x509CASlot, string, error) {
	if entry.SlotId == "" {
		return nil, "no slot id", nil
	}
	if entry.GetNotAfter() < time.Now().Unix() {
		return nil, "slot expired", nil
	}

	cert, err := x509.ParseCertificate(entry.Certificate)
	if err != nil {
		return nil, "", fmt.Errorf("unable to parse CA certificate: %w", err)
	}

	var upstreamChain []*x509.Certificate
	for _, certDER := range entry.UpstreamChain {
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			return nil, "", fmt.Errorf("unable to parse upstream chain certificate: %w", err)
		}
		upstreamChain = append(upstreamChain, cert)
	}

	notAfter := cert.NotAfter
	if len(upstreamChain) > 0 {
		notAfter = time.Unix(entry.NotAfter, 0).UTC()
		if !entry.NotAfterIsEffective {
			if effectiveNotAfter, err := s.reconstructEffectiveX509CAExpiry(ctx, entry, cert, upstreamChain); err != nil {
				s.Log.WithError(err).WithFields(logrus.Fields{
					telemetry.Slot:                  entry.SlotId,
					telemetry.CertificateExpiration: notAfter,
				}).Warn("Unable to reconstruct effective X509 CA expiration; using stored expiration")
			} else {
				notAfter = effectiveNotAfter
				entry.NotAfter = effectiveNotAfter.Unix()
				entry.NotAfterIsEffective = true
			}
		}
	}
	if notAfter.Before(time.Now()) {
		return nil, "slot expired", nil
	}

	signer, err := s.makeSigner(ctx, x509CAKmKeyID(entry.SlotId))
	if err != nil {
		return nil, "", err
	}

	switch {
	case signer == nil:
		return nil, "no key manager key", nil
	case !publicKeyEqual(cert.PublicKey, signer.Public()):
		return nil, "public key does not match key manager key", nil
	}

	x509CA := &ca.X509CA{
		Signer:        signer,
		Certificate:   cert,
		UpstreamChain: upstreamChain,
		NotAfter:      notAfter,
	}

	return &x509CASlot{
		id:                  entry.SlotId,
		issuedAt:            time.Unix(entry.IssuedAt, 0),
		x509CA:              x509CA,
		status:              entry.Status,
		authorityID:         entry.AuthorityId,
		upstreamAuthorityID: entry.UpstreamAuthorityId,
		publicKey:           signer.Public(),
		notAfter:            notAfter,
	}, "", nil
}

func (s *SlotLoader) reconstructEffectiveX509CAExpiry(ctx context.Context, entry *journal.X509CAEntry, cert *x509.Certificate, upstreamChain []*x509.Certificate) (time.Time, error) {
	bundle, err := s.fetchOptionalBundle(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if bundle == nil {
		return time.Time{}, errors.New("bundle not found")
	}

	roots := x509.NewCertPool()
	for _, root := range bundle.RootCas {
		candidate, err := x509.ParseCertificate(root.DerBytes)
		if err != nil {
			return time.Time{}, fmt.Errorf("unable to parse bundle root: %w", err)
		}
		if !bytes.Equal(candidate.Raw, cert.Raw) {
			roots.AddCert(candidate)
		}
	}

	intermediates := x509.NewCertPool()
	for _, intermediate := range upstreamChain {
		if !bytes.Equal(intermediate.Raw, cert.Raw) {
			intermediates.AddCert(intermediate)
		}
	}

	verificationTime := time.Unix(entry.IssuedAt, 0)
	if verificationTime.Before(cert.NotBefore) {
		verificationTime = cert.NotBefore
	}
	verifiedChains, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   verificationTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("unable to verify stored X509 CA chain: %w", err)
	}
	return ca.EffectiveX509ChainExpiry(verifiedChains), nil
}

func (s *SlotLoader) tryLoadJWTKeySlotFromEntry(ctx context.Context, entry *journal.JWTKeyEntry) (*jwtKeySlot, error) {
	slot, badReason, err := s.loadJWTKeySlotFromEntry(ctx, entry)
	if err != nil {
		s.Log.WithError(err).WithFields(logrus.Fields{
			telemetry.Slot:             entry.SlotId,
			telemetry.IssuedAt:         time.Unix(entry.IssuedAt, 0),
			telemetry.Status:           entry.Status,
			telemetry.LocalAuthorityID: entry.AuthorityId,
		}).Error("JWT key slot failed to load")
		return nil, err
	}
	if badReason != "" {
		s.Log.WithError(errors.New(badReason)).WithFields(logrus.Fields{
			telemetry.Slot:             entry.SlotId,
			telemetry.IssuedAt:         time.Unix(entry.IssuedAt, 0),
			telemetry.Status:           entry.Status,
			telemetry.LocalAuthorityID: entry.AuthorityId,
		}).Warn("JWT key slot unusable")
		return nil, nil
	}
	return slot, nil
}

func (s *SlotLoader) loadJWTKeySlotFromEntry(ctx context.Context, entry *journal.JWTKeyEntry) (*jwtKeySlot, string, error) {
	if entry.SlotId == "" {
		return nil, "no slot id", nil
	}

	if entry.GetNotAfter() < time.Now().Unix() {
		return nil, "slot expired", nil
	}

	publicKey, err := x509.ParsePKIXPublicKey(entry.PublicKey)
	if err != nil {
		return nil, "", err
	}

	signer, err := s.makeSigner(ctx, jwtKeyKmKeyID(entry.SlotId))
	if err != nil {
		return nil, "", err
	}

	switch {
	case signer == nil:
		return nil, "no key manager key", nil
	case !publicKeyEqual(publicKey, signer.Public()):
		return nil, "public key does not match key manager key", nil
	}

	return &jwtKeySlot{
		id:       entry.SlotId,
		issuedAt: time.Unix(entry.IssuedAt, 0),
		jwtKey: &ca.JWTKey{
			Signer:   signer,
			NotAfter: time.Unix(entry.NotAfter, 0),
			Kid:      entry.Kid,
		},
		status:      entry.Status,
		authorityID: entry.AuthorityId,
		notAfter:    time.Unix(entry.NotAfter, 0),
	}, "", nil
}

func (s *SlotLoader) tryLoadWITKeySlotFromEntry(ctx context.Context, entry *journal.WITKeyEntry) (*witKeySlot, error) {
	slot, badReason, err := s.loadWITKeySlotFromEntry(ctx, entry)
	if err != nil {
		s.Log.WithError(err).WithFields(logrus.Fields{
			telemetry.Slot:             entry.SlotId,
			telemetry.IssuedAt:         time.Unix(entry.IssuedAt, 0),
			telemetry.Status:           entry.Status,
			telemetry.LocalAuthorityID: entry.AuthorityId,
		}).Error("WIT key slot failed to load")
		return nil, err
	}
	if badReason != "" {
		s.Log.WithError(errors.New(badReason)).WithFields(logrus.Fields{
			telemetry.Slot:             entry.SlotId,
			telemetry.IssuedAt:         time.Unix(entry.IssuedAt, 0),
			telemetry.Status:           entry.Status,
			telemetry.LocalAuthorityID: entry.AuthorityId,
		}).Warn("WIT key slot unusable")
		return nil, nil
	}
	return slot, nil
}

func (s *SlotLoader) loadWITKeySlotFromEntry(ctx context.Context, entry *journal.WITKeyEntry) (*witKeySlot, string, error) {
	if entry.SlotId == "" {
		return nil, "no slot id", nil
	}

	if entry.GetNotAfter() < time.Now().Unix() {
		return nil, "slot expired", nil
	}

	publicKey, err := x509.ParsePKIXPublicKey(entry.PublicKey)
	if err != nil {
		return nil, "", err
	}

	signer, err := s.makeSigner(ctx, witKeyKmKeyID(entry.SlotId))
	if err != nil {
		return nil, "", err
	}

	switch {
	case signer == nil:
		return nil, "no key manager key", nil
	case !publicKeyEqual(publicKey, signer.Public()):
		return nil, "public key does not match key manager key", nil
	}

	return &witKeySlot{
		id:       entry.SlotId,
		issuedAt: time.Unix(entry.IssuedAt, 0),
		witKey: &ca.WITKey{
			Signer:   signer,
			NotAfter: time.Unix(entry.NotAfter, 0),
			Kid:      entry.Kid,
		},
		status:      entry.Status,
		authorityID: entry.AuthorityId,
		notAfter:    time.Unix(entry.NotAfter, 0),
	}, "", nil
}

func (s *SlotLoader) makeSigner(ctx context.Context, keyID string) (crypto.Signer, error) {
	km := s.Catalog.GetKeyManager()

	key, err := km.GetKey(ctx, keyID)
	switch status.Code(err) {
	case codes.OK:
		return key, nil
	case codes.NotFound:
		return nil, nil
	default:
		return nil, err
	}
}

func x509CAKmKeyID(id string) string {
	return fmt.Sprintf("x509-CA-%s", id)
}

func jwtKeyKmKeyID(id string) string {
	return fmt.Sprintf("JWT-Signer-%s", id)
}

func witKeyKmKeyID(id string) string {
	return fmt.Sprintf("WIT-Signer-%s", id)
}

func containsJwkSigningKeyID(keys []*common.PublicKey, kid string) bool {
	for _, key := range keys {
		if key.Kid == kid {
			return true
		}
	}

	return false
}

func containsX509CA(rootCAs []*common.Certificate, certificate []byte) bool {
	for _, ca := range rootCAs {
		if bytes.Equal(ca.DerBytes, certificate) {
			return true
		}
	}
	return false
}

func publicKeyEqual(a, b crypto.PublicKey) bool {
	matches, err := cryptoutil.PublicKeyEqual(a, b)
	if err != nil {
		return false
	}
	return matches
}

func otherSlotID(id string) string {
	if id == "A" {
		return "B"
	}
	return "A"
}

func preparationWindow(lifetime time.Duration, percent int) time.Duration {
	defaultWindow := min(lifetime/preparationThresholdDivisor, preparationThresholdCap)
	if percent == 0 {
		return defaultWindow
	}
	// Divide before multiplying to avoid overflowing a time.Duration.
	customWindow := lifetime/100*time.Duration(percent) + lifetime%100*time.Duration(percent)/100
	return max(defaultWindow, customWindow)
}

// ValidateCAPreparationThreshold checks the relationship between the preparation
// threshold, activation delay and the requested or actual authority lifetime.
func ValidateCAPreparationThreshold(lifetime time.Duration, percent int, delay time.Duration) error {
	if percent < 0 || percent > 75 {
		return errors.New("ca_preparation_threshold_percent must be between 0 and 75")
	}
	if percent == 0 {
		return nil
	}
	if percent > 50 && delay <= 0 {
		return errors.New("ca_preparation_threshold_percent above 50 requires ca_activation_delay")
	}
	if lifetime <= 0 {
		return errors.New("ca_ttl must be positive when ca_preparation_threshold_percent is configured")
	}
	if delay > 0 {
		window := preparationWindow(lifetime, percent)
		// The successor must have time to activate before its own preparation
		// threshold, and before the current authority's activation deadline.
		if delay >= min(lifetime-window, window-ca.MaxSVIDTTLForCATTL(lifetime)) {
			return errors.New("ca_activation_delay is too long for ca_preparation_threshold_percent and ca_ttl")
		}
	}
	return nil
}

func preparationThreshold(issuedAt, notAfter time.Time, percent int) time.Time {
	return notAfter.Add(-preparationWindow(notAfter.Sub(issuedAt), percent))
}

func keyActivationThreshold(issuedAt, notAfter time.Time) time.Time {
	lifetime := notAfter.Sub(issuedAt)
	threshold := ca.MaxSVIDTTLForCATTL(lifetime)
	return notAfter.Add(-threshold)
}

type x509CASlot struct {
	preparationThresholdPercent int

	id                  string
	issuedAt            time.Time
	x509CA              *ca.X509CA
	status              journal.Status
	authorityID         string
	publicKey           crypto.PublicKey
	notAfter            time.Time
	upstreamAuthorityID string
}

func newX509CASlot(id string) *x509CASlot {
	return &x509CASlot{
		id: id,
	}
}

func (s *x509CASlot) UpstreamAuthorityID() string {
	return s.upstreamAuthorityID
}

func (s *x509CASlot) KmKeyID() string {
	return x509CAKmKeyID(s.id)
}

func (s *x509CASlot) IsEmpty() bool {
	return s.x509CA == nil || s.status == journal.Status_OLD
}

func (s *x509CASlot) Reset() {
	s.x509CA = nil
	s.status = journal.Status_OLD
}

func (s *x509CASlot) ShouldPrepareNext(now time.Time) bool {
	return s.x509CA != nil && now.After(preparationThreshold(s.issuedAt, s.expiration(), s.preparationThresholdPercent))
}

func (s *x509CASlot) ShouldActivateNext(now time.Time) bool {
	return s.x509CA != nil && now.After(keyActivationThreshold(s.issuedAt, s.expiration()))
}

func (s *x509CASlot) Status() journal.Status {
	return s.status
}

func (s *x509CASlot) AuthorityID() string {
	return s.authorityID
}

func (s *x509CASlot) PublicKey() crypto.PublicKey {
	return s.publicKey
}

func (s *x509CASlot) NotAfter() time.Time {
	return s.expiration()
}

func (s *x509CASlot) expiration() time.Time {
	return s.notAfter
}

type jwtKeySlot struct {
	preparationThresholdPercent int

	id          string
	issuedAt    time.Time
	jwtKey      *ca.JWTKey
	status      journal.Status
	authorityID string
	notAfter    time.Time
}

func newJWTKeySlot(id string) *jwtKeySlot {
	return &jwtKeySlot{
		id: id,
	}
}

func (s *jwtKeySlot) KmKeyID() string {
	return jwtKeyKmKeyID(s.id)
}

func (s *jwtKeySlot) Status() journal.Status {
	return s.status
}

func (s *jwtKeySlot) AuthorityID() string {
	return s.authorityID
}

func (s *jwtKeySlot) UpstreamAuthorityID() string {
	return ""
}

func (s *jwtKeySlot) PublicKey() crypto.PublicKey {
	if s.jwtKey == nil {
		return nil
	}
	return s.jwtKey.Signer.Public()
}

func (s *jwtKeySlot) IsEmpty() bool {
	return s.jwtKey == nil || s.status == journal.Status_OLD
}

func (s *jwtKeySlot) Reset() {
	s.jwtKey = nil
	s.status = journal.Status_OLD
}

func (s *jwtKeySlot) ShouldPrepareNext(now time.Time) bool {
	return s.jwtKey == nil || now.After(preparationThreshold(s.issuedAt, s.jwtKey.NotAfter, s.preparationThresholdPercent))
}

func (s *jwtKeySlot) ShouldActivateNext(now time.Time) bool {
	return s.jwtKey == nil || now.After(keyActivationThreshold(s.issuedAt, s.jwtKey.NotAfter))
}

func (s *jwtKeySlot) NotAfter() time.Time {
	return s.notAfter
}

type witKeySlot struct {
	preparationThresholdPercent int

	id          string
	issuedAt    time.Time
	witKey      *ca.WITKey
	status      journal.Status
	authorityID string
	notAfter    time.Time
}

func newWITKeySlot(id string) *witKeySlot {
	return &witKeySlot{
		id: id,
	}
}

func (s *witKeySlot) KmKeyID() string {
	return witKeyKmKeyID(s.id)
}

func (s *witKeySlot) Status() journal.Status {
	return s.status
}

func (s *witKeySlot) AuthorityID() string {
	return s.authorityID
}

func (s *witKeySlot) UpstreamAuthorityID() string {
	return ""
}

func (s *witKeySlot) PublicKey() crypto.PublicKey {
	if s.witKey == nil {
		return nil
	}
	return s.witKey.Signer.Public()
}

func (s *witKeySlot) IsEmpty() bool {
	return s.witKey == nil || s.status == journal.Status_OLD
}

func (s *witKeySlot) Reset() {
	s.witKey = nil
	s.status = journal.Status_OLD
}

func (s *witKeySlot) ShouldPrepareNext(now time.Time) bool {
	return s.witKey == nil || now.After(preparationThreshold(s.issuedAt, s.witKey.NotAfter, s.preparationThresholdPercent))
}

func (s *witKeySlot) ShouldActivateNext(now time.Time) bool {
	return s.witKey == nil || now.After(keyActivationThreshold(s.issuedAt, s.witKey.NotAfter))
}

func (s *witKeySlot) NotAfter() time.Time {
	return s.notAfter
}
