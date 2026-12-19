package sqlstorev2

import (
	"context"
	"errors"
	"strconv"

	"github.com/gofrs/uuid/v5"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/spire/pkg/common/telemetry"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/pkg/server/datastore/sqlcommon"
	"github.com/spiffe/spire/proto/private/server/journal"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"gorm.io/gorm"
)

// FetchCAJournal fetches the CA journal that has the given active X509
// authority domain. If the CA journal is not found, nil is returned.
func (ds *Plugin) FetchCAJournal(ctx context.Context, activeX509AuthorityID string) (caJournal *datastore.CAJournal, err error) {
	if activeX509AuthorityID == "" {
		return nil, status.Error(codes.InvalidArgument, "active X509 authority ID is required")
	}

	if err = ds.withReadTx(ctx, func(tx *gorm.DB) (err error) {
		caJournal, err = fetchCAJournal(tx, activeX509AuthorityID)
		return err
	}); err != nil {
		return nil, err
	}

	return caJournal, nil
}

// ListCAJournalsForTesting returns all the CA journal records, and is meant to
// be used in tests.
func (ds *Plugin) ListCAJournalsForTesting(ctx context.Context) (caJournals []*datastore.CAJournal, err error) {
	if err = ds.withReadTx(ctx, func(tx *gorm.DB) (err error) {
		caJournals, err = listCAJournalsForTesting(tx)
		return err
	}); err != nil {
		return nil, err
	}
	return caJournals, nil
}

// SetCAJournal sets the content for the specified CA journal. If the CA journal
// does not exist, it is created.
func (ds *Plugin) SetCAJournal(ctx context.Context, caJournal *datastore.CAJournal) (caj *datastore.CAJournal, err error) {
	if err := validateCAJournal(caJournal); err != nil {
		return nil, err
	}

	if err = ds.withReadModifyWriteTx(ctx, func(tx *gorm.DB) (err error) {
		if caJournal.JournalID == "" {
			caj, err = createCAJournal(tx, caJournal)
			return err
		}

		caj, err = updateCAJournal(tx, caJournal)
		return err
	}); err != nil {
		return nil, err
	}
	return caj, nil
}

// PruneCAJournals prunes the CA journals that have all of their authorities
// expired.
func (ds *Plugin) PruneCAJournals(ctx context.Context, allAuthoritiesExpireBefore int64) error {
	return ds.withWriteTx(ctx, func(tx *gorm.DB) error {
		return ds.pruneCAJournals(tx, allAuthoritiesExpireBefore)
	})
}

func (ds *Plugin) pruneCAJournals(tx *gorm.DB, allAuthoritiesExpireBefore int64) error {
	var caJournals []CAJournal
	if err := tx.Find(&caJournals).Error; err != nil {
		return sqlcommon.NewWrappedSQLError(err)
	}

checkAuthorities:
	for _, model := range caJournals {
		entries := new(journal.Entries)
		if err := proto.Unmarshal(model.Data, entries); err != nil {
			return status.Errorf(codes.Internal, "unable to unmarshal entries from CA journal record: %v", err)
		}

		for _, x509CA := range entries.X509CAs {
			if x509CA.NotAfter > allAuthoritiesExpireBefore {
				continue checkAuthorities
			}
		}
		for _, jwtKey := range entries.JwtKeys {
			if jwtKey.NotAfter > allAuthoritiesExpireBefore {
				continue checkAuthorities
			}
		}
		if err := deleteCAJournal(tx, model); err != nil {
			return status.Errorf(codes.Internal, "failed to delete CA journal: %v", err)
		}
		ds.log.WithFields(logrus.Fields{
			telemetry.CAJournalID: journalIDFromModel(model),
		}).Info("Pruned stale CA journal record")
	}

	return nil
}

func modelToCAJournal(model CAJournal) *datastore.CAJournal {
	return &datastore.CAJournal{
		JournalID:             journalIDFromModel(model),
		Data:                  model.Data,
		ActiveX509AuthorityID: model.ActiveX509AuthorityID,
	}
}

func createCAJournal(tx *gorm.DB, caJournal *datastore.CAJournal) (*datastore.CAJournal, error) {
	// A server running a previous release can create a record without a journal
	// ID. Adopt that record instead of creating a duplicate for the same X509
	// authority during a rolling upgrade.
	if caJournal.ActiveX509AuthorityID != "" {
		var model CAJournal
		err := tx.Where("active_x509_authority_id = ?", caJournal.ActiveX509AuthorityID).Take(&model).Error
		switch {
		case err == nil:
			return adoptCAJournal(tx, model, caJournal)
		case !errors.Is(err, gorm.ErrRecordNotFound):
			return nil, sqlcommon.NewWrappedSQLError(err)
		}
	}

	journalID, err := newCAJournalID()
	if err != nil {
		return nil, err
	}

	model := CAJournal{
		JournalID:             &journalID,
		Data:                  caJournal.Data,
		ActiveX509AuthorityID: caJournal.ActiveX509AuthorityID,
	}

	if err := tx.Create(&model).Error; err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}

	return modelToCAJournal(model), nil
}

// adoptCAJournal updates an existing record, assigning the string form of its
// SQL primary key when it predates journal IDs.
func adoptCAJournal(tx *gorm.DB, model CAJournal, caJournal *datastore.CAJournal) (*datastore.CAJournal, error) {
	journalID := journalIDFromModel(model)
	model.JournalID = &journalID
	model.Data = caJournal.Data

	if err := tx.Model(&model).Select("journal_id", "data").Updates(&model).Error; err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}

	return modelToCAJournal(model), nil
}

func newCAJournalID() (string, error) {
	u, err := uuid.NewV4()
	if err != nil {
		return "", status.Errorf(codes.Internal, "failed to generate CA journal ID: %v", err)
	}
	return u.String(), nil
}

// journalIDFromModel returns the journal ID of the record. Records created by
// servers older than v1.17.0 have no journal ID; theirs is the string form of
// the SQL primary key.
func journalIDFromModel(model CAJournal) string {
	if model.JournalID != nil && *model.JournalID != "" {
		return *model.JournalID
	}
	return legacyCAJournalID(model.ID)
}

func legacyCAJournalID(id uint) string {
	return strconv.FormatUint(uint64(id), 10)
}

func fetchCAJournal(tx *gorm.DB, activeX509AuthorityID string) (*datastore.CAJournal, error) {
	var model CAJournal
	err := tx.Where("active_x509_authority_id = ?", activeX509AuthorityID).Take(&model).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return nil, nil
	case err != nil:
		return nil, sqlcommon.NewWrappedSQLError(err)
	}

	return modelToCAJournal(model), nil
}

func listCAJournalsForTesting(tx *gorm.DB) (caJournals []*datastore.CAJournal, err error) {
	var caJournalsModel []CAJournal
	if err := tx.Find(&caJournalsModel).Error; err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}

	for _, model := range caJournalsModel {
		caJournals = append(caJournals, modelToCAJournal(model))
	}
	return caJournals, nil
}

func updateCAJournal(tx *gorm.DB, caJournal *datastore.CAJournal) (*datastore.CAJournal, error) {
	model, err := findCAJournalByJournalID(tx, caJournal.JournalID)
	if err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}

	// Persist the fallback identifier if this record was created by an older
	// server.
	journalID := caJournal.JournalID
	model.JournalID = &journalID
	model.ActiveX509AuthorityID = caJournal.ActiveX509AuthorityID
	model.Data = caJournal.Data

	if err := tx.Model(&model).Select("journal_id", "active_x509_authority_id", "data").Updates(&model).Error; err != nil {
		return nil, sqlcommon.NewWrappedSQLError(err)
	}

	return modelToCAJournal(model), nil
}

func findCAJournalByJournalID(tx *gorm.DB, journalID string) (CAJournal, error) {
	var model CAJournal
	err := tx.Where("journal_id = ?", journalID).Take(&model).Error
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return model, err
	}

	// Records created by older servers have no journal ID. Their journal ID is
	// the string form of the SQL primary key.
	legacyID, parseErr := strconv.ParseUint(journalID, 10, strconv.IntSize)
	if parseErr != nil {
		return CAJournal{}, err
	}

	model = CAJournal{}
	err = tx.Where("id = ? AND (journal_id IS NULL OR journal_id = '')", uint(legacyID)).Take(&model).Error
	return model, err
}

func validateCAJournal(caJournal *datastore.CAJournal) error {
	if caJournal == nil {
		return status.Error(codes.InvalidArgument, "ca journal is required")
	}

	return nil
}

func deleteCAJournal(tx *gorm.DB, model CAJournal) error {
	if err := tx.Delete(&model).Error; err != nil {
		return sqlcommon.NewWrappedSQLError(err)
	}
	return nil
}
