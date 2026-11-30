package sqlstorev2_test

import (
	"context"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/jinzhu/gorm"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/server/datastore"
	v1 "github.com/spiffe/spire/pkg/server/datastore/sqlstore"
	v2 "github.com/spiffe/spire/pkg/server/datastore/sqlstorev2"
	"github.com/spiffe/spire/pkg/server/datastore/sqltest"
	"github.com/spiffe/spire/proto/spire/common"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestV1OpensV2DatabaseSQLite(t *testing.T) {
	dbPath := filepath.ToSlash(filepath.Join(t.TempDir(), "v2.sqlite3"))
	rows := writeRowsWithV2(t, sqliteConfig(dbPath))
	want := sqliteDDL(t, dbPath)

	requireV1ReadsRows(t, sqliteConfig(dbPath), rows)

	// A later v1 migration step may AutoMigrate any model, so gorm v1 must find
	// every column and index v2 created.
	db, err := gorm.Open("sqlite3", dbPath)
	require.NoError(t, err)
	err = db.AutoMigrate(&v1.Bundle{}, &v1.AttestedNode{}, &v1.AttestedNodeEvent{},
		&v1.NodeSelector{}, &v1.RegisteredEntry{}, &v1.RegisteredEntryEvent{}, &v1.JoinToken{},
		&v1.Selector{}, &v1.Migration{}, &v1.DNSName{}, &v1.FederatedTrustDomain{},
		&v1.CAJournal{}).Error
	require.NoError(t, err)
	require.NoError(t, db.Close())
	require.Equal(t, want, sqliteDDL(t, dbPath))
}

func TestV1OpensV2DatabaseExternalDB(t *testing.T) {
	requireExternalDB(t)
	sqltest.WipeDatabase(t, v2.TestDialect, v2.TestConnString)
	rows := writeRowsWithV2(t, externalDBConfig())
	want := describeExternalSchema(t)

	requireV1ReadsRows(t, externalDBConfig(), rows)
	require.Equal(t, want, describeExternalSchema(t))
}

// storedRows holds one row of every stored model.
type storedRows struct {
	bundle        *common.Bundle
	node          *common.AttestedNode
	nodeSelectors []*common.Selector
	joinToken     *datastore.JoinToken
	relationship  *datastore.FederationRelationship
	caJournal     *datastore.CAJournal
	entry         *common.RegistrationEntry
}

// writeRowsWithV2 creates the database with v2 and writes one row of every
// model.
func writeRowsWithV2(t *testing.T, hcl string) storedRows {
	ctx := context.Background()
	log, _ := test.NewNullLogger()
	ds := v2.New(log)
	require.NoError(t, ds.Configure(ctx, hcl))
	defer func() { require.NoError(t, ds.Close()) }()

	var rows storedRows
	var err error
	rows.bundle, err = ds.CreateBundle(ctx, &common.Bundle{
		TrustDomainId: "spiffe://other.org",
		RootCas:       []*common.Certificate{{DerBytes: []byte("cert")}},
	})
	require.NoError(t, err)

	rows.node, err = ds.CreateAttestedNode(ctx, &common.AttestedNode{
		SpiffeId:            "spiffe://example.org/spire/agent/test/node",
		AttestationDataType: "test",
		CertSerialNumber:    "1",
		CertNotAfter:        time.Now().Add(time.Hour).Unix(),
		CanReattest:         true,
		AgentVersion:        "1.2.3",
	})
	require.NoError(t, err)

	rows.nodeSelectors = []*common.Selector{{Type: "a", Value: "1"}}
	require.NoError(t, ds.SetNodeSelectors(ctx, rows.node.SpiffeId, rows.nodeSelectors))

	rows.joinToken = &datastore.JoinToken{Token: "token", Expiry: time.Now().Add(time.Hour).Truncate(time.Second)}
	require.NoError(t, ds.CreateJoinToken(ctx, rows.joinToken))

	rows.relationship, err = ds.CreateFederationRelationship(ctx, &datastore.FederationRelationship{
		TrustDomain:           spiffeid.RequireTrustDomainFromString("other.org"),
		BundleEndpointURL:     &url.URL{Scheme: "https", Host: "other.org", Path: "/bundle"},
		BundleEndpointProfile: datastore.BundleEndpointSPIFFE,
		EndpointSPIFFEID:      spiffeid.RequireFromString("spiffe://other.org/bundle"),
	})
	require.NoError(t, err)

	rows.caJournal, err = ds.SetCAJournal(ctx, &datastore.CAJournal{Data: []byte("journal"), ActiveX509AuthorityID: "x509"})
	require.NoError(t, err)

	// Entries go in with SQL until v2 implements entry writes.
	for _, stmt := range []string{
		`INSERT INTO registered_entries (created_at, updated_at, entry_id, spiffe_id, parent_id, ttl, admin, downstream, expiry, revision_number, store_svid, hint, jwt_svid_ttl)
			VALUES (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'entry', 'spiffe://example.org/workload', 'spiffe://example.org/node', 10, true, true, 4000000000, 2, false, 'hint', 20)`,
		`INSERT INTO selectors (created_at, updated_at, registered_entry_id, type, value)
			SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, id, 'b', '2' FROM registered_entries WHERE entry_id = 'entry'`,
		`INSERT INTO dns_names (created_at, updated_at, registered_entry_id, value)
			SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, id, 'example.org' FROM registered_entries WHERE entry_id = 'entry'`,
		`INSERT INTO federated_registration_entries (bundle_id, registered_entry_id)
			SELECT b.id, e.id FROM bundles b, registered_entries e WHERE b.trust_domain = 'spiffe://other.org' AND e.entry_id = 'entry'`,
		`INSERT INTO registered_entries_events (created_at, updated_at, entry_id) VALUES (CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'entry')`,
	} {
		require.NoError(t, ds.RawExec(stmt))
	}
	rows.entry = &common.RegistrationEntry{
		EntryId:        "entry",
		SpiffeId:       "spiffe://example.org/workload",
		ParentId:       "spiffe://example.org/node",
		X509SvidTtl:    10,
		JwtSvidTtl:     20,
		Admin:          true,
		Downstream:     true,
		EntryExpiry:    4000000000,
		RevisionNumber: 2,
		Hint:           "hint",
		Selectors:      []*common.Selector{{Type: "b", Value: "2"}},
		DnsNames:       []string{"example.org"},
		FederatesWith:  []string{"spiffe://other.org"},
	}
	return rows
}

// requireV1ReadsRows opens the database with v1 and checks it reads back
// every row writeRowsWithV2 wrote.
func requireV1ReadsRows(t *testing.T, hcl string, want storedRows) {
	ctx := context.Background()
	log, _ := test.NewNullLogger()
	ds := v1.New(log)
	require.NoError(t, ds.Configure(ctx, hcl))
	defer func() { require.NoError(t, ds.Close()) }()

	bundle, err := ds.FetchBundle(ctx, want.bundle.TrustDomainId)
	require.NoError(t, err)
	spiretest.RequireProtoEqual(t, want.bundle, bundle)

	node, err := ds.FetchAttestedNode(ctx, want.node.SpiffeId)
	require.NoError(t, err)
	spiretest.RequireProtoEqual(t, want.node, node)

	nodeSelectors, err := ds.GetNodeSelectors(ctx, want.node.SpiffeId, datastore.RequireCurrent)
	require.NoError(t, err)
	spiretest.RequireProtoListEqual(t, want.nodeSelectors, nodeSelectors)

	nodeEvents, err := ds.ListAttestedNodeEvents(ctx, &datastore.ListAttestedNodeEventsRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, nodeEvents.Events)
	require.Equal(t, want.node.SpiffeId, nodeEvents.Events[0].SpiffeID)

	joinToken, err := ds.FetchJoinToken(ctx, want.joinToken.Token)
	require.NoError(t, err)
	require.Equal(t, want.joinToken.Token, joinToken.Token)
	require.True(t, want.joinToken.Expiry.Equal(joinToken.Expiry))

	relationship, err := ds.FetchFederationRelationship(ctx, want.relationship.TrustDomain)
	require.NoError(t, err)
	require.Equal(t, want.relationship.BundleEndpointURL.String(), relationship.BundleEndpointURL.String())
	require.Equal(t, want.relationship.BundleEndpointProfile, relationship.BundleEndpointProfile)
	require.Equal(t, want.relationship.EndpointSPIFFEID, relationship.EndpointSPIFFEID)

	caJournal, err := ds.FetchCAJournal(ctx, want.caJournal.ActiveX509AuthorityID)
	require.NoError(t, err)
	require.Equal(t, want.caJournal, caJournal)

	entries, err := ds.FetchRegistrationEntries(ctx, []string{want.entry.EntryId})
	require.NoError(t, err)
	entry := entries[want.entry.EntryId]
	require.NotNil(t, entry)
	require.NotZero(t, entry.CreatedAt)
	wantEntry := proto.CloneOf(want.entry)
	wantEntry.CreatedAt = entry.CreatedAt
	spiretest.RequireProtoEqual(t, wantEntry, entry)

	entryEvents, err := ds.ListRegistrationEntryEvents(ctx, &datastore.ListRegistrationEntryEventsRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, entryEvents.Events)
	require.Equal(t, want.entry.EntryId, entryEvents.Events[0].EntryID)
}

// sqliteDDL returns the CREATE statements stored in the database at dbPath.
func sqliteDDL(t *testing.T, dbPath string) []string {
	t.Helper()
	db, err := gorm.Open("sqlite3", dbPath)
	require.NoError(t, err)
	defer db.Close()
	var ddl []string
	err = db.Raw("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name").Pluck("sql", &ddl).Error
	require.NoError(t, err)
	return ddl
}
