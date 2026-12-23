package sqlstorev2_test

import (
	"context"
	"fmt"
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

	rows.entry, err = ds.CreateRegistrationEntry(ctx, &common.RegistrationEntry{
		EntryId:       "entry",
		SpiffeId:      "spiffe://example.org/workload",
		ParentId:      "spiffe://example.org/node",
		X509SvidTtl:   10,
		JwtSvidTtl:    20,
		Admin:         true,
		Downstream:    true,
		EntryExpiry:   4000000000,
		Hint:          "hint",
		Selectors:     []*common.Selector{{Type: "b", Value: "2"}},
		DnsNames:      []string{"example.org"},
		FederatesWith: []string{"spiffe://other.org"},
	})
	require.NoError(t, err)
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

	// The first fetch scans the stored events without reporting them.
	nodeChanges, err := ds.FetchAttestedNodeChanges(ctx, &datastore.FetchAttestedNodeChangesRequest{})
	require.NoError(t, err)
	require.True(t, nodeChanges.Reset)
	requireV1ReadsEvent(t, ds, "attested_node_entries_events", "spiffe_id", want.node.SpiffeId)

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
	spiretest.RequireProtoEqual(t, want.entry, entries[want.entry.EntryId])

	entryChanges, err := ds.FetchRegistrationEntryChanges(ctx, &datastore.FetchRegistrationEntryChangesRequest{})
	require.NoError(t, err)
	require.True(t, entryChanges.Reset)
	requireV1ReadsEvent(t, ds, "registered_entries_events", "entry_id", want.entry.EntryId)
}

// requireV1ReadsEvent checks that the event table has an event for key.
func requireV1ReadsEvent(t *testing.T, ds *v1.Plugin, table, keyColumn, key string) {
	t.Helper()
	var result struct{ Count int }
	require.NoError(t, ds.RawScan(&result, fmt.Sprintf("SELECT COUNT(*) AS count FROM %s WHERE %s = '%s'", table, keyColumn, key)))
	require.NotZero(t, result.Count)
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
