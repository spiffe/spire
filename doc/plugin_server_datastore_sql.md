# Server plugin: DataStore "sql"

The `sql` plugin implements SQL based data storage for the SPIRE server using SQLite, PostgreSQL or MySQL databases.

| Configuration        | Description                                                                                                                                                                                                                                                                        |
|----------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| database_type        | database type                                                                                                                                                                                                                                                                      |
| connection_string    | connection string                                                                                                                                                                                                                                                                  |
| ro_connection_string | [Read Only connection](#read-only-connection)                                                                                                                                                                                                                                      |
| root_ca_path         | Path to Root CA bundle (MySQL only)                                                                                                                                                                                                                                                |
| client_cert_path     | Path to client certificate (MySQL only)                                                                                                                                                                                                                                            |
| client_key_path      | Path to private key for client certificate (MySQL only)                                                                                                                                                                                                                            |
| max_open_conns       | The maximum number of open db connections (default: 100)                                                                                                                                                                                                                           |
| max_idle_conns       | The maximum number of idle connections in the pool (default: 100)                                                                                                                                                                                                                  |
| conn_max_lifetime    | The maximum amount of time a connection may be reused (default: unlimited)                                                                                                                                                                                                         |
| disable_migration    | True to disable auto-migration functionality. Use of this flag allows finer control over when datastore migrations occur and coordination of the migration of a datastore shared with a SPIRE Server cluster. Only available for databases from SPIRE Code version 0.9.0 or later. |

For more information on the `max_open_conns`, `max_idle_conns`, and `conn_max_lifetime`, refer to the
documentation for the Go [`database/sql`](https://pkg.go.dev/database/sql#DB) package.

> **Note:** The SQL plugin uses an internal default setting of 30 seconds for the maximum idle time per connection (ConnMaxIdleTime). This setting is not configurable through the plugin configuration.

## Experimental: DataStore "sql_v2"

`sql_v2` is a new implementation of this plugin built on a newer version of the GORM library. It takes the same
configuration options and uses the same database schema, so it can be enabled by changing only the plugin name:

```hcl
    DataStore "sql_v2" {
        plugin_data {
            database_type = "sqlite3"
            connection_string = "/opt/spire/data/server/datastore.sqlite3"
        }
    }
```

Or with a [YAML configuration](yaml_configuration.md):

```yaml
plugins:
  DataStore:
    sql_v2:
      plugin_data:
        database_type: "sqlite3"
        connection_string: "/opt/spire/data/server/datastore.sqlite3"
```

An existing database needs no data migration, and the server can be switched back to `sql` at any time. `sql_v2` is
experimental: try it outside production first. `sql` remains the default.

Running `sql` and `sql_v2` servers on the same database at the same time has not been tested. When several servers
share a database, stop all of them before changing the plugin name instead of switching through a rolling restart.

With PostgreSQL, `sql_v2` rejects `sslmode=prefer`, `sslmode=allow` and an empty `sslmode`, which `sql` accepts. Use
`require`, `verify-ca` or `verify-full`, or `disable` for a server without TLS.

The `sql_v2` name is temporary. Once this implementation becomes the default, it will be used through `sql`, and the
`sql_v2` name will be removed after a deprecation period.

## Database configurations

### `database_type = "sqlite3"`

We use the [mattn/go-sqlite3](https://github.com/mattn/go-sqlite3) driver. It accepts a [SQLite database filename or URI](https://sqlite.org/c3ref/open.html) as a connection string, along with [driver-specific extensions](https://pkg.go.dev/github.com/mattn/go-sqlite3#readme-connection-string) for setting pragmas and similar options.

Save database in file:

```hcl
connection_string = "DATABASE_FILE.db"
```

Save database in memory:

```hcl
connection_string = "file:memdb?mode=memory&cache=shared"
```

If you are compiling SPIRE from source, please see [SQLite and CGO](#sqlite-and-cgo) for additional information.

#### Sample configuration

```hcl
    DataStore "sql" {
        plugin_data {
            database_type = "sqlite3"
            connection_string = "./.data/datastore.sqlite3"
        }
    }
```

### `database_type = "postgres"`

The `connection_string` for the PostgreSQL database connection consists of a number of configuration options separated by spaces.

For example:

```hcl
connection_string = "dbname=postgres user=postgres password=password host=localhost sslmode=disable"
```

Consult the [lib/pq driver documentation](https://pkg.go.dev/github.com/lib/pq#hdr-Connection_String_Parameters) for more `connection_string` options.

#### Supported PostgreSQL versions

We use [lib/pq](https://github.com/lib/pq) driver so we currently support the versions of PostgreSQL that the library supports. This
usually means the current set of supported maintained versions. We run [integration tests](../test/integration/suites/datastore-postgres) against
a number of versions. Older versions may still work, but they are not tested.

#### Configuration Options

* dbname - The name of the database to connect to
* user - The user to sign in as
* password - The user's password
* host - The host to connect to. Values that start with / are for unix
  domain sockets. (default is localhost)
* port - The port to bind to. (default is 5432)
* sslmode - whether to use SSL (default is require, this is not
  the default for libpq)
* fallback_application_name - An application_name to fall back to if one isn't provided.
* connect_timeout - Maximum wait for connection, in seconds. Zero or
  not specified means wait indefinitely.
* sslcert - Cert file location. The file must contain PEM encoded data.
* sslkey - Key file location. The file must contain PEM encoded data.
* sslrootcert - The location of the root certificate file. The file
  must contain PEM encoded data.

#### Valid sslmode configurations

* disable - No SSL
* require - Always SSL (skip verification)
* verify-ca - Always SSL (verify that the certificate presented by the
  server was signed by a trusted CA)
* verify-full - Always SSL (verify that the certificate presented by
  the server was signed by a trusted CA and the server host name
  matches the one in the certificate)

#### Sample configuration

```hcl
    DataStore "sql" {
        plugin_data {
            database_type = "postgres"
            connection_string = "dbname=spire_development user=spire host=127.0.0.1 sslmode=disable"
        }
    }
```

#### Google Cloud SQL Proxy Support

The PostgreSQL datastore supports connecting to [Google Cloud SQL](https://cloud.google.com/sql/docs/postgres) instances via the Cloud SQL Proxy. This support is enabled automatically when using a Cloud SQL connection string. The plugin includes the Cloud SQL Proxy PostgreSQL dialer, which handles secure connections to Cloud SQL PostgreSQL instances transparently.

When connecting to a Cloud SQL PostgreSQL instance, use a connection string with the Cloud SQL instance connection name format. The Cloud SQL Proxy will automatically manage authentication and encryption.

### `database_type = "mysql"`

The `connection_string` for the MySQL database connection consists of a number of configuration options (optional parts marked by square brackets):

```text
username[:password]@][protocol[(address)]]/dbname[?param1=value1&...&paramN=valueN]
```

For example:

```hcl
connection_string = "username:password@tcp(localhost:3306)/dbname?parseTime=true"
```

Consult the [MySQL driver repository](https://github.com/go-sql-driver/mysql#usage) for more `connection_string` options.

#### Supported MySQL versions

We support all currently maintained versions of MySQL and run [integration tests](../test/integration/suites/datastore-mysql/) against LTS releases. Older versions of
MySQL may still work, but are not tested.

#### Configuration Options

* dbname - The name of the database to connect to
* username - The user to sign in as
* password - The user's password
* address - The host to connect to. Values that start with / are for unix
  domain sockets. (default is localhost)

If you need to use custom Root CA, just specify `root_ca_path` in the plugin config. Similarly, if you need to use client certificates, specify `client_key_path` and `client_cert_path`. Other options can be configured via [tls](https://github.com/go-sql-driver/mysql#tls) params in the `connection_string` options.

#### Sample configuration

```hcl
    DataStore "sql" {
        plugin_data {
            database_type = "mysql"
            connection_string = "spire:@tcp(127.0.0.1)/spire_development?parseTime=true"
        }
    }
```

#### Google Cloud SQL Proxy Support

The MySQL datastore supports connecting to [Google Cloud SQL](https://cloud.google.com/sql/docs/mysql) instances via the Cloud SQL Proxy. This support is enabled automatically when using a Cloud SQL connection string. The plugin includes the Cloud SQL Proxy MySQL dialer, which handles secure connections to Cloud SQL MySQL instances transparently.

When connecting to a Cloud SQL MySQL instance, use a connection string with the Cloud SQL instance connection name format. The Cloud SQL Proxy will automatically manage authentication and encryption.

### IAM Authentication

Identity and Access Management (IAM) authentication allows for secure authentication to databases hosted on cloud services. Unlike traditional methods, it uses an authentication token instead of a password. When using IAM authentication, it is required to exclude the password from the connection string.

The `database_type` configuration allows specifying the type of database with IAM authentication support. The configuration always follows this structure:

```hcl
    database_type "dbtype-with-iam-support" {
        setting_1 = "value-1"
        setting_2 = "value-2"
        ...
    }
```

_Note: Replace `dbtype-with-iam-support` with the specific database type that supports IAM authentication._

The `aws_postgres` and `aws_mysql` database types resolve credentials through the default AWS credential chain. When those credentials come from the EC2 Instance Metadata Service, the SDK requests an IMDSv2 session token first and falls back to IMDSv1 if it cannot obtain one. SPIRE Server running in a container adds a network hop to the metadata request, and the token is returned over a PUT, so a `HttpPutResponseHopLimit` of 1 stops the token reaching the server. On an instance where IMDSv1 is optional the fallback then succeeds and the failure goes unnoticed; on an instance that requires IMDSv2 the fallback request is refused with a 401 and credential resolution fails once the deadline expires. Configure the instance with a `HttpPutResponseHopLimit` of at least 2 rather than relying on the IMDSv1 fallback.

Supported IAM authentication database types include:

#### "aws_postgres"

For PostgreSQL databases on AWS RDS using IAM authentication. The `region` setting is mandatory, specifying the AWS service region.

This is the complete list of configuration options under the `database_type` setting when `aws_postgres` is set:

| Configuration     | Description                           | Required                                                                | Default                                              |
|-------------------|---------------------------------------|-------------------------------------------------------------------------|------------------------------------------------------|
| access_key_id     | AWS access key id.                    | Required only if AWS_ACCESS_KEY_ID environment variable is not set.     | Value of AWS_ACCESS_KEY_ID environment variable.     |
| secret_access_key | AWS secret access key.                | Required only if AWS_SECRET_ACCESS_KEY environment variable is not set. | Value of AWS_SECRET_ACCESS_KEY environment variable. |
| region            | AWS region of the database.           | Yes.                                                                    |                                                      |

Settings of the [`postgres`](#database_type--postgres) database type also apply here.

##### Sample configuration

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "aws_postgres" {
                region = "us-east-2"
            }
            connection_string = "dbname=spire user=test_user host=spire-test.example.us-east-2.rds.amazonaws.com port=5432 sslmode=require"
        }
    }
```

#### "aws_mysql"

For MySQL databases on AWS RDS using IAM authentication. The `region` setting is required.

This is the complete list of configuration options under the `database_type` setting when `aws_mysql` is set:

| Configuration     | Description                           | Required                                                                | Default                                              |
|-------------------|---------------------------------------|-------------------------------------------------------------------------|------------------------------------------------------|
| access_key_id     | AWS access key id.                    | Required only if AWS_ACCESS_KEY_ID environment variable is not set.     | Value of AWS_ACCESS_KEY_ID environment variable.     |
| secret_access_key | AWS secret access key.                | Required only if AWS_SECRET_ACCESS_KEY environment variable is not set. | Value of AWS_SECRET_ACCESS_KEY environment variable. |
| region            | AWS region of the database.           | Yes.                                                                    |                                                      |

Settings of the [`mysql`](#database_type--mysql) database type also apply here.

##### Sample configuration

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "aws_mysql" {
                region = "us-east-2"
            }
            connection_string="test_user:@tcp(spire-test.example.us-east-2.rds.amazonaws.com:3306)/spire?parseTime=true&allowCleartextPasswords=1&tls=true"
        }
    }
```

#### "azure_postgres"

For PostgreSQL databases on Azure Database for PostgreSQL using Microsoft Entra ID (Azure AD) authentication. An access token is obtained from Microsoft Entra ID and used as the password, so `connection_string` must not include a `password`, and its `user` should be the name of the Microsoft Entra ID user, group, or service principal to authenticate as (for a managed identity or service principal, this is typically its display name or client ID, depending on how it was added as an Azure AD administrator/user on the server).

The `auth_type` setting is mandatory and selects the authentication mechanism. Each mechanism has its own set of required settings below; every one of them may be provided either directly in the plugin configuration or through its corresponding environment variable. Configuration is checked first, then the environment variable; if neither is set, the plugin fails to configure with an error naming the missing setting.

This is the complete list of configuration options under the `database_type` setting when `azure_postgres` is set:

| Configuration                | Description                                                                                                                                                                               | Environment variable fallback                                               |
|------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| auth_type                    | One of `client_secret`, `client_certificate`, `workload_identity`, `system_managed_identity`, or `user_managed_identity`.                                                                 | None; must be set in configuration.                                         |
| tenant_id                    | Microsoft Entra ID tenant ID.                                                                                                                                                             | `AZURE_TENANT_ID`                                                           |
| client_id                    | Client (application) ID of the service principal or user-assigned managed identity.                                                                                                       | `AZURE_CLIENT_ID`                                                           |
| client_secret                | Client secret of the service principal.                                                                                                                                                   | `AZURE_CLIENT_SECRET`                                                       |
| client_certificate_path      | Path to a PEM or PKCS#12 file containing the service principal's client certificate and private key.                                                                                      | `AZURE_CLIENT_CERTIFICATE_PATH`                                             |
| client_certificate_password  | Decrypts `client_certificate_path`, if needed. Optional; only set this if the private key is encrypted.                                                                                   | `AZURE_CLIENT_CERTIFICATE_PASSWORD`                                         |
| send_certificate_chain       | Optional. When `true`, sends the certificate chain from `client_certificate_path` with each token request, as required for Subject Name/Issuer (SNI) authentication. Defaults to `false`. | `AZURE_CLIENT_SEND_CERTIFICATE_CHAIN` (`"1"` or `"true"`, case-insensitive) |
| federated_token_file         | Path to the Kubernetes service account token file mounted by the AKS workload identity webhook.                                                                                           | `AZURE_FEDERATED_TOKEN_FILE`                                                |
| managed_identity_resource_id | Resource ID of a user-assigned managed identity; an alternative to `client_id`.                                                                                                           | None.                                                                       |

Settings required per `auth_type`:

* `client_secret`: `tenant_id`, `client_id`, `client_secret`.
* `client_certificate`: `tenant_id`, `client_id`, `client_certificate_path` (plus the optional `client_certificate_password`, if the private key is encrypted, and `send_certificate_chain`, if the app registration relies on SNI authentication).
* `workload_identity`: `tenant_id`, `client_id`, `federated_token_file`. These are the same values the AKS workload identity webhook injects as environment variables, so on AKS this typically requires no configuration at all.
* `system_managed_identity`: none. The identity assigned to the hosting environment (e.g. the VM or AKS pod) is used.
* `user_managed_identity`: either `client_id` or `managed_identity_resource_id`, to select which user-assigned identity to use.

Settings of the [`postgres`](#database_type--postgres) database type also apply here.

##### Sample configuration

Using a system-assigned managed identity:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_postgres" {
                auth_type = "system_managed_identity"
            }
            connection_string = "dbname=spire user=spire-server-identity host=spire-test.postgres.database.azure.com port=5432 sslmode=require"
        }
    }
```

Using a user-assigned managed identity:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_postgres" {
                auth_type = "user_managed_identity"
                client_id = "11111111-1111-1111-1111-111111111111"
            }
            connection_string = "dbname=spire user=spire-server-identity host=spire-test.postgres.database.azure.com port=5432 sslmode=require"
        }
    }
```

Using AKS workload identity:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_postgres" {
                auth_type = "workload_identity"
            }
            connection_string = "dbname=spire user=spire-server-app host=spire-test.postgres.database.azure.com port=5432 sslmode=require"
        }
    }
```

Using an explicit service principal with a client secret:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_postgres" {
                auth_type     = "client_secret"
                tenant_id     = "00000000-0000-0000-0000-000000000000"
                client_id     = "11111111-1111-1111-1111-111111111111"
                client_secret = "the-client-secret"
            }
            connection_string = "dbname=spire user=spire-server-app host=spire-test.postgres.database.azure.com port=5432 sslmode=require"
        }
    }
```

Using an explicit service principal with a client certificate:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_postgres" {
                auth_type                   = "client_certificate"
                tenant_id                   = "00000000-0000-0000-0000-000000000000"
                client_id                   = "11111111-1111-1111-1111-111111111111"
                client_certificate_path     = "/run/secrets/spire-server-app.pem"
                client_certificate_password = "the-private-key-password" # only needed if the private key is encrypted
                # send_certificate_chain = true # only needed for SNI authentication
            }
            connection_string = "dbname=spire user=spire-server-app host=spire-test.postgres.database.azure.com port=5432 sslmode=require"
        }
    }
```

#### "azure_mysql"

For MySQL databases on Azure Database for MySQL using Microsoft Entra ID (Azure AD) authentication. An access token is obtained from Microsoft Entra ID and used as the password, so `connection_string` must not include a password, and its username should be the name of the Microsoft Entra ID user, group, or service principal to authenticate as (for a managed identity or service principal, this is typically its display name or client ID, depending on how it was added as an Azure AD administrator/user on the server).

The `auth_type` setting is mandatory and selects the authentication mechanism, exactly as described for [`azure_postgres`](#azure_postgres) above; the same configuration options, environment variable fallbacks, and per-`auth_type` required settings apply here.

This is the complete list of configuration options under the `database_type` setting when `azure_mysql` is set:

| Configuration                | Description                                                                                                                                                                               | Environment variable fallback                                               |
|------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| auth_type                    | One of `client_secret`, `client_certificate`, `workload_identity`, `system_managed_identity`, or `user_managed_identity`.                                                                 | None; must be set in configuration.                                         |
| tenant_id                    | Microsoft Entra ID tenant ID.                                                                                                                                                             | `AZURE_TENANT_ID`                                                           |
| client_id                    | Client (application) ID of the service principal or user-assigned managed identity.                                                                                                       | `AZURE_CLIENT_ID`                                                           |
| client_secret                | Client secret of the service principal.                                                                                                                                                   | `AZURE_CLIENT_SECRET`                                                       |
| client_certificate_path      | Path to a PEM or PKCS#12 file containing the service principal's client certificate and private key.                                                                                      | `AZURE_CLIENT_CERTIFICATE_PATH`                                             |
| client_certificate_password  | Decrypts `client_certificate_path`, if needed. Optional; only set this if the private key is encrypted.                                                                                   | `AZURE_CLIENT_CERTIFICATE_PASSWORD`                                         |
| send_certificate_chain       | Optional. When `true`, sends the certificate chain from `client_certificate_path` with each token request, as required for Subject Name/Issuer (SNI) authentication. Defaults to `false`. | `AZURE_CLIENT_SEND_CERTIFICATE_CHAIN` (`"1"` or `"true"`, case-insensitive) |
| federated_token_file         | Path to the Kubernetes service account token file mounted by the AKS workload identity webhook.                                                                                           | `AZURE_FEDERATED_TOKEN_FILE`                                                |
| managed_identity_resource_id | Resource ID of a user-assigned managed identity; an alternative to `client_id`.                                                                                                           | None.                                                                       |

Settings of the [`mysql`](#database_type--mysql) database type also apply here, including the requirement that `connection_string` include `parseTime=true`.

##### Sample configuration

Using a system-assigned managed identity:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_mysql" {
                auth_type = "system_managed_identity"
            }
            connection_string = "spire-server-identity@tcp(spire-test.mysql.database.azure.com:3306)/spire?parseTime=true&allowCleartextPasswords=1&tls=true"
        }
    }
```

Using a user-assigned managed identity:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_mysql" {
                auth_type = "user_managed_identity"
                client_id = "11111111-1111-1111-1111-111111111111"
            }
            connection_string = "spire-server-identity@tcp(spire-test.mysql.database.azure.com:3306)/spire?parseTime=true&allowCleartextPasswords=1&tls=true"
        }
    }
```

Using AKS workload identity:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_mysql" {
                auth_type = "workload_identity"
            }
            connection_string = "spire-server-app@tcp(spire-test.mysql.database.azure.com:3306)/spire?parseTime=true&allowCleartextPasswords=1&tls=true"
        }
    }
```

Using an explicit service principal with a client secret:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_mysql" {
                auth_type     = "client_secret"
                tenant_id     = "00000000-0000-0000-0000-000000000000"
                client_id     = "11111111-1111-1111-1111-111111111111"
                client_secret = "the-client-secret"
            }
            connection_string = "spire-server-app@tcp(spire-test.mysql.database.azure.com:3306)/spire?parseTime=true&allowCleartextPasswords=1&tls=true"
        }
    }
```

Using an explicit service principal with a client certificate:

```hcl
    DataStore "sql" {
        plugin_data {
            database_type "azure_mysql" {
                auth_type                   = "client_certificate"
                tenant_id                   = "00000000-0000-0000-0000-000000000000"
                client_id                   = "11111111-1111-1111-1111-111111111111"
                client_certificate_path     = "/run/secrets/spire-server-app.pem"
                client_certificate_password = "the-private-key-password" # only needed if the private key is encrypted
                # send_certificate_chain = true # only needed for SNI authentication
            }
            connection_string = "spire-server-app@tcp(spire-test.mysql.database.azure.com:3306)/spire?parseTime=true&allowCleartextPasswords=1&tls=true"
        }
    }
```

#### Read Only connection

Read Only connection will be used when the optional `ro_connection_string` is set. The formatted string takes the same form as connection_string. This option is not applicable for SQLite3.

## Replication

SPIRE Server uses two database connections:

* `connection_string` is used for writes and for reads that must return up-to-date data. This connection must always see the most up-to-date data. SPIRE Server uses transactions on it so that different server instances do not step on each other.
* `ro_connection_string`, when set, is used for reads that can tolerate stale data. How stale is not specified, but staleness delays how soon changes propagate through the system. The registration entry cache reads through this connection, so data that is too stale means agents do not learn about new workloads, or still consider removed workloads valid.

Replication arrangements:

* Replication to read replicas, used through `ro_connection_string`, is tested.
* Multi-master replication is not tested. It requires the properties above to hold.
* A primary with standbys should generally work, if the properties above hold.
* Asynchronous multi-master replication with last-write-wins conflict resolution is not expected to work. For example, server instance A publishes a bundle with its new key X, and right after that instance B publishes a bundle with its new key Y. The bundle in the datastore must contain both X and Y. Last-write-wins keeps only one of them.

## SQLite and CGO

SQLite support requires the use of CGO. This is not a concern for users downloading SPIRE or using the official SPIRE container images. However, if you are building SPIRE from the source code, please note that compiling SPIRE without CGO (e.g. `CGO_ENABLED=0`) will disable SQLite support.
