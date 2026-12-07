# Datastore PostgreSQL Suite

## Description

Test that SPIRE Server is able to run a query in a readonly database that is replicated from a primary server, keeping it updated.
The suite runs the following PostgreSQL versions against the unit tests of both SQL datastores (`sql` and `sql_v2`):

- 14.x (latest)
- 15.x (latest)
- 16.x (latest)
- 17.x (latest)
- 18.x (latest)

A special unit test binary is built from sources that targets the docker
containers running PostgreSQL.
