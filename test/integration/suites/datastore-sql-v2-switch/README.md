# DataStore sql_v2 Switch Suite

## Description

Checks that a server can switch its DataStore between `sql` and `sql_v2` on the
same database without losing data, on SQLite, PostgreSQL and MySQL.

For each database it runs the server through `sql`, `sql_v2`, `sql`, and then
`sql_v2`, `sql`, `sql_v2` on a new database, so each plugin opens a database
the other one created. Each time the server starts, the suite checks that the
agent and every entry written so far are still there, then creates a new entry
and waits for the agent to serve its SVID.
