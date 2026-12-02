# Single-use MFA recovery codes

The console consumes each recovery code within a database transaction. PostgreSQL locks the individual account row. SQLite uses its existing immediate write transaction. Concurrent sign-ins and step-up checks inspect the current list, so they cannot restore a code used by another request.

The update uses the existing database schema and recovery-code format. Deploy the updated server to all API replicas before verifying this behavior. The normal audit log records successful recovery-code use.

To roll back, redeploy the previous API release. Consumed codes stay consumed in the database. The previous release reintroduces the concurrency issue, so use an authenticator for affected accounts until the fix is restored.
