use jiff::Timestamp;
use sqlx::PgPool;
use uuid::Uuid;

use crate::entry::AuditEntry;
use crate::error::{AuditError, Result};
use crate::query::AuditQuery;
use crate::store::AuditStore;

/// Row projection for reads: the timestamp crosses the boundary as exact
/// epoch seconds plus the sub-second microseconds (Postgres stores
/// TIMESTAMPTZ at microsecond resolution, so this is lossless), avoiding
/// both sqlx's chrono mapping and the server-locale `::text` dialect.
#[derive(sqlx::FromRow)]
struct EntryRow {
    id: Uuid,
    epoch_secs: i64,
    sub_micros: i64,
    actor: String,
    action: String,
    resource: String,
    details: serde_json::Value,
    previous_hash: String,
    hash: String,
}

impl EntryRow {
    fn into_entry(self) -> AuditEntry {
        // floor(EPOCH) truncates toward negative infinity, so a negative
        // second keeps its sub-second part as a positive remainder: -0.5 s
        // is epoch_secs = -1 with sub_micros = 500000, exactly what
        // `Timestamp::new` expects.
        let timestamp = Timestamp::new(self.epoch_secs, (self.sub_micros * 1000) as i32)
            .unwrap_or_else(|_| crate::time_source::now());
        AuditEntry {
            id: self.id,
            timestamp,
            actor: self.actor,
            action: self.action,
            resource: self.resource,
            details: self.details,
            previous_hash: self.previous_hash,
            hash: self.hash,
        }
    }
}

/// PostgreSQL-backed audit log store.
pub struct PostgresStore {
    pool: PgPool,
}

impl PostgresStore {
    /// Open (or create) a Postgres-backed audit log using the given pool.
    ///
    /// Runs migrations and inserts a genesis entry when the table is empty.
    pub async fn open(pool: PgPool) -> Result<Self> {
        Self::migrate(&pool).await?;
        let store = Self { pool };
        store.ensure_genesis().await?;
        Ok(store)
    }

    /// Create the `audit_entries` table and indexes if they do not exist.
    pub async fn migrate(pool: &PgPool) -> Result<()> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS audit_entries (
                id UUID PRIMARY KEY,
                timestamp TIMESTAMPTZ NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                details JSONB NOT NULL,
                previous_hash TEXT NOT NULL,
                hash TEXT NOT NULL,
                sequence BIGINT GENERATED ALWAYS AS IDENTITY
            )",
        )
        .execute(pool)
        .await
        .map_err(|e| AuditError::Persistence(format!("migration failed: {e}")))?;

        sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_entries (actor)")
            .execute(pool)
            .await
            .map_err(|e| AuditError::Persistence(format!("migration failed: {e}")))?;

        sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_entries (action)")
            .execute(pool)
            .await
            .map_err(|e| AuditError::Persistence(format!("migration failed: {e}")))?;

        sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_resource ON audit_entries (resource)")
            .execute(pool)
            .await
            .map_err(|e| AuditError::Persistence(format!("migration failed: {e}")))?;

        sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_seq ON audit_entries (sequence)")
            .execute(pool)
            .await
            .map_err(|e| AuditError::Persistence(format!("migration failed: {e}")))?;

        Ok(())
    }

    async fn ensure_genesis(&self) -> Result<()> {
        let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_entries")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AuditError::Persistence(format!("genesis check: {e}")))?;
        if count.0 == 0 {
            let genesis = AuditEntry::new(
                "system",
                "log.created",
                "audit_log",
                serde_json::json!({}),
                &"0".repeat(64),
            );
            self.append(genesis).await?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl AuditStore for PostgresStore {
    async fn append(&self, entry: AuditEntry) -> Result<()> {
        // Boundary conversion (sqlx has no jiff mapping): the timestamp
        // crosses as RFC 3339 text cast server-side to TIMESTAMPTZ, so the
        // column type and stored instants are unchanged.
        sqlx::query(
            "INSERT INTO audit_entries (id, timestamp, actor, action, resource, details, previous_hash, hash)
             VALUES ($1, $2::timestamptz, $3, $4, $5, $6, $7, $8)",
        )
        .bind(entry.id)
        .bind(entry.timestamp.to_string())
        .bind(&entry.actor)
        .bind(&entry.action)
        .bind(&entry.resource)
        .bind(&entry.details)
        .bind(&entry.previous_hash)
        .bind(&entry.hash)
        .execute(&self.pool)
        .await
        .map_err(|e| AuditError::Persistence(format!("append: {e}")))?;
        Ok(())
    }

    async fn last_entry(&self) -> Result<Option<AuditEntry>> {
        Ok(sqlx::query_as::<_, EntryRow>(
            "SELECT id, floor(EXTRACT(EPOCH FROM timestamp))::bigint AS epoch_secs, \
             (EXTRACT(MICROSECONDS FROM timestamp)::bigint % 1000000) AS sub_micros, \
             actor, action, resource, details, previous_hash, hash
             FROM audit_entries ORDER BY sequence DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AuditError::Persistence(format!("last_entry: {e}")))?
        .map(EntryRow::into_entry))
    }

    async fn all_entries(&self) -> Result<Vec<AuditEntry>> {
        Ok(sqlx::query_as::<_, EntryRow>(
            "SELECT id, floor(EXTRACT(EPOCH FROM timestamp))::bigint AS epoch_secs, \
             (EXTRACT(MICROSECONDS FROM timestamp)::bigint % 1000000) AS sub_micros, \
             actor, action, resource, details, previous_hash, hash
             FROM audit_entries ORDER BY sequence ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AuditError::Persistence(format!("all_entries: {e}")))?
        .into_iter()
        .map(EntryRow::into_entry)
        .collect())
    }

    async fn query(&self, query: &AuditQuery) -> Result<Vec<AuditEntry>> {
        let all = self.all_entries().await?;
        let mut results: Vec<AuditEntry> = all.into_iter().filter(|e| query.matches(e)).collect();
        if let Some(limit) = query.limit {
            results.truncate(limit);
        }
        Ok(results)
    }

    async fn count(&self) -> Result<usize> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_entries")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AuditError::Persistence(format!("count: {e}")))?;
        Ok(row.0 as usize)
    }
}
