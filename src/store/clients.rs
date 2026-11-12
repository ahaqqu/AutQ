//! `clients` table (§4.6): registered relying parties. Registration itself is
//! an admin operation (A4's sealed admin path); A3 provides the storage and
//! the lookup the protocol core needs.

use sqlx::SqlitePool;
use time::OffsetDateTime;

use crate::error::AppResult;

#[derive(Debug, Clone)]
pub struct NewClient {
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub skip_consent: bool,
    pub pkce_required: bool,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub skip_consent: bool,
    pub pkce_required: bool,
}

fn now_iso8601() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

pub async fn insert(pool: &SqlitePool, client: &NewClient) -> AppResult<()> {
    sqlx::query("INSERT INTO clients (client_id, redirect_uris, scopes, skip_consent, pkce_required, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&client.client_id)
        .bind(serde_json::to_string(&client.redirect_uris).map_err(crate::error::AppError::internal)?)
        .bind(serde_json::to_string(&client.scopes).map_err(crate::error::AppError::internal)?)
        .bind(client.skip_consent as i64)
        .bind(client.pkce_required as i64)
        .bind(now_iso8601())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn find(pool: &SqlitePool, client_id: &str) -> AppResult<Option<Client>> {
    let row = sqlx::query_as::<_, (String, String, String, i64, i64)>(
        "SELECT client_id, redirect_uris, scopes, skip_consent, pkce_required \
         FROM clients WHERE client_id = ?",
    )
    .bind(client_id)
    .fetch_optional(pool)
    .await?;
    let Some((client_id, redirect_uris_json, scopes_json, skip_consent, pkce_required)) = row
    else {
        return Ok(None);
    };
    Ok(Some(Client {
        client_id,
        redirect_uris: serde_json::from_str(&redirect_uris_json)
            .map_err(crate::error::AppError::internal)?,
        scopes: serde_json::from_str(&scopes_json).map_err(crate::error::AppError::internal)?,
        skip_consent: skip_consent != 0,
        pkce_required: pkce_required != 0,
    }))
}

/// Exact-match check (§4.9 item 2): no prefixes, no wildcards.
pub fn redirect_allowed(client: &Client, redirect_uri: &str) -> bool {
    client.redirect_uris.iter().any(|uri| uri == redirect_uri)
}

/// Granted scopes = requested ∩ registered (§1: openid email profile).
pub fn intersect_scopes(client: &Client, requested: &str) -> Vec<String> {
    requested
        .split(['+', ' '])
        .filter(|s| !s.is_empty())
        .filter(|s| client.scopes.iter().any(|allowed| allowed == s))
        .map(str::to_owned)
        .collect()
}
