//! Row types and queries shared across services.

use std::collections::HashMap;

use bu_proto::users::{CurrentUser, PublicUser};
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgExecutor};
use uuid::Uuid;

/// Columns of `users` that map to [`UserRow`], as a literal for `concat!`.
#[macro_export]
macro_rules! user_cols {
    () => {
        "id, username, display_name, email, email_verified, password_hash, avatar_blob, banner_color, bio, custom_status, is_admin, disabled, must_change_password, created_at"
    };
}

/// [`user_cols!`] qualified with the `u.` table alias.
#[macro_export]
macro_rules! user_cols_u {
    () => {
        "u.id, u.username, u.display_name, u.email, u.email_verified, u.password_hash, u.avatar_blob, u.banner_color, u.bio, u.custom_status, u.is_admin, u.disabled, u.must_change_password, u.created_at"
    };
}

#[derive(Debug, Clone, FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub password_hash: Option<String>,
    pub avatar_blob: Option<Uuid>,
    pub banner_color: Option<i32>,
    pub bio: String,
    pub custom_status: Option<String>,
    pub is_admin: bool,
    pub disabled: bool,
    pub must_change_password: bool,
    pub created_at: DateTime<Utc>,
}

impl UserRow {
    pub fn public(&self) -> PublicUser {
        PublicUser {
            id: self.id,
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            avatar_blob: self.avatar_blob,
            banner_color: self.banner_color,
            bio: self.bio.clone(),
            custom_status: self.custom_status.clone(),
        }
    }

    pub fn current(&self) -> CurrentUser {
        CurrentUser {
            id: self.id,
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            email: self.email.clone(),
            email_verified: self.email_verified,
            avatar_blob: self.avatar_blob,
            banner_color: self.banner_color,
            bio: self.bio.clone(),
            custom_status: self.custom_status.clone(),
            is_admin: self.is_admin,
            must_change_password: self.must_change_password,
            has_password: self.password_hash.is_some(),
            created_at: self.created_at,
        }
    }
}

pub async fn user_by_id(db: impl PgExecutor<'_>, id: Uuid) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as(concat!(
        "SELECT ",
        crate::user_cols!(),
        " FROM users WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await
}

/// Public profiles by id, in one query.
pub async fn public_users(
    db: impl PgExecutor<'_>,
    ids: &[Uuid],
) -> sqlx::Result<HashMap<Uuid, PublicUser>> {
    let rows: Vec<UserRow> = sqlx::query_as(concat!(
        "SELECT ",
        crate::user_cols!(),
        " FROM users WHERE id = ANY($1)"
    ))
    .bind(ids)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|u| (u.id, u.public())).collect())
}

pub async fn audit(
    db: impl PgExecutor<'_>,
    actor: Uuid,
    action: &str,
    target: Option<Uuid>,
    details: serde_json::Value,
) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO audit_log (id, actor_id, action, target_id, details) VALUES ($1, $2, $3, $4, $5)")
        .bind(Uuid::now_v7())
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(details)
        .execute(db)
        .await
        .map(|_| ())
}
