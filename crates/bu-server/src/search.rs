//! Directory search over metadata only (PROTOCOL.md §2). Message content is
//! encrypted, so it is searched on the client.

use axum::Json;
use axum::extract::{Query, State};
use bu_proto::ErrorBody;
use bu_proto::users::{PublicUser, UserSearch};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::AuthUser;
use crate::db::UserRow;
use crate::error::{ApiResult, text};
use crate::state::AppState;

const MAX_RESULTS: i64 = 10;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(search_users))
}

/// Accounts whose username or display name contains `q` (2-32 characters).
/// Accounts blocked in either direction are not listed.
#[utoipa::path(get, path = "/api/search/users", tag = "search", security(("bearer" = [])),
    params(UserSearch),
    responses((status = 200, body = Vec<PublicUser>), (status = 400, body = ErrorBody)))]
async fn search_users(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<UserSearch>,
) -> ApiResult<Json<Vec<PublicUser>>> {
    let term = text("q", query.q.trim_start_matches('@'), 2, 32)?;
    // `_` is common in usernames and must not act as a wildcard.
    let escaped = term
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    let rows: Vec<UserRow> = sqlx::query_as(concat!(
        "SELECT ",
        crate::user_cols_u!(),
        " FROM users u
          WHERE u.id <> $1 AND NOT u.disabled
            AND (u.username ILIKE $2 OR u.display_name ILIKE $2)
            AND NOT EXISTS (
                SELECT 1 FROM relationships r
                WHERE r.kind = 'blocked'
                  AND ((r.user_id = $1 AND r.target_id = u.id)
                    OR (r.user_id = u.id AND r.target_id = $1)))
          ORDER BY (u.username ILIKE $3) DESC, length(u.username), u.username
          LIMIT $4"
    ))
    .bind(auth.id())
    .bind(format!("%{escaped}%"))
    .bind(format!("{escaped}%"))
    .bind(MAX_RESULTS)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.iter().map(UserRow::public).collect()))
}
