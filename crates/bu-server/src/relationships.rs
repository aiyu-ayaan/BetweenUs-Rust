//! Friends and blocks (PROTOCOL.md §2). One row per direction: `(me, them)` is
//! what I see. A block is never listed or announced to the account it blocks;
//! sending into their DM is refused.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::gateway::{ServerEvent, UserRef};
use bu_proto::users::{
    FriendRequestByName, PutRelationship, Relationship, RelationshipAction, RelationshipKind,
};
use sqlx::{PgPool, Postgres, Transaction};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::Audience;
use crate::error::{ApiError, ApiResult};
use crate::gateway::{load_relationship, load_relationships};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_relationships, request_by_name))
        .routes(routes!(put_relationship, delete_relationship))
}

/// Friends, pending requests and the accounts you blocked.
#[utoipa::path(get, path = "/api/users/@me/relationships", tag = "users", security(("bearer" = [])),
    responses((status = 200, body = Vec<Relationship>)))]
async fn list_relationships(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ApiResult<Json<Vec<Relationship>>> {
    Ok(Json(load_relationships(&state, auth.id()).await?))
}

/// Send a friend request by username, or accept one already waiting.
#[utoipa::path(post, path = "/api/users/@me/relationships", tag = "users", security(("bearer" = [])),
    request_body = FriendRequestByName,
    responses((status = 200, body = Relationship), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn request_by_name(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<FriendRequestByName>,
) -> ApiResult<Json<Relationship>> {
    let name = req.username.trim().trim_start_matches('@').to_lowercase();
    let target: Uuid =
        sqlx::query_scalar("SELECT id FROM users WHERE lower(username) = $1 AND NOT disabled")
            .bind(name)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::not_found("user"))?;
    befriend(&state, auth.id(), target).await.map(Json)
}

/// `friend` sends or accepts a request; `block` blocks.
#[utoipa::path(put, path = "/api/users/@me/relationships/{user}", tag = "users", security(("bearer" = [])),
    params(("user" = Uuid, Path)), request_body = PutRelationship,
    responses((status = 200, body = Relationship), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn put_relationship(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(target): Path<Uuid>,
    Json(req): Json<PutRelationship>,
) -> ApiResult<Json<Relationship>> {
    let disabled: bool = sqlx::query_scalar("SELECT disabled FROM users WHERE id = $1")
        .bind(target)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    // A disabled account can still be blocked, not befriended.
    if disabled && req.kind == RelationshipAction::Friend {
        return Err(ApiError::not_found("user"));
    }
    match req.kind {
        RelationshipAction::Friend => befriend(&state, auth.id(), target).await.map(Json),
        RelationshipAction::Block => block(&state, auth.id(), target).await.map(Json),
    }
}

/// Unfriend, cancel a request, decline one, or unblock.
#[utoipa::path(delete, path = "/api/users/@me/relationships/{user}", tag = "users", security(("bearer" = [])),
    params(("user" = Uuid, Path)), responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_relationship(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(target): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let me = auth.id();
    let (mut tx, mine, theirs) = lock_pair(&state.db, me, target).await?;
    let Some(mine_kind) = mine else {
        return Err(ApiError::not_found("relationship"));
    };
    remove(&mut tx, me, target).await?;
    // Unblocking leaves the other side's own block in place.
    if mine_kind != RelationshipKind::Blocked && theirs != Some(RelationshipKind::Blocked) {
        remove(&mut tx, target, me).await?;
    }
    tx.commit().await?;
    announce(&state, me, target, mine, theirs).await?;
    Ok(StatusCode::NO_CONTENT)
}

type Locked = (
    Transaction<'static, Postgres>,
    Option<RelationshipKind>,
    Option<RelationshipKind>,
);

/// Both directions of a pair, one change at a time, so two requests that cross
/// become one friendship.
async fn lock_pair(db: &PgPool, me: Uuid, target: Uuid) -> ApiResult<Locked> {
    let mut tx = db.begin().await?;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             LEAST($1::uuid, $2::uuid)::text || GREATEST($1::uuid, $2::uuid)::text, 0))",
    )
    .bind(me)
    .bind(target)
    .execute(&mut *tx)
    .await?;
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT user_id, kind FROM relationships
         WHERE (user_id = $1 AND target_id = $2) OR (user_id = $2 AND target_id = $1)",
    )
    .bind(me)
    .bind(target)
    .fetch_all(&mut *tx)
    .await?;
    let kind_of = |owner: Uuid| {
        rows.iter()
            .find(|(user, _)| *user == owner)
            .and_then(|(_, kind)| RelationshipKind::parse(kind))
    };
    let (mine, theirs) = (kind_of(me), kind_of(target));
    Ok((tx, mine, theirs))
}

async fn set(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    other: Uuid,
    kind: RelationshipKind,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO relationships (user_id, target_id, kind) VALUES ($1, $2, $3)
         ON CONFLICT (user_id, target_id) DO UPDATE SET kind = EXCLUDED.kind, created_at = now()",
    )
    .bind(owner)
    .bind(other)
    .bind(kind.as_str())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn remove(tx: &mut Transaction<'_, Postgres>, owner: Uuid, other: Uuid) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM relationships WHERE user_id = $1 AND target_id = $2")
        .bind(owner)
        .bind(other)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn not_yourself(me: Uuid, target: Uuid) -> ApiResult<()> {
    if me == target {
        return Err(ApiError::bad_request(
            "self_target",
            "you cannot do that to your own account",
        ));
    }
    Ok(())
}

async fn befriend(state: &AppState, me: Uuid, target: Uuid) -> ApiResult<Relationship> {
    use RelationshipKind::{Blocked, Friend, PendingIn, PendingOut};
    not_yourself(me, target)?;
    let (mut tx, mine, theirs) = lock_pair(&state.db, me, target).await?;
    if mine == Some(Blocked) {
        return Err(ApiError::conflict(
            "blocked_by_you",
            "unblock this account first",
        ));
    }
    // The same answer as an unknown account: a request must not reveal a block.
    if theirs == Some(Blocked) {
        return Err(ApiError::not_found("user"));
    }
    match mine {
        Some(PendingIn) => {
            set(&mut tx, me, target, Friend).await?;
            set(&mut tx, target, me, Friend).await?;
        }
        None => {
            set(&mut tx, me, target, PendingOut).await?;
            set(&mut tx, target, me, PendingIn).await?;
        }
        // Already friends, or already asked.
        Some(_) => {}
    }
    tx.commit().await?;
    announce(state, me, target, mine, theirs).await?;
    load_relationship(&state.db, me, target)
        .await?
        .ok_or_else(|| ApiError::not_found("relationship"))
}

async fn block(state: &AppState, me: Uuid, target: Uuid) -> ApiResult<Relationship> {
    not_yourself(me, target)?;
    let (mut tx, mine, theirs) = lock_pair(&state.db, me, target).await?;
    set(&mut tx, me, target, RelationshipKind::Blocked).await?;
    if theirs != Some(RelationshipKind::Blocked) {
        remove(&mut tx, target, me).await?;
    }
    tx.commit().await?;
    announce(state, me, target, mine, theirs).await?;
    load_relationship(&state.db, me, target)
        .await?
        .ok_or_else(|| ApiError::not_found("relationship"))
}

/// Tells each side what changed in its own list.
async fn announce(
    state: &AppState,
    me: Uuid,
    target: Uuid,
    mine_before: Option<RelationshipKind>,
    theirs_before: Option<RelationshipKind>,
) -> ApiResult<()> {
    let mut new_friends = false;
    for (owner, other, before) in [(me, target, mine_before), (target, me, theirs_before)] {
        let event = match load_relationship(&state.db, owner, other).await? {
            Some(now) if before != Some(now.kind) => {
                new_friends |= now.kind == RelationshipKind::Friend;
                ServerEvent::RelationshipAdd(Box::new(now))
            }
            None if before.is_some() => ServerEvent::RelationshipRemove(UserRef { user_id: other }),
            _ => continue,
        };
        state.emit(Audience::User(owner), event).await;
    }
    if new_friends {
        state.introduce(&[me, target]).await;
    }
    Ok(())
}
