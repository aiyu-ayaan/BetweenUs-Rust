//! Wire types shared by `bu-server` and `bu-client`: REST bodies and gateway
//! frames. See `development/docs/PROTOCOL.md`.

pub mod admin;
pub mod auth;
pub mod chat;
pub mod e2ee;
pub mod gateway;
pub mod media;
pub mod users;

use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;

/// Error body of every non-2xx response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ErrorBody {
    /// Stable machine code, e.g. `not_found`, `password_change_required`.
    pub code: String,
    pub message: String,
}

/// For PATCH fields that can be cleared: absent = keep, `null` = clear, value = set.
pub fn double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(de).map(Some)
}
