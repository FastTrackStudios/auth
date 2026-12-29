use chrono::{DateTime, Utc};
use uuid::Uuid;

#[auth_macros::entity(table_name = "auth_sessions")]
#[derive(Eq)]
pub struct AuthSession {
    #[entity(primary_key, auto_increment = false, on_create = Uuid::new_v4())]
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub impersonated_by: Option<Uuid>,
    pub active_organization_id: Option<Uuid>,
    pub active: bool,
    #[entity(exclude(create, update), on_create = Utc::now())]
    pub created_at: DateTime<Utc>,
    #[entity(exclude(create, update), on_create = Utc::now(), on_update = Utc::now())]
    pub updated_at: DateTime<Utc>,
}

impl AuthSession {
    /// Whether this is a sign-in that waits for its second factor: off, and
    /// as it was made. One that was ended is off as well, but was changed.
    #[must_use]
    pub fn awaits_second_factor(&self) -> bool {
        !self.active && self.updated_at == self.created_at
    }
}

#[cfg(feature = "server")]
pub use __auth_session_storage::{ActiveModel, Column, Entity, Model, Relation};
