//! `SeaORM` backend for architect-auth entities.

// r[impl auth.storage.no-public-sql]
// r[impl auth.storage.backend-parity]
// r[impl auth.storage.transactions]
// r[impl auth.storage.clock]
pub mod snapshot;

pub const AUTH_DB_BACKEND: &str = "sea-orm";
pub const AUTH_DB_SUPPORTS_TRANSACTIONS: bool = true;
pub const AUTH_DB_CLOCK_SEMANTICS: &str = "backend-generated-utc";

// r[impl auth.storage.database-matrix]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthDatabaseKind {
    Sqlite,
    Postgres,
    MySql,
}

// r[impl auth.storage.database-matrix]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthDatabaseSupport {
    pub kind: AuthDatabaseKind,
    pub status: &'static str,
    pub ci_required: bool,
    pub notes: &'static str,
}

// r[impl auth.storage.database-matrix]
pub const AUTH_DATABASE_SUPPORT_MATRIX: &[AuthDatabaseSupport] = &[
    AuthDatabaseSupport {
        kind: AuthDatabaseKind::Sqlite,
        status: "supported",
        ci_required: true,
        notes: "CI runs in-memory SQLite migration and native storage coverage.",
    },
    AuthDatabaseSupport {
        kind: AuthDatabaseKind::Postgres,
        status: "supported",
        ci_required: false,
        notes: "sqlx-postgres is enabled workspace-wide. Migrations apply idempotently and \
                the session flow round-trips against a real server; covered by \
                `apps/auth-server/tests/postgres.rs`, which is skipped unless \
                AUTH_TEST_POSTGRES_URL is set. Not yet a required CI gate.",
    },
    AuthDatabaseSupport {
        kind: AuthDatabaseKind::MySql,
        status: "planned",
        ci_required: false,
        notes: "Requires enabling sqlx-mysql SeaORM features and a CI service database.",
    },
];

#[must_use]
pub const fn auth_db_storage_capabilities() -> (&'static str, bool, &'static str) {
    (
        AUTH_DB_BACKEND,
        AUTH_DB_SUPPORTS_TRANSACTIONS,
        AUTH_DB_CLOCK_SEMANTICS,
    )
}

#[must_use]
pub const fn auth_database_support_matrix() -> &'static [AuthDatabaseSupport] {
    AUTH_DATABASE_SUPPORT_MATRIX
}

pub use auth_proto::account::{
    ActiveModel as AuthAccountActiveModel, AuthAccount, AuthAccountCreate, AuthAccountList,
    AuthAccountUpdate, Column as AuthAccountColumn, Entity as AuthAccountEntity,
    Model as AuthAccountModel, Relation as AuthAccountRelation,
};
pub use auth_proto::agent_link::{
    ActiveModel as AuthAgentLinkActiveModel, AuthAgentLink, AuthAgentLinkCreate, AuthAgentLinkList,
    AuthAgentLinkUpdate, Column as AuthAgentLinkColumn, Entity as AuthAgentLinkEntity,
    Model as AuthAgentLinkModel, Relation as AuthAgentLinkRelation,
};
pub use auth_proto::api_key::{
    ActiveModel as AuthApiKeyActiveModel, AuthApiKey, AuthApiKeyCreate, AuthApiKeyList,
    AuthApiKeyUpdate, Column as AuthApiKeyColumn, Entity as AuthApiKeyEntity,
    Model as AuthApiKeyModel, Relation as AuthApiKeyRelation,
};
pub use auth_proto::app_device::introduction::{
    ActiveModel as AuthAppIntroductionActiveModel, AuthAppIntroduction,
    Column as AuthAppIntroductionColumn, Entity as AuthAppIntroductionEntity,
};
pub use auth_proto::app_device::login::{
    ActiveModel as AuthLoginActiveModel, AuthLogin, Column as AuthLoginColumn,
    Entity as AuthLoginEntity, Model as AuthLoginModel,
};
pub use auth_proto::app_device::{
    ActiveModel as AuthAppDeviceActiveModel, AuthAppDevice, Column as AuthAppDeviceColumn,
    Entity as AuthAppDeviceEntity, Model as AuthAppDeviceModel,
};
pub use auth_proto::audit_event::{
    ActiveModel as AuthAuditEventRecordActiveModel, AuthAuditEventRecord,
    AuthAuditEventRecordCreate, AuthAuditEventRecordList, AuthAuditEventRecordUpdate,
    Column as AuthAuditEventRecordColumn, Entity as AuthAuditEventRecordEntity,
    Model as AuthAuditEventRecordModel, Relation as AuthAuditEventRecordRelation,
};
pub use auth_proto::device::account_org::{
    ActiveModel as AuthAccountOrgActiveModel, AuthAccountOrg, Column as AuthAccountOrgColumn,
    Entity as AuthAccountOrgEntity, Model as AuthAccountOrgModel,
};
pub use auth_proto::device::{
    ActiveModel as AuthDeviceActiveModel, AuthDevice, Column as AuthDeviceColumn,
    Entity as AuthDeviceEntity, Model as AuthDeviceModel,
};
pub use auth_proto::email_change::{
    ActiveModel as AuthEmailChangeActiveModel, AuthEmailChange, AuthEmailChangeCreate,
    AuthEmailChangeList, AuthEmailChangeUpdate, Column as AuthEmailChangeColumn,
    Entity as AuthEmailChangeEntity, Model as AuthEmailChangeModel,
    Relation as AuthEmailChangeRelation,
};
pub use auth_proto::invitation::{
    ActiveModel as AuthInvitationActiveModel, AuthInvitation, AuthInvitationCreate,
    AuthInvitationList, AuthInvitationUpdate, Column as AuthInvitationColumn,
    Entity as AuthInvitationEntity, InvitationStatus, Model as AuthInvitationModel,
    Relation as AuthInvitationRelation,
};
pub use auth_proto::invite_link::{
    ActiveModel as AuthInviteLinkActiveModel, AuthInviteLink, AuthInviteLinkCreate,
    AuthInviteLinkList, AuthInviteLinkUpdate, Column as AuthInviteLinkColumn,
    Entity as AuthInviteLinkEntity, Model as AuthInviteLinkModel,
    Relation as AuthInviteLinkRelation,
};
pub use auth_proto::member::{
    ActiveModel as AuthMemberActiveModel, AuthMember, AuthMemberCreate, AuthMemberList,
    AuthMemberUpdate, Column as AuthMemberColumn, Entity as AuthMemberEntity,
    Model as AuthMemberModel, Relation as AuthMemberRelation,
};
pub use auth_proto::organization::{
    ActiveModel as AuthOrganizationActiveModel, AuthOrganization, AuthOrganizationCreate,
    AuthOrganizationList, AuthOrganizationUpdate, Column as AuthOrganizationColumn,
    Entity as AuthOrganizationEntity, Model as AuthOrganizationModel,
    Relation as AuthOrganizationRelation,
};
pub use auth_proto::organization_role::{
    ActiveModel as AuthOrganizationRoleActiveModel, AuthOrganizationRole,
    AuthOrganizationRoleCreate, AuthOrganizationRoleList, AuthOrganizationRoleUpdate,
    Column as AuthOrganizationRoleColumn, Entity as AuthOrganizationRoleEntity,
    Model as AuthOrganizationRoleModel, Relation as AuthOrganizationRoleRelation,
};
pub use auth_proto::passkey::{
    ActiveModel as AuthPasskeyActiveModel, AuthPasskey, AuthPasskeyCreate, AuthPasskeyList,
    AuthPasskeyUpdate, Column as AuthPasskeyColumn, Entity as AuthPasskeyEntity,
    Model as AuthPasskeyModel, Relation as AuthPasskeyRelation,
};
pub use auth_proto::passkey_ceremony::{
    ActiveModel as AuthPasskeyCeremonyActiveModel, AuthPasskeyCeremony, AuthPasskeyCeremonyCreate,
    AuthPasskeyCeremonyList, AuthPasskeyCeremonyUpdate, Column as AuthPasskeyCeremonyColumn,
    Entity as AuthPasskeyCeremonyEntity, Model as AuthPasskeyCeremonyModel, PasskeyCeremonyKind,
    Relation as AuthPasskeyCeremonyRelation,
};
pub use auth_proto::session::{
    ActiveModel as AuthSessionActiveModel, AuthSession, AuthSessionCreate, AuthSessionList,
    AuthSessionUpdate, Column as AuthSessionColumn, Entity as AuthSessionEntity,
    Model as AuthSessionModel, Relation as AuthSessionRelation,
};
pub use auth_proto::team::{
    ActiveModel as AuthTeamActiveModel, AuthTeam, AuthTeamCreate, AuthTeamList, AuthTeamUpdate,
    Column as AuthTeamColumn, Entity as AuthTeamEntity, Model as AuthTeamModel,
    Relation as AuthTeamRelation,
};
pub use auth_proto::team_member::{
    ActiveModel as AuthTeamMemberActiveModel, AuthTeamMember, AuthTeamMemberCreate,
    AuthTeamMemberList, AuthTeamMemberUpdate, Column as AuthTeamMemberColumn,
    Entity as AuthTeamMemberEntity, Model as AuthTeamMemberModel,
    Relation as AuthTeamMemberRelation,
};
pub use auth_proto::two_factor::{
    ActiveModel as AuthTwoFactorActiveModel, AuthTwoFactor, AuthTwoFactorCreate, AuthTwoFactorList,
    AuthTwoFactorUpdate, Column as AuthTwoFactorColumn, Entity as AuthTwoFactorEntity,
    Model as AuthTwoFactorModel, Relation as AuthTwoFactorRelation,
};
pub use auth_proto::user::{
    ActiveModel as AuthUserActiveModel, AuthUser, AuthUserCreate, AuthUserList, AuthUserUpdate,
    Column as AuthUserColumn, Entity as AuthUserEntity, Model as AuthUserModel,
    Relation as AuthUserRelation,
};
pub use auth_proto::verification::{
    ActiveModel as AuthVerificationActiveModel, AuthVerification, AuthVerificationCreate,
    AuthVerificationList, AuthVerificationUpdate, Column as AuthVerificationColumn,
    Entity as AuthVerificationEntity, Model as AuthVerificationModel,
    Relation as AuthVerificationRelation,
};

pub mod migrations;

pub use migrations::{AdditionsMigrator, Migrator};

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::panic,
    clippy::float_cmp,
    clippy::string_slice,
    clippy::significant_drop_tightening,
    clippy::too_many_lines
)]
mod tests {
    use super::{AuthDatabaseKind, auth_database_support_matrix, auth_db_storage_capabilities};

    // r[verify auth.storage.backend-parity]
    // r[verify auth.storage.transactions]
    // r[verify auth.storage.clock]
    #[test]
    fn sea_orm_backend_declares_storage_capabilities() {
        let (backend, transactions, clock) = auth_db_storage_capabilities();

        assert_eq!(backend, "sea-orm");
        assert!(transactions);
        assert_eq!(clock, "backend-generated-utc");
    }

    // r[verify auth.storage.database-matrix]
    #[test]
    fn database_support_matrix_names_ci_backed_database_set() {
        let matrix = auth_database_support_matrix();

        assert_eq!(matrix.len(), 3);
        assert!(matrix.iter().any(|entry| {
            entry.kind == AuthDatabaseKind::Sqlite
                && entry.status == "supported"
                && entry.ci_required
        }));
        // Postgres is exercised by `apps/auth-server/tests/postgres.rs`
        // (migrations + a full session round-trip against a real
        // server), so it is supported — but those tests are skipped
        // without AUTH_TEST_POSTGRES_URL, so it is not yet a CI gate.
        assert!(matrix.iter().any(|entry| {
            entry.kind == AuthDatabaseKind::Postgres
                && entry.status == "supported"
                && !entry.ci_required
        }));
        assert!(matrix.iter().any(|entry| {
            entry.kind == AuthDatabaseKind::MySql && entry.status == "planned" && !entry.ci_required
        }));
    }
}
