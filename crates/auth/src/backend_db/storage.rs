use async_trait::async_trait;
use auth_proto::{
    AuthAccount, AuthAccountCreate, AuthAgentLink, AuthAgentLinkCreate, AuthApiKey,
    AuthApiKeyCreate, AuthFlowError, AuthInvitation, AuthInvitationCreate, AuthInviteLink,
    AuthInviteLinkCreate, AuthMember, AuthMemberCreate, AuthOrganization, AuthOrganizationCreate,
    AuthOrganizationRole, AuthOrganizationRoleCreate, AuthPasskey, AuthPasskeyCeremony,
    AuthPasskeyCeremonyCreate, AuthPasskeyCreate, AuthSession, AuthSessionCreate, AuthTeam,
    AuthTeamCreate, AuthTeamMember, AuthTeamMemberCreate, AuthTwoFactor, AuthTwoFactorCreate,
    AuthUser, AuthUserCreate, AuthVerification, AuthVerificationCreate,
};
use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, Set, TransactionError, TransactionTrait,
    sea_query::{Expr, OnConflict},
};
use uuid::Uuid;

use crate::{
    AuthAuditEvent, AuthStorage, AuthStorageCapabilities, AuthStorageClock,
    backend_db::{
        AuthAccountActiveModel, AuthAccountColumn, AuthAccountEntity, AuthAccountOrgActiveModel,
        AuthAccountOrgColumn, AuthAccountOrgEntity, AuthAgentLinkActiveModel, AuthAgentLinkColumn,
        AuthAgentLinkEntity, AuthApiKeyActiveModel, AuthApiKeyColumn, AuthApiKeyEntity,
        AuthAppDeviceActiveModel, AuthAppDeviceColumn, AuthAppDeviceEntity,
        AuthAuditEventRecordActiveModel, AuthDeviceActiveModel, AuthDeviceColumn, AuthDeviceEntity,
        AuthEmailChange, AuthEmailChangeActiveModel, AuthEmailChangeColumn, AuthEmailChangeEntity,
        AuthInvitationActiveModel, AuthInvitationColumn, AuthInvitationEntity,
        AuthInviteLinkActiveModel, AuthInviteLinkColumn, AuthInviteLinkEntity,
        AuthMemberActiveModel, AuthMemberColumn, AuthMemberEntity, AuthOrganizationActiveModel,
        AuthOrganizationColumn, AuthOrganizationEntity, AuthOrganizationRoleActiveModel,
        AuthOrganizationRoleColumn, AuthOrganizationRoleEntity, AuthPasskeyActiveModel,
        AuthPasskeyCeremonyActiveModel, AuthPasskeyCeremonyColumn, AuthPasskeyCeremonyEntity,
        AuthPasskeyColumn, AuthPasskeyEntity, AuthSessionActiveModel, AuthSessionColumn,
        AuthSessionEntity, AuthTeamActiveModel, AuthTeamColumn, AuthTeamEntity,
        AuthTeamMemberActiveModel, AuthTeamMemberColumn, AuthTeamMemberEntity,
        AuthTwoFactorActiveModel, AuthTwoFactorColumn, AuthTwoFactorEntity, AuthUserActiveModel,
        AuthUserColumn, AuthUserEntity, AuthVerificationActiveModel, AuthVerificationColumn,
        AuthVerificationEntity,
    },
};

#[derive(Clone)]
pub struct AuthSeaOrmStorage {
    db: DatabaseConnection,
}

impl AuthSeaOrmStorage {
    #[must_use]
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    #[must_use]
    pub const fn db(&self) -> &DatabaseConnection {
        &self.db
    }
}

// By value: error-mapping adapters for `map_err`.
#[allow(clippy::needless_pass_by_value)]
fn map_db_err(err: sea_orm::DbErr) -> AuthFlowError {
    AuthFlowError::Internal(err.to_string())
}

#[allow(clippy::needless_pass_by_value)]
fn map_txn_err(err: TransactionError<sea_orm::DbErr>) -> AuthFlowError {
    AuthFlowError::Internal(err.to_string())
}

// r[impl auth.storage.backend-parity]
// r[impl auth.storage.transactions]
// r[impl auth.storage.clock]
#[async_trait]
// r[impl auth.storage.repo-first]
impl AuthStorage for AuthSeaOrmStorage {
    fn capabilities(&self) -> AuthStorageCapabilities {
        AuthStorageCapabilities::transactional("sea-orm", AuthStorageClock::BackendGeneratedUtc)
    }

    async fn create_user_account_session(
        &self,
        user_input: AuthUserCreate,
        account_input: AuthAccountCreate,
        session_input: AuthSessionCreate,
    ) -> Result<(AuthUser, AuthSession), AuthFlowError> {
        self.db
            .transaction::<_, (AuthUser, AuthSession), sea_orm::DbErr>(|txn| {
                Box::pin(async move {
                    let now = Utc::now();
                    let user = AuthUserActiveModel {
                        id: Set(Uuid::new_v4()),
                        email: Set(user_input.email),
                        name: Set(user_input.name),
                        email_verified: Set(user_input.email_verified),
                        image: Set(user_input.image),
                        username: Set(user_input.username),
                        display_username: Set(user_input.display_username),
                        two_factor_enabled: Set(user_input.two_factor_enabled),
                        role: Set(user_input.role),
                        banned: Set(user_input.banned),
                        ban_reason: Set(user_input.ban_reason),
                        ban_expires: Set(user_input.ban_expires),
                        metadata_json: Set(user_input.metadata_json),
                        created_at: Set(now),
                        updated_at: Set(now),
                    }
                    .insert(txn)
                    .await?;
                    AuthAccountActiveModel {
                        id: Set(Uuid::new_v4()),
                        account_id: Set(account_input.account_id),
                        provider_id: Set(account_input.provider_id),
                        user_id: Set(user.id),
                        access_token_ciphertext: Set(account_input.access_token_ciphertext),
                        refresh_token_ciphertext: Set(account_input.refresh_token_ciphertext),
                        id_token_ciphertext: Set(account_input.id_token_ciphertext),
                        access_token_expires_at: Set(account_input.access_token_expires_at),
                        refresh_token_expires_at: Set(account_input.refresh_token_expires_at),
                        scope: Set(account_input.scope),
                        password_hash: Set(account_input.password_hash),
                        created_at: Set(now),
                        updated_at: Set(now),
                    }
                    .insert(txn)
                    .await?;
                    let session = AuthSessionActiveModel {
                        id: Set(Uuid::new_v4()),
                        user_id: Set(user.id),
                        token_hash: Set(session_input.token_hash),
                        expires_at: Set(session_input.expires_at),
                        ip_address: Set(session_input.ip_address),
                        user_agent: Set(session_input.user_agent),
                        active_organization_id: Set(session_input.active_organization_id),
                        impersonated_by: Set(session_input.impersonated_by),
                        active: Set(session_input.active),
                        created_at: Set(now),
                        updated_at: Set(now),
                    }
                    .insert(txn)
                    .await?;
                    Ok((AuthUser::from(user), AuthSession::from(session)))
                })
            })
            .await
            .map_err(map_txn_err)
    }

    async fn create_user(&self, input: AuthUserCreate) -> Result<AuthUser, AuthFlowError> {
        let now = Utc::now();
        AuthUserActiveModel {
            id: Set(Uuid::new_v4()),
            email: Set(input.email),
            name: Set(input.name),
            email_verified: Set(input.email_verified),
            image: Set(input.image),
            username: Set(input.username),
            display_username: Set(input.display_username),
            two_factor_enabled: Set(input.two_factor_enabled),
            role: Set(input.role),
            banned: Set(input.banned),
            ban_reason: Set(input.ban_reason),
            ban_expires: Set(input.ban_expires),
            metadata_json: Set(input.metadata_json),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthUser::from)
        .map_err(map_db_err)
    }

    async fn record_audit_event(&self, event: AuthAuditEvent) -> Result<(), AuthFlowError> {
        AuthAuditEventRecordActiveModel {
            id: Set(Uuid::new_v4()),
            actor_id: Set(event.actor_id),
            target_id: Set(event.target_id),
            action: Set(event.action),
            created_at: Set(event.created_at),
        }
        .insert(&self.db)
        .await
        .map(|_| ())
        .map_err(map_db_err)
    }

    async fn find_user_by_email(
        &self,
        canonical_email: &str,
    ) -> Result<Option<AuthUser>, AuthFlowError> {
        AuthUserEntity::find()
            .filter(AuthUserColumn::Email.eq(canonical_email))
            .one(&self.db)
            .await
            .map(|user| user.map(AuthUser::from))
            .map_err(map_db_err)
    }

    async fn find_user_by_username(
        &self,
        canonical_username: &str,
    ) -> Result<Option<AuthUser>, AuthFlowError> {
        AuthUserEntity::find()
            .filter(AuthUserColumn::Username.eq(canonical_username))
            .one(&self.db)
            .await
            .map(|user| user.map(AuthUser::from))
            .map_err(map_db_err)
    }

    async fn find_user_by_id(&self, user_id: Uuid) -> Result<Option<AuthUser>, AuthFlowError> {
        AuthUserEntity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map(|user| user.map(AuthUser::from))
            .map_err(map_db_err)
    }

    async fn list_users(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<AuthUser>, usize), AuthFlowError> {
        let total = usize::try_from(
            AuthUserEntity::find()
                .count(&self.db)
                .await
                .map_err(map_db_err)?,
        )
        .unwrap_or(usize::MAX);
        let users = AuthUserEntity::find()
            .order_by_asc(AuthUserColumn::CreatedAt)
            .offset(u64::try_from(offset).unwrap_or(u64::MAX))
            .limit(u64::try_from(limit).unwrap_or(u64::MAX))
            .all(&self.db)
            .await
            .map_err(map_db_err)?
            .into_iter()
            .map(AuthUser::from)
            .collect();
        Ok((users, total))
    }

    async fn update_user_role(
        &self,
        user_id: Uuid,
        role: Option<String>,
    ) -> Result<AuthUser, AuthFlowError> {
        let user = AuthUserEntity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthUserActiveModel = user.into();
        active.role = Set(role);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthUser::from)
            .map_err(map_db_err)
    }

    async fn update_user_ban(
        &self,
        user_id: Uuid,
        banned: bool,
        ban_reason: Option<String>,
        ban_expires: Option<chrono::DateTime<Utc>>,
    ) -> Result<AuthUser, AuthFlowError> {
        let user = AuthUserEntity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthUserActiveModel = user.into();
        active.banned = Set(banned);
        active.ban_reason = Set(ban_reason);
        active.ban_expires = Set(ban_expires);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthUser::from)
            .map_err(map_db_err)
    }

    async fn update_user_email(
        &self,
        user_id: Uuid,
        email: String,
        email_verified: bool,
    ) -> Result<AuthUser, AuthFlowError> {
        let user = AuthUserEntity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthUserActiveModel = user.into();
        active.email = Set(Some(email));
        active.email_verified = Set(email_verified);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthUser::from)
            .map_err(map_db_err)
    }

    async fn record_email_change(
        &self,
        user_id: Uuid,
        previous_email: Option<String>,
        new_email: String,
        changed_by: Option<Uuid>,
        reason: Option<String>,
    ) -> Result<AuthEmailChange, AuthFlowError> {
        let row = AuthEmailChangeActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            previous_email: Set(previous_email),
            new_email: Set(new_email),
            changed_by: Set(changed_by),
            reason: Set(reason),
            created_at: Set(Utc::now()),
        };
        row.insert(&self.db)
            .await
            .map(AuthEmailChange::from)
            .map_err(map_db_err)
    }

    async fn list_email_history(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<AuthEmailChange>, AuthFlowError> {
        AuthEmailChangeEntity::find()
            .filter(AuthEmailChangeColumn::UserId.eq(user_id))
            // Oldest first: the trail reads as the chain of addresses in
            // the order they were held.
            .order_by_asc(AuthEmailChangeColumn::CreatedAt)
            .all(&self.db)
            .await
            .map(|rows| rows.into_iter().map(AuthEmailChange::from).collect())
            .map_err(map_db_err)
    }

    async fn find_user_id_by_previous_email(
        &self,
        email: &str,
    ) -> Result<Option<Uuid>, AuthFlowError> {
        AuthEmailChangeEntity::find()
            .filter(AuthEmailChangeColumn::PreviousEmail.eq(email.to_owned()))
            // An address can be held, released and held again; the most
            // recent record is the one that answers "who was this".
            .order_by_desc(AuthEmailChangeColumn::CreatedAt)
            .one(&self.db)
            .await
            .map(|row| row.map(|r| r.user_id))
            .map_err(map_db_err)
    }

    async fn update_user_profile(
        &self,
        user_id: Uuid,
        name: Option<String>,
        username: Option<String>,
        display_username: Option<String>,
        image: Option<String>,
        metadata_json: String,
    ) -> Result<AuthUser, AuthFlowError> {
        let user = AuthUserEntity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthUserActiveModel = user.into();
        active.name = Set(name);
        active.username = Set(username);
        active.display_username = Set(display_username);
        active.image = Set(image);
        active.metadata_json = Set(metadata_json);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthUser::from)
            .map_err(map_db_err)
    }

    async fn create_account(&self, input: AuthAccountCreate) -> Result<AuthAccount, AuthFlowError> {
        let now = Utc::now();
        AuthAccountActiveModel {
            id: Set(Uuid::new_v4()),
            account_id: Set(input.account_id),
            provider_id: Set(input.provider_id),
            user_id: Set(input.user_id),
            access_token_ciphertext: Set(input.access_token_ciphertext),
            refresh_token_ciphertext: Set(input.refresh_token_ciphertext),
            id_token_ciphertext: Set(input.id_token_ciphertext),
            access_token_expires_at: Set(input.access_token_expires_at),
            refresh_token_expires_at: Set(input.refresh_token_expires_at),
            scope: Set(input.scope),
            password_hash: Set(input.password_hash),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthAccount::from)
        .map_err(map_db_err)
    }

    async fn find_account_by_provider_account(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<Option<AuthAccount>, AuthFlowError> {
        AuthAccountEntity::find()
            .filter(AuthAccountColumn::ProviderId.eq(provider_id))
            .filter(AuthAccountColumn::AccountId.eq(account_id))
            .one(&self.db)
            .await
            .map(|account| account.map(AuthAccount::from))
            .map_err(map_db_err)
    }

    async fn find_password_account_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Option<AuthAccount>, AuthFlowError> {
        AuthAccountEntity::find()
            .filter(AuthAccountColumn::UserId.eq(user_id))
            .filter(AuthAccountColumn::ProviderId.eq("credential"))
            .one(&self.db)
            .await
            .map(|account| account.map(AuthAccount::from))
            .map_err(map_db_err)
    }

    async fn list_accounts_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<AuthAccount>, AuthFlowError> {
        AuthAccountEntity::find()
            .filter(AuthAccountColumn::UserId.eq(user_id))
            .all(&self.db)
            .await
            .map(|accounts| accounts.into_iter().map(AuthAccount::from).collect())
            .map_err(map_db_err)
    }

    async fn delete_user_by_id(&self, user_id: Uuid) -> Result<(), AuthFlowError> {
        self.db
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                Box::pin(async move {
                    AuthSessionEntity::delete_many()
                        .filter(AuthSessionColumn::UserId.eq(user_id))
                        .exec(txn)
                        .await?;
                    AuthAccountEntity::delete_many()
                        .filter(AuthAccountColumn::UserId.eq(user_id))
                        .exec(txn)
                        .await?;
                    AuthApiKeyEntity::delete_many()
                        .filter(AuthApiKeyColumn::UserId.eq(user_id))
                        .exec(txn)
                        .await?;
                    AuthPasskeyEntity::delete_many()
                        .filter(AuthPasskeyColumn::UserId.eq(user_id))
                        .exec(txn)
                        .await?;
                    AuthTwoFactorEntity::delete_many()
                        .filter(AuthTwoFactorColumn::UserId.eq(user_id))
                        .exec(txn)
                        .await?;
                    AuthTeamMemberEntity::delete_many()
                        .filter(AuthTeamMemberColumn::UserId.eq(user_id))
                        .exec(txn)
                        .await?;
                    AuthMemberEntity::delete_many()
                        .filter(AuthMemberColumn::UserId.eq(user_id))
                        .exec(txn)
                        .await?;
                    AuthVerificationEntity::delete_many()
                        .filter(AuthVerificationColumn::Identifier.contains(user_id.to_string()))
                        .exec(txn)
                        .await?;
                    AuthUserEntity::delete_by_id(user_id).exec(txn).await?;
                    Ok(())
                })
            })
            .await
            .map_err(map_txn_err)
    }

    async fn delete_account_by_provider_account(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<(), AuthFlowError> {
        AuthAccountEntity::delete_many()
            .filter(AuthAccountColumn::ProviderId.eq(provider_id))
            .filter(AuthAccountColumn::AccountId.eq(account_id))
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn update_oauth_account_tokens(
        &self,
        provider_id: &str,
        account_id: &str,
        access_token_ciphertext: Option<String>,
        refresh_token_ciphertext: Option<String>,
        id_token_ciphertext: Option<String>,
        access_token_expires_at: Option<DateTime<Utc>>,
        refresh_token_expires_at: Option<DateTime<Utc>>,
        scope: Option<String>,
    ) -> Result<AuthAccount, AuthFlowError> {
        let account = AuthAccountEntity::find()
            .filter(AuthAccountColumn::ProviderId.eq(provider_id))
            .filter(AuthAccountColumn::AccountId.eq(account_id))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthAccountActiveModel = account.into();
        active.access_token_ciphertext = Set(access_token_ciphertext);
        if refresh_token_ciphertext.is_some() {
            active.refresh_token_ciphertext = Set(refresh_token_ciphertext);
        }
        if id_token_ciphertext.is_some() {
            active.id_token_ciphertext = Set(id_token_ciphertext);
        }
        active.access_token_expires_at = Set(access_token_expires_at);
        if refresh_token_expires_at.is_some() {
            active.refresh_token_expires_at = Set(refresh_token_expires_at);
        }
        if scope.is_some() {
            active.scope = Set(scope);
        }
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthAccount::from)
            .map_err(map_db_err)
    }

    async fn update_password_hash(
        &self,
        user_id: Uuid,
        password_hash: String,
    ) -> Result<(), AuthFlowError> {
        if let Some(account) = self.find_password_account_by_user_id(user_id).await? {
            let model = AuthAccountEntity::find_by_id(account.id)
                .one(&self.db)
                .await
                .map_err(map_db_err)?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let mut active: AuthAccountActiveModel = model.into();
            active.password_hash = Set(Some(password_hash));
            active.updated_at = Set(Utc::now());
            active
                .update(&self.db)
                .await
                .map(|_| ())
                .map_err(map_db_err)
        } else {
            Err(AuthFlowError::InvalidCredentials)
        }
    }

    async fn create_session(&self, input: AuthSessionCreate) -> Result<AuthSession, AuthFlowError> {
        let now = Utc::now();
        AuthSessionActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(input.user_id),
            token_hash: Set(input.token_hash),
            expires_at: Set(input.expires_at),
            ip_address: Set(input.ip_address),
            user_agent: Set(input.user_agent),
            impersonated_by: Set(input.impersonated_by),
            active_organization_id: Set(input.active_organization_id),
            active: Set(input.active),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthSession::from)
        .map_err(map_db_err)
    }

    async fn find_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthSession>, AuthFlowError> {
        AuthSessionEntity::find()
            .filter(AuthSessionColumn::TokenHash.eq(token_hash))
            .one(&self.db)
            .await
            .map(|session| session.map(AuthSession::from))
            .map_err(map_db_err)
    }

    async fn list_sessions_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<AuthSession>, AuthFlowError> {
        AuthSessionEntity::find()
            .filter(AuthSessionColumn::UserId.eq(user_id))
            .all(&self.db)
            .await
            .map(|sessions| sessions.into_iter().map(AuthSession::from).collect())
            .map_err(map_db_err)
    }

    async fn deactivate_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<(), AuthFlowError> {
        let Some(session) = AuthSessionEntity::find()
            .filter(AuthSessionColumn::TokenHash.eq(token_hash))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
        else {
            return Ok(());
        };
        let mut active: AuthSessionActiveModel = session.into();
        active.active = Set(false);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn deactivate_session_by_id(&self, session_id: Uuid) -> Result<(), AuthFlowError> {
        let Some(session) = AuthSessionEntity::find_by_id(session_id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
        else {
            return Ok(());
        };
        let mut active: AuthSessionActiveModel = session.into();
        active.active = Set(false);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn activate_session_by_token_hash(&self, token_hash: &str) -> Result<(), AuthFlowError> {
        let session = AuthSessionEntity::find()
            .filter(AuthSessionColumn::TokenHash.eq(token_hash))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthSessionActiveModel = session.into();
        active.active = Set(true);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn deactivate_sessions_by_user_id(&self, user_id: Uuid) -> Result<(), AuthFlowError> {
        let sessions = AuthSessionEntity::find()
            .filter(AuthSessionColumn::UserId.eq(user_id))
            .all(&self.db)
            .await
            .map_err(map_db_err)?;
        for session in sessions {
            let mut active: AuthSessionActiveModel = session.into();
            active.active = Set(false);
            active.updated_at = Set(Utc::now());
            active.update(&self.db).await.map_err(map_db_err)?;
        }
        Ok(())
    }

    async fn deactivate_other_sessions_by_user_id(
        &self,
        user_id: Uuid,
        except_session_id: Uuid,
    ) -> Result<(), AuthFlowError> {
        let sessions = AuthSessionEntity::find()
            .filter(AuthSessionColumn::UserId.eq(user_id))
            .filter(AuthSessionColumn::Id.ne(except_session_id))
            .all(&self.db)
            .await
            .map_err(map_db_err)?;
        for session in sessions {
            let mut active: AuthSessionActiveModel = session.into();
            active.active = Set(false);
            active.updated_at = Set(Utc::now());
            active.update(&self.db).await.map_err(map_db_err)?;
        }
        Ok(())
    }

    async fn create_verification(
        &self,
        input: AuthVerificationCreate,
    ) -> Result<AuthVerification, AuthFlowError> {
        let now = Utc::now();
        AuthVerificationActiveModel {
            id: Set(Uuid::new_v4()),
            identifier: Set(input.identifier),
            value_hash: Set(input.value_hash),
            expires_at: Set(input.expires_at),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthVerification::from)
        .map_err(map_db_err)
    }

    async fn find_verification(
        &self,
        identifier: &str,
        value_hash: &str,
    ) -> Result<Option<AuthVerification>, AuthFlowError> {
        AuthVerificationEntity::find()
            .filter(AuthVerificationColumn::Identifier.eq(identifier))
            .filter(AuthVerificationColumn::ValueHash.eq(value_hash))
            .one(&self.db)
            .await
            .map(|verification| verification.map(AuthVerification::from))
            .map_err(map_db_err)
    }

    async fn find_latest_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<AuthVerification>, AuthFlowError> {
        AuthVerificationEntity::find()
            .filter(AuthVerificationColumn::Identifier.eq(identifier))
            .order_by_desc(AuthVerificationColumn::CreatedAt)
            .one(&self.db)
            .await
            .map(|verification| verification.map(AuthVerification::from))
            .map_err(map_db_err)
    }

    async fn delete_verification(&self, id: Uuid) -> Result<(), AuthFlowError> {
        AuthVerificationEntity::delete_by_id(id)
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn delete_expired_verifications(
        &self,
        now: chrono::DateTime<Utc>,
    ) -> Result<u64, AuthFlowError> {
        AuthVerificationEntity::delete_many()
            .filter(AuthVerificationColumn::ExpiresAt.lte(now))
            .exec(&self.db)
            .await
            .map(|result| result.rows_affected)
            .map_err(map_db_err)
    }

    async fn swap_verification_value(
        &self,
        id: Uuid,
        expected_value_hash: &str,
        new_value_hash: &str,
    ) -> Result<bool, AuthFlowError> {
        // One conditional UPDATE: the database decides the one winner.
        AuthVerificationEntity::update_many()
            .col_expr(
                AuthVerificationColumn::ValueHash,
                sea_orm::sea_query::Expr::value(new_value_hash),
            )
            .col_expr(
                AuthVerificationColumn::UpdatedAt,
                sea_orm::sea_query::Expr::value(Utc::now()),
            )
            .filter(AuthVerificationColumn::Id.eq(id))
            .filter(AuthVerificationColumn::ValueHash.eq(expected_value_hash))
            .exec(&self.db)
            .await
            .map(|result| result.rows_affected == 1)
            .map_err(map_db_err)
    }

    async fn mark_email_verified(&self, user_id: Uuid) -> Result<(), AuthFlowError> {
        let user = AuthUserEntity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthUserActiveModel = user.into();
        active.email_verified = Set(true);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn create_api_key(&self, input: AuthApiKeyCreate) -> Result<AuthApiKey, AuthFlowError> {
        let now = Utc::now();
        AuthApiKeyActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(input.name),
            prefix: Set(input.prefix),
            key_hash: Set(input.key_hash),
            user_id: Set(input.user_id),
            enabled: Set(input.enabled),
            rate_limit_enabled: Set(input.rate_limit_enabled),
            rate_limit_time_window: Set(input.rate_limit_time_window),
            rate_limit_max: Set(input.rate_limit_max),
            request_count: Set(input.request_count),
            remaining: Set(input.remaining),
            expires_at: Set(input.expires_at),
            permissions_json: Set(input.permissions_json),
            metadata_json: Set(input.metadata_json),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthApiKey::from)
        .map_err(map_db_err)
    }

    async fn find_api_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<AuthApiKey>, AuthFlowError> {
        AuthApiKeyEntity::find()
            .filter(AuthApiKeyColumn::KeyHash.eq(key_hash))
            .one(&self.db)
            .await
            .map(|key| key.map(AuthApiKey::from))
            .map_err(map_db_err)
    }

    async fn find_api_key_by_id(&self, id: Uuid) -> Result<Option<AuthApiKey>, AuthFlowError> {
        AuthApiKeyEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map(|key| key.map(AuthApiKey::from))
            .map_err(map_db_err)
    }

    async fn list_api_keys_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<AuthApiKey>, AuthFlowError> {
        AuthApiKeyEntity::find()
            .filter(AuthApiKeyColumn::UserId.eq(user_id))
            .all(&self.db)
            .await
            .map(|keys| keys.into_iter().map(AuthApiKey::from).collect())
            .map_err(map_db_err)
    }

    async fn update_api_key(
        &self,
        id: Uuid,
        name: Option<String>,
        enabled: Option<bool>,
        expires_at: Option<DateTime<Utc>>,
        permissions_json: Option<String>,
        rate_limit_time_window: Option<i64>,
        rate_limit_max: Option<i64>,
        metadata_json: Option<String>,
    ) -> Result<AuthApiKey, AuthFlowError> {
        let key = AuthApiKeyEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthApiKeyActiveModel = key.into();
        if name.is_some() {
            active.name = Set(name);
        }
        if let Some(enabled) = enabled {
            active.enabled = Set(enabled);
        }
        if expires_at.is_some() {
            active.expires_at = Set(expires_at);
        }
        if permissions_json.is_some() {
            active.permissions_json = Set(permissions_json);
        }
        if rate_limit_time_window.is_some() {
            active.rate_limit_time_window = Set(rate_limit_time_window);
        }
        if rate_limit_max.is_some() {
            active.rate_limit_enabled = Set(true);
            active.rate_limit_max = Set(rate_limit_max);
            active.remaining = Set(rate_limit_max);
            active.request_count = Set(Some(0));
        }
        if metadata_json.is_some() {
            active.metadata_json = Set(metadata_json);
        }
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthApiKey::from)
            .map_err(map_db_err)
    }

    async fn delete_api_key(&self, id: Uuid) -> Result<(), AuthFlowError> {
        AuthApiKeyEntity::delete_by_id(id)
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn update_api_key_usage(
        &self,
        id: Uuid,
        request_count: Option<i64>,
        remaining: Option<i64>,
    ) -> Result<(), AuthFlowError> {
        let key = AuthApiKeyEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthApiKeyActiveModel = key.into();
        active.request_count = Set(request_count);
        active.remaining = Set(remaining);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn set_api_key_enabled(&self, id: Uuid, enabled: bool) -> Result<(), AuthFlowError> {
        let key = AuthApiKeyEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthApiKeyActiveModel = key.into();
        active.enabled = Set(enabled);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn create_passkey(&self, input: AuthPasskeyCreate) -> Result<AuthPasskey, AuthFlowError> {
        AuthPasskeyActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(input.name),
            user_id: Set(input.user_id),
            public_key: Set(input.public_key),
            credential_id: Set(input.credential_id),
            counter: Set(input.counter),
            device_type: Set(input.device_type),
            backed_up: Set(input.backed_up),
            transports: Set(input.transports),
            created_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await
        .map(AuthPasskey::from)
        .map_err(map_db_err)
    }

    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<AuthPasskey>, AuthFlowError> {
        AuthPasskeyEntity::find()
            .filter(AuthPasskeyColumn::CredentialId.eq(credential_id))
            .one(&self.db)
            .await
            .map(|passkey| passkey.map(AuthPasskey::from))
            .map_err(map_db_err)
    }

    async fn list_passkeys_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<AuthPasskey>, AuthFlowError> {
        AuthPasskeyEntity::find()
            .filter(AuthPasskeyColumn::UserId.eq(user_id))
            .all(&self.db)
            .await
            .map(|passkeys| passkeys.into_iter().map(AuthPasskey::from).collect())
            .map_err(map_db_err)
    }

    async fn update_passkey_counter(
        &self,
        credential_id: &str,
        counter: i64,
    ) -> Result<AuthPasskey, AuthFlowError> {
        let passkey = AuthPasskeyEntity::find()
            .filter(AuthPasskeyColumn::CredentialId.eq(credential_id))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthPasskeyActiveModel = passkey.into();
        active.counter = Set(counter);
        active
            .update(&self.db)
            .await
            .map(AuthPasskey::from)
            .map_err(map_db_err)
    }

    async fn delete_passkey_by_credential_id(
        &self,
        credential_id: &str,
    ) -> Result<(), AuthFlowError> {
        AuthPasskeyEntity::delete_many()
            .filter(AuthPasskeyColumn::CredentialId.eq(credential_id))
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn create_organization(
        &self,
        input: AuthOrganizationCreate,
    ) -> Result<AuthOrganization, AuthFlowError> {
        let now = Utc::now();
        AuthOrganizationActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(input.name),
            slug: Set(input.slug),
            logo: Set(input.logo),
            metadata_json: Set(input.metadata_json),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthOrganization::from)
        .map_err(map_db_err)
    }

    async fn create_organization_with_owner(
        &self,
        organization_input: AuthOrganizationCreate,
        owner_user_id: Uuid,
    ) -> Result<(AuthOrganization, AuthMember), AuthFlowError> {
        self.db
            .transaction::<_, (AuthOrganization, AuthMember), sea_orm::DbErr>(|txn| {
                Box::pin(async move {
                    let now = Utc::now();
                    let organization = AuthOrganizationActiveModel {
                        id: Set(Uuid::new_v4()),
                        name: Set(organization_input.name),
                        slug: Set(organization_input.slug),
                        logo: Set(organization_input.logo),
                        metadata_json: Set(organization_input.metadata_json),
                        created_at: Set(now),
                        updated_at: Set(now),
                    }
                    .insert(txn)
                    .await?;
                    let member = AuthMemberActiveModel {
                        id: Set(Uuid::new_v4()),
                        organization_id: Set(organization.id),
                        user_id: Set(owner_user_id),
                        role: Set("owner".into()),
                        created_at: Set(now),
                    }
                    .insert(txn)
                    .await?;
                    Ok((
                        AuthOrganization::from(organization),
                        AuthMember::from(member),
                    ))
                })
            })
            .await
            .map_err(map_txn_err)
    }

    async fn find_organization_by_slug(
        &self,
        slug: &str,
    ) -> Result<Option<AuthOrganization>, AuthFlowError> {
        AuthOrganizationEntity::find()
            .filter(AuthOrganizationColumn::Slug.eq(slug))
            .one(&self.db)
            .await
            .map(|org| org.map(AuthOrganization::from))
            .map_err(map_db_err)
    }

    async fn find_organization_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<AuthOrganization>, AuthFlowError> {
        AuthOrganizationEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map(|org| org.map(AuthOrganization::from))
            .map_err(map_db_err)
    }

    async fn list_organizations_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(AuthOrganization, AuthMember)>, AuthFlowError> {
        let members: Vec<AuthMember> = AuthMemberEntity::find()
            .filter(AuthMemberColumn::UserId.eq(user_id))
            .all(&self.db)
            .await
            .map(|rows| rows.into_iter().map(AuthMember::from).collect())
            .map_err(map_db_err)?;
        if members.is_empty() {
            return Ok(Vec::new());
        }
        // One `IN (..)` rather than a query per membership.
        let ids: Vec<Uuid> = members.iter().map(|m| m.organization_id).collect();
        let organizations: Vec<AuthOrganization> = AuthOrganizationEntity::find()
            .filter(AuthOrganizationColumn::Id.is_in(ids))
            .order_by_asc(AuthOrganizationColumn::Name)
            .all(&self.db)
            .await
            .map(|rows| rows.into_iter().map(AuthOrganization::from).collect())
            .map_err(map_db_err)?;
        let by_id: std::collections::HashMap<Uuid, AuthMember> = members
            .into_iter()
            .map(|m| (m.organization_id, m))
            .collect();
        Ok(organizations
            .into_iter()
            .filter_map(|org| {
                let member = by_id.get(&org.id)?.clone();
                Some((org, member))
            })
            .collect())
    }

    async fn update_organization(
        &self,
        id: Uuid,
        name: Option<String>,
        slug: Option<String>,
        logo: Option<Option<String>>,
        metadata_json: Option<Option<String>>,
    ) -> Result<AuthOrganization, AuthFlowError> {
        let organization = AuthOrganizationEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthOrganizationActiveModel = organization.into();
        if let Some(name) = name {
            active.name = Set(name);
        }
        if let Some(slug) = slug {
            active.slug = Set(slug);
        }
        // `Option<Option<_>>`: the outer says whether to touch the
        // column, the inner is the value to put there. Without the
        // nesting there is no way to clear a logo.
        if let Some(logo) = logo {
            active.logo = Set(logo);
        }
        if let Some(metadata_json) = metadata_json {
            active.metadata_json = Set(metadata_json);
        }
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthOrganization::from)
            .map_err(map_db_err)
    }

    async fn delete_organization(&self, id: Uuid) -> Result<(), AuthFlowError> {
        self.db
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                Box::pin(async move {
                    // Team memberships hang off teams, not the
                    // organization, so they are collected first.
                    let team_ids: Vec<Uuid> = AuthTeamEntity::find()
                        .filter(AuthTeamColumn::OrganizationId.eq(id))
                        .all(txn)
                        .await?
                        .into_iter()
                        .map(|team| team.id)
                        .collect();
                    if !team_ids.is_empty() {
                        AuthTeamMemberEntity::delete_many()
                            .filter(AuthTeamMemberColumn::TeamId.is_in(team_ids))
                            .exec(txn)
                            .await?;
                    }
                    AuthTeamEntity::delete_many()
                        .filter(AuthTeamColumn::OrganizationId.eq(id))
                        .exec(txn)
                        .await?;
                    AuthInviteLinkEntity::delete_many()
                        .filter(AuthInviteLinkColumn::OrganizationId.eq(id))
                        .exec(txn)
                        .await?;
                    AuthInvitationEntity::delete_many()
                        .filter(AuthInvitationColumn::OrganizationId.eq(id))
                        .exec(txn)
                        .await?;
                    AuthOrganizationRoleEntity::delete_many()
                        .filter(AuthOrganizationRoleColumn::OrganizationId.eq(id))
                        .exec(txn)
                        .await?;
                    AuthMemberEntity::delete_many()
                        .filter(AuthMemberColumn::OrganizationId.eq(id))
                        .exec(txn)
                        .await?;
                    AuthOrganizationEntity::delete_by_id(id).exec(txn).await?;
                    Ok(())
                })
            })
            .await
            .map_err(map_txn_err)
    }

    async fn delete_member(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), AuthFlowError> {
        AuthMemberEntity::delete_many()
            .filter(AuthMemberColumn::OrganizationId.eq(organization_id))
            .filter(AuthMemberColumn::UserId.eq(user_id))
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn create_member(&self, input: AuthMemberCreate) -> Result<AuthMember, AuthFlowError> {
        AuthMemberActiveModel {
            id: Set(Uuid::new_v4()),
            organization_id: Set(input.organization_id),
            user_id: Set(input.user_id),
            role: Set(input.role),
            created_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await
        .map(AuthMember::from)
        .map_err(map_db_err)
    }

    async fn create_agent_link(
        &self,
        input: AuthAgentLinkCreate,
    ) -> Result<AuthAgentLink, AuthFlowError> {
        AuthAgentLinkActiveModel {
            id: Set(Uuid::new_v4()),
            owner_user_id: Set(input.owner_user_id),
            agent_user_id: Set(input.agent_user_id),
            max_role: Set(input.max_role),
            created_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await
        .map(AuthAgentLink::from)
        .map_err(map_db_err)
    }

    async fn list_agent_links_for_owner(
        &self,
        owner_user_id: Uuid,
    ) -> Result<Vec<AuthAgentLink>, AuthFlowError> {
        AuthAgentLinkEntity::find()
            .filter(AuthAgentLinkColumn::OwnerUserId.eq(owner_user_id))
            .order_by_asc(AuthAgentLinkColumn::CreatedAt)
            .all(&self.db)
            .await
            .map(|links| links.into_iter().map(AuthAgentLink::from).collect())
            .map_err(map_db_err)
    }

    async fn list_agent_links_for_agent(
        &self,
        agent_user_id: Uuid,
    ) -> Result<Vec<AuthAgentLink>, AuthFlowError> {
        AuthAgentLinkEntity::find()
            .filter(AuthAgentLinkColumn::AgentUserId.eq(agent_user_id))
            .all(&self.db)
            .await
            .map(|links| links.into_iter().map(AuthAgentLink::from).collect())
            .map_err(map_db_err)
    }

    async fn delete_agent_link(
        &self,
        id: Uuid,
        owner_user_id: Uuid,
    ) -> Result<bool, AuthFlowError> {
        AuthAgentLinkEntity::delete_many()
            .filter(AuthAgentLinkColumn::Id.eq(id))
            .filter(AuthAgentLinkColumn::OwnerUserId.eq(owner_user_id))
            .exec(&self.db)
            .await
            .map(|result| result.rows_affected > 0)
            .map_err(map_db_err)
    }

    async fn find_device(&self, id: Uuid) -> Result<Option<auth_proto::AuthDevice>, AuthFlowError> {
        AuthDeviceEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map(|row| row.map(auth_proto::AuthDevice::from))
            .map_err(map_db_err)
    }

    async fn upsert_device(
        &self,
        device: auth_proto::AuthDevice,
    ) -> Result<auth_proto::AuthDevice, AuthFlowError> {
        let now = Utc::now();
        let existing = AuthDeviceEntity::find_by_id(device.id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?;
        let saved = if let Some(row) = existing {
            let mut active: AuthDeviceActiveModel = row.into();
            active.name = Set(device.name);
            active.platform = Set(device.platform);
            active.endpoint_id = Set(device.endpoint_id);
            active.relay_url = Set(device.relay_url);
            active.last_seen_at = Set(now);
            active.update(&self.db).await
        } else {
            AuthDeviceActiveModel {
                id: Set(device.id),
                user_id: Set(device.user_id),
                name: Set(device.name),
                platform: Set(device.platform),
                endpoint_id: Set(device.endpoint_id),
                relay_url: Set(device.relay_url),
                created_at: Set(now),
                last_seen_at: Set(now),
            }
            .insert(&self.db)
            .await
        };
        saved.map(auth_proto::AuthDevice::from).map_err(map_db_err)
    }

    async fn list_devices_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<auth_proto::AuthDevice>, AuthFlowError> {
        AuthDeviceEntity::find()
            .filter(AuthDeviceColumn::UserId.eq(user_id))
            .order_by_asc(AuthDeviceColumn::CreatedAt)
            .all(&self.db)
            .await
            .map(|rows| rows.into_iter().map(auth_proto::AuthDevice::from).collect())
            .map_err(map_db_err)
    }

    async fn delete_device(&self, id: Uuid, user_id: Uuid) -> Result<bool, AuthFlowError> {
        AuthDeviceEntity::delete_many()
            .filter(AuthDeviceColumn::Id.eq(id))
            .filter(AuthDeviceColumn::UserId.eq(user_id))
            .exec(&self.db)
            .await
            .map(|result| result.rows_affected > 0)
            .map_err(map_db_err)
    }

    async fn find_app_device(
        &self,
        app: &str,
        key: &str,
    ) -> Result<Option<auth_proto::AuthAppDevice>, AuthFlowError> {
        AuthAppDeviceEntity::find()
            .filter(AuthAppDeviceColumn::App.eq(app))
            .filter(AuthAppDeviceColumn::Key.eq(key))
            .one(&self.db)
            .await
            .map(|row| row.map(auth_proto::AuthAppDevice::from))
            .map_err(map_db_err)
    }

    async fn put_app_device(
        &self,
        device: auth_proto::AuthAppDevice,
    ) -> Result<bool, AuthFlowError> {
        let taken = AuthAppDeviceEntity::find()
            .filter(AuthAppDeviceColumn::App.eq(&device.app))
            .filter(AuthAppDeviceColumn::SessionId.eq(device.session_id))
            .filter(AuthAppDeviceColumn::Key.ne(&device.key))
            .one(&self.db)
            .await
            .map_err(map_db_err)?;
        if taken.is_some() {
            return Ok(false);
        }
        let put = AuthAppDeviceActiveModel {
            id: Set(device.id),
            user_id: Set(device.user_id),
            app: Set(device.app),
            key: Set(device.key),
            name: Set(device.name),
            platform: Set(device.platform),
            relay_url: Set(device.relay_url),
            session_id: Set(device.session_id),
            sign_in: Set(device.sign_in),
            proved_at: Set(device.proved_at),
            created_at: Set(device.created_at),
            last_seen_at: Set(device.last_seen_at),
        };
        // In place of the key's row, in one statement; two keys of one login
        // at the same moment meet the index that allows one.
        AuthAppDeviceEntity::insert(put)
            .on_conflict(
                OnConflict::columns([AuthAppDeviceColumn::App, AuthAppDeviceColumn::Key])
                    .update_columns([
                        AuthAppDeviceColumn::UserId,
                        AuthAppDeviceColumn::Name,
                        AuthAppDeviceColumn::Platform,
                        AuthAppDeviceColumn::RelayUrl,
                        AuthAppDeviceColumn::SessionId,
                        AuthAppDeviceColumn::SignIn,
                        AuthAppDeviceColumn::ProvedAt,
                        AuthAppDeviceColumn::CreatedAt,
                        AuthAppDeviceColumn::LastSeenAt,
                    ])
                    .to_owned(),
            )
            .exec_without_returning(&self.db)
            .await
            .map(|_| true)
            .map_err(map_db_err)
    }

    async fn prove_app_device(&self, app: &str, key: &str, at: i64) -> Result<bool, AuthFlowError> {
        AuthAppDeviceEntity::update_many()
            .col_expr(AuthAppDeviceColumn::ProvedAt, Expr::value(at))
            .col_expr(AuthAppDeviceColumn::LastSeenAt, Expr::value(Utc::now()))
            .filter(AuthAppDeviceColumn::App.eq(app))
            .filter(AuthAppDeviceColumn::Key.eq(key))
            .filter(AuthAppDeviceColumn::ProvedAt.lt(at))
            .exec(&self.db)
            .await
            .map(|result| result.rows_affected > 0)
            .map_err(map_db_err)
    }

    async fn list_app_devices_for_user(
        &self,
        user_id: Uuid,
        app: &str,
    ) -> Result<Vec<auth_proto::AuthAppDevice>, AuthFlowError> {
        AuthAppDeviceEntity::find()
            .filter(AuthAppDeviceColumn::UserId.eq(user_id))
            .filter(AuthAppDeviceColumn::App.eq(app))
            .order_by_asc(AuthAppDeviceColumn::CreatedAt)
            .all(&self.db)
            .await
            .map(|rows| {
                rows.into_iter()
                    .map(auth_proto::AuthAppDevice::from)
                    .collect()
            })
            .map_err(map_db_err)
    }

    async fn delete_app_device(
        &self,
        user_id: Uuid,
        app: &str,
        key: &str,
    ) -> Result<bool, AuthFlowError> {
        AuthAppDeviceEntity::delete_many()
            .filter(AuthAppDeviceColumn::UserId.eq(user_id))
            .filter(AuthAppDeviceColumn::App.eq(app))
            .filter(AuthAppDeviceColumn::Key.eq(key))
            .exec(&self.db)
            .await
            .map(|result| result.rows_affected > 0)
            .map_err(map_db_err)
    }

    async fn find_account_org(
        &self,
        user_id: Uuid,
    ) -> Result<Option<auth_proto::AuthAccountOrg>, AuthFlowError> {
        AuthAccountOrgEntity::find()
            .filter(AuthAccountOrgColumn::UserId.eq(user_id))
            .one(&self.db)
            .await
            .map(|row| row.map(auth_proto::AuthAccountOrg::from))
            .map_err(map_db_err)
    }

    async fn claim_account_org(
        &self,
        org: auth_proto::AuthAccountOrg,
    ) -> Result<auth_proto::AuthAccountOrg, AuthFlowError> {
        if let Some(held) = self.find_account_org(org.user_id).await? {
            return Ok(held);
        }
        let inserted = AuthAccountOrgActiveModel {
            id: Set(org.id),
            user_id: Set(org.user_id),
            org_id: Set(org.org_id),
            slug: Set(org.slug),
            display_name: Set(org.display_name),
            first_device_id: Set(org.first_device_id),
            created_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await;
        match inserted {
            Ok(row) => Ok(auth_proto::AuthAccountOrg::from(row)),
            // Lost a race to another device (the unique index): theirs
            // stands.
            Err(err) => self
                .find_account_org(org.user_id)
                .await?
                .ok_or_else(|| map_db_err(err)),
        }
    }

    async fn find_member(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<AuthMember>, AuthFlowError> {
        AuthMemberEntity::find()
            .filter(AuthMemberColumn::OrganizationId.eq(organization_id))
            .filter(AuthMemberColumn::UserId.eq(user_id))
            .one(&self.db)
            .await
            .map(|member| member.map(AuthMember::from))
            .map_err(map_db_err)
    }

    async fn list_members_by_organization(
        &self,
        organization_id: Uuid,
    ) -> Result<Vec<AuthMember>, AuthFlowError> {
        AuthMemberEntity::find()
            .filter(AuthMemberColumn::OrganizationId.eq(organization_id))
            .all(&self.db)
            .await
            .map(|members| members.into_iter().map(AuthMember::from).collect())
            .map_err(map_db_err)
    }

    async fn update_member_role(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
        role: String,
    ) -> Result<AuthMember, AuthFlowError> {
        let member = AuthMemberEntity::find()
            .filter(AuthMemberColumn::OrganizationId.eq(organization_id))
            .filter(AuthMemberColumn::UserId.eq(user_id))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::PermissionDenied)?;
        let mut active: AuthMemberActiveModel = member.into();
        active.role = Set(role);
        active
            .update(&self.db)
            .await
            .map(AuthMember::from)
            .map_err(map_db_err)
    }

    async fn create_organization_role(
        &self,
        input: AuthOrganizationRoleCreate,
    ) -> Result<AuthOrganizationRole, AuthFlowError> {
        let now = Utc::now();
        AuthOrganizationRoleActiveModel {
            id: Set(Uuid::new_v4()),
            organization_id: Set(input.organization_id),
            role: Set(input.role),
            permissions_json: Set(input.permissions_json),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthOrganizationRole::from)
        .map_err(map_db_err)
    }

    async fn find_organization_role(
        &self,
        organization_id: Uuid,
        role: &str,
    ) -> Result<Option<AuthOrganizationRole>, AuthFlowError> {
        AuthOrganizationRoleEntity::find()
            .filter(AuthOrganizationRoleColumn::OrganizationId.eq(organization_id))
            .filter(AuthOrganizationRoleColumn::Role.eq(role))
            .one(&self.db)
            .await
            .map(|role| role.map(AuthOrganizationRole::from))
            .map_err(map_db_err)
    }

    async fn list_organization_roles(
        &self,
        organization_id: Uuid,
    ) -> Result<Vec<AuthOrganizationRole>, AuthFlowError> {
        AuthOrganizationRoleEntity::find()
            .filter(AuthOrganizationRoleColumn::OrganizationId.eq(organization_id))
            .all(&self.db)
            .await
            .map(|roles| roles.into_iter().map(AuthOrganizationRole::from).collect())
            .map_err(map_db_err)
    }

    async fn update_organization_role(
        &self,
        organization_id: Uuid,
        role: &str,
        permissions_json: String,
    ) -> Result<AuthOrganizationRole, AuthFlowError> {
        let role = AuthOrganizationRoleEntity::find()
            .filter(AuthOrganizationRoleColumn::OrganizationId.eq(organization_id))
            .filter(AuthOrganizationRoleColumn::Role.eq(role))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthOrganizationRoleActiveModel = role.into();
        active.permissions_json = Set(permissions_json);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthOrganizationRole::from)
            .map_err(map_db_err)
    }

    async fn delete_organization_role(
        &self,
        organization_id: Uuid,
        role: &str,
    ) -> Result<(), AuthFlowError> {
        AuthOrganizationRoleEntity::delete_many()
            .filter(AuthOrganizationRoleColumn::OrganizationId.eq(organization_id))
            .filter(AuthOrganizationRoleColumn::Role.eq(role))
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn create_team(&self, input: AuthTeamCreate) -> Result<AuthTeam, AuthFlowError> {
        let now = Utc::now();
        AuthTeamActiveModel {
            id: Set(Uuid::new_v4()),
            organization_id: Set(input.organization_id),
            name: Set(input.name),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthTeam::from)
        .map_err(map_db_err)
    }

    async fn find_team_by_id(&self, id: Uuid) -> Result<Option<AuthTeam>, AuthFlowError> {
        AuthTeamEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map(|team| team.map(AuthTeam::from))
            .map_err(map_db_err)
    }

    async fn list_teams_by_organization(
        &self,
        organization_id: Uuid,
    ) -> Result<Vec<AuthTeam>, AuthFlowError> {
        AuthTeamEntity::find()
            .filter(AuthTeamColumn::OrganizationId.eq(organization_id))
            .all(&self.db)
            .await
            .map(|teams| teams.into_iter().map(AuthTeam::from).collect())
            .map_err(map_db_err)
    }

    async fn update_team_name(&self, id: Uuid, name: String) -> Result<AuthTeam, AuthFlowError> {
        let team = AuthTeamEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthTeamActiveModel = team.into();
        active.name = Set(name);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(AuthTeam::from)
            .map_err(map_db_err)
    }

    async fn delete_team(&self, id: Uuid) -> Result<(), AuthFlowError> {
        AuthTeamMemberEntity::delete_many()
            .filter(AuthTeamMemberColumn::TeamId.eq(id))
            .exec(&self.db)
            .await
            .map_err(map_db_err)?;
        AuthTeamEntity::delete_by_id(id)
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn create_team_member(
        &self,
        input: AuthTeamMemberCreate,
    ) -> Result<AuthTeamMember, AuthFlowError> {
        AuthTeamMemberActiveModel {
            id: Set(Uuid::new_v4()),
            team_id: Set(input.team_id),
            user_id: Set(input.user_id),
            created_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await
        .map(AuthTeamMember::from)
        .map_err(map_db_err)
    }

    async fn find_team_member(
        &self,
        team_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<AuthTeamMember>, AuthFlowError> {
        AuthTeamMemberEntity::find()
            .filter(AuthTeamMemberColumn::TeamId.eq(team_id))
            .filter(AuthTeamMemberColumn::UserId.eq(user_id))
            .one(&self.db)
            .await
            .map(|member| member.map(AuthTeamMember::from))
            .map_err(map_db_err)
    }

    async fn list_team_members(&self, team_id: Uuid) -> Result<Vec<AuthTeamMember>, AuthFlowError> {
        AuthTeamMemberEntity::find()
            .filter(AuthTeamMemberColumn::TeamId.eq(team_id))
            .all(&self.db)
            .await
            .map(|members| members.into_iter().map(AuthTeamMember::from).collect())
            .map_err(map_db_err)
    }

    async fn delete_team_member(&self, team_id: Uuid, user_id: Uuid) -> Result<(), AuthFlowError> {
        AuthTeamMemberEntity::delete_many()
            .filter(AuthTeamMemberColumn::TeamId.eq(team_id))
            .filter(AuthTeamMemberColumn::UserId.eq(user_id))
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn update_session_active_organization(
        &self,
        token_hash: &str,
        organization_id: Option<Uuid>,
    ) -> Result<(), AuthFlowError> {
        let session = AuthSessionEntity::find()
            .filter(AuthSessionColumn::TokenHash.eq(token_hash))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthSessionActiveModel = session.into();
        active.active_organization_id = Set(organization_id);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn create_invitation(
        &self,
        input: AuthInvitationCreate,
    ) -> Result<AuthInvitation, AuthFlowError> {
        AuthInvitationActiveModel {
            id: Set(Uuid::new_v4()),
            organization_id: Set(input.organization_id),
            email: Set(input.email),
            role: Set(input.role),
            status: Set(input.status),
            inviter_id: Set(input.inviter_id),
            expires_at: Set(input.expires_at),
            created_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await
        .map(AuthInvitation::from)
        .map_err(map_db_err)
    }

    async fn find_invitation_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<AuthInvitation>, AuthFlowError> {
        AuthInvitationEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map(|invite| invite.map(AuthInvitation::from))
            .map_err(map_db_err)
    }

    async fn update_invitation_status(
        &self,
        id: Uuid,
        status: String,
    ) -> Result<(), AuthFlowError> {
        let invitation = AuthInvitationEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthInvitationActiveModel = invitation.into();
        active.status = Set(status);
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn accept_invitation_membership(
        &self,
        member_input: AuthMemberCreate,
        invitation_id: Uuid,
        accepted_status: String,
        verification_id: Uuid,
    ) -> Result<(), AuthFlowError> {
        self.db
            .transaction::<_, (), sea_orm::DbErr>(|txn| {
                Box::pin(async move {
                    AuthMemberActiveModel {
                        id: Set(Uuid::new_v4()),
                        organization_id: Set(member_input.organization_id),
                        user_id: Set(member_input.user_id),
                        role: Set(member_input.role),
                        created_at: Set(Utc::now()),
                    }
                    .insert(txn)
                    .await?;

                    let invitation = AuthInvitationEntity::find_by_id(invitation_id)
                        .one(txn)
                        .await?
                        .ok_or_else(|| sea_orm::DbErr::RecordNotFound(invitation_id.to_string()))?;
                    let mut active: AuthInvitationActiveModel = invitation.into();
                    active.status = Set(accepted_status);
                    active.update(txn).await?;

                    AuthVerificationEntity::delete_by_id(verification_id)
                        .exec(txn)
                        .await?;
                    Ok(())
                })
            })
            .await
            .map_err(map_txn_err)
    }

    async fn list_invitations_by_organization(
        &self,
        organization_id: Uuid,
    ) -> Result<Vec<AuthInvitation>, AuthFlowError> {
        AuthInvitationEntity::find()
            .filter(AuthInvitationColumn::OrganizationId.eq(organization_id))
            .order_by_desc(AuthInvitationColumn::CreatedAt)
            .all(&self.db)
            .await
            .map(|rows| rows.into_iter().map(AuthInvitation::from).collect())
            .map_err(map_db_err)
    }

    async fn list_pending_invitations_for_email(
        &self,
        email: &str,
    ) -> Result<Vec<AuthInvitation>, AuthFlowError> {
        AuthInvitationEntity::find()
            .filter(AuthInvitationColumn::Email.eq(email))
            .filter(AuthInvitationColumn::Status.eq(auth_proto::InvitationStatus::Pending.as_str()))
            .order_by_desc(AuthInvitationColumn::CreatedAt)
            .all(&self.db)
            .await
            .map(|rows| rows.into_iter().map(AuthInvitation::from).collect())
            .map_err(map_db_err)
    }

    async fn find_pending_invitation(
        &self,
        organization_id: Uuid,
        email: &str,
    ) -> Result<Option<AuthInvitation>, AuthFlowError> {
        AuthInvitationEntity::find()
            .filter(AuthInvitationColumn::OrganizationId.eq(organization_id))
            .filter(AuthInvitationColumn::Email.eq(email))
            .filter(AuthInvitationColumn::Status.eq(auth_proto::InvitationStatus::Pending.as_str()))
            .one(&self.db)
            .await
            .map(|row| row.map(AuthInvitation::from))
            .map_err(map_db_err)
    }

    async fn create_invite_link(
        &self,
        input: AuthInviteLinkCreate,
    ) -> Result<AuthInviteLink, AuthFlowError> {
        AuthInviteLinkActiveModel {
            id: Set(Uuid::new_v4()),
            organization_id: Set(input.organization_id),
            token_hash: Set(input.token_hash),
            label: Set(input.label),
            role: Set(input.role),
            created_by: Set(input.created_by),
            expires_at: Set(input.expires_at),
            max_uses: Set(input.max_uses),
            uses: Set(0),
            revoked_at: Set(input.revoked_at),
            created_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await
        .map(AuthInviteLink::from)
        .map_err(map_db_err)
    }

    async fn find_invite_link_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<AuthInviteLink>, AuthFlowError> {
        AuthInviteLinkEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map(|row| row.map(AuthInviteLink::from))
            .map_err(map_db_err)
    }

    async fn find_invite_link_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthInviteLink>, AuthFlowError> {
        AuthInviteLinkEntity::find()
            .filter(AuthInviteLinkColumn::TokenHash.eq(token_hash))
            .one(&self.db)
            .await
            .map(|row| row.map(AuthInviteLink::from))
            .map_err(map_db_err)
    }

    async fn list_invite_links_by_organization(
        &self,
        organization_id: Uuid,
    ) -> Result<Vec<AuthInviteLink>, AuthFlowError> {
        AuthInviteLinkEntity::find()
            .filter(AuthInviteLinkColumn::OrganizationId.eq(organization_id))
            .order_by_desc(AuthInviteLinkColumn::CreatedAt)
            .all(&self.db)
            .await
            .map(|rows| rows.into_iter().map(AuthInviteLink::from).collect())
            .map_err(map_db_err)
    }

    async fn revoke_invite_link(
        &self,
        id: Uuid,
        revoked_at: DateTime<Utc>,
    ) -> Result<(), AuthFlowError> {
        let link = AuthInviteLinkEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthInviteLinkActiveModel = link.into();
        active.revoked_at = Set(Some(revoked_at));
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    // r[impl auth.storage.transactions]
    async fn redeem_invite_link(
        &self,
        link_id: Uuid,
        member_input: AuthMemberCreate,
    ) -> Result<AuthMember, AuthFlowError> {
        self.db
            .transaction::<_, AuthMember, sea_orm::DbErr>(|txn| {
                Box::pin(async move {
                    let member = AuthMemberActiveModel {
                        id: Set(Uuid::new_v4()),
                        organization_id: Set(member_input.organization_id),
                        user_id: Set(member_input.user_id),
                        role: Set(member_input.role),
                        created_at: Set(Utc::now()),
                    }
                    .insert(txn)
                    .await?;
                    if let Some(link) = AuthInviteLinkEntity::find_by_id(link_id).one(txn).await? {
                        let next = link.uses.saturating_add(1);
                        let mut active: AuthInviteLinkActiveModel = link.into();
                        active.uses = Set(next);
                        active.update(txn).await?;
                    }
                    Ok(AuthMember::from(member))
                })
            })
            .await
            .map_err(map_txn_err)
    }

    async fn increment_invite_link_uses(&self, id: Uuid) -> Result<(), AuthFlowError> {
        let Some(link) = AuthInviteLinkEntity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
        else {
            return Ok(());
        };
        let next = link.uses.saturating_add(1);
        let mut active: AuthInviteLinkActiveModel = link.into();
        active.uses = Set(next);
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn create_passkey_ceremony(
        &self,
        input: AuthPasskeyCeremonyCreate,
    ) -> Result<AuthPasskeyCeremony, AuthFlowError> {
        AuthPasskeyCeremonyActiveModel {
            id: Set(Uuid::new_v4()),
            handle_hash: Set(input.handle_hash),
            kind: Set(input.kind),
            user_id: Set(input.user_id),
            state_json: Set(input.state_json),
            expires_at: Set(input.expires_at),
            created_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await
        .map(AuthPasskeyCeremony::from)
        .map_err(map_db_err)
    }

    async fn find_passkey_ceremony_by_handle_hash(
        &self,
        handle_hash: &str,
    ) -> Result<Option<AuthPasskeyCeremony>, AuthFlowError> {
        AuthPasskeyCeremonyEntity::find()
            .filter(AuthPasskeyCeremonyColumn::HandleHash.eq(handle_hash))
            .one(&self.db)
            .await
            .map(|row| row.map(AuthPasskeyCeremony::from))
            .map_err(map_db_err)
    }

    async fn delete_passkey_ceremony(&self, id: Uuid) -> Result<(), AuthFlowError> {
        AuthPasskeyCeremonyEntity::delete_by_id(id)
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn update_passkey_credential(
        &self,
        credential_id: &str,
        public_key: String,
        counter: i64,
        backed_up: bool,
    ) -> Result<AuthPasskey, AuthFlowError> {
        let passkey = AuthPasskeyEntity::find()
            .filter(AuthPasskeyColumn::CredentialId.eq(credential_id))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthPasskeyActiveModel = passkey.into();
        active.public_key = Set(public_key);
        active.counter = Set(counter);
        active.backed_up = Set(backed_up);
        active
            .update(&self.db)
            .await
            .map(AuthPasskey::from)
            .map_err(map_db_err)
    }

    async fn create_two_factor(
        &self,
        input: AuthTwoFactorCreate,
    ) -> Result<AuthTwoFactor, AuthFlowError> {
        let now = Utc::now();
        AuthTwoFactorActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(input.user_id),
            secret_ciphertext: Set(input.secret_ciphertext),
            backup_codes_hash: Set(input.backup_codes_hash),
            attempt_count: Set(input.attempt_count),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&self.db)
        .await
        .map(AuthTwoFactor::from)
        .map_err(map_db_err)
    }

    async fn find_two_factor_by_user_id(
        &self,
        user_id: Uuid,
    ) -> Result<Option<AuthTwoFactor>, AuthFlowError> {
        AuthTwoFactorEntity::find()
            .filter(AuthTwoFactorColumn::UserId.eq(user_id))
            .one(&self.db)
            .await
            .map(|two_factor| two_factor.map(AuthTwoFactor::from))
            .map_err(map_db_err)
    }

    async fn delete_two_factor(&self, user_id: Uuid) -> Result<(), AuthFlowError> {
        AuthTwoFactorEntity::delete_many()
            .filter(AuthTwoFactorColumn::UserId.eq(user_id))
            .exec(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn update_two_factor_backup_codes(
        &self,
        user_id: Uuid,
        backup_codes_hash: Option<String>,
    ) -> Result<(), AuthFlowError> {
        let two_factor = AuthTwoFactorEntity::find()
            .filter(AuthTwoFactorColumn::UserId.eq(user_id))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthTwoFactorActiveModel = two_factor.into();
        active.backup_codes_hash = Set(backup_codes_hash);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn increment_two_factor_attempts(
        &self,
        user_id: Uuid,
        window_start: DateTime<Utc>,
    ) -> Result<i64, AuthFlowError> {
        let two_factor = AuthTwoFactorEntity::find()
            .filter(AuthTwoFactorColumn::UserId.eq(user_id))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        // `updated_at` is stamped by every increment, so it is when the
        // last failure was. Older than the window means the run of
        // failures has lapsed and this one starts a new run.
        let previous = if two_factor.updated_at >= window_start {
            two_factor.attempt_count
        } else {
            0
        };
        let next = previous.saturating_add(1);
        let mut active: AuthTwoFactorActiveModel = two_factor.into();
        active.attempt_count = Set(next);
        active.updated_at = Set(Utc::now());
        active.update(&self.db).await.map_err(map_db_err)?;
        Ok(next)
    }

    async fn reset_two_factor_attempts(&self, user_id: Uuid) -> Result<(), AuthFlowError> {
        let two_factor = AuthTwoFactorEntity::find()
            .filter(AuthTwoFactorColumn::UserId.eq(user_id))
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthTwoFactorActiveModel = two_factor.into();
        active.attempt_count = Set(0);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }

    async fn set_user_two_factor_enabled(
        &self,
        user_id: Uuid,
        enabled: bool,
    ) -> Result<(), AuthFlowError> {
        let user = AuthUserEntity::find_by_id(user_id)
            .one(&self.db)
            .await
            .map_err(map_db_err)?
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let mut active: AuthUserActiveModel = user.into();
        active.two_factor_enabled = Set(enabled);
        active.updated_at = Set(Utc::now());
        active
            .update(&self.db)
            .await
            .map(|_| ())
            .map_err(map_db_err)
    }
}

#[cfg(test)]
mod contract_tests {
    // r[verify auth.storage.repo-first]
    // r[verify auth.storage.no-public-sql]
    /// The database backend is reached through the storage contract, not
    /// through SQL adapters of its own.
    #[test]
    fn the_database_backend_implements_the_storage_contract() {
        fn implements<T: crate::storage::AuthStorage>() {}
        implements::<super::AuthSeaOrmStorage>();
    }
}
