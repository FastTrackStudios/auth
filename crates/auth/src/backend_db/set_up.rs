//! How to get into an account, changed by a person who is signed in to it,
//! as statements within a transaction that holds the account's row
//! ([`AuthStorage::set_up`](crate::AuthStorage::set_up)).
//!
//! What ends an account's sessions holds that row too, so either comes first
//! and the other sees all of it.

use auth_proto::{
    AuthAccountCreate, AuthAccountOrg, AuthAgentLinkCreate, AuthApiKeyCreate, AuthDevice,
    AuthFlowError, AuthPasskeyCreate, AuthTwoFactorCreate, AuthUser,
};
use chrono::Utc;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait,
    PaginatorTrait, QueryFilter, Set,
};
use uuid::Uuid;

use super::app_devices::{end_sessions, held_session, hold_user};
use crate::backend_db::{
    AuthAccountActiveModel, AuthAccountColumn as Account, AuthAccountEntity, AuthAccountModel,
    AuthAccountOrgActiveModel, AuthAccountOrgColumn as AccountOrg, AuthAccountOrgEntity,
    AuthAgentLinkActiveModel, AuthAgentLinkEntity, AuthApiKeyActiveModel, AuthApiKeyModel,
    AuthAppDeviceColumn as AppDevice, AuthDeviceActiveModel, AuthDeviceEntity,
    AuthPasskeyActiveModel, AuthPasskeyColumn as Passkey, AuthPasskeyEntity,
    AuthSessionColumn as Session, AuthSessionEntity, AuthTwoFactorActiveModel,
    AuthTwoFactorColumn as TwoFactor, AuthTwoFactorEntity, AuthUserActiveModel, AuthUserModel,
};
use crate::flows::email_password::PASSWORD_PROVIDER_ID;
use crate::flows::phone_number::{update_phone_metadata, user_phone_number_proven};
use crate::storage::{SetUp, WayUsed};

/// Why it isn't done: the database, or an answer for the person.
#[derive(Debug, thiserror::Error)]
pub(super) enum NotSetUp {
    #[error(transparent)]
    Database(#[from] DbErr),
    #[error(transparent)]
    Refused(#[from] AuthFlowError),
}

/// The person signed in with `session`, their account's row held.
async fn signed_in(txn: &DatabaseTransaction, session: Uuid) -> Result<AuthUserModel, NotSetUp> {
    let ended = AuthFlowError::SessionExpired;
    let found = AuthSessionEntity::find_by_id(session).one(txn).await?;
    let user_id = found.ok_or_else(|| ended.clone())?.user_id;
    let user = hold_user(txn, user_id).await?;
    let session = held_session(txn, session)
        .await?
        .filter(|session| session.active && session.expires_at > Utc::now());
    Ok(user.filter(|_| session.is_some()).ok_or(ended)?)
}

/// See [`crate::AuthStorage::set_up`].
pub(super) async fn set_up(
    txn: &DatabaseTransaction,
    session: Uuid,
    what: SetUp,
) -> Result<(), NotSetUp> {
    let user = signed_in(txn, session).await?;
    what.allowed(&AuthUser::from(user.clone()))?;
    let user_id = user.id;
    match what {
        SetUp::LinkedAccount(input) => {
            let input = AuthAccountCreate { user_id, ..input };
            insert_account(txn, input).await?;
        }
        SetUp::Password(hash) => {
            let changed = AuthAccountEntity::update_many()
                .col_expr(Account::PasswordHash, Expr::value(Some(hash)))
                .col_expr(Account::UpdatedAt, Expr::value(Utc::now()))
                .filter(Account::UserId.eq(user_id))
                .filter(Account::ProviderId.eq(PASSWORD_PROVIDER_ID))
                .exec(txn)
                .await?;
            if changed.rows_affected == 0 {
                return Err(AuthFlowError::InvalidCredentials.into());
            }
        }
        SetUp::Passkey(input) => {
            insert_passkey(txn, AuthPasskeyCreate { user_id, ..input }).await?;
        }
        SetUp::ApiKey(input) => {
            insert_api_key(txn, AuthApiKeyCreate { user_id, ..input }).await?;
        }
        SetUp::Agent(input) => {
            let input = AuthAgentLinkCreate {
                owner_user_id: user_id,
                ..input
            };
            insert_agent_link(txn, input).await?;
        }
        SetUp::SecondFactor(input) => {
            AuthTwoFactorEntity::delete_many()
                .filter(TwoFactor::UserId.eq(user_id))
                .exec(txn)
                .await?;
            insert_two_factor(txn, AuthTwoFactorCreate { user_id, ..input }).await?;
        }
        SetUp::SecondFactorOn => {
            let mut user: AuthUserActiveModel = user.into();
            user.two_factor_enabled = Set(true);
            user.updated_at = Set(Utc::now());
            user.update(txn).await?;
        }
        SetUp::Address(email) => {
            let mut user: AuthUserActiveModel = user.into();
            user.email = Set(Some(email));
            user.email_verified = Set(false);
            user.updated_at = Set(Utc::now());
            user.update(txn).await?;
        }
        SetUp::Phone { number, proven } => {
            let metadata = update_phone_metadata(&user.metadata_json, &number, proven)?;
            let mut user: AuthUserActiveModel = user.into();
            user.metadata_json = Set(metadata);
            user.updated_at = Set(Utc::now());
            user.update(txn).await?;
        }
        SetUp::Computer(device, org) => {
            if let Some(org) = org {
                share_org(txn, AuthAccountOrg { user_id, ..org }).await?;
            }
            put_computer(txn, AuthDevice { user_id, ..device }).await?;
        }
    }
    Ok(())
}

/// See [`crate::AuthStorage::still_lets_in`].
pub(super) async fn still_lets_in(
    txn: &DatabaseTransaction,
    session: Uuid,
    way: &WayUsed,
) -> Result<bool, DbErr> {
    let Some(found) = AuthSessionEntity::find_by_id(session).one(txn).await? else {
        return Ok(false);
    };
    let Some(user) = hold_user(txn, found.user_id).await? else {
        return Ok(false);
    };
    let is_there = match way {
        WayUsed::Password(hash) => {
            AuthAccountEntity::find()
                .filter(Account::UserId.eq(user.id))
                .filter(Account::ProviderId.eq(PASSWORD_PROVIDER_ID))
                .filter(Account::PasswordHash.eq(hash))
                .count(txn)
                .await?
                > 0
        }
        WayUsed::LinkedAccount {
            provider_id,
            account_id,
        } => {
            AuthAccountEntity::find()
                .filter(Account::UserId.eq(user.id))
                .filter(Account::ProviderId.eq(provider_id))
                .filter(Account::AccountId.eq(account_id))
                .count(txn)
                .await?
                > 0
        }
        WayUsed::Passkey(credential_id) => {
            AuthPasskeyEntity::find()
                .filter(Passkey::UserId.eq(user.id))
                .filter(Passkey::CredentialId.eq(credential_id))
                .count(txn)
                .await?
                > 0
        }
        WayUsed::Phone(number) => user_phone_number_proven(&AuthUser::from(user), number),
    };
    if !is_there {
        let devices = AppDevice::SessionId.eq(session);
        end_sessions(txn, Session::Id.eq(session), devices).await?;
    }
    Ok(is_there)
}

pub(super) async fn insert_account<C: ConnectionTrait>(
    db: &C,
    input: AuthAccountCreate,
) -> Result<AuthAccountModel, DbErr> {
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
    .insert(db)
    .await
}

pub(super) async fn insert_api_key<C: ConnectionTrait>(
    db: &C,
    input: AuthApiKeyCreate,
) -> Result<AuthApiKeyModel, DbErr> {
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
    .insert(db)
    .await
}

async fn insert_passkey<C: ConnectionTrait>(db: &C, input: AuthPasskeyCreate) -> Result<(), DbErr> {
    let row = AuthPasskeyActiveModel {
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
    };
    let done = AuthPasskeyEntity::insert(row).exec_without_returning(db);
    done.await.map(|_| ())
}

async fn insert_agent_link<C: ConnectionTrait>(
    db: &C,
    input: AuthAgentLinkCreate,
) -> Result<(), DbErr> {
    let row = AuthAgentLinkActiveModel {
        id: Set(Uuid::new_v4()),
        owner_user_id: Set(input.owner_user_id),
        agent_user_id: Set(input.agent_user_id),
        max_role: Set(input.max_role),
        created_at: Set(Utc::now()),
    };
    let done = AuthAgentLinkEntity::insert(row).exec_without_returning(db);
    done.await.map(|_| ())
}

async fn insert_two_factor<C: ConnectionTrait>(
    db: &C,
    input: AuthTwoFactorCreate,
) -> Result<(), DbErr> {
    let now = Utc::now();
    let row = AuthTwoFactorActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(input.user_id),
        secret_ciphertext: Set(input.secret_ciphertext),
        backup_codes_hash: Set(input.backup_codes_hash),
        attempt_count: Set(input.attempt_count),
        created_at: Set(now),
        updated_at: Set(now),
    };
    let done = AuthTwoFactorEntity::insert(row).exec_without_returning(db);
    done.await.map(|_| ())
}

/// The account's organization, unless it has one: the first offer stays.
async fn share_org<C: ConnectionTrait>(db: &C, org: AuthAccountOrg) -> Result<(), DbErr> {
    let held = AuthAccountOrgEntity::find()
        .filter(AccountOrg::UserId.eq(org.user_id))
        .one(db)
        .await?;
    if held.is_some() {
        return Ok(());
    }
    let row = AuthAccountOrgActiveModel {
        id: Set(org.id),
        user_id: Set(org.user_id),
        org_id: Set(org.org_id),
        slug: Set(org.slug),
        display_name: Set(org.display_name),
        first_device_id: Set(org.first_device_id),
        created_at: Set(Utc::now()),
    };
    let done = AuthAccountOrgEntity::insert(row).exec_without_returning(db);
    done.await.map(|_| ())
}

/// The computer, or what it is called and where it is now.
async fn put_computer<C: ConnectionTrait>(db: &C, device: AuthDevice) -> Result<(), NotSetUp> {
    let now = Utc::now();
    let held = AuthDeviceEntity::find_by_id(device.id).one(db).await?;
    let Some(held) = held else {
        let row = AuthDeviceActiveModel {
            id: Set(device.id),
            user_id: Set(device.user_id),
            name: Set(device.name),
            platform: Set(device.platform),
            endpoint_id: Set(device.endpoint_id),
            relay_url: Set(device.relay_url),
            created_at: Set(now),
            last_seen_at: Set(now),
        };
        let done = AuthDeviceEntity::insert(row).exec_without_returning(db);
        return Ok(done.await.map(|_| ())?);
    };
    if held.user_id != device.user_id {
        return Err(AuthFlowError::PermissionDenied.into());
    }
    let mut row: AuthDeviceActiveModel = held.into();
    row.name = Set(device.name);
    row.platform = Set(device.platform);
    row.endpoint_id = Set(device.endpoint_id);
    row.relay_url = Set(device.relay_url);
    row.last_seen_at = Set(now);
    Ok(row.update(db).await.map(|_| ())?)
}
