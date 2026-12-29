//! How to get into an account, made and changed: the rules, each looked at
//! with the account's row held ([`Held`]), in the transaction that writes.

use auth_proto::{AuthFlowError, AuthSessionCreate, AuthUser, AuthVerificationCreate};
use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbErr,
    EntityTrait, PaginatorTrait, QueryFilter, Set,
};
use uuid::Uuid;

use super::app_devices::{self, end_sessions_of, held_session};
use super::held::Held;
use super::storage::verification;
use crate::backend_db::{
    AuthAccountColumn as Account, AuthAccountEntity, AuthAccountOrgColumn as AccountOrg,
    AuthAccountOrgEntity, AuthAgentLinkColumn as Agent, AuthAgentLinkEntity,
    AuthApiKeyColumn as ApiKey, AuthApiKeyEntity, AuthDeviceColumn as Computer, AuthDeviceEntity,
    AuthPasskeyColumn as Passkey, AuthPasskeyEntity, AuthSessionColumn as Session,
    AuthSessionEntity, AuthSessionModel, AuthTwoFactorColumn as TwoFactor, AuthTwoFactorEntity,
    AuthUserEntity, AuthVerificationColumn as Verification, AuthVerificationEntity,
};
use crate::first_proof::{SetUpBefore, WaysIn};
use crate::flows::anonymous::mark_permanent_metadata;
use crate::flows::device_authorization::{Yes, approved_by};
use crate::flows::email_password::{PASSWORD_PROVIDER_ID, is_banned, password_account};
use crate::flows::phone_number::{
    update_phone_metadata, user_phone_number_verified, without_phone,
};
use crate::storage::{Because, By, Earlier, PasswordReset, SetUp, WayUsed};

/// Why it isn't done: the database, or an answer for the person.
#[derive(Debug, thiserror::Error)]
pub(super) enum NotSetUp {
    #[error(transparent)]
    Database(#[from] DbErr),
    #[error(transparent)]
    Refused(#[from] AuthFlowError),
}

/// The account `by` may change, held.
async fn whose(txn: &DatabaseTransaction, by: By) -> Result<Held<'_>, NotSetUp> {
    match by {
        By::Session(session) => {
            let ended = AuthFlowError::SessionExpired;
            let found = AuthSessionEntity::find_by_id(session).one(txn).await?;
            let user_id = found.ok_or_else(|| ended.clone())?.user_id;
            let held = Held::of(txn, user_id).await?.ok_or_else(|| ended.clone())?;
            held.session(session).await?.ok_or(ended)?;
            Ok(held)
        }
        By::Address { user_id, email } => {
            let held = account(txn, user_id).await?;
            if !held.user().email_verified || !held.has(&WayUsed::Address(email)).await? {
                return Err(AuthFlowError::InvalidCredentials.into());
            }
            Ok(held)
        }
        By::Operator(user_id) => account(txn, user_id).await,
    }
}

async fn account(txn: &DatabaseTransaction, user_id: Uuid) -> Result<Held<'_>, NotSetUp> {
    let held = Held::of(txn, user_id).await?;
    Ok(held.ok_or(AuthFlowError::InvalidCredentials)?)
}

/// See [`crate::AuthStorage::set_up`].
pub(super) async fn set_up(txn: &DatabaseTransaction, by: By, what: SetUp) -> Result<(), NotSetUp> {
    let said_in = match by {
        By::Session(session) => Some(session),
        By::Address { .. } | By::Operator(_) => None,
    };
    let mut held = whose(txn, by).await?;
    what.allowed(&held.user())?;
    let refused = || NotSetUp::from(AuthFlowError::InvalidCredentials);
    match what {
        SetUp::LinkedAccount(input) => held.add_account(input).await?,
        SetUp::Password { hash, instead_of } => {
            if let Some(old) = instead_of
                && !held.has(&WayUsed::Password(old)).await?
            {
                return Err(refused());
            }
            held.put_password(hash).await?;
            end_sessions_of(&held, None).await?;
        }
        SetUp::Passkey(input) => held.add_passkey(input).await?,
        SetUp::ApiKey(input) => held.add_api_key(input).await?,
        SetUp::ApiKeyChange(id, change) => held.change_api_key(id, change).await?,
        SetUp::Agent(input) => held.add_agent(input).await?,
        SetUp::SecondFactor(input) => held.begin_second_factor(input).await?,
        SetUp::SecondFactorOn(id) => {
            if !held.has_second_factor(id).await? {
                return Err(refused());
            }
            held.change(|user| user.two_factor_enabled = Set(true))
                .await?;
        }
        SetUp::SecondFactorOff => {
            held.drop_second_factor().await?;
            held.change(|user| user.two_factor_enabled = Set(false))
                .await?;
        }
        SetUp::Address(email) => {
            held.change(|user| {
                user.email = Set(Some(email));
                user.email_verified = Set(false);
            })
            .await?;
        }
        SetUp::AddressProven(email) => {
            if !held.has(&WayUsed::Address(email)).await? {
                return Err(refused());
            }
            held.change(|user| user.email_verified = Set(true)).await?;
        }
        SetUp::Phone { number, proven } => {
            let metadata = update_phone_metadata(&held.user().metadata_json, &number, proven)?;
            held.change(|user| user.metadata_json = Set(metadata))
                .await?;
        }
        SetUp::Computer(device, org) => {
            if let Some(org) = org {
                held.share_org(org).await?;
            }
            held.put_computer(device).await?;
        }
        SetUp::DeviceCode(answer) => {
            let session = said_in.ok_or_else(refused)?;
            held.approve_device_code(session, answer).await?;
        }
        SetUp::Person(person) => {
            let metadata = mark_permanent_metadata(&held.user().metadata_json)?;
            let password = password_account(held.id(), person.email.clone(), person.password_hash);
            held.change(|user| {
                user.email = Set(Some(person.email));
                user.email_verified = Set(false);
                user.name = Set(person.name);
                user.username = Set(person.username);
                user.display_username = Set(person.display_username);
                user.image = Set(person.image);
                user.role = Set(None);
                user.metadata_json = Set(metadata);
            })
            .await?;
            held.add_account(password).await?;
            end_sessions_of(&held, None).await?;
        }
    }
    Ok(())
}

/// See [`crate::AuthStorage::create_session`].
pub(super) async fn sign_in(
    txn: &DatabaseTransaction,
    input: AuthSessionCreate,
    why: Because,
) -> Result<AuthSessionModel, NotSetUp> {
    let held = account(txn, input.user_id).await?;
    let user = held.user();
    // An admin may look at a banned person's account as that person.
    if !matches!(why, Because::Admin(_)) && is_banned(&user) {
        return Err(AuthFlowError::PermissionDenied.into());
    }
    let (stands, refused) = match &why {
        Because::Way(way) => (held.has(way).await?, AuthFlowError::InvalidCredentials),
        Because::SignedIn { session, .. } => {
            let from = held.session(*session).await?;
            // r[impl auth.oidc.own-session]
            if from.as_ref().is_some_and(|it| it.impersonated_by.is_some()) {
                return Err(AuthFlowError::PermissionDenied.into());
            }
            (from.is_some(), AuthFlowError::SessionExpired)
        }
        Because::Admin(session) => {
            let admin = held_session(txn, *session).await?;
            let stands = admin.is_some_and(|it| it.active && it.expires_at > Utc::now());
            (stands, AuthFlowError::SessionExpired)
        }
        Because::DeviceCode(answered) => {
            let stands = take_yes(&held, answered).await?;
            (stands, AuthFlowError::InvalidCredentials)
        }
        Because::Guest => {
            let new = user.email.is_none() && ways_in(txn, &user).await?.is_empty();
            (new, AuthFlowError::InvalidCredentials)
        }
    };
    if !stands {
        return Err(refused.into());
    }
    let session = held.add_session(input).await?;
    if let Because::SignedIn {
        session: from,
        sign_in,
    } = why
    {
        app_devices::take_login(txn, from, session.id, Some(sign_in)).await?;
    }
    Ok(session)
}

/// The account's yes to the device code `answered`, used up: whether there was
/// one, and a session it was said in still stands.
async fn take_yes(held: &Held<'_>, answered: &str) -> Result<bool, DbErr> {
    let its = Condition::all()
        .add(Verification::Identifier.eq(answered))
        .add(Verification::ValueHash.starts_with(approved_by(held.id())))
        .add(Verification::ExpiresAt.gt(Utc::now()));
    let answers = AuthVerificationEntity::find().filter(its.clone());
    let answers = answers.all(held.txn()).await?;
    let mut stands = false;
    for yes in answers.iter().filter_map(|it| Yes::read(&it.value_hash)) {
        stands |= held.session(yes.session).await?.is_some();
    }
    let used = AuthVerificationEntity::delete_many().filter(its);
    used.exec(held.txn()).await?;
    Ok(stands)
}

/// See [`crate::AuthStorage::renew_session`].
pub(super) async fn renew_session(
    txn: &DatabaseTransaction,
    from: Uuid,
    new: AuthSessionCreate,
    again: AuthVerificationCreate,
) -> Result<Option<AuthSessionModel>, NotSetUp> {
    let Some(held) = Held::of(txn, new.user_id).await? else {
        return Ok(None);
    };
    let Some(old) = held.session(from).await? else {
        return Ok(None);
    };
    if old.impersonated_by.is_none() && is_banned(&held.user()) {
        return Err(AuthFlowError::PermissionDenied.into());
    }
    let new = held.add_session(new).await?;
    app_devices::renew_session(txn, old, &new).await?;
    verification(again)?.insert(txn).await?;
    Ok(Some(new))
}

/// See [`crate::AuthStorage::finish_sign_in`].
pub(super) async fn finish_sign_in(
    txn: &DatabaseTransaction,
    token_hash: &str,
) -> Result<(), NotSetUp> {
    let ended = || AuthFlowError::SessionExpired;
    let found = AuthSessionEntity::find()
        .filter(Session::TokenHash.eq(token_hash))
        .one(txn)
        .await?
        .ok_or_else(ended)?;
    let held = Held::of(txn, found.user_id).await?.ok_or_else(ended)?;
    let session = held_session(txn, found.id).await?.ok_or_else(ended)?;
    // Asked twice at once, the second finds it on.
    if held.session(session.id).await?.is_some() {
        return Ok(());
    }
    let waits = auth_proto::AuthSession::from(session.clone()).awaits_second_factor();
    if !waits || session.expires_at <= Utc::now() {
        return Err(ended().into());
    }
    Ok(held.turn_on(session).await?)
}

/// See [`crate::AuthStorage::prove_address`].
pub(super) async fn prove_address(
    txn: &DatabaseTransaction,
    user_id: Uuid,
    email: String,
    earlier: Earlier,
) -> Result<bool, NotSetUp> {
    let Some(mut held) = Held::of(txn, user_id).await? else {
        return Ok(false);
    };
    let user = held.user();
    if !to_be_proven(&user) || !held.has(&WayUsed::Address(email)).await? {
        return Ok(false);
    }
    match earlier {
        Earlier::Unasked => {
            if !ways_in(txn, &user).await?.is_empty() {
                return Ok(false);
            }
        }
        Earlier::Keep(hash) => {
            if !held.has(&WayUsed::Password(hash)).await? {
                return Err(AuthFlowError::InvalidCredentials.into());
            }
        }
        Earlier::Remove => {
            remove_set_up(&mut held, false).await?;
            end_sessions_of(&held, None).await?;
        }
    }
    held.change(|user| user.email_verified = Set(true)).await?;
    Ok(true)
}

/// See [`crate::AuthStorage::reset_password`].
pub(super) async fn reset_password(
    txn: &DatabaseTransaction,
    reset: PasswordReset,
) -> Result<(), NotSetUp> {
    let mut held = account(txn, reset.user_id).await?;
    let its_address = held.has(&WayUsed::Address(reset.email)).await?;
    let link = AuthVerificationEntity::delete_by_id(reset.link).exec(txn);
    if !its_address || link.await?.rows_affected == 0 {
        return Err(AuthFlowError::InvalidCredentials.into());
    }
    let user = held.user();
    held.put_password(reset.password_hash).await?;
    let proven = to_be_proven(&user)
        && match reset.before {
            Some(SetUpBefore::Keep) => true,
            Some(SetUpBefore::Remove) => {
                remove_set_up(&mut held, true).await?;
                true
            }
            None => ways_in(txn, &user).await?.beside_password().is_empty(),
        };
    if proven {
        held.change(|user| user.email_verified = Set(true)).await?;
    }
    // Whoever is signed in with the old one may be the reason it was reset.
    Ok(end_sessions_of(&held, None).await?)
}

/// Whether proving the address of `user` changes anything. A second factor is
/// the account's too, and whoever holds only its address hasn't shown that.
const fn to_be_proven(user: &AuthUser) -> bool {
    !user.email_verified && !user.two_factor_enabled
}

/// What was set up in the account is gone, but for its sessions.
async fn remove_set_up(held: &mut Held<'_>, keep_password: bool) -> Result<(), DbErr> {
    let (txn, user_id) = (held.txn(), held.id());
    let mut accounts = Condition::all().add(Account::UserId.eq(user_id));
    if keep_password {
        accounts = accounts.add(Account::ProviderId.ne(PASSWORD_PROVIDER_ID));
    }
    AuthAccountEntity::delete_many()
        .filter(accounts)
        .exec(txn)
        .await?;
    AuthPasskeyEntity::delete_many()
        .filter(Passkey::UserId.eq(user_id))
        .exec(txn)
        .await?;
    AuthApiKeyEntity::delete_many()
        .filter(ApiKey::UserId.eq(user_id))
        .exec(txn)
        .await?;
    AuthAgentLinkEntity::delete_many()
        .filter(Agent::OwnerUserId.eq(user_id))
        .exec(txn)
        .await?;
    held.drop_second_factor().await?;
    AuthDeviceEntity::delete_many()
        .filter(Computer::UserId.eq(user_id))
        .exec(txn)
        .await?;
    // Which one the computers share, not the organization.
    AuthAccountOrgEntity::delete_many()
        .filter(AccountOrg::UserId.eq(user_id))
        .exec(txn)
        .await?;
    let metadata = without_phone(&held.user().metadata_json);
    held.change(|user| user.metadata_json = Set(metadata)).await
}

/// See [`crate::AuthStorage::ways_in`].
pub(super) async fn ways_in<C: ConnectionTrait>(
    db: &C,
    user: &AuthUser,
) -> Result<WaysIn, NotSetUp> {
    let accounts = AuthAccountEntity::find().filter(Account::UserId.eq(user.id));
    let (password, linked): (Vec<_>, Vec<_>) = accounts
        .all(db)
        .await?
        .into_iter()
        .map(|account| account.provider_id)
        .partition(|provider| provider == PASSWORD_PROVIDER_ID);
    let passkeys = AuthPasskeyEntity::find().filter(Passkey::UserId.eq(user.id));
    let api_keys = AuthApiKeyEntity::find().filter(ApiKey::UserId.eq(user.id));
    let agents = AuthAgentLinkEntity::find().filter(Agent::OwnerUserId.eq(user.id));
    let factors = AuthTwoFactorEntity::find().filter(TwoFactor::UserId.eq(user.id));
    let computers = AuthDeviceEntity::find().filter(Computer::UserId.eq(user.id));
    let shared = AuthAccountOrgEntity::find().filter(AccountOrg::UserId.eq(user.id));
    let sessions = AuthSessionEntity::find()
        .filter(Session::UserId.eq(user.id))
        .filter(Session::Active.eq(true))
        .filter(Session::ExpiresAt.gt(Utc::now()));
    let many = |count: u64| usize::try_from(count).unwrap_or(usize::MAX);
    Ok(WaysIn {
        password: !password.is_empty(),
        linked,
        passkeys: many(passkeys.count(db).await?),
        phone: user_phone_number_verified(user)?,
        api_keys: many(api_keys.count(db).await?),
        agents: many(agents.count(db).await?),
        second_factor: factors.count(db).await? > 0,
        computers: many(computers.count(db).await?),
        shared_org: shared.one(db).await?.map(|org| org.display_name),
        sessions: many(sessions.count(db).await?),
    })
}

/// The ways into the account `user_id`.
pub(super) async fn ways_into<C: ConnectionTrait>(
    db: &C,
    user_id: Uuid,
) -> Result<WaysIn, NotSetUp> {
    let user = AuthUserEntity::find_by_id(user_id).one(db).await?;
    let user = user.ok_or(AuthFlowError::InvalidCredentials)?;
    ways_in(db, &user.into()).await
}
