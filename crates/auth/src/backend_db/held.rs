//! An account, held: the only thing that can make or extend a way into one.
//!
//! What ends an account's sessions, or removes what was set up in it, must not
//! miss what is being made at that moment. So whoever makes something first
//! takes the account's row, looks whether they still may, and lets go when it
//! is written; what ends things takes the same row. Either comes first, and
//! the other sees all of it.
//!
//! That holds for every way in because there is no other place to write one:
//! such rows are inserted and changed by the methods of [`Held`] alone, and
//! those need a row that is held. The test below reads the sources, and names
//! what else changes such a row, with the reason that it opens nothing.

use auth_proto::{
    AuthAccountCreate, AuthAccountOrg, AuthAgentLinkCreate, AuthApiKeyCreate, AuthDevice,
    AuthFlowError, AuthPasskeyCreate, AuthSessionCreate, AuthTwoFactorCreate, AuthUser,
    AuthUserCreate, AuthVerificationCreate,
};
use chrono::Utc;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseTransaction, DbErr, EntityTrait, PaginatorTrait,
    QueryFilter, Set,
};
use uuid::Uuid;

use super::app_devices::{held_session, hold_user};
use super::set_up::NotSetUp;
use super::storage::verification;
use crate::backend_db::{
    AuthAccountActiveModel, AuthAccountColumn as Account, AuthAccountEntity,
    AuthAccountOrgActiveModel, AuthAccountOrgColumn as AccountOrg, AuthAccountOrgEntity,
    AuthAgentLinkActiveModel, AuthAgentLinkEntity, AuthApiKeyActiveModel, AuthApiKeyEntity,
    AuthDeviceActiveModel, AuthDeviceEntity, AuthPasskeyActiveModel, AuthPasskeyColumn as Passkey,
    AuthPasskeyEntity, AuthSessionActiveModel, AuthSessionModel, AuthTwoFactorActiveModel,
    AuthTwoFactorColumn as TwoFactor, AuthTwoFactorEntity, AuthUserActiveModel, AuthUserModel,
};
use crate::flows::device_authorization::approved_by;
use crate::flows::email_password::{PASSWORD_PROVIDER_ID, password_account};
use crate::flows::phone_number::user_phone_number_proven;
use crate::storage::{ApiKeyChange, WayUsed};

/// An account whose row the transaction holds until it is over.
// r[impl auth.verify.ways-in-held]
pub(super) struct Held<'t> {
    txn: &'t DatabaseTransaction,
    user: AuthUserModel,
}

impl<'t> Held<'t> {
    /// The account `user_id`, once nobody else holds it. `None`: there is none.
    pub(super) async fn of(
        txn: &'t DatabaseTransaction,
        user_id: Uuid,
    ) -> Result<Option<Self>, DbErr> {
        let user = hold_user(txn, user_id).await?;
        Ok(user.map(|user| Self { txn, user }))
    }

    /// A new account, which nobody else sees before the transaction is over.
    pub(super) async fn new(
        txn: &'t DatabaseTransaction,
        input: AuthUserCreate,
    ) -> Result<Self, DbErr> {
        let now = Utc::now();
        let row = AuthUserActiveModel {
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
        };
        let user = row.insert(txn).await?;
        Ok(Self { txn, user })
    }

    pub(super) const fn txn(&self) -> &'t DatabaseTransaction {
        self.txn
    }

    pub(super) const fn id(&self) -> Uuid {
        self.user.id
    }

    pub(super) fn user(&self) -> AuthUser {
        AuthUser::from(self.user.clone())
    }

    /// The account's session `id`, held too, if it stands.
    pub(super) async fn session(&self, id: Uuid) -> Result<Option<AuthSessionModel>, DbErr> {
        let session = held_session(self.txn, id).await?;
        Ok(session.filter(|session| {
            session.active && session.expires_at > Utc::now() && session.user_id == self.user.id
        }))
    }

    /// Whether `way` is the account's.
    pub(super) async fn has(&self, way: &WayUsed) -> Result<bool, DbErr> {
        let accounts = AuthAccountEntity::find().filter(Account::UserId.eq(self.user.id));
        let found = match way {
            WayUsed::Password(hash) => {
                let password = accounts
                    .filter(Account::ProviderId.eq(PASSWORD_PROVIDER_ID))
                    .filter(Account::PasswordHash.eq(hash));
                password.count(self.txn).await?
            }
            WayUsed::LinkedAccount {
                provider_id,
                account_id,
            } => {
                let linked = accounts
                    .filter(Account::ProviderId.eq(provider_id))
                    .filter(Account::AccountId.eq(account_id));
                linked.count(self.txn).await?
            }
            WayUsed::Passkey(credential_id) => {
                let passkey = AuthPasskeyEntity::find()
                    .filter(Passkey::UserId.eq(self.user.id))
                    .filter(Passkey::CredentialId.eq(credential_id));
                passkey.count(self.txn).await?
            }
            WayUsed::Phone(number) => u64::from(user_phone_number_proven(&self.user(), number)),
            WayUsed::Address(email) => u64::from(self.user.email.as_ref() == Some(email)),
        };
        Ok(found > 0)
    }

    /// The account's own row, as `change` leaves it.
    pub(super) async fn change(
        &mut self,
        change: impl FnOnce(&mut AuthUserActiveModel) + Send,
    ) -> Result<(), DbErr> {
        let mut row: AuthUserActiveModel = self.user.clone().into();
        change(&mut row);
        row.updated_at = Set(Utc::now());
        self.user = row.update(self.txn).await?;
        Ok(())
    }

    pub(super) async fn add_session(
        &self,
        input: AuthSessionCreate,
    ) -> Result<AuthSessionModel, DbErr> {
        let now = Utc::now();
        let row = AuthSessionActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(self.user.id),
            token_hash: Set(input.token_hash),
            expires_at: Set(input.expires_at),
            ip_address: Set(input.ip_address),
            user_agent: Set(input.user_agent),
            impersonated_by: Set(input.impersonated_by),
            active_organization_id: Set(input.active_organization_id),
            active: Set(input.active),
            created_at: Set(now),
            updated_at: Set(now),
        };
        row.insert(self.txn).await
    }

    /// `session`, which waited for a second factor, is on.
    pub(super) async fn turn_on(&self, session: AuthSessionModel) -> Result<(), DbErr> {
        let mut row: AuthSessionActiveModel = session.into();
        row.active = Set(true);
        row.updated_at = Set(Utc::now());
        row.update(self.txn).await.map(|_| ())
    }

    /// A linked account, or a first password.
    pub(super) async fn add_account(&self, input: AuthAccountCreate) -> Result<(), DbErr> {
        let now = Utc::now();
        let row = AuthAccountActiveModel {
            id: Set(Uuid::new_v4()),
            account_id: Set(input.account_id),
            provider_id: Set(input.provider_id),
            user_id: Set(self.user.id),
            access_token_ciphertext: Set(input.access_token_ciphertext),
            refresh_token_ciphertext: Set(input.refresh_token_ciphertext),
            id_token_ciphertext: Set(input.id_token_ciphertext),
            access_token_expires_at: Set(input.access_token_expires_at),
            refresh_token_expires_at: Set(input.refresh_token_expires_at),
            scope: Set(input.scope),
            password_hash: Set(input.password_hash),
            created_at: Set(now),
            updated_at: Set(now),
        };
        let done = AuthAccountEntity::insert(row).exec_without_returning(self.txn);
        done.await.map(|_| ())
    }

    /// `hash` is the account's password, whether it had one or not.
    pub(super) async fn put_password(&self, hash: String) -> Result<(), DbErr> {
        let changed = AuthAccountEntity::update_many()
            .col_expr(Account::PasswordHash, Expr::value(Some(hash.clone())))
            .col_expr(Account::UpdatedAt, Expr::value(Utc::now()))
            .filter(Account::UserId.eq(self.user.id))
            .filter(Account::ProviderId.eq(PASSWORD_PROVIDER_ID))
            .exec(self.txn)
            .await?;
        if changed.rows_affected > 0 {
            return Ok(());
        }
        let first = password_account(self.user.id, self.user.id.to_string(), hash);
        self.add_account(first).await
    }

    pub(super) async fn add_passkey(&self, input: AuthPasskeyCreate) -> Result<(), DbErr> {
        let row = AuthPasskeyActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(input.name),
            user_id: Set(self.user.id),
            public_key: Set(input.public_key),
            credential_id: Set(input.credential_id),
            counter: Set(input.counter),
            device_type: Set(input.device_type),
            backed_up: Set(input.backed_up),
            transports: Set(input.transports),
            created_at: Set(Utc::now()),
        };
        let done = AuthPasskeyEntity::insert(row).exec_without_returning(self.txn);
        done.await.map(|_| ())
    }

    pub(super) async fn add_api_key(&self, input: AuthApiKeyCreate) -> Result<(), DbErr> {
        let now = Utc::now();
        let row = AuthApiKeyActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(input.name),
            prefix: Set(input.prefix),
            key_hash: Set(input.key_hash),
            user_id: Set(self.user.id),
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
        };
        let done = AuthApiKeyEntity::insert(row).exec_without_returning(self.txn);
        done.await.map(|_| ())
    }

    pub(super) async fn change_api_key(
        &self,
        id: Uuid,
        change: ApiKeyChange,
    ) -> Result<(), NotSetUp> {
        let key = AuthApiKeyEntity::find_by_id(id).one(self.txn).await?;
        let key = key.ok_or(AuthFlowError::InvalidCredentials)?;
        if key.user_id != self.user.id {
            return Err(AuthFlowError::PermissionDenied.into());
        }
        let mut row: AuthApiKeyActiveModel = key.into();
        if change.name.is_some() {
            row.name = Set(change.name);
        }
        if let Some(enabled) = change.enabled {
            row.enabled = Set(enabled);
        }
        if change.expires_at.is_some() {
            row.expires_at = Set(change.expires_at);
        }
        if change.permissions_json.is_some() {
            row.permissions_json = Set(change.permissions_json);
        }
        if change.rate_limit_time_window.is_some() {
            row.rate_limit_time_window = Set(change.rate_limit_time_window);
        }
        if change.rate_limit_max.is_some() {
            row.rate_limit_enabled = Set(true);
            row.rate_limit_max = Set(change.rate_limit_max);
            row.remaining = Set(change.rate_limit_max);
            row.request_count = Set(Some(0));
        }
        if change.metadata_json.is_some() {
            row.metadata_json = Set(change.metadata_json);
        }
        row.updated_at = Set(Utc::now());
        Ok(row.update(self.txn).await.map(|_| ())?)
    }

    pub(super) async fn add_agent(&self, input: AuthAgentLinkCreate) -> Result<(), DbErr> {
        let row = AuthAgentLinkActiveModel {
            id: Set(Uuid::new_v4()),
            owner_user_id: Set(self.user.id),
            agent_user_id: Set(input.agent_user_id),
            max_role: Set(input.max_role),
            created_at: Set(Utc::now()),
        };
        let done = AuthAgentLinkEntity::insert(row).exec_without_returning(self.txn);
        done.await.map(|_| ())
    }

    /// The account's one second factor, which isn't asked for yet.
    pub(super) async fn begin_second_factor(
        &self,
        input: AuthTwoFactorCreate,
    ) -> Result<(), DbErr> {
        self.drop_second_factor().await?;
        let now = Utc::now();
        let row = AuthTwoFactorActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(self.user.id),
            secret_ciphertext: Set(input.secret_ciphertext),
            backup_codes_hash: Set(input.backup_codes_hash),
            attempt_count: Set(input.attempt_count),
            created_at: Set(now),
            updated_at: Set(now),
        };
        let done = AuthTwoFactorEntity::insert(row).exec_without_returning(self.txn);
        done.await.map(|_| ())
    }

    /// Whether the second factor `id` is the account's.
    pub(super) async fn has_second_factor(&self, id: Uuid) -> Result<bool, DbErr> {
        let factor = AuthTwoFactorEntity::find_by_id(id)
            .filter(TwoFactor::UserId.eq(self.user.id))
            .count(self.txn);
        factor.await.map(|found| found > 0)
    }

    pub(super) async fn drop_second_factor(&self) -> Result<(), DbErr> {
        let factors = AuthTwoFactorEntity::delete_many().filter(TwoFactor::UserId.eq(self.user.id));
        factors.exec(self.txn).await.map(|_| ())
    }

    /// The account's organization, unless it has one: the first offer stays.
    pub(super) async fn share_org(&self, org: AuthAccountOrg) -> Result<(), DbErr> {
        let held = AuthAccountOrgEntity::find()
            .filter(AccountOrg::UserId.eq(self.user.id))
            .one(self.txn)
            .await?;
        if held.is_some() {
            return Ok(());
        }
        let row = AuthAccountOrgActiveModel {
            id: Set(org.id),
            user_id: Set(self.user.id),
            org_id: Set(org.org_id),
            slug: Set(org.slug),
            display_name: Set(org.display_name),
            first_device_id: Set(org.first_device_id),
            created_at: Set(Utc::now()),
        };
        let done = AuthAccountOrgEntity::insert(row).exec_without_returning(self.txn);
        done.await.map(|_| ())
    }

    /// The computer, or what it is called and where it is now.
    pub(super) async fn put_computer(&self, device: AuthDevice) -> Result<(), NotSetUp> {
        let now = Utc::now();
        let held = AuthDeviceEntity::find_by_id(device.id)
            .one(self.txn)
            .await?;
        let Some(held) = held else {
            let row = AuthDeviceActiveModel {
                id: Set(device.id),
                user_id: Set(self.user.id),
                name: Set(device.name),
                platform: Set(device.platform),
                endpoint_id: Set(device.endpoint_id),
                relay_url: Set(device.relay_url),
                created_at: Set(now),
                last_seen_at: Set(now),
            };
            let done = AuthDeviceEntity::insert(row).exec_without_returning(self.txn);
            return Ok(done.await.map(|_| ())?);
        };
        if held.user_id != self.user.id {
            return Err(AuthFlowError::PermissionDenied.into());
        }
        let mut row: AuthDeviceActiveModel = held.into();
        row.name = Set(device.name);
        row.platform = Set(device.platform);
        row.endpoint_id = Set(device.endpoint_id);
        row.relay_url = Set(device.relay_url);
        row.last_seen_at = Set(now);
        Ok(row.update(self.txn).await.map(|_| ())?)
    }

    /// The person's yes to the device whose code `answer` is about.
    pub(super) async fn approve_device_code(
        &self,
        answer: AuthVerificationCreate,
    ) -> Result<(), DbErr> {
        let yes = verification(AuthVerificationCreate {
            value_hash: approved_by(self.user.id),
            ..answer
        });
        yes.insert(self.txn).await.map(|_| ())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::string_slice)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    /// What the rows that open an account, or say how it is opened, are kept
    /// as.
    const GUARDED: [&str; 9] = [
        "AuthUser",
        "AuthSession",
        "AuthAccount",
        "AuthPasskey",
        "AuthApiKey",
        "AuthAgentLink",
        "AuthTwoFactor",
        "AuthDevice",
        "AuthAccountOrg",
    ];

    /// What else changes such a row, and why it opens nothing. Something new
    /// belongs in `Held`, or here with as good a reason.
    const HARMLESS: [(&str, &str); 15] = [
        ("app_devices.rs end_sessions", "ends them"),
        ("app_devices.rs renew_session", "ends the old one"),
        ("storage.rs disable_api_key", "closes one"),
        ("storage.rs increment_two_factor_attempts", "counts"),
        ("storage.rs reset_two_factor_attempts", "counts"),
        ("storage.rs set_user_metadata", "how somebody came in last"),
        ("storage.rs update_api_key_usage", "counts"),
        (
            "storage.rs update_oauth_account_tokens",
            "the provider's own tokens",
        ),
        ("storage.rs update_passkey_counter", "counts"),
        (
            "storage.rs update_passkey_credential",
            "counts, and notes a backup",
        ),
        (
            "storage.rs update_two_factor_backup_codes",
            "a used code goes",
        ),
        (
            "storage.rs update_user_ban",
            "keeps somebody out, or no longer",
        ),
        (
            "storage.rs update_session_active_organization",
            "which organization it looks at",
        ),
        ("storage.rs update_user_profile", "names and a picture"),
        (
            "storage.rs update_user_role",
            "what somebody may do once in",
        ),
    ];

    fn sources(folder: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                found.push(path);
            }
        }
    }

    /// Whether `line` names a guarded row to write, and not a longer name.
    fn writes(line: &str) -> bool {
        let row = |row: &&str| {
            ["ActiveModel", "Entity::insert", "Entity::update"]
                .iter()
                .any(|how| {
                    let name = format!("{row}{how}");
                    let mut at = line.match_indices(&name).map(|(at, _)| &line[..at]);
                    at.any(|before| !before.ends_with(char::is_alphanumeric))
                })
        };
        let sql = line.to_lowercase();
        GUARDED.iter().any(|name| row(&name))
            || line.contains("::ActiveModel")
            || sql.contains("insert into auth_")
            || sql.contains("update auth_")
    }

    // r[verify auth.verify.ways-in-held]
    #[test]
    fn nothing_makes_a_way_in_but_with_the_account_held() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        for folder in [
            "crates/auth/src",
            "crates/auth-ui/src",
            "apps/auth-server/src",
        ] {
            sources(&workspace.join(folder), &mut files);
        }
        let mut writers = BTreeMap::new();
        for file in files.iter().filter(|file| !file.ends_with("held.rs")) {
            let source = std::fs::read_to_string(file).unwrap();
            let name = file.file_name().unwrap().to_str().unwrap();
            // What comes before the first function is what is imported.
            let mut function = None;
            for (line, number) in source.lines().zip(1_usize..) {
                let code = line.split("//").next().unwrap_or_default();
                if let Some((_, after)) = code.split_once("fn ") {
                    let end = after.find(|c: char| !c.is_alphanumeric() && c != '_');
                    function = after.get(..end.unwrap_or(after.len()));
                } else if let Some(function) = function.filter(|_| writes(code)) {
                    let place = format!("{name} {function}");
                    writers.entry(place).or_insert(number);
                }
            }
        }
        for (known, _) in HARMLESS {
            assert!(
                writers.remove(known).is_some(),
                "{known} is gone: drop its line"
            );
        }
        assert!(
            writers.is_empty(),
            "make or change a way in with `Held`, or say why it opens nothing: {writers:#?}"
        );
    }
}
