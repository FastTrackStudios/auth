//! Typed auth capability modules.

pub mod admin {
    use auth_proto::{
        AuthFlowError, AuthSessionBundle, AuthSessionCreate, AuthUser, AuthUserCreate, OrgMember,
    };
    use chrono::Utc;

    use super::email_password::{normalize_email, validate_metadata, validate_password_strength};
    use crate::storage::{Because, By, SetUp};
    use crate::{
        AdminCreateUser, AdminDisableTwoFactor, AdminHasPermission, AdminSetUserPassword,
        ArchitectAuth, AuthAuditEvent, AuthStorage, AuthorizeAdmin, BanUser, HasPermissionResult,
        ImpersonateUser, ListUserSessions, ListUsers, ListUsersResult, RemoveUser,
        RevokeUserSession, RevokeUserSessions, SetUserRole, StopImpersonating, UnbanUser,
        commands::CurrentSession, crypto::hash_password,
    };

    const ADMIN_ROLE: &str = "admin";

    /// First 8 hex chars of a user id — last-resort display label when a
    /// member has neither a name nor an email.
    fn short_id(id: uuid::Uuid) -> String {
        let s = id.to_string();
        s.get(..8).unwrap_or(&s).to_string()
    }

    /// The Guest / anonymous stand-in account is not a real member.
    fn member_excluded(name: &str, email: &str) -> bool {
        name.eq_ignore_ascii_case("guest") || email.to_ascii_lowercase().starts_with("guest@")
    }

    /// Drop duplicate members — same user id, or the same display name
    /// (a person seeded under two accounts). Keeps the first seen.
    fn dedupe_members(members: Vec<OrgMember>) -> Vec<OrgMember> {
        let mut seen_id = std::collections::HashSet::new();
        let mut seen_name = std::collections::HashSet::new();
        members
            .into_iter()
            .filter(|m| seen_id.insert(m.user_id) && seen_name.insert(m.name.to_ascii_lowercase()))
            .collect()
    }

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.list-users]
        /// The public face of [`Self::require_admin`].
        ///
        /// # Errors
        ///
        /// [`AuthFlowError::PermissionDenied`] when the session is not
        /// an administrator's, and whatever `current_session` returns
        /// when the token is not a session at all.
        pub async fn authorize_admin(
            &self,
            input: AuthorizeAdmin,
        ) -> Result<AuthUser, AuthFlowError> {
            self.require_admin(&input.session_token).await
        }

        pub async fn list_users(&self, input: ListUsers) -> Result<ListUsersResult, AuthFlowError> {
            self.require_admin(&input.session_token).await?;
            let limit = input.limit.clamp(1, 100);
            let (users, total) = self.storage.list_users(input.offset, limit).await?;
            Ok(ListUsersResult { users, total })
        }

        /// The members of the caller's active organization: what
        /// `AuthService::list_org_members` answers. Only to its members, and
        /// nobody where no organization is active. Guest accounts and
        /// duplicate people are left out.
        pub(crate) async fn org_members_for_token(
            &self,
            token: String,
        ) -> Result<Vec<OrgMember>, AuthFlowError> {
            fn display(user: &AuthUser) -> (String, String) {
                let email = user
                    .email
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_default();
                let name = user
                    .name
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| user.email.clone().filter(|s| !s.trim().is_empty()))
                    .unwrap_or_else(|| short_id(user.id));
                (name, email)
            }

            let Ok(bundle) = self.current_session(CurrentSession { token }).await else {
                return Err(AuthFlowError::PermissionDenied);
            };
            let Some(org_id) = bundle.session.active_organization_id else {
                return Ok(Vec::new());
            };
            // It stays active in a session after the person has left.
            let members = self.storage.list_members_by_organization(org_id).await?;
            if !members.iter().any(|one| one.user_id == bundle.user.id) {
                return Err(AuthFlowError::PermissionDenied);
            }
            let mut out = Vec::with_capacity(members.len());
            for member in members {
                let user = self.storage.find_user_by_id(member.user_id).await?;
                let (name, email) = match &user {
                    Some(user) => display(user),
                    None => (short_id(member.user_id), String::new()),
                };
                if member_excluded(&name, &email) {
                    continue;
                }
                out.push(OrgMember {
                    user_id: member.user_id,
                    name,
                    email,
                    role: member.role,
                });
            }
            Ok(dedupe_members(out))
        }

        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.create-user]
        // r[impl auth.admin.audit]
        pub async fn admin_create_user(
            &self,
            input: AdminCreateUser,
        ) -> Result<AuthUser, AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            let canonical_email = normalize_email(&input.email)?;
            if self
                .storage
                .find_user_by_email(&canonical_email)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput("email already exists".into()));
            }
            validate_metadata(input.metadata_json.as_deref())?;

            let password_hash = if let Some(password) = input.password.as_deref() {
                validate_password_strength(password)?;
                self.reject_breached_password(password).await?;
                Some(
                    hash_password(password)
                        .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                )
            } else {
                None
            };

            let user = self
                .storage
                .create_user(AuthUserCreate {
                    email: Some(canonical_email),
                    name: input.name,
                    email_verified: true,
                    image: None,
                    username: None,
                    display_username: None,
                    two_factor_enabled: false,
                    role: input.role,
                    banned: false,
                    ban_reason: None,
                    ban_expires: None,
                    metadata_json: input.metadata_json.unwrap_or_else(|| "{}".into()),
                })
                .await?;

            if let Some(password_hash) = password_hash {
                self.put_password(user.id, password_hash).await?;
            }

            self.record_admin_audit(admin.id, Some(user.id), "admin.create_user")
                .await?;
            Ok(user)
        }

        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.no-self-lockout]
        // r[impl auth.admin.audit]
        pub async fn set_user_role(&self, input: SetUserRole) -> Result<AuthUser, AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            if admin.id == input.user_id && input.role.as_deref() != Some(ADMIN_ROLE) {
                return Err(AuthFlowError::PermissionDenied);
            }
            let user = self
                .storage
                .update_user_role(input.user_id, input.role)
                .await?;
            self.record_admin_audit(admin.id, Some(user.id), "admin.set_user_role")
                .await?;
            Ok(user)
        }

        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.set-user-password]
        // r[impl auth.admin.audit]
        pub async fn admin_set_user_password(
            &self,
            input: AdminSetUserPassword,
        ) -> Result<(), AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            let user = self
                .storage
                .find_user_by_id(input.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            validate_password_strength(&input.new_password)?;
            self.reject_breached_password(&input.new_password).await?;
            let password_hash = hash_password(&input.new_password)
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?;

            self.put_password(user.id, password_hash).await?;
            self.record_admin_audit(admin.id, Some(input.user_id), "admin.set_user_password")
                .await
        }

        /// Turn a person's second factor off, for one who has lost it: a new
        /// password or address lets them in again only then. Whoever is signed
        /// in stays so. An admin's own takes a code, as everybody's does.
        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.disable-two-factor]
        // r[impl auth.admin.audit]
        pub async fn admin_disable_two_factor(
            &self,
            input: AdminDisableTwoFactor,
        ) -> Result<(), AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            if admin.id == input.user_id {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.storage
                .set_up(By::Operator(input.user_id), SetUp::SecondFactorOff)
                .await?;
            self.record_admin_audit(admin.id, Some(input.user_id), "admin.disable_two_factor")
                .await
        }

        /// The same with NO admin session, as [`Self::set_user_password_local_trusted`]:
        /// for an admin who has lost their own, when there is no other admin.
        // r[impl auth.admin.disable-two-factor-operator]
        pub async fn disable_two_factor_local_trusted(
            &self,
            user_id: uuid::Uuid,
        ) -> Result<(), AuthFlowError> {
            self.storage
                .set_up(By::Operator(user_id), SetUp::SecondFactorOff)
                .await
        }

        /// Grant or clear the `admin` role with NO admin session —
        /// operator tooling authorized by possession of the data root.
        ///
        /// This is the bootstrap for admin itself: `require_admin` needs
        /// an existing admin, so the FIRST one cannot be made through the
        /// admin flows. Something outside them has to seed it, and
        /// possession of the auth store is the only authority that
        /// predates any account.
        ///
        /// Note this sets architect-auth's `user.role`, which gates the
        /// `admin_*` flows. It is NOT the permission gate's role — that
        /// comes from `architect-permissions`' engine, which currently
        /// assigns every validated user the same default.
        pub async fn set_user_role_local_trusted(
            &self,
            user_id: uuid::Uuid,
            role: Option<String>,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            self.storage
                .find_user_by_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.storage.update_user_role(user_id, role).await
        }

        /// Delete a user with NO admin session — operator tooling whose
        /// authorization is possession of the data root.
        ///
        /// Returns the deleted user so a caller can report what it
        /// removed; deleting a nonexistent account is an error rather
        /// than a silent success, because "did that do anything?" is the
        /// question an operator actually has.
        pub async fn delete_user_local_trusted(
            &self,
            user_id: uuid::Uuid,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            let user = self
                .storage
                .find_user_by_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.storage.delete_user_by_id(user_id).await?;
            Ok(user)
        }

        /// Every user in this org's store, for operator tooling.
        pub async fn list_users_local_trusted(
            &self,
        ) -> Result<Vec<auth_proto::AuthUser>, AuthFlowError> {
            // 1000 is the same ceiling `org_members_for_token` uses; an
            // org with more users than that has bigger problems than this
            // listing.
            let (users, _total) = self.storage.list_users(0, 1000).await?;
            Ok(users)
        }

        /// Set a user's password with NO admin session.
        ///
        /// For operator tooling whose authorization is possession of the
        /// data root rather than a session — the same basis as
        /// `OrgManagementImpl::new_local_trusted`. It exists because the
        /// case that needs it most is precisely the one where no session
        /// can be had: the owner is locked out.
        ///
        /// Keeps every check `admin_set_user_password` applies to the new
        /// password — strength and known-breach rejection — and creates
        /// the password account when the user has none (an OAuth-only
        /// account being given a password). What it drops is only the
        /// admin lookup and the admin audit row, neither of which has a
        /// meaning without an admin. As with any new password, whoever is
        /// signed in is signed out.
        ///
        /// Deliberately NOT exposed over vox: a caller that can reach the
        /// network surface has not proven possession of anything.
        pub async fn set_user_password_local_trusted(
            &self,
            user_id: uuid::Uuid,
            new_password: &str,
        ) -> Result<(), AuthFlowError> {
            let user = self
                .storage
                .find_user_by_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            validate_password_strength(new_password)?;
            self.reject_breached_password(new_password).await?;
            let password_hash = hash_password(new_password)
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            self.put_password(user.id, password_hash).await
        }

        /// `hash` is the account's password now, whether it had one or not,
        /// and nobody is signed in to it.
        async fn put_password(
            &self,
            user_id: uuid::Uuid,
            hash: String,
        ) -> Result<(), AuthFlowError> {
            let password = SetUp::Password {
                hash,
                instead_of: None,
            };
            self.storage.set_up(By::Operator(user_id), password).await
        }

        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.ban]
        // r[impl auth.admin.ban-expiry]
        // r[impl auth.admin.revoke-sessions]
        // r[impl auth.admin.audit]
        pub async fn ban_user(&self, input: BanUser) -> Result<AuthUser, AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            if admin.id == input.user_id {
                return Err(AuthFlowError::PermissionDenied);
            }
            let user = self
                .storage
                .update_user_ban(input.user_id, true, input.reason, input.expires_at)
                .await?;
            self.storage.deactivate_sessions_by_user_id(user.id).await?;
            self.record_admin_audit(admin.id, Some(user.id), "admin.ban_user")
                .await?;
            Ok(user)
        }

        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.audit]
        pub async fn unban_user(&self, input: UnbanUser) -> Result<AuthUser, AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            let user = self
                .storage
                .update_user_ban(input.user_id, false, None, None)
                .await?;
            self.record_admin_audit(admin.id, Some(user.id), "admin.unban_user")
                .await?;
            Ok(user)
        }

        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.revoke-sessions]
        // r[impl auth.admin.audit]
        pub async fn revoke_user_sessions(
            &self,
            input: RevokeUserSessions,
        ) -> Result<(), AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            self.storage
                .deactivate_sessions_by_user_id(input.user_id)
                .await?;
            self.record_admin_audit(admin.id, Some(input.user_id), "admin.revoke_user_sessions")
                .await
        }

        // r[impl auth.admin.list-user-sessions]
        pub async fn list_user_sessions(
            &self,
            input: ListUserSessions,
        ) -> Result<Vec<auth_proto::AuthSession>, AuthFlowError> {
            self.require_admin(&input.session_token).await?;
            self.storage.list_sessions_by_user_id(input.user_id).await
        }

        // r[impl auth.admin.revoke-session]
        pub async fn revoke_user_session(
            &self,
            input: RevokeUserSession,
        ) -> Result<(), AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            let owns_session = self
                .storage
                .list_sessions_by_user_id(input.user_id)
                .await?
                .into_iter()
                .any(|session| session.id == input.session_id);
            if !owns_session {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.end_session(input.session_id).await?;
            self.record_admin_audit(admin.id, Some(input.user_id), "admin.revoke_user_session")
                .await
        }

        // r[impl auth.admin.requires-role]
        // r[impl auth.admin.impersonate]
        // r[impl auth.sessions.impersonation]
        // r[impl auth.admin.audit]
        pub async fn impersonate_user(
            &self,
            input: ImpersonateUser,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            if admin.id == input.user_id {
                return Err(AuthFlowError::PermissionDenied);
            }
            let theirs = self.current_session(CurrentSession {
                token: input.session_token,
            });
            let theirs = theirs.await?.session.id;
            let user = self
                .storage
                .find_user_by_id(input.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let (token, new) = self.new_session(user.id, input.ip_address, input.user_agent)?;
            let new = AuthSessionCreate {
                impersonated_by: Some(admin.id),
                ..new
            };
            let session = self.storage.create_session(new, Because::Admin(theirs));
            let session = AuthSessionBundle {
                user,
                session: session.await?,
                token,
            };
            self.record_admin_audit(admin.id, Some(input.user_id), "admin.impersonate_user")
                .await?;
            Ok(session)
        }

        // r[impl auth.admin.stop-impersonating]
        pub async fn stop_impersonating(
            &self,
            input: StopImpersonating,
        ) -> Result<(), AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            if bundle.session.impersonated_by.is_none() {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.storage
                .deactivate_session_by_id(bundle.session.id)
                .await
                .map(|_| ())
        }

        // r[impl auth.admin.remove-user]
        pub async fn remove_user(&self, input: RemoveUser) -> Result<(), AuthFlowError> {
            let admin = self.require_admin(&input.session_token).await?;
            if admin.id == input.user_id {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.storage.delete_user_by_id(input.user_id).await?;
            self.record_admin_audit(admin.id, Some(input.user_id), "admin.remove_user")
                .await
        }

        // r[impl auth.admin.has-permission]
        pub async fn admin_has_permission(
            &self,
            input: AdminHasPermission,
        ) -> Result<HasPermissionResult, AuthFlowError> {
            self.require_admin(&input.session_token).await?;
            let allowed = self
                .authorize_organization_action(crate::AuthorizeOrganizationAction {
                    session_token: input.session_token,
                    organization_id: input.organization_id,
                    resource: input.resource,
                    action: input.action,
                })
                .await
                .is_ok();
            Ok(HasPermissionResult { allowed })
        }

        /// The admin whose own session this is. One who is signed in as
        /// somebody else goes back to their own first, so that what they do
        /// is recorded as theirs.
        // r[impl auth.admin.own-session]
        pub(crate) async fn require_admin(
            &self,
            session_token: &str,
        ) -> Result<AuthUser, AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: session_token.to_owned(),
                })
                .await?;
            let own = session.session.impersonated_by.is_none();
            if own && session.user.role.as_deref() == Some(ADMIN_ROLE) {
                Ok(session.user)
            } else {
                Err(AuthFlowError::PermissionDenied)
            }
        }

        async fn record_admin_audit(
            &self,
            actor_id: uuid::Uuid,
            target_id: Option<uuid::Uuid>,
            action: &str,
        ) -> Result<(), AuthFlowError> {
            self.storage
                .record_audit_event(AuthAuditEvent {
                    actor_id,
                    target_id,
                    action: action.into(),
                    created_at: Utc::now(),
                })
                .await
        }
    }
}
pub mod api_keys {
    use chrono::Utc;

    use crate::flows::email_password::is_banned;
    use crate::storage::{ApiKeyChange, By, SetUp};
    use crate::{
        ApiKeyBundle, ArchitectAuth, AuthStorage, AuthenticateApiKey, AuthorizeApiKey,
        CreateApiKey, DeleteApiKey, GetApiKey, ListApiKeys, NewApiKey, RevokeApiKey, UpdateApiKey,
        VerifyApiKey,
        commands::CurrentSession,
        crypto::{generate_token, hash_token},
    };
    use auth_proto::{AuthApiKeyCreate, AuthFlowError};

    use crate::first_proof::WaysIn;

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.apikey.random]
        // r[impl auth.apikey.hash-storage]
        // r[impl auth.apikey.prefix]
        // r[impl auth.apikey.raw-return-once]
        pub async fn create_api_key(
            &self,
            input: CreateApiKey,
        ) -> Result<ApiKeyBundle, AuthFlowError> {
            self.require_confirmed(&input.session_token).await?;
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let key = NewApiKey {
                name: input.name,
                expires_at: input.expires_at,
                permissions_json: input.permissions_json,
                rate_limit_time_window: input.rate_limit_time_window,
                rate_limit_max: input.rate_limit_max,
                metadata_json: input.metadata_json,
            };
            let (key, api_key) = self.new_api_key(session.user.id, key)?;
            let key_hash = api_key.key_hash.clone();
            self.storage
                .set_up(By::Session(session.session.id), SetUp::ApiKey(api_key))
                .await?;
            let api_key = self.storage.find_api_key_by_hash(&key_hash).await?;
            Ok(ApiKeyBundle {
                api_key: api_key.ok_or(AuthFlowError::SessionExpired)?,
                user: session.user,
                key,
            })
        }

        // r[impl auth.apikey.local-trusted]
        /// Make a key for `user_id` without a session: for a server that
        /// runs this engine itself and makes a key for an account of its
        /// own, such as a bot's.
        ///
        /// Whoever calls it is trusted, so it is NOT a call of any service
        /// and must not become one: a person makes their key with
        /// [`Self::create_api_key`], which asks that it is still them.
        pub async fn create_api_key_local_trusted(
            &self,
            user_id: uuid::Uuid,
            input: NewApiKey,
        ) -> Result<ApiKeyBundle, AuthFlowError> {
            let user = self
                .storage
                .find_user_by_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let (key, api_key) = self.new_api_key(user.id, input)?;
            let key_hash = api_key.key_hash.clone();
            self.storage
                .set_up(By::Operator(user.id), SetUp::ApiKey(api_key))
                .await?;
            let api_key = self.storage.find_api_key_by_hash(&key_hash).await?;
            let api_key = api_key.ok_or(AuthFlowError::InvalidCredentials)?;
            Ok(ApiKeyBundle { api_key, user, key })
        }

        /// A key for `user_id`, and what is kept of it.
        fn new_api_key(
            &self,
            user_id: uuid::Uuid,
            input: NewApiKey,
        ) -> Result<(String, AuthApiKeyCreate), AuthFlowError> {
            validate_json(input.permissions_json.as_deref(), "permissions_json")?;
            validate_json(input.metadata_json.as_deref(), "metadata_json")?;
            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let key = format!("ak_{token}");
            let prefix = key.chars().take(12).collect::<String>();
            let key_hash = hash_token(&self.config.secret, &key);
            let rate_limit_enabled = input.rate_limit_max.is_some();
            let api_key = AuthApiKeyCreate {
                name: input.name,
                prefix: Some(prefix),
                key_hash,
                user_id,
                enabled: true,
                rate_limit_enabled,
                rate_limit_time_window: input.rate_limit_time_window,
                rate_limit_max: input.rate_limit_max,
                request_count: Some(0),
                remaining: input.rate_limit_max,
                expires_at: input.expires_at,
                permissions_json: input.permissions_json,
                metadata_json: input.metadata_json,
            };
            Ok((key, api_key))
        }

        /// The ways into the account at `email` that a new password leaves as
        /// they were: of its API keys those that can be used, of a second
        /// factor one that is on.
        pub async fn ways_a_reset_leaves(&self, email: &str) -> Result<WaysIn, AuthFlowError> {
            let Some(user) = self.find_user_by_email(email).await? else {
                return Ok(WaysIn::default());
            };
            let now = Utc::now();
            let keys = self.storage.list_api_keys_by_user_id(user.id).await?;
            let usable = keys
                .iter()
                .filter(|key| key.enabled && key.expires_at.is_none_or(|at| at > now));
            let left = self.storage.ways_in(user.id).await?.beside_password();
            Ok(WaysIn {
                api_keys: usable.count(),
                second_factor: user.two_factor_enabled,
                ..left
            })
        }

        // r[impl auth.apikey.list]
        pub async fn list_api_keys(
            &self,
            input: ListApiKeys,
        ) -> Result<Vec<auth_proto::AuthApiKey>, AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            self.storage.list_api_keys_by_user_id(session.user.id).await
        }

        // r[impl auth.apikey.get]
        pub async fn get_api_key(
            &self,
            input: GetApiKey,
        ) -> Result<auth_proto::AuthApiKey, AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let api_key = self
                .storage
                .find_api_key_by_id(input.api_key_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if api_key.user_id != session.user.id {
                return Err(AuthFlowError::PermissionDenied);
            }
            Ok(api_key)
        }

        // r[impl auth.apikey.update]
        pub async fn update_api_key(
            &self,
            input: UpdateApiKey,
        ) -> Result<auth_proto::AuthApiKey, AuthFlowError> {
            validate_json(input.permissions_json.as_deref(), "permissions_json")?;
            validate_json(input.metadata_json.as_deref(), "metadata_json")?;
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let change = ApiKeyChange {
                name: input.name,
                enabled: input.enabled,
                expires_at: input.expires_at,
                permissions_json: input.permissions_json,
                rate_limit_time_window: input.rate_limit_time_window,
                rate_limit_max: input.rate_limit_max,
                metadata_json: input.metadata_json,
            };
            let change = SetUp::ApiKeyChange(input.api_key_id, change);
            self.storage
                .set_up(By::Session(session.session.id), change)
                .await?;
            let api_key = self.storage.find_api_key_by_id(input.api_key_id).await?;
            api_key.ok_or(AuthFlowError::InvalidCredentials)
        }

        // r[impl auth.apikey.disabled]
        // r[impl auth.apikey.expired]
        // r[impl auth.apikey.rate-limit]
        pub async fn authenticate_api_key(
            &self,
            input: AuthenticateApiKey,
        ) -> Result<ApiKeyBundle, AuthFlowError> {
            let key_hash = hash_token(&self.config.secret, &input.key);
            let api_key = self
                .storage
                .find_api_key_by_hash(&key_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if !api_key.enabled {
                return Err(AuthFlowError::InvalidCredentials);
            }
            if api_key
                .expires_at
                .is_some_and(|expires_at| expires_at <= Utc::now())
            {
                return Err(AuthFlowError::InvalidCredentials);
            }
            // While its person is banned, a key is no more than a password:
            // it works again when the ban is over.
            // r[impl auth.admin.ban-keys]
            let user = self.storage.find_user_by_id(api_key.user_id).await?;
            let user = user
                .filter(|user| !is_banned(user))
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let api_key = self.apply_api_key_rate_limit(api_key).await?;
            Ok(ApiKeyBundle {
                api_key,
                user,
                key: input.key,
            })
        }

        // r[impl auth.apikey.verify]
        pub async fn verify_api_key(
            &self,
            input: VerifyApiKey,
        ) -> Result<ApiKeyBundle, AuthFlowError> {
            if let Some(permission) = input.permission {
                self.authorize_api_key(AuthorizeApiKey {
                    key: input.key,
                    permission,
                })
                .await
            } else {
                self.authenticate_api_key(AuthenticateApiKey { key: input.key })
                    .await
            }
        }

        // r[impl auth.apikey.permissions]
        pub async fn authorize_api_key(
            &self,
            input: AuthorizeApiKey,
        ) -> Result<ApiKeyBundle, AuthFlowError> {
            let bundle = self
                .authenticate_api_key(AuthenticateApiKey {
                    key: input.key.clone(),
                })
                .await?;
            if permission_grants(
                bundle.api_key.permissions_json.as_deref(),
                input.permission.as_str(),
            )? {
                Ok(bundle)
            } else {
                Err(AuthFlowError::PermissionDenied)
            }
        }

        // r[impl auth.apikey.revoke]
        pub async fn revoke_api_key(&self, input: RevokeApiKey) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let Some(api_key) = self.storage.find_api_key_by_id(input.api_key_id).await? else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            if api_key.user_id != session.user.id {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.storage.disable_api_key(input.api_key_id).await
        }

        // r[impl auth.apikey.delete]
        pub async fn delete_api_key(&self, input: DeleteApiKey) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let Some(api_key) = self.storage.find_api_key_by_id(input.api_key_id).await? else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            if api_key.user_id != session.user.id {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.storage.delete_api_key(input.api_key_id).await
        }

        async fn apply_api_key_rate_limit(
            &self,
            mut api_key: auth_proto::AuthApiKey,
        ) -> Result<auth_proto::AuthApiKey, AuthFlowError> {
            if !api_key.rate_limit_enabled {
                return Ok(api_key);
            }
            let remaining = api_key.remaining.or(api_key.rate_limit_max).unwrap_or(0);
            if remaining <= 0 {
                return Err(AuthFlowError::PermissionDenied);
            }
            // Saturating: a request counter that wraps at `i64::MAX`
            // would hand out free quota, and one that panics would take
            // the handler down.
            let next_count = api_key.request_count.unwrap_or(0).saturating_add(1);
            let next_remaining = remaining.saturating_sub(1);
            self.storage
                .update_api_key_usage(api_key.id, Some(next_count), Some(next_remaining))
                .await?;
            api_key.request_count = Some(next_count);
            api_key.remaining = Some(next_remaining);
            Ok(api_key)
        }
    }

    fn validate_json(input: Option<&str>, field: &str) -> Result<(), AuthFlowError> {
        if let Some(input) = input {
            serde_json::from_str::<serde_json::Value>(input)
                .map_err(|_| AuthFlowError::InvalidInput(format!("{field} must be JSON")))?;
        }
        Ok(())
    }

    fn permission_grants(
        permissions_json: Option<&str>,
        permission: &str,
    ) -> Result<bool, AuthFlowError> {
        let Some(permissions_json) = permissions_json else {
            return Ok(false);
        };
        let Some((resource, action)) = permission.split_once(':') else {
            return Ok(false);
        };
        let permissions = serde_json::from_str::<serde_json::Value>(permissions_json)
            .map_err(|_| AuthFlowError::InvalidInput("permissions_json must be JSON".into()))?;
        let Some(grant) = permissions.get(resource) else {
            return Ok(false);
        };
        if grant == "*" || grant == action {
            return Ok(true);
        }
        Ok(grant
            .as_array()
            .is_some_and(|actions| actions.iter().any(|value| value == "*" || value == action)))
    }
}
pub mod bearer_tokens {
    use auth_proto::AuthFlowError;

    use crate::{
        ArchitectAuth, AuthStorage, AuthenticateApiKey, AuthenticateBearerToken, BearerTokenBundle,
        BearerTokenStrategy, CurrentSession,
    };

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.bearer.parse]
        // r[impl auth.bearer.session]
        // r[impl auth.bearer.api-key]
        // r[impl auth.bearer.errors]
        pub async fn authenticate_bearer_token(
            &self,
            input: AuthenticateBearerToken,
        ) -> Result<BearerTokenBundle, AuthFlowError> {
            let token = parse_authorization_header(input.authorization_header.as_deref())?;
            match self
                .current_session(CurrentSession {
                    token: token.clone(),
                })
                .await
            {
                Ok(bundle) => {
                    return Ok(BearerTokenBundle {
                        user: bundle.user,
                        token,
                        strategy: BearerTokenStrategy::Session,
                        session: Some(bundle.session),
                        api_key: None,
                    });
                }
                Err(AuthFlowError::InvalidCredentials) => {}
                Err(error) => return Err(error),
            }

            let bundle = self
                .authenticate_api_key(AuthenticateApiKey { key: token.clone() })
                .await?;
            Ok(BearerTokenBundle {
                user: bundle.user,
                token,
                strategy: BearerTokenStrategy::ApiKey,
                session: None,
                api_key: Some(bundle.api_key),
            })
        }
    }

    pub(crate) fn parse_authorization_header(
        authorization_header: Option<&str>,
    ) -> Result<String, AuthFlowError> {
        let Some(header) = authorization_header else {
            return Err(AuthFlowError::InvalidCredentials);
        };
        let Some(token) = header.strip_prefix("Bearer ") else {
            return Err(AuthFlowError::InvalidInput(
                "authorization header must use Bearer scheme".into(),
            ));
        };
        if token.is_empty() || token.chars().any(char::is_whitespace) {
            return Err(AuthFlowError::InvalidInput(
                "bearer token is malformed".into(),
            ));
        }
        Ok(token.to_owned())
    }
}
pub mod captcha {
    use auth_proto::AuthFlowError;

    use crate::{
        ArchitectAuth, AuthStorage, CaptchaVerification, VerifyCaptcha,
        config::{CaptchaFlow, CaptchaProvider},
    };

    const CAPTCHA_METADATA_KEY: &str = "_captcha_token";

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.captcha.verify]
        // r[impl auth.captcha.providers]
        pub async fn verify_captcha(
            &self,
            input: VerifyCaptcha,
        ) -> Result<CaptchaVerification, AuthFlowError> {
            self.verify_captcha_for_flow(input.flow, input.token.as_deref())
                .await?;
            Ok(CaptchaVerification {
                flow: input.flow,
                verified: true,
            })
        }

        // `async` mirrors the other flow entry points, and a real captcha
        // provider will await an HTTP round-trip here.
        #[allow(clippy::unused_async)]
        pub(crate) async fn verify_captcha_for_flow(
            &self,
            flow: CaptchaFlow,
            token: Option<&str>,
        ) -> Result<(), AuthFlowError> {
            if !self.config.captcha.protected_flows.contains(&flow) {
                return Ok(());
            }
            match &self.config.captcha.provider {
                CaptchaProvider::Disabled | CaptchaProvider::Bypass => Ok(()),
                CaptchaProvider::Test { valid_token } => {
                    if token == Some(valid_token.as_str()) {
                        Ok(())
                    } else {
                        Err(AuthFlowError::PermissionDenied)
                    }
                }
                CaptchaProvider::FailClosed => Err(AuthFlowError::PermissionDenied),
            }
        }
    }

    pub(crate) fn extract_captcha_token_from_metadata(
        metadata_json: Option<&str>,
    ) -> Result<(Option<String>, Option<String>), AuthFlowError> {
        let Some(metadata_json) = metadata_json else {
            return Ok((None, None));
        };
        let mut metadata = serde_json::from_str::<serde_json::Value>(metadata_json)
            .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?;
        let serde_json::Value::Object(object) = &mut metadata else {
            return Err(AuthFlowError::InvalidInput(
                "metadata_json must be a JSON object".into(),
            ));
        };
        let token = object
            .remove(CAPTCHA_METADATA_KEY)
            .and_then(|value| value.as_str().map(str::to_owned));
        let cleaned = serde_json::to_string(&metadata)
            .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
        Ok((token, Some(cleaned)))
    }
}
pub mod last_login_method {
    use auth_proto::{AuthFlowError, AuthSessionBundle, AuthUser};
    use serde_json::{Value, json};

    use crate::{
        ArchitectAuth, AuthStorage, ClearLastLoginMethod, CurrentSession, GetLastLoginMethod,
        LastLoginMethod, LastLoginMethodCookieConfig,
    };

    pub const LAST_LOGIN_METHOD_METADATA_KEY: &str = "last_login_method";
    pub const DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME: &str = "better-auth.last_used_login_method";
    pub const DEFAULT_LAST_LOGIN_METHOD_MAX_AGE_SECONDS: i64 = 60 * 60 * 24 * 30;

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.lastlogin.query]
        // r[impl auth.lastlogin.cookie-config]
        pub async fn get_last_login_method(
            &self,
            input: GetLastLoginMethod,
        ) -> Result<LastLoginMethod, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            Ok(LastLoginMethod {
                method: last_login_method_from_user(&bundle.user)?,
                cookie_name: DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME.into(),
                max_age_seconds: DEFAULT_LAST_LOGIN_METHOD_MAX_AGE_SECONDS,
            })
        }

        // r[impl auth.lastlogin.clear]
        pub async fn clear_last_login_method(
            &self,
            input: ClearLastLoginMethod,
        ) -> Result<LastLoginMethod, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let user = write_last_login_method(self, bundle.user, None).await?;
            Ok(LastLoginMethod {
                method: last_login_method_from_user(&user)?,
                cookie_name: DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME.into(),
                max_age_seconds: DEFAULT_LAST_LOGIN_METHOD_MAX_AGE_SECONDS,
            })
        }
    }

    #[must_use]
    pub fn default_cookie_config() -> LastLoginMethodCookieConfig {
        LastLoginMethodCookieConfig {
            name: DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME.into(),
            max_age_seconds: DEFAULT_LAST_LOGIN_METHOD_MAX_AGE_SECONDS,
            http_only: false,
        }
    }

    pub async fn record_last_login_method<S>(
        auth: &ArchitectAuth<S>,
        bundle: AuthSessionBundle,
        method: impl Into<String>,
    ) -> Result<AuthSessionBundle, AuthFlowError>
    where
        S: AuthStorage,
    {
        let user = write_last_login_method(auth, bundle.user, Some(method.into())).await?;
        Ok(AuthSessionBundle { user, ..bundle })
    }

    pub fn last_login_method_from_user(user: &AuthUser) -> Result<Option<String>, AuthFlowError> {
        let metadata = serde_json::from_str::<Value>(&user.metadata_json)
            .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?;
        Ok(metadata
            .get(LAST_LOGIN_METHOD_METADATA_KEY)
            .and_then(Value::as_str)
            .map(str::to_owned))
    }

    async fn write_last_login_method<S>(
        auth: &ArchitectAuth<S>,
        user: AuthUser,
        method: Option<String>,
    ) -> Result<AuthUser, AuthFlowError>
    where
        S: AuthStorage,
    {
        auth.storage
            .set_user_metadata(
                user.id,
                LAST_LOGIN_METHOD_METADATA_KEY,
                method.map(Value::String),
            )
            .await
    }

    /// `metadata_json` with `value` at `key`, or without it.
    pub(crate) fn with_metadata(
        metadata_json: &str,
        key: &str,
        value: Option<Value>,
    ) -> Result<String, AuthFlowError> {
        let mut metadata = serde_json::from_str::<Value>(metadata_json)
            .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?;
        if metadata.is_null() {
            metadata = json!({});
        }
        let Value::Object(object) = &mut metadata else {
            return Err(AuthFlowError::InvalidInput(
                "metadata_json must be a JSON object".into(),
            ));
        };
        match value {
            Some(value) => object.insert(key.into(), value),
            None => object.remove(key),
        };
        serde_json::to_string(&metadata).map_err(|err| AuthFlowError::Internal(err.to_string()))
    }
}
pub mod username {
    use auth_proto::{AuthFlowError, AuthSessionBundle, AuthUser};

    use crate::guesses::PASSWORDS;
    use crate::storage::WayUsed;
    use crate::{
        ArchitectAuth, AuthStorage, CurrentSession, SignInUsername, UpdateProfile, UpdateUsername,
        crypto::verify_password, flows::email_password::is_banned,
        flows::last_login_method::record_last_login_method,
    };

    const MIN_USERNAME_LEN: usize = 3;
    const MAX_USERNAME_LEN: usize = 32;
    const RESERVED_USERNAMES: &[&str] = &[
        "admin", "api", "auth", "root", "security", "support", "system", "www",
    ];

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.username.signin]
        // r[impl auth.username.case-insensitive]
        pub async fn sign_in_username(
            &self,
            input: SignInUsername,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let username = normalize_username(&input.username)?;
            let guess = self.count_try(&PASSWORDS, &username).await?;
            let Some(user) = self.storage.find_user_by_username(&username).await? else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            if is_banned(&user) {
                return Err(AuthFlowError::PermissionDenied);
            }
            if self.config.require_email_verification && !user.email_verified {
                return Err(AuthFlowError::VerificationRequired);
            }
            let Some(account) = self
                .storage
                .find_password_account_by_user_id(user.id)
                .await?
            else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            let Some(password_hash) = account.password_hash else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            let password_ok = verify_password(&input.password, &password_hash)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            if !password_ok {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.forgive(guess).await?;
            let way = WayUsed::Password(password_hash);
            let bundle = self
                .issue_login(user, way, input.ip_address, input.user_agent)
                .await?;
            record_last_login_method(self, bundle, "username").await
        }

        // r[impl auth.username.update]
        // r[impl auth.username.unique]
        // r[impl auth.username.reserved]
        // r[impl auth.username.validation]
        /// Set the session owner's display name / avatar.
        ///
        /// Username, `display_username` and metadata are read back from
        /// the session's user and written unchanged: the storage
        /// primitive takes the whole profile row, so omitting them
        /// would silently blank an identifier this flow has no
        /// business touching.
        pub async fn update_profile(
            &self,
            input: UpdateProfile,
        ) -> Result<AuthUser, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            // `Some("")` clears; `None` leaves the current value.
            let merge = |new: Option<String>, current: Option<String>| match new {
                Some(v) if v.trim().is_empty() => None,
                Some(v) => Some(v),
                None => current,
            };
            self.storage
                .update_user_profile(
                    bundle.user.id,
                    merge(input.name, bundle.user.name),
                    bundle.user.username,
                    bundle.user.display_username,
                    merge(input.image, bundle.user.image),
                )
                .await
        }

        pub async fn update_username(
            &self,
            input: UpdateUsername,
        ) -> Result<AuthUser, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let username = normalize_username(&input.username)?;
            if let Some(existing) = self.storage.find_user_by_username(&username).await?
                && existing.id != bundle.user.id
            {
                return Err(AuthFlowError::InvalidInput(
                    "username already exists".into(),
                ));
            }
            self.storage
                .update_user_profile(
                    bundle.user.id,
                    bundle.user.name,
                    Some(username),
                    Some(input.display_username.unwrap_or(input.username)),
                    bundle.user.image,
                )
                .await
        }
    }

    pub fn normalize_optional_username(
        username: Option<String>,
    ) -> Result<(Option<String>, Option<String>), AuthFlowError> {
        match username {
            Some(username) => {
                let canonical = normalize_username(&username)?;
                Ok((Some(canonical), Some(username)))
            }
            None => Ok((None, None)),
        }
    }

    pub fn normalize_username(username: &str) -> Result<String, AuthFlowError> {
        let trimmed = username.trim();
        if trimmed.len() < MIN_USERNAME_LEN || trimmed.len() > MAX_USERNAME_LEN {
            return Err(AuthFlowError::InvalidInput(
                "username must be 3 to 32 characters".into(),
            ));
        }
        if !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            return Err(AuthFlowError::InvalidInput(
                "username may only contain letters, numbers, and underscore".into(),
            ));
        }
        let canonical = trimmed.to_ascii_lowercase();
        if RESERVED_USERNAMES.contains(&canonical.as_str()) {
            return Err(AuthFlowError::InvalidInput("username is reserved".into()));
        }
        Ok(canonical)
    }
}
pub mod custom_session {
    use auth_proto::AuthFlowError;

    use crate::{
        ArchitectAuth, AuthStorage, CurrentSession, CustomSessionBundle, CustomSessionEnricher,
    };

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.custom-session.typed-hook]
        // r[impl auth.custom-session.backcompat]
        pub async fn current_custom_session<E>(
            &self,
            input: CurrentSession,
            enricher: &E,
        ) -> Result<CustomSessionBundle<E::Output>, AuthFlowError>
        where
            E: CustomSessionEnricher,
        {
            let bundle = self.current_session(input).await?;
            let custom = enricher.enrich_session(&bundle).await?;
            Ok(CustomSessionBundle::from_session_bundle(bundle, custom))
        }
    }
}
pub mod additional_fields {
    use auth_proto::{AuthFlowError, AuthUser};
    use serde_json::{Map, Value};

    use crate::{
        AdditionalFieldSpec, AdditionalFieldType, AdditionalFieldsConfig, AdditionalFieldsSchema,
        AdditionalFieldsView, ArchitectAuth, AuthStorage,
    };

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.additional-fields.schema]
        pub fn additional_fields_schema(
            &self,
            config: &AdditionalFieldsConfig,
        ) -> AdditionalFieldsSchema {
            AdditionalFieldsSchema {
                user: config.user.clone(),
                session: config.session.clone(),
                account: config.account.clone(),
            }
        }
    }

    // r[impl auth.additional-fields.persist]
    pub fn validate_additional_metadata(
        metadata_json: Option<&str>,
        fields: &[AdditionalFieldSpec],
    ) -> Result<(), AuthFlowError> {
        let metadata = metadata_object(metadata_json.unwrap_or("{}"))?;
        for field in fields.iter().filter(|field| field.input) {
            match metadata.get(field.name) {
                Some(value) => validate_field_type(field, value)?,
                None if field.required && field.default_json.is_none() => {
                    return Err(AuthFlowError::InvalidInput(format!(
                        "{} is required",
                        field.name
                    )));
                }
                None => {}
            }
        }
        Ok(())
    }

    // r[impl auth.additional-fields.returned]
    // r[impl auth.additional-fields.hidden-metadata]
    pub fn project_user_additional_fields(
        user: &AuthUser,
        fields: &[AdditionalFieldSpec],
    ) -> Result<AdditionalFieldsView, AuthFlowError> {
        project_metadata_fields(&user.metadata_json, fields)
    }

    // r[impl auth.additional-fields.returned]
    // r[impl auth.additional-fields.hidden-metadata]
    pub fn project_metadata_fields(
        metadata_json: &str,
        fields: &[AdditionalFieldSpec],
    ) -> Result<AdditionalFieldsView, AuthFlowError> {
        let metadata = metadata_object(metadata_json)?;
        let mut projected = Map::new();
        for field in fields.iter().filter(|field| field.returned) {
            if let Some(value) = metadata.get(field.name) {
                validate_field_type(field, value)?;
                projected.insert(field.name.into(), value.clone());
            } else if let Some(default_json) = field.default_json {
                let value = serde_json::from_str::<Value>(default_json)
                    .map_err(|_| AuthFlowError::InvalidInput("default_json must be JSON".into()))?;
                validate_field_type(field, &value)?;
                projected.insert(field.name.into(), value);
            }
        }
        Ok(AdditionalFieldsView {
            fields: Value::Object(projected),
        })
    }

    fn metadata_object(metadata_json: &str) -> Result<Map<String, Value>, AuthFlowError> {
        let value = serde_json::from_str::<Value>(metadata_json)
            .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?;
        match value {
            Value::Object(object) => Ok(object),
            _ => Err(AuthFlowError::InvalidInput(
                "metadata_json must be a JSON object".into(),
            )),
        }
    }

    fn validate_field_type(
        field: &AdditionalFieldSpec,
        value: &Value,
    ) -> Result<(), AuthFlowError> {
        let valid = match field.field_type {
            AdditionalFieldType::String => value.is_string(),
            AdditionalFieldType::Number => value.is_number(),
            AdditionalFieldType::Boolean => value.is_boolean(),
            AdditionalFieldType::Json => true,
        };
        if valid {
            Ok(())
        } else {
            Err(AuthFlowError::InvalidInput(format!(
                "{} has invalid type",
                field.name
            )))
        }
    }
}
pub mod email_password {
    use auth_proto::{
        AuthAccountCreate, AuthFlowError, AuthSessionBundle, AuthSessionCreate, AuthUserCreate,
    };
    use chrono::Utc;

    use crate::first_proof::{SetUpBefore, WaysIn};
    use crate::guesses::{PASSWORDS, signs_in_as};
    use crate::storage::{Because, By, PasswordReset, SetUp, WayUsed};
    use crate::{
        ArchitectAuth, AuthService, AuthStorage, ChangeEmail, ChangePassword,
        CompletePasswordReset, CreateEmailPasswordUser, DeleteUser, ListAccounts, ListSessions,
        MigrateUserEmail, RefreshSession, RequestEmailVerification, RequestPasswordReset,
        RevokeOtherSessions, RevokeSession, SignInEmailPassword, UpdateProfile, VerificationToken,
        VerifyEmail,
        commands::{CurrentSession, SignOut},
        config::CaptchaFlow,
        crypto::{
            decrypt_secret, encrypt_secret, generate_token, hash_password, hash_token,
            verify_password,
        },
        flows::{
            captcha::extract_captcha_token_from_metadata,
            last_login_method::record_last_login_method, username::normalize_optional_username,
        },
    };

    pub(crate) const PASSWORD_PROVIDER_ID: &str = "credential";
    const PASSWORD_RESET_TTL_SECONDS: i64 = 60 * 60;
    const EMAIL_VERIFICATION_TTL_SECONDS: i64 = 60 * 60 * 24;
    const EMAIL_VERIFICATION_RESEND_SECONDS: i64 = 60;

    /// How long a refreshed token still answers the session that took its
    /// place. Drive's agent waits 20 seconds for an answer and asks again
    /// a minute after that.
    const RENEWAL_REPEAT_SECONDS: i64 = 2 * 60;

    fn renewal_identifier(secret: &str, token: &str) -> String {
        format!("session-renewed:{}", hash_token(secret, token))
    }

    /// What the new session's token is sealed with for the holder of the old
    /// one, which the store knows only as a hash: nobody else can open it.
    fn renewal_key(secret: &str, token: &str) -> String {
        hash_token(secret, &format!("session-successor:{token}"))
    }

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.core.server-authoritative]
        // r[impl auth.email.signup.enabled]
        // r[impl auth.email.signup.disabled]
        // r[impl auth.email.email-normalization]
        // r[impl auth.email.email-unique]
        // r[impl auth.email.password-hash]
        // r[impl auth.email.password-never-returned]
        // r[impl auth.password.strength-policy]
        pub async fn create_email_password_user(
            &self,
            input: CreateEmailPasswordUser,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            if !self.config.email_password_enabled {
                return Err(AuthFlowError::PermissionDenied);
            }
            let canonical_email = normalize_email(&input.email)?;
            validate_password_strength(&input.password)?;
            self.reject_breached_password(&input.password).await?;
            let (captcha_token, metadata_json) =
                extract_captcha_token_from_metadata(input.metadata_json.as_deref())?;
            self.verify_captcha_for_flow(CaptchaFlow::SignUp, captcha_token.as_deref())
                .await?;
            validate_metadata(metadata_json.as_deref())?;
            let (username, display_username) = normalize_optional_username(input.username)?;
            if let Some(username) = username.as_deref()
                && self
                    .storage
                    .find_user_by_username(username)
                    .await?
                    .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "username already exists".into(),
                ));
            }

            if self
                .storage
                .find_user_by_email(&canonical_email)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput("email already exists".into()));
            }

            let password_hash = hash_password(&input.password)
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            // Whose it is, storage knows: the account is made with it.
            let nobody = uuid::Uuid::nil();
            let (token, session) = self.new_session(nobody, input.ip_address, input.user_agent)?;
            let (user, session) = self
                .storage
                .create_user_account_session(
                    AuthUserCreate {
                        email: Some(canonical_email.clone()),
                        name: input.name,
                        email_verified: false,
                        image: input.image,
                        username,
                        display_username,
                        two_factor_enabled: false,
                        role: None,
                        banned: false,
                        ban_reason: None,
                        ban_expires: None,
                        metadata_json: metadata_json.unwrap_or_else(|| "{}".into()),
                    },
                    password_account(nobody, canonical_email, password_hash),
                    session,
                )
                .await?;
            self.record_login(&session).await?;

            record_last_login_method(
                self,
                AuthSessionBundle {
                    user,
                    session,
                    token,
                },
                "email",
            )
            .await
        }

        // r[impl auth.email.signin.invalid-generic]
        // r[impl auth.email.signin.banned]
        // r[impl auth.email.signin.verification-required]
        /// Check an email/password pair and return the user it belongs
        /// to — **without issuing a session**.
        ///
        /// This is the whole of [`Self::sign_in_email_password`]'s
        /// verification (enabled-check, normalization, ban, verification
        /// requirement, password hash) minus the session it mints,
        /// factored out for callers that authenticate *per request*
        /// rather than per login: plain-HTTP surfaces where the client
        /// re-presents the same credential every time and has nowhere to
        /// keep a token. HTTP Basic is the case that motivated it (the
        /// Files `WebDAV` bridge — Finder re-sends `Authorization: Basic`
        /// on every `PROPFIND`).
        ///
        /// Minting a session per such request grows the session table
        /// without bound and leaves live credentials nobody will ever
        /// present again; caching the minted session instead means a
        /// rotated password keeps working until the cache expires,
        /// because the *session* is what gets re-checked rather than the
        /// password. Verifying directly avoids both — every request is
        /// checked against the current stored hash, and no session
        /// exists to leak or to sweep (`FastTrackStudio` PR #287 review).
        ///
        /// Emits no audit event and does not touch `last_login_method`:
        /// this is not a login.
        pub async fn verify_email_password(
            &self,
            email: &str,
            password: &str,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            self.whose_password(email, password)
                .await
                .map(|(user, _)| user)
        }

        /// Whose `email` and `password` these are, and the hash it was
        /// checked against.
        async fn whose_password(
            &self,
            email: &str,
            password: &str,
        ) -> Result<(auth_proto::AuthUser, String), AuthFlowError> {
            if !self.config.email_password_enabled {
                return Err(AuthFlowError::PermissionDenied);
            }
            let canonical_email = normalize_email(email)?;
            let guess = self.count_try(&PASSWORDS, &canonical_email).await?;
            let Some(user) = self.storage.find_user_by_email(&canonical_email).await? else {
                return Err(AuthFlowError::InvalidCredentials);
            };

            if is_banned(&user) {
                return Err(AuthFlowError::PermissionDenied);
            }
            if self.config.require_email_verification && !user.email_verified {
                return Err(AuthFlowError::VerificationRequired);
            }

            let Some(account) = self
                .storage
                .find_password_account_by_user_id(user.id)
                .await?
            else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            let Some(password_hash) = account.password_hash else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            let password_ok = verify_password(password, &password_hash)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            if !password_ok {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.forgive(guess).await?;
            Ok((user, password_hash))
        }

        // r[impl auth.email.signin.success]
        pub async fn sign_in_email_password(
            &self,
            input: SignInEmailPassword,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let (user, password_hash) = self.whose_password(&input.email, &input.password).await?;

            let way = WayUsed::Password(password_hash);
            let bundle = self
                .issue_login(user, way, input.ip_address, input.user_agent)
                .await?;
            record_last_login_method(self, bundle, "email").await
        }

        // r[impl auth.sessions.current.valid]
        // r[impl auth.sessions.current.missing]
        // r[impl auth.sessions.current.expired]
        pub async fn current_session(
            &self,
            input: CurrentSession,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let token_hash = hash_token(&self.config.secret, &input.token);
            let Some(session) = self.storage.find_session_by_token_hash(&token_hash).await? else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            if !session.active || session.expires_at <= Utc::now() {
                return Err(AuthFlowError::SessionExpired);
            }
            let user = self
                .storage
                .find_user_by_id(session.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;

            Ok(AuthSessionBundle {
                user,
                session,
                token: input.token,
            })
        }

        // r[impl auth.sessions.signout]
        // r[impl auth.sessions.signout-idempotence]
        // r[impl auth.sessions.signout-renewed]
        pub async fn sign_out(&self, input: SignOut) -> Result<(), AuthFlowError> {
            let secret = &self.config.secret;
            let mut token = Some(input.token);
            // An app that never got the answer to its renewal signs out with
            // the token it has: the session that took its place ends too.
            while let Some(over) = token {
                self.storage
                    .deactivate_session_by_token_hash(&hash_token(secret, &over))
                    .await?;
                token = self.renewed_to(&over).await?.map(|(next, _)| next);
            }
            Ok(())
        }

        // r[impl auth.sessions.refresh]
        // r[impl auth.sessions.refresh-rotation]
        // r[impl auth.sessions.refresh-invalid]
        pub async fn refresh_session(
            &self,
            input: RefreshSession,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let token = input.token;
            let current = self.current_session(CurrentSession {
                token: token.clone(),
            });
            let bundle = match current.await {
                Err(AuthFlowError::SessionExpired) => return self.renewed_already(&token).await,
                current => current?,
            };
            let AuthSessionBundle { user, session, .. } = bundle;
            let (next, new) = self.new_session(
                user.id,
                session.ip_address.clone(),
                session.user_agent.clone(),
            )?;
            let new = AuthSessionCreate {
                impersonated_by: session.impersonated_by,
                active_organization_id: session.active_organization_id,
                ..new
            };
            let sealed = encrypt_secret(&renewal_key(&self.config.secret, &token), &next);
            let again = auth_proto::AuthVerificationCreate {
                identifier: renewal_identifier(&self.config.secret, &token),
                value_hash: sealed.map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                expires_at: crate::expiry::expires_in(RENEWAL_REPEAT_SECONDS),
            };
            match self.storage.renew_session(session.id, new, again).await? {
                Some(session) => Ok(AuthSessionBundle {
                    user,
                    session,
                    token: next,
                }),
                // Ended just now, or renewed by somebody else at the same
                // moment.
                None => self.renewed_already(&token).await,
            }
        }

        /// The token that took the place of `token`, and until when it is
        /// given out again.
        async fn renewed_to(
            &self,
            token: &str,
        ) -> Result<Option<(String, chrono::DateTime<Utc>)>, AuthFlowError> {
            let secret = &self.config.secret;
            let renewed = self
                .storage
                .find_latest_verification_by_identifier(&renewal_identifier(secret, token))
                .await?;
            Ok(renewed.and_then(|renewed| {
                let next = decrypt_secret(&renewal_key(secret, token), &renewed.value_hash);
                Some((next.ok()?, renewed.expires_at))
            }))
        }

        /// The session that took the place of `token`'s, for whoever asks for
        /// it once more: two windows at one moment, or an app whose answer was
        /// lost on the way. For [`RENEWAL_REPEAT_SECONDS`], and only while
        /// that session itself goes on.
        // r[impl auth.sessions.refresh-repeat]
        async fn renewed_already(&self, token: &str) -> Result<AuthSessionBundle, AuthFlowError> {
            let (token, _) = self
                .renewed_to(token)
                .await?
                .filter(|(_, until)| *until > Utc::now())
                .ok_or(AuthFlowError::SessionExpired)?;
            let bundle = self.current_session(CurrentSession { token }).await?;
            // As for a new session.
            if bundle.session.impersonated_by.is_none() && is_banned(&bundle.user) {
                return Err(AuthFlowError::PermissionDenied);
            }
            Ok(bundle)
        }

        // r[impl auth.sessions.list]
        pub async fn list_sessions(
            &self,
            input: ListSessions,
        ) -> Result<Vec<auth_proto::AuthSession>, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            self.storage.list_sessions_by_user_id(bundle.user.id).await
        }

        // r[impl auth.sessions.revoke]
        pub async fn revoke_session(&self, input: RevokeSession) -> Result<(), AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let sessions = self
                .storage
                .list_sessions_by_user_id(bundle.user.id)
                .await?;
            let owns_session = sessions
                .iter()
                .any(|session| session.id == input.session_id && session.user_id == bundle.user.id);
            if !owns_session {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.end_session(input.session_id).await
        }

        /// Ends the session `id`. One that is over already may have been
        /// renewed, and then goes on under another id: whoever asks is told.
        // r[impl auth.sessions.revoke-renewed]
        pub(crate) async fn end_session(&self, id: uuid::Uuid) -> Result<(), AuthFlowError> {
            if self.storage.deactivate_session_by_id(id).await? {
                return Ok(());
            }
            Err(AuthFlowError::InvalidInput(
                "that session was over or renewed already: look at the list again".into(),
            ))
        }

        // r[impl auth.sessions.revoke-other]
        pub async fn revoke_other_sessions(
            &self,
            input: RevokeOtherSessions,
        ) -> Result<(), AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            self.storage
                .deactivate_other_sessions_by_user_id(bundle.user.id, bundle.session.id)
                .await
        }

        // r[impl auth.password.change.requires-current]
        // r[impl auth.password.change-invalidates]
        // r[impl auth.email.password-hash]
        // r[impl auth.password.strength-policy]
        pub async fn change_password(&self, input: ChangePassword) -> Result<(), AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            validate_password_strength(&input.new_password)?;
            self.reject_breached_password(&input.new_password).await?;
            let Some(account) = self
                .storage
                .find_password_account_by_user_id(bundle.user.id)
                .await?
            else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            let Some(existing_hash) = account.password_hash else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            let guess = self
                .count_try(&PASSWORDS, &signs_in_as(&bundle.user))
                .await?;
            let current_ok = verify_password(&input.current_password, &existing_hash)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            if !current_ok {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.forgive(guess).await?;

            let new_hash = hash_password(&input.new_password)
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let password = SetUp::Password {
                hash: new_hash,
                instead_of: Some(existing_hash),
            };
            self.storage
                .set_up(By::Session(bundle.session.id), password)
                .await
        }

        // r[impl auth.password.reset-token-random]
        // r[impl auth.password.reset-token-hash]
        // r[impl auth.password.reset-expiry]
        // r[impl auth.password.reset-generic-response]
        pub async fn request_password_reset(
            &self,
            input: RequestPasswordReset,
        ) -> Result<VerificationToken, AuthFlowError> {
            let canonical_email = normalize_email(&input.email)?;
            let identifier = password_reset_identifier(&canonical_email);
            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;

            if self
                .storage
                .find_user_by_email(&canonical_email)
                .await?
                .is_some()
            {
                self.storage
                    .create_verification(auth_proto::AuthVerificationCreate {
                        identifier: identifier.clone(),
                        value_hash: hash_token(&self.config.secret, &token),
                        expires_at: crate::expiry::expires_in(PASSWORD_RESET_TTL_SECONDS),
                    })
                    .await?;
            }

            Ok(VerificationToken { identifier, token })
        }

        // r[impl auth.password.reset-token-hash]
        // r[impl auth.password.reset-expiry]
        // r[impl auth.password.reset-single-use]
        // r[impl auth.email.password-hash]
        // r[impl auth.password.strength-policy]
        // r[impl auth.password.reset-invalidates]
        // r[impl auth.verify.first-proof]
        /// Until somebody has said what to do with what else was set up while
        /// the address wasn't proven ([`Self::complete_password_reset_and`]),
        /// that stays, and the address isn't proven.
        pub async fn complete_password_reset(
            &self,
            input: CompletePasswordReset,
        ) -> Result<(), AuthFlowError> {
            self.complete_password_reset_and(input, None).await
        }

        /// What the holder of a mailed reset link has to say
        /// ([`SetUpBefore`]) about: nothing, once the address is proven.
        ///
        /// # Errors
        ///
        /// `InvalidCredentials` when the link is used or old.
        pub async fn set_up_beside_password(
            &self,
            email: &str,
            token: &str,
        ) -> Result<WaysIn, AuthFlowError> {
            let (user, _) = self.reset_link(email, token).await?;
            if user.email_verified || user.two_factor_enabled {
                return Ok(WaysIn::default());
            }
            Ok(self.storage.ways_in(user.id).await?.beside_password())
        }

        /// Whose password the mailed link resets, and its record.
        async fn reset_link(
            &self,
            email: &str,
            token: &str,
        ) -> Result<(auth_proto::AuthUser, uuid::Uuid), AuthFlowError> {
            let refused = AuthFlowError::InvalidCredentials;
            let canonical_email = normalize_email(email)?;
            let user = self.storage.find_user_by_email(&canonical_email).await?;
            let user = user.ok_or_else(|| refused.clone())?;
            let identifier = password_reset_identifier(&canonical_email);
            let value_hash = hash_token(&self.config.secret, token);
            let link = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .filter(|link| link.expires_at > Utc::now())
                .ok_or(refused)?;
            Ok((user, link.id))
        }

        /// [`Self::complete_password_reset`], with what to do with what else
        /// was set up before the address was proven.
        ///
        /// # Errors
        ///
        /// `InvalidCredentials` when the link is used or old, `InvalidInput`
        /// when the password won't do.
        pub async fn complete_password_reset_and(
            &self,
            input: CompletePasswordReset,
            before: Option<SetUpBefore>,
        ) -> Result<(), AuthFlowError> {
            validate_password_strength(&input.new_password)?;
            self.reject_breached_password(&input.new_password).await?;
            let (user, link) = self.reset_link(&input.email, &input.token).await?;

            let new_hash = hash_password(&input.new_password)
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let reset = PasswordReset {
                user_id: user.id,
                email: user.email.ok_or(AuthFlowError::InvalidCredentials)?,
                link,
                password_hash: new_hash,
                before,
            };
            self.storage.reset_password(reset).await
        }

        // r[impl auth.verify.token-random]
        // r[impl auth.verify.token-hash]
        // r[impl auth.verify.expiry]
        // r[impl auth.verify.identifier]
        // r[impl auth.verify.resend-throttle]
        pub async fn request_email_verification(
            &self,
            input: RequestEmailVerification,
        ) -> Result<VerificationToken, AuthFlowError> {
            let user = self
                .storage
                .find_user_by_id(input.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let email = user
                .email
                .as_deref()
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let identifier = email_verification_identifier(user.id);
            if let Some(existing) = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                && crate::expiry::after(existing.created_at, EMAIL_VERIFICATION_RESEND_SECONDS)
                    > Utc::now()
            {
                return Err(AuthFlowError::PermissionDenied);
            }
            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            self.storage
                .create_verification(auth_proto::AuthVerificationCreate {
                    identifier: identifier.clone(),
                    value_hash: self.address_link_hash(&token, email),
                    expires_at: crate::expiry::expires_in(EMAIL_VERIFICATION_TTL_SECONDS),
                })
                .await?;
            Ok(VerificationToken { identifier, token })
        }

        // r[impl auth.verify.token-hash]
        // r[impl auth.verify.expiry]
        // r[impl auth.verify.single-use]
        // r[impl auth.verify.success]
        // r[impl auth.verify.who]
        // r[impl auth.verify.address]
        /// A mailed link, opened by the person signed in to the account it is
        /// about.
        ///
        /// # Errors
        ///
        /// `VerificationRequired`: whoever opens it isn't signed in to that
        /// account. `InvalidCredentials`: the link is used, old, or of an
        /// address the account had before.
        pub async fn verify_email(&self, input: VerifyEmail) -> Result<(), AuthFlowError> {
            let signed_in = self.current_session(CurrentSession {
                token: input.session_token,
            });
            let AuthSessionBundle { user, session, .. } = match signed_in.await {
                Ok(bundle) if bundle.user.id == input.user_id => bundle,
                Ok(_) | Err(AuthFlowError::InvalidCredentials | AuthFlowError::SessionExpired) => {
                    return Err(AuthFlowError::VerificationRequired);
                }
                Err(error) => return Err(error),
            };
            let email = user.email.ok_or(AuthFlowError::InvalidCredentials)?;
            let identifier = email_verification_identifier(input.user_id);
            let value_hash = self.address_link_hash(&input.token, &email);
            let verification = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.storage
                .set_up(By::Session(session.id), SetUp::AddressProven(email))
                .await?;
            self.storage.delete_verification(verification.id).await
        }

        /// What is kept of the `token` in a link mailed to `email`.
        fn address_link_hash(&self, token: &str, email: &str) -> String {
            hash_token(&self.config.secret, &format!("{token} {email}"))
        }

        /// The account's address is `email` from now on, not proven yet, and
        /// the links mailed to the one before are void.
        pub(crate) async fn move_address(
            &self,
            session: &auth_proto::AuthSession,
            email: String,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            self.storage
                .set_up(By::Session(session.id), SetUp::Address(email))
                .await?;
            self.void_address_links(session.user_id).await?;
            let user = self.storage.find_user_by_id(session.user_id).await?;
            user.ok_or(AuthFlowError::InvalidCredentials)
        }

        async fn void_address_links(&self, user_id: uuid::Uuid) -> Result<(), AuthFlowError> {
            let links = email_verification_identifier(user_id);
            let open = self.storage.list_verification_values(&links, Utc::now());
            for link in open.await? {
                self.storage.delete_verifications(&links, &link).await?;
            }
            Ok(())
        }

        // r[impl auth.verify.change-email]
        pub async fn change_email(
            &self,
            input: ChangeEmail,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            self.require_confirmed(&input.session_token).await?;
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let canonical_email = normalize_email(&input.new_email)?;
            if self
                .storage
                .find_user_by_email(&canonical_email)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput("email already exists".into()));
            }
            let previous_email = bundle.user.email.clone();
            let user = self
                .move_address(&bundle.session, canonical_email.clone())
                .await?;
            // Every path that changes an address appends to the trail, so
            // the history is complete rather than "whatever remembered to
            // write". `changed_by: None` = the user changed their own.
            self.storage
                .record_email_change(user.id, previous_email, canonical_email, None, None)
                .await?;
            Ok(user)
        }

        /// Migrate an account onto a different address, keeping the same
        /// user id and appending to the email trail.
        ///
        /// The id staying put is the point: it is what tasks, timers,
        /// sessions and authorship are keyed on, so renaming an address
        /// must not mint a new account. Creating one and abandoning the
        /// old would orphan all of it, which is the failure this exists to
        /// avoid.
        ///
        /// Takes a `user_id` rather than a session, so an operator can run
        /// it for someone who cannot sign in — which is the usual reason a
        /// migration is needed at all. Authorization is the CALLER's job:
        /// this is a storage-level operation, exposed only where the
        /// surface around it enforces who may ask.
        ///
        /// Sessions are deliberately left alone. They key on the user id,
        /// so they survive the rename; a migration is not a credential
        /// change and should not sign anyone out.
        pub async fn migrate_user_email(
            &self,
            input: MigrateUserEmail,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            let canonical_email = normalize_email(&input.new_email)?;
            let user = self
                .storage
                .find_user_by_id(input.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let previous_email = user.email.clone();
            if previous_email.as_deref() == Some(canonical_email.as_str()) {
                // Already there. Not an error — a re-run of a bulk
                // migration should be a no-op, not a failure — but it must
                // not append a row saying nothing changed.
                return Ok(user);
            }
            if let Some(existing) = self.storage.find_user_by_email(&canonical_email).await?
                && existing.id != user.id
            {
                return Err(AuthFlowError::InvalidInput(
                    "another account already uses that email".into(),
                ));
            }
            // Verification resets: the new address has not been proven to
            // belong to anyone yet, and inheriting the old address's
            // verified flag would be a lie the rest of the system trusts.
            // With a second factor on it is refused: its person turns that
            // off first.
            let address = SetUp::Address(canonical_email.clone());
            self.storage.set_up(By::Operator(user.id), address).await?;
            self.void_address_links(user.id).await?;
            let updated = self.storage.find_user_by_id(user.id).await?;
            let updated = updated.ok_or(AuthFlowError::InvalidCredentials)?;
            self.storage
                .record_email_change(
                    updated.id,
                    previous_email,
                    canonical_email,
                    input.changed_by,
                    input.reason,
                )
                .await?;
            Ok(updated)
        }

        /// Every address this account has held, oldest first.
        pub async fn list_email_history(
            &self,
            user_id: uuid::Uuid,
        ) -> Result<Vec<auth_proto::email_change::AuthEmailChange>, AuthFlowError> {
            self.storage.list_email_history(user_id).await
        }

        /// Look an account up by its CURRENT address. Sibling of
        /// [`find_user_by_previous_email`](Self::find_user_by_previous_email),
        /// which answers the same question about addresses it has left
        /// behind.
        pub async fn find_user_by_email(
            &self,
            email: &str,
        ) -> Result<Option<auth_proto::AuthUser>, AuthFlowError> {
            let canonical = normalize_email(email)?;
            self.storage.find_user_by_email(&canonical).await
        }

        /// Which account once held `email` — the reverse lookup that makes
        /// a migrated address still resolvable ("who was old@…?").
        pub async fn find_user_by_previous_email(
            &self,
            email: &str,
        ) -> Result<Option<auth_proto::AuthUser>, AuthFlowError> {
            let canonical = normalize_email(email)?;
            let Some(user_id) = self
                .storage
                .find_user_id_by_previous_email(&canonical)
                .await?
            else {
                return Ok(None);
            };
            self.storage.find_user_by_id(user_id).await
        }

        // r[impl auth.user.delete]
        pub async fn delete_user(&self, input: DeleteUser) -> Result<(), AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            self.storage.delete_user_by_id(bundle.user.id).await
        }

        // r[impl auth.account.list]
        pub async fn list_accounts(
            &self,
            input: ListAccounts,
        ) -> Result<Vec<auth_proto::AuthAccount>, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            self.storage.list_accounts_by_user_id(bundle.user.id).await
        }

        /// A session of `user`'s, `because` of what must hold in the moment
        /// it is made ([`AuthStorage::create_session`]).
        pub(crate) async fn issue_session(
            &self,
            user: auth_proto::AuthUser,
            because: Because,
            ip_address: Option<String>,
            user_agent: Option<String>,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let (token, new) = self.new_session(user.id, ip_address, user_agent)?;
            let session = self.storage.create_session(new, because).await?;
            Ok(AuthSessionBundle {
                user,
                session,
                token,
            })
        }

        /// The session of a person who has just shown who they are, by `way`.
        ///
        /// The only sessions [`Self::issue_session`] isn't for: it makes one
        /// from another, or for somebody who showed nothing (a guest, a
        /// device's code).
        // r[impl auth.app-devices.login]
        // r[impl auth.twofactor.signin-required]
        pub(crate) async fn issue_login(
            &self,
            user: auth_proto::AuthUser,
            way: WayUsed,
            ip_address: Option<String>,
            user_agent: Option<String>,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let (token, new) = self.new_session(user.id, ip_address, user_agent)?;
            let new = AuthSessionCreate {
                // Not on while a second factor is owed, whatever the way.
                active: !user.two_factor_enabled,
                ..new
            };
            let session = self.storage.create_session(new, Because::Way(way)).await?;
            self.record_login(&session).await?;
            Ok(AuthSessionBundle {
                user,
                session,
                token,
            })
        }

        /// A login only if no second factor is owed, since it asks for none.
        pub(crate) async fn issue_one_tap_session(
            &self,
            user: auth_proto::AuthUser,
            way: WayUsed,
            ip_address: Option<String>,
            user_agent: Option<String>,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            if user.two_factor_enabled {
                return self
                    .issue_session(user, Because::Way(way), ip_address, user_agent)
                    .await;
            }
            self.issue_login(user, way, ip_address, user_agent).await
        }

        async fn record_login(
            &self,
            session: &auth_proto::AuthSession,
        ) -> Result<(), AuthFlowError> {
            let login = auth_proto::AuthLogin {
                session_id: session.id,
                login_id: uuid::Uuid::new_v4(),
                user_id: session.user_id,
                sign_in: None,
                at: Utc::now(),
            };
            self.storage.record_login(login).await
        }

        /// A new session of the account `user_id`: its token, and what is kept
        /// of it.
        // r[impl auth.sessions.token-random]
        // r[impl auth.sessions.token-hash-storage]
        // r[impl auth.sessions.ttl]
        // r[impl auth.sessions.context]
        // r[impl auth.core.timestamps]
        pub(crate) fn new_session(
            &self,
            user_id: uuid::Uuid,
            ip_address: Option<String>,
            user_agent: Option<String>,
        ) -> Result<(String, AuthSessionCreate), AuthFlowError> {
            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let new = AuthSessionCreate {
                user_id,
                token_hash: hash_token(&self.config.secret, &token),
                expires_at: crate::expiry::expires_in(self.config.session_ttl_seconds),
                ip_address,
                user_agent,
                impersonated_by: None,
                active_organization_id: None,
                active: true,
            };
            Ok((token, new))
        }
    }

    impl<S> AuthService for ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        async fn change_email(
            &self,
            input: auth_proto::service::ChangeEmailRequest,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            Self::change_email(
                self,
                ChangeEmail {
                    session_token: input.session_token,
                    new_email: input.new_email,
                },
            )
            .await
        }

        async fn update_profile(
            &self,
            input: auth_proto::service::UpdateProfileRequest,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            Self::update_profile(
                self,
                UpdateProfile {
                    session_token: input.session_token,
                    name: input.name,
                    image: input.image,
                },
            )
            .await
        }

        async fn change_password(
            &self,
            input: auth_proto::service::ChangePasswordRequest,
        ) -> Result<(), AuthFlowError> {
            Self::change_password(
                self,
                ChangePassword {
                    session_token: input.session_token,
                    current_password: input.current_password,
                    new_password: input.new_password,
                },
            )
            .await
        }

        async fn migrate_user_email(
            &self,
            input: auth_proto::service::MigrateUserEmailRequest,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            // Same contract as the vox transport.
            let caller = self.require_admin(&input.session_token).await?;
            Self::migrate_user_email(
                self,
                MigrateUserEmail {
                    user_id: input.user_id,
                    new_email: input.new_email,
                    changed_by: Some(caller.id),
                    reason: input.reason,
                },
            )
            .await
        }

        async fn list_email_history(
            &self,
            input: auth_proto::service::EmailHistoryRequest,
        ) -> Result<Vec<auth_proto::email_change::AuthEmailChange>, AuthFlowError> {
            self.require_admin(&input.session_token).await?;
            Self::list_email_history(self, input.user_id).await
        }

        async fn sign_up_email_password(
            &self,
            input: auth_proto::SignUpEmailPassword,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            Self::create_email_password_user(
                self,
                CreateEmailPasswordUser {
                    email: input.email,
                    password: input.password,
                    name: input.name,
                    username: input.username,
                    image: input.image,
                    metadata_json: input.metadata_json,
                    ip_address: input.ip_address,
                    user_agent: input.user_agent,
                },
            )
            .await
        }

        async fn sign_in_email_password(
            &self,
            input: SignInEmailPassword,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            Self::sign_in_email_password(self, input).await
        }

        async fn start_device_sign_in(
            &self,
            client_id: String,
        ) -> Result<auth_proto::DeviceSignIn, AuthFlowError> {
            let device = Self::create_device_authorization(
                self,
                crate::CreateDeviceAuthorization {
                    client_id,
                    scope: None,
                    expires_in_seconds: None,
                    interval_seconds: None,
                },
            )
            .await?;
            Ok(auth_proto::DeviceSignIn {
                device_code: device.device_code,
                user_code: device.user_code,
                verification_uri: device.verification_uri,
                verification_uri_complete: device.verification_uri_complete,
                expires_in_seconds: device.expires_in_seconds,
                interval_seconds: device.interval_seconds,
            })
        }

        async fn poll_device_sign_in(
            &self,
            device_code: String,
            user_agent: Option<String>,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            Self::poll_device_token(
                self,
                crate::PollDeviceToken {
                    device_code,
                    ip_address: None,
                    user_agent,
                },
            )
            .await
        }

        async fn current_session(&self, token: String) -> Result<AuthSessionBundle, AuthFlowError> {
            Self::current_session(self, CurrentSession { token }).await
        }

        async fn refresh_session(&self, token: String) -> Result<AuthSessionBundle, AuthFlowError> {
            Self::refresh_session(self, RefreshSession { token }).await
        }

        // r[impl auth.jwt.first-party-access]
        async fn whoami(&self, token: String) -> Result<auth_proto::AuthUser, AuthFlowError> {
            self.organization_caller(&token).await
        }

        async fn sign_out(&self, token: String) -> Result<(), AuthFlowError> {
            Self::sign_out(self, SignOut { token }).await
        }

        async fn list_org_members(
            &self,
            token: String,
        ) -> Result<Vec<auth_proto::OrgMember>, AuthFlowError> {
            self.org_members_for_token(token).await
        }
    }

    pub(crate) fn normalize_email(email: &str) -> Result<String, AuthFlowError> {
        let trimmed = email.trim();
        let Some((local, domain)) = trimmed.split_once('@') else {
            return Err(AuthFlowError::InvalidInput("email is invalid".into()));
        };
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return Err(AuthFlowError::InvalidInput("email is invalid".into()));
        }
        Ok(format!("{local}@{}", domain.to_ascii_lowercase()))
    }

    // r[impl auth.core.metadata-json]
    pub(crate) fn validate_metadata(metadata_json: Option<&str>) -> Result<(), AuthFlowError> {
        if let Some(metadata_json) = metadata_json {
            serde_json::from_str::<serde_json::Value>(metadata_json)
                .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?;
        }
        Ok(())
    }

    pub(crate) fn validate_password_strength(password: &str) -> Result<(), AuthFlowError> {
        if password.len() >= 8 {
            Ok(())
        } else {
            Err(AuthFlowError::InvalidInput(
                "password must be at least 8 characters".into(),
            ))
        }
    }

    /// The password of an account, as it is kept.
    pub(crate) fn password_account(
        user_id: uuid::Uuid,
        account_id: String,
        hash: String,
    ) -> AuthAccountCreate {
        AuthAccountCreate {
            account_id,
            provider_id: PASSWORD_PROVIDER_ID.into(),
            user_id,
            access_token_ciphertext: None,
            refresh_token_ciphertext: None,
            id_token_ciphertext: None,
            access_token_expires_at: None,
            refresh_token_expires_at: None,
            scope: None,
            password_hash: Some(hash),
        }
    }

    fn password_reset_identifier(canonical_email: &str) -> String {
        format!("password-reset:{canonical_email}")
    }

    // r[impl auth.admin.ban-expiry]
    pub(crate) fn is_banned(user: &auth_proto::AuthUser) -> bool {
        user.banned && user.ban_expires.is_none_or(|expires| expires > Utc::now())
    }

    fn email_verification_identifier(user_id: uuid::Uuid) -> String {
        format!("email-verification:{user_id}")
    }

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
        use std::{
            collections::HashMap,
            future::Future,
            pin::Pin,
            sync::{Arc, Mutex},
        };

        use async_trait::async_trait;
        use auth_proto::{
            AuthAccount, AuthAccountCreate, AuthApiKey, AuthFlowError, AuthInvitation,
            AuthInvitationCreate, AuthMember, AuthMemberCreate, AuthOrganization,
            AuthOrganizationCreate, AuthOrganizationRole, AuthOrganizationRoleCreate, AuthPasskey,
            AuthSession, AuthSessionBundle, AuthSessionCreate, AuthTeam, AuthTeamCreate,
            AuthTeamMember, AuthTeamMemberCreate, AuthTwoFactor, AuthUser, AuthUserCreate,
            AuthVerification, AuthVerificationCreate,
        };
        use base64::Engine;
        use chrono::{DateTime, Duration, Utc};
        use sha2::Digest;
        use totp_rs::{Algorithm, Secret, TOTP};
        use uuid::Uuid;

        use crate::first_proof::{SetUpBefore, WaysIn};
        use crate::flows::device_authorization::Yes;
        use crate::storage::{Because, By, Earlier, PasswordReset, SetUp, WayUsed};
        use crate::{
            AcceptInvitation, AddTeamMember, AdditionalFieldSpec, AdditionalFieldType,
            AdditionalFieldsConfig, AdminCreateUser, AdminHasPermission, AdminSetUserPassword,
            ApproveDeviceCode, ArchitectAuth, AuthAuditEvent, AuthStorage, AuthStorageCapabilities,
            AuthenticateApiKey, AuthenticateBearerToken, AuthorizeApiKey, AuthorizeMcpRequest,
            AuthorizeOidc, AuthorizeOrganizationAction, BanUser, BearerTokenStrategy,
            BeginOAuthAuthorization, BeginOAuthProxyAuthorization, BeginPasskeyAuthentication,
            BeginPasskeyRegistration, BeginTwoFactorEnrollment, BreachedPasswordFailurePolicy,
            BreachedPasswordProvider, CancelInvitation, CaptchaFlow, ChangeEmail, ChangePassword,
            CheckPasswordBreach, CleanupAnonymousUsers, ClearLastLoginMethod,
            CompletePasskeyAuthentication, CompletePasskeyRegistration, CompletePasswordReset,
            ConfirmTwoFactor, ConsumeOAuthProxyCallback, CreateApiKey, CreateDeviceAuthorization,
            CreateEmailPasswordUser, CreateInvitation, CreateInviteLink, CreateOrganization,
            CreateOrganizationRole, CreateSiweNonce, CreateTeam, CurrentSession,
            CustomSessionEnricher, DeleteApiKey, DeleteOrganization, DeletePasskey, DeleteTeam,
            DeleteUser, DenyDeviceCode, DisableTwoFactor, ExchangeOidcToken,
            ForwardOAuthProxyCallback, GenerateOneTimeToken, GetApiKey, GetLastLoginMethod,
            GetOAuthAccessToken, GetOidcUserInfo, ImpersonateUser, IssueJwt, LeaveOrganization,
            LinkAnonymousEmailPassword, LinkOAuthAccount, LinkSiweAddress, ListAccounts,
            ListApiKeys, ListDeviceSessions, ListInvitations, ListInviteLinks, ListMembers,
            ListOrganizations, ListPasskeys, ListSessions, ListTeamMembers, ListTeams,
            ListUserSessions, ListUsers, MigrateUserEmail, OidcClientConfig, OneTapCallback,
            OrganizationBundle, PollDeviceToken, PreviewInvitation, PreviewInviteLink,
            RedeemInviteLink, RefreshOAuthToken, RegisterOidcClient, RemoveMember,
            RemoveTeamMember, RemoveUser, RequestEmailVerification, RequestPasswordReset,
            RequireOrganizationRole, RevokeApiKey, RevokeDeviceSession, RevokeInviteLink,
            RevokeOneTimeToken, RevokeOtherSessions, RevokeSession, RevokeUserSession,
            RevokeUserSessions, SendEmailOtp, SendMagicLink, SendPhoneNumberOtp,
            SetActiveDeviceSession, SetActiveOrganization, SetMemberRole, SetUserRole,
            SignInAnonymous, SignInEmailPassword, SignInOAuthAccount, SignInUsername, SignOut,
            SmsProvider, StartTwoFactorSetup, StopImpersonating, UnbanUser, UnlinkOAuthAccount,
            UpdateApiKey, UpdateOrganization, UpdateOrganizationRole, UpdatePhoneNumber,
            UpdateTeam, UpdateUsername, VerifyApiKey, VerifyCaptcha, VerifyDeviceCode, VerifyEmail,
            VerifyEmailOtp, VerifyJwt, VerifyMagicLink, VerifyOAuthState, VerifyOneTimeToken,
            VerifyPhoneNumberOtp, VerifySiweMessage, VerifyTwoFactor,
        };

        impl State {
            fn end_app_devices(&mut self, which: impl Fn(&auth_proto::AuthAppDevice) -> bool) {
                let on = self.app_devices.iter_mut();
                for row in on.filter(|row| row.ended_at.is_none() && which(row)) {
                    row.ended_at = Some(Utc::now());
                    row.name.clear();
                    row.relay_url = None;
                }
            }

            fn session(&self, id: Uuid) -> Option<AuthSession> {
                let mut sessions = self.sessions_by_token_hash.values();
                sessions.find(|session| session.id == id).cloned()
            }

            /// Whether the session `id` stands.
            fn stands(&self, id: Uuid) -> Option<AuthSession> {
                let stands = |it: &AuthSession| it.active && it.expires_at > Utc::now();
                self.session(id).filter(stands)
            }

            fn user(&mut self, id: Uuid) -> Result<&mut AuthUser, AuthFlowError> {
                let user = self.users.get_mut(&id);
                user.ok_or(AuthFlowError::InvalidCredentials)
            }

            fn has(&self, user: &AuthUser, way: &WayUsed) -> bool {
                let mut accounts = self.accounts_by_user.get(&user.id).into_iter().flatten();
                match way {
                    WayUsed::Password(hash) => {
                        accounts.any(|it| it.password_hash.as_ref() == Some(hash))
                    }
                    WayUsed::LinkedAccount {
                        provider_id,
                        account_id,
                    } => accounts
                        .any(|it| (&it.provider_id, &it.account_id) == (provider_id, account_id)),
                    WayUsed::Passkey(id) => {
                        let passkey = self.passkeys_by_credential_id.get(id);
                        passkey.is_some_and(|passkey| passkey.user_id == user.id)
                    }
                    WayUsed::Phone(number) => {
                        crate::flows::phone_number::user_phone_number_proven(user, number)
                    }
                    WayUsed::Address(email) => user.email.as_ref() == Some(email),
                }
            }

            fn ways_in(&mut self, user_id: Uuid) -> Result<WaysIn, AuthFlowError> {
                let user = self.user(user_id)?.clone();
                let accounts = self.accounts_by_user.get(&user_id).into_iter().flatten();
                let (password, linked): (Vec<_>, Vec<_>) = accounts
                    .map(|account| account.provider_id.clone())
                    .partition(|provider| provider == super::PASSWORD_PROVIDER_ID);
                let passkeys = self.passkeys_by_credential_id.values();
                let keys = self.api_keys_by_id.values();
                let agents = self.agent_links.values();
                let sessions = self.sessions_by_token_hash.values();
                let computers = self.devices.values();
                let shared = self.account_orgs.get(&user_id);
                Ok(WaysIn {
                    password: !password.is_empty(),
                    linked,
                    passkeys: passkeys.filter(|it| it.user_id == user_id).count(),
                    phone: crate::flows::phone_number::user_phone_number_verified(&user)?,
                    api_keys: keys.filter(|it| it.user_id == user_id).count(),
                    agents: agents.filter(|it| it.owner_user_id == user_id).count(),
                    second_factor: self.two_factors.contains_key(&user_id),
                    computers: computers.filter(|it| it.user_id == user_id).count(),
                    shared_org: shared.map(|org| org.display_name.clone()),
                    sessions: sessions
                        .filter(|it| it.user_id == user_id && self.stands(it.id).is_some())
                        .count(),
                })
            }

            fn add_session(&mut self, user_id: Uuid, input: AuthSessionCreate) -> AuthSession {
                let now = Utc::now();
                let session = AuthSession {
                    id: Uuid::new_v4(),
                    user_id,
                    token_hash: input.token_hash,
                    expires_at: input.expires_at,
                    ip_address: input.ip_address,
                    user_agent: input.user_agent,
                    impersonated_by: input.impersonated_by,
                    active_organization_id: input.active_organization_id,
                    active: input.active,
                    created_at: now,
                    updated_at: now,
                };
                self.sessions_by_token_hash
                    .insert(session.token_hash.clone(), session.clone());
                session
            }

            fn add_account(&mut self, user_id: Uuid, input: AuthAccountCreate) {
                let now = Utc::now();
                let account = AuthAccount {
                    id: Uuid::new_v4(),
                    account_id: input.account_id,
                    provider_id: input.provider_id,
                    user_id,
                    access_token_ciphertext: input.access_token_ciphertext,
                    refresh_token_ciphertext: input.refresh_token_ciphertext,
                    id_token_ciphertext: input.id_token_ciphertext,
                    access_token_expires_at: input.access_token_expires_at,
                    refresh_token_expires_at: input.refresh_token_expires_at,
                    scope: input.scope,
                    password_hash: input.password_hash,
                    created_at: now,
                    updated_at: now,
                };
                let accounts = self.accounts_by_user.entry(user_id).or_default();
                accounts.push(account.clone());
                let key = (account.provider_id.clone(), account.account_id.clone());
                self.accounts_by_provider.insert(key, account);
            }

            fn put_password(&mut self, user_id: Uuid, hash: String) {
                let mut accounts = self
                    .accounts_by_user
                    .get_mut(&user_id)
                    .into_iter()
                    .flatten();
                let held = accounts.find(|it| it.provider_id == super::PASSWORD_PROVIDER_ID);
                if let Some(account) = held {
                    account.password_hash = Some(hash);
                    account.updated_at = Utc::now();
                } else {
                    let first = super::password_account(user_id, user_id.to_string(), hash);
                    self.add_account(user_id, first);
                }
            }

            fn set_up(
                &mut self,
                user_id: Uuid,
                said_in: Option<Uuid>,
                what: SetUp,
            ) -> Result<(), AuthFlowError> {
                let refused = AuthFlowError::InvalidCredentials;
                let now = Utc::now();
                match what {
                    SetUp::LinkedAccount(input) => self.add_account(user_id, input),
                    SetUp::Password { hash, instead_of } => {
                        let user = self.user(user_id)?.clone();
                        if instead_of.is_some_and(|old| !self.has(&user, &WayUsed::Password(old))) {
                            return Err(refused);
                        }
                        self.put_password(user_id, hash);
                        self.end_sessions_of(user_id);
                    }
                    SetUp::Passkey(input) => {
                        let id = input.credential_id;
                        if self.passkeys_by_credential_id.contains_key(&id) {
                            let why = "passkey credential already exists";
                            return Err(AuthFlowError::InvalidInput(why.into()));
                        }
                        let passkey = AuthPasskey {
                            id: Uuid::new_v4(),
                            name: input.name,
                            user_id,
                            public_key: input.public_key,
                            credential_id: id.clone(),
                            counter: input.counter,
                            device_type: input.device_type,
                            backed_up: input.backed_up,
                            transports: input.transports,
                            created_at: now,
                        };
                        self.passkeys_by_credential_id.insert(id, passkey);
                    }
                    SetUp::ApiKey(input) => {
                        let key = AuthApiKey {
                            id: Uuid::new_v4(),
                            name: input.name,
                            prefix: input.prefix,
                            key_hash: input.key_hash,
                            user_id,
                            enabled: input.enabled,
                            rate_limit_enabled: input.rate_limit_enabled,
                            rate_limit_time_window: input.rate_limit_time_window,
                            rate_limit_max: input.rate_limit_max,
                            request_count: input.request_count,
                            remaining: input.remaining,
                            expires_at: input.expires_at,
                            permissions_json: input.permissions_json,
                            metadata_json: input.metadata_json,
                            created_at: now,
                            updated_at: now,
                        };
                        self.api_keys_by_hash
                            .insert(key.key_hash.clone(), key.clone());
                        self.api_keys_by_id.insert(key.id, key);
                    }
                    SetUp::ApiKeyChange(id, change) => {
                        let key = self.api_keys_by_id.get_mut(&id).ok_or(refused)?;
                        if key.user_id != user_id {
                            return Err(AuthFlowError::PermissionDenied);
                        }
                        let name = key.name.take();
                        key.name = change.name.or(name);
                        key.enabled = change.enabled.unwrap_or(key.enabled);
                        key.expires_at = change.expires_at.or(key.expires_at);
                        let permissions = key.permissions_json.take();
                        key.permissions_json = change.permissions_json.or(permissions);
                        let window = key.rate_limit_time_window;
                        key.rate_limit_time_window = change.rate_limit_time_window.or(window);
                        if change.rate_limit_max.is_some() {
                            key.rate_limit_enabled = true;
                            key.rate_limit_max = change.rate_limit_max;
                            key.remaining = change.rate_limit_max;
                            key.request_count = Some(0);
                        }
                        let metadata = key.metadata_json.take();
                        key.metadata_json = change.metadata_json.or(metadata);
                        key.updated_at = now;
                        let key = key.clone();
                        self.api_keys_by_hash.insert(key.key_hash.clone(), key);
                    }
                    SetUp::Agent(input) => {
                        let link = auth_proto::AuthAgentLink {
                            id: Uuid::new_v4(),
                            owner_user_id: user_id,
                            agent_user_id: input.agent_user_id,
                            max_role: input.max_role,
                            created_at: now,
                        };
                        self.agent_links.insert(link.id, link);
                    }
                    SetUp::SecondFactor(input) => {
                        let factor = AuthTwoFactor {
                            id: Uuid::new_v4(),
                            user_id,
                            secret_ciphertext: input.secret_ciphertext,
                            backup_codes_hash: input.backup_codes_hash,
                            attempt_count: input.attempt_count,
                            created_at: now,
                            updated_at: now,
                        };
                        self.two_factors.insert(user_id, factor);
                    }
                    SetUp::SecondFactorOn(id) => {
                        let factor = self.two_factors.get(&user_id);
                        factor.filter(|factor| factor.id == id).ok_or(refused)?;
                        self.user(user_id)?.two_factor_enabled = true;
                    }
                    SetUp::SecondFactorOff => {
                        self.two_factors.remove(&user_id);
                        self.user(user_id)?.two_factor_enabled = false;
                    }
                    SetUp::Address(email) => self.move_to(user_id, email)?,
                    SetUp::AddressProven(email) => {
                        let user = self.user(user_id)?;
                        if user.email != Some(email) {
                            return Err(refused);
                        }
                        user.email_verified = true;
                    }
                    SetUp::Phone { number, proven } => {
                        let user = self.user(user_id)?;
                        user.metadata_json = crate::flows::phone_number::update_phone_metadata(
                            &user.metadata_json,
                            &number,
                            proven,
                        )?;
                    }
                    SetUp::Computer(device, org) => {
                        if let Some(org) = org {
                            self.account_orgs.entry(user_id).or_insert(org);
                        }
                        let held = self.devices.get(&device.id);
                        let saved = auth_proto::AuthDevice {
                            created_at: held.map_or(now, |held| held.created_at),
                            last_seen_at: now,
                            ..device
                        };
                        self.devices.insert(saved.id, saved);
                    }
                    SetUp::DeviceCode(answer) => {
                        let session = said_in.ok_or(refused)?;
                        let yes = AuthVerification {
                            id: Uuid::new_v4(),
                            identifier: answer.identifier,
                            value_hash: Yes { user_id, session }.text(),
                            expires_at: answer.expires_at,
                            created_at: now,
                            updated_at: now,
                        };
                        self.verifications.insert(yes.id, yes);
                    }
                    SetUp::Person(person) => {
                        let email = person.email;
                        self.move_to(user_id, email.clone())?;
                        let password = person.password_hash;
                        self.add_account(
                            user_id,
                            super::password_account(user_id, email, password),
                        );
                        if let Some(username) = &person.username {
                            self.user_ids_by_username.insert(username.clone(), user_id);
                        }
                        let user = self.user(user_id)?;
                        user.name = person.name;
                        user.username = person.username;
                        user.display_username = person.display_username;
                        user.image = person.image;
                        user.role = None;
                        let mark = crate::flows::anonymous::mark_permanent_metadata;
                        user.metadata_json = mark(&user.metadata_json)?;
                        self.end_sessions_of(user_id);
                    }
                }
                Ok(())
            }

            /// The account's address is `email`, not proven.
            fn move_to(&mut self, user_id: Uuid, email: String) -> Result<(), AuthFlowError> {
                let taken = self.user_ids_by_email.get(&email);
                if taken.is_some_and(|id| *id != user_id) {
                    return Err(AuthFlowError::InvalidInput("email already exists".into()));
                }
                self.user_ids_by_email.retain(|_, id| *id != user_id);
                self.user_ids_by_email.insert(email.clone(), user_id);
                let user = self.user(user_id)?;
                user.email = Some(email);
                user.email_verified = false;
                Ok(())
            }

            fn remove_set_up(&mut self, user_id: Uuid, keep_password: bool) {
                let stays = |account: &AuthAccount| {
                    account.user_id != user_id
                        || (keep_password && account.provider_id == super::PASSWORD_PROVIDER_ID)
                };
                self.accounts_by_provider
                    .retain(|_, account| stays(account));
                if let Some(accounts) = self.accounts_by_user.get_mut(&user_id) {
                    accounts.retain(stays);
                }
                self.passkeys_by_credential_id
                    .retain(|_, passkey| passkey.user_id != user_id);
                self.api_keys_by_id.retain(|_, key| key.user_id != user_id);
                self.api_keys_by_hash
                    .retain(|_, key| key.user_id != user_id);
                self.agent_links
                    .retain(|_, link| link.owner_user_id != user_id);
                self.two_factors.remove(&user_id);
                self.devices.retain(|_, device| device.user_id != user_id);
                self.account_orgs.remove(&user_id);
                if let Some(user) = self.users.get_mut(&user_id) {
                    user.metadata_json =
                        crate::flows::phone_number::without_phone(&user.metadata_json);
                }
            }

            fn end_sessions_of(&mut self, user_id: Uuid) {
                self.withdraw_approvals(user_id);
                self.end_sessions(|session| session.user_id == user_id);
                self.end_app_devices(|row| row.user_id == user_id);
            }

            fn withdraw_approvals(&mut self, user_id: Uuid) {
                let approved = crate::flows::device_authorization::approved_by(user_id);
                self.verifications
                    .retain(|_, answer| !answer.value_hash.starts_with(&approved));
            }

            fn end_sessions(&mut self, which: impl Fn(&AuthSession) -> bool) {
                let sessions = self.sessions_by_token_hash.values_mut();
                let mut ended = Vec::new();
                for session in sessions.filter(|session| which(session)) {
                    session.active = false;
                    session.updated_at = Utc::now();
                    ended.push(session.id);
                }
                self.end_app_devices(|row| ended.contains(&row.session_id));
            }
        }

        #[derive(Clone, Default)]
        struct MemoryStorage {
            inner: Arc<Mutex<State>>,
        }

        impl MemoryStorage {
            fn app_devices(
                &self,
                which: impl Fn(&auth_proto::AuthAppDevice) -> bool,
            ) -> Vec<auth_proto::AuthAppDevice> {
                let inner = self.inner.lock().expect("lock memory storage");
                let rows = inner.app_devices.iter().filter(|row| which(row));
                rows.cloned().collect()
            }

            /// The address of `user` is proven, as if they had shown it.
            fn proven(&self, user: &AuthUser) {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let user = inner.user(user.id).expect("the user");
                user.email_verified = true;
            }

            /// Moves every rotated refresh token's exchange into the
            /// past, past the reuse grace. Stands in for waiting.
            /// How many verifications have an identifier starting `prefix`.
            fn verifications_named(&self, prefix: &str) -> usize {
                let inner = self.inner.lock().expect("lock memory storage");
                inner
                    .verifications
                    .values()
                    .filter(|v| v.identifier.starts_with(prefix))
                    .count()
            }

            /// Moves every verification's expiry into the past.
            fn expire_verifications(&self) {
                let mut inner = self.inner.lock().expect("lock memory storage");
                for v in inner.verifications.values_mut() {
                    v.expires_at = Utc::now() - chrono::Duration::seconds(1);
                }
            }

            fn lapse_refresh_grace(&self) {
                let mut inner = self.inner.lock().expect("lock memory storage");
                for v in inner.verifications.values_mut() {
                    if v.value_hash.contains("sealed_successor") {
                        let mut marker: serde_json::Value =
                            serde_json::from_str(&v.value_hash).expect("json");
                        marker["at"] = serde_json::json!(0);
                        v.value_hash = marker.to_string();
                    }
                }
            }

            /// Push the second-factor attempt run into the past, so the
            /// next attempt starts a fresh window. Stands in for waiting
            /// fifteen minutes.
            fn lapse_two_factor_window(&self, user_id: Uuid) {
                let mut inner = self.inner.lock().expect("lock memory storage");
                if let Some((last, _)) = inner.two_factor_attempts.get_mut(&user_id) {
                    *last = Utc::now() - chrono::Duration::hours(1);
                }
            }
        }

        #[derive(Default)]
        struct State {
            users: HashMap<Uuid, AuthUser>,
            audit_events: Vec<AuthAuditEvent>,
            user_ids_by_email: HashMap<String, Uuid>,
            user_ids_by_username: HashMap<String, Uuid>,
            accounts_by_user: HashMap<Uuid, Vec<AuthAccount>>,
            accounts_by_provider: HashMap<(String, String), AuthAccount>,
            sessions_by_token_hash: HashMap<String, AuthSession>,
            verifications: HashMap<Uuid, AuthVerification>,
            api_keys_by_id: HashMap<Uuid, AuthApiKey>,
            api_keys_by_hash: HashMap<String, AuthApiKey>,
            passkeys_by_credential_id: HashMap<String, AuthPasskey>,
            passkey_ceremonies: HashMap<Uuid, auth_proto::AuthPasskeyCeremony>,
            organizations: HashMap<Uuid, AuthOrganization>,
            organization_ids_by_slug: HashMap<String, Uuid>,
            members: HashMap<(Uuid, Uuid), AuthMember>,
            agent_links: HashMap<Uuid, auth_proto::AuthAgentLink>,
            devices: HashMap<Uuid, auth_proto::AuthDevice>,
            app_devices: Vec<auth_proto::AuthAppDevice>,
            introductions: Vec<auth_proto::AuthAppIntroduction>,
            logins: HashMap<Uuid, auth_proto::AuthLogin>,
            account_orgs: HashMap<Uuid, auth_proto::AuthAccountOrg>,
            organization_roles: HashMap<(Uuid, String), AuthOrganizationRole>,
            teams: HashMap<Uuid, AuthTeam>,
            team_members: HashMap<(Uuid, Uuid), AuthTeamMember>,
            invitations: HashMap<Uuid, AuthInvitation>,
            invite_links: HashMap<Uuid, auth_proto::AuthInviteLink>,
            two_factors: HashMap<Uuid, AuthTwoFactor>,
            /// `(when the run of failures last advanced, how many)`.
            two_factor_attempts: HashMap<Uuid, (DateTime<Utc>, i64)>,
            /// Append-only, in insertion order — mirrors the real store's
            /// "oldest first" ordering without needing timestamps to be
            /// distinct (tests move fast enough to collide on `Utc::now`).
            email_history: Vec<auth_proto::email_change::AuthEmailChange>,
        }

        #[async_trait]
        impl AuthStorage for MemoryStorage {
            fn capabilities(&self) -> AuthStorageCapabilities {
                AuthStorageCapabilities::runtime_owned("memory")
            }

            async fn record_audit_event(&self, event: AuthAuditEvent) -> Result<(), AuthFlowError> {
                self.inner
                    .lock()
                    .expect("lock memory storage")
                    .audit_events
                    .push(event);
                Ok(())
            }

            async fn create_user(&self, input: AuthUserCreate) -> Result<AuthUser, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let now = Utc::now();
                if let Some(username) = &input.username
                    && inner.user_ids_by_username.contains_key(username)
                {
                    return Err(AuthFlowError::InvalidInput(
                        "username already exists".into(),
                    ));
                }
                let user = AuthUser {
                    id: Uuid::new_v4(),
                    email: input.email,
                    name: input.name,
                    email_verified: input.email_verified,
                    image: input.image,
                    username: input.username,
                    display_username: input.display_username,
                    two_factor_enabled: input.two_factor_enabled,
                    role: input.role,
                    banned: input.banned,
                    ban_reason: input.ban_reason,
                    ban_expires: input.ban_expires,
                    metadata_json: input.metadata_json,
                    created_at: now,
                    updated_at: now,
                };
                if let Some(email) = &user.email {
                    inner.user_ids_by_email.insert(email.clone(), user.id);
                }
                if let Some(username) = &user.username {
                    inner.user_ids_by_username.insert(username.clone(), user.id);
                }
                inner.users.insert(user.id, user.clone());
                Ok(user)
            }

            async fn find_user_by_email(
                &self,
                canonical_email: &str,
            ) -> Result<Option<AuthUser>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner
                    .user_ids_by_email
                    .get(canonical_email)
                    .and_then(|id| inner.users.get(id))
                    .cloned())
            }

            async fn find_user_by_username(
                &self,
                canonical_username: &str,
            ) -> Result<Option<AuthUser>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner
                    .user_ids_by_username
                    .get(canonical_username)
                    .and_then(|id| inner.users.get(id))
                    .cloned())
            }

            async fn find_user_by_id(
                &self,
                user_id: Uuid,
            ) -> Result<Option<AuthUser>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .users
                    .get(&user_id)
                    .cloned())
            }

            async fn list_users(
                &self,
                offset: usize,
                limit: usize,
            ) -> Result<(Vec<AuthUser>, usize), AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                let mut users = inner.users.values().cloned().collect::<Vec<_>>();
                users.sort_by_key(|user| user.created_at);
                let total = users.len();
                Ok((users.into_iter().skip(offset).take(limit).collect(), total))
            }

            async fn update_user_role(
                &self,
                user_id: Uuid,
                role: Option<String>,
            ) -> Result<AuthUser, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let user = inner
                    .users
                    .get_mut(&user_id)
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                user.role = role;
                user.updated_at = Utc::now();
                Ok(user.clone())
            }

            async fn update_user_ban(
                &self,
                user_id: Uuid,
                banned: bool,
                ban_reason: Option<String>,
                ban_expires: Option<chrono::DateTime<Utc>>,
            ) -> Result<AuthUser, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let user = inner
                    .users
                    .get_mut(&user_id)
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                user.banned = banned;
                user.ban_reason = ban_reason;
                user.ban_expires = ban_expires;
                user.updated_at = Utc::now();
                Ok(user.clone())
            }

            async fn record_email_change(
                &self,
                user_id: Uuid,
                previous_email: Option<String>,
                new_email: String,
                changed_by: Option<Uuid>,
                reason: Option<String>,
            ) -> Result<auth_proto::email_change::AuthEmailChange, AuthFlowError> {
                let record = auth_proto::email_change::AuthEmailChange {
                    id: Uuid::new_v4(),
                    user_id,
                    previous_email,
                    new_email,
                    changed_by,
                    reason,
                    created_at: Utc::now(),
                };
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.email_history.push(record.clone());
                Ok(record)
            }

            async fn list_email_history(
                &self,
                user_id: Uuid,
            ) -> Result<Vec<auth_proto::email_change::AuthEmailChange>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner
                    .email_history
                    .iter()
                    .filter(|r| r.user_id == user_id)
                    .cloned()
                    .collect())
            }

            async fn find_user_id_by_previous_email(
                &self,
                email: &str,
            ) -> Result<Option<Uuid>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                // Most recent wins, matching the sea-orm impl's ordering.
                Ok(inner
                    .email_history
                    .iter()
                    .rev()
                    .find(|r| r.previous_email.as_deref() == Some(email))
                    .map(|r| r.user_id))
            }

            async fn update_user_profile(
                &self,
                user_id: Uuid,
                name: Option<String>,
                username: Option<String>,
                display_username: Option<String>,
                image: Option<String>,
            ) -> Result<AuthUser, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let old_username = inner
                    .users
                    .get(&user_id)
                    .and_then(|user| user.username.clone());
                if let Some(new_username) = &username
                    && let Some(existing_id) = inner.user_ids_by_username.get(new_username)
                    && *existing_id != user_id
                {
                    return Err(AuthFlowError::InvalidInput(
                        "username already exists".into(),
                    ));
                }
                if old_username != username {
                    if let Some(old_username) = old_username {
                        inner.user_ids_by_username.remove(&old_username);
                    }
                    if let Some(new_username) = &username {
                        inner
                            .user_ids_by_username
                            .insert(new_username.clone(), user_id);
                    }
                }
                let user = inner
                    .users
                    .get_mut(&user_id)
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                user.name = name;
                user.username = username;
                user.display_username = display_username;
                user.image = image;
                user.updated_at = Utc::now();
                Ok(user.clone())
            }

            async fn set_user_metadata(
                &self,
                user_id: Uuid,
                key: &str,
                value: Option<serde_json::Value>,
            ) -> Result<AuthUser, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let user = inner.users.get_mut(&user_id);
                let user = user.ok_or(AuthFlowError::InvalidCredentials)?;
                user.metadata_json = crate::flows::last_login_method::with_metadata(
                    &user.metadata_json,
                    key,
                    value,
                )?;
                user.updated_at = Utc::now();
                Ok(user.clone())
            }

            async fn create_user_with(
                &self,
                user: AuthUserCreate,
                way: AuthAccountCreate,
            ) -> Result<AuthUser, AuthFlowError> {
                let user = self.create_user(user).await?;
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.add_account(user.id, way);
                Ok(user)
            }

            async fn create_user_account_session(
                &self,
                user: AuthUserCreate,
                way: AuthAccountCreate,
                session: AuthSessionCreate,
            ) -> Result<(AuthUser, AuthSession), AuthFlowError> {
                let user = self.create_user_with(user, way).await?;
                let mut inner = self.inner.lock().expect("lock memory storage");
                let session = inner.add_session(user.id, session);
                Ok((user, session))
            }

            async fn set_up(&self, by: By, what: SetUp) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let said_in = match by {
                    By::Session(session) => Some(session),
                    By::Address { .. } | By::Operator(_) => None,
                };
                let user_id = match by {
                    By::Session(id) => {
                        let session = inner.stands(id);
                        session.ok_or(AuthFlowError::SessionExpired)?.user_id
                    }
                    By::Address { user_id, email } => {
                        let user = inner.user(user_id)?;
                        if !user.email_verified || user.email != Some(email) {
                            return Err(AuthFlowError::InvalidCredentials);
                        }
                        user_id
                    }
                    By::Operator(user_id) => user_id,
                };
                what.allowed(inner.user(user_id)?)?;
                inner.set_up(user_id, said_in, what)
            }

            async fn ways_in(&self, user_id: Uuid) -> Result<WaysIn, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.ways_in(user_id)
            }

            async fn find_account_by_provider_account(
                &self,
                provider_id: &str,
                account_id: &str,
            ) -> Result<Option<AuthAccount>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .accounts_by_provider
                    .get(&(provider_id.to_owned(), account_id.to_owned()))
                    .cloned())
            }

            async fn find_password_account_by_user_id(
                &self,
                user_id: Uuid,
            ) -> Result<Option<AuthAccount>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .accounts_by_user
                    .get(&user_id)
                    .and_then(|accounts| {
                        accounts
                            .iter()
                            .find(|account| account.provider_id == super::PASSWORD_PROVIDER_ID)
                    })
                    .cloned())
            }

            async fn list_accounts_by_user_id(
                &self,
                user_id: Uuid,
            ) -> Result<Vec<AuthAccount>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .accounts_by_user
                    .get(&user_id)
                    .cloned()
                    .unwrap_or_default())
            }

            async fn delete_user_by_id(&self, user_id: Uuid) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.users.remove(&user_id);
                inner.user_ids_by_email.retain(|_, id| *id != user_id);
                if let Some(accounts) = inner.accounts_by_user.remove(&user_id) {
                    for account in accounts {
                        inner
                            .accounts_by_provider
                            .remove(&(account.provider_id, account.account_id));
                    }
                }
                inner
                    .sessions_by_token_hash
                    .retain(|_, session| session.user_id != user_id);
                inner.api_keys_by_id.retain(|_, key| key.user_id != user_id);
                inner
                    .api_keys_by_hash
                    .retain(|_, key| key.user_id != user_id);
                inner
                    .passkeys_by_credential_id
                    .retain(|_, passkey| passkey.user_id != user_id);
                inner
                    .members
                    .retain(|(_, member_user_id), _| *member_user_id != user_id);
                inner
                    .team_members
                    .retain(|(_, member_user_id), _| *member_user_id != user_id);
                inner.verifications.retain(|_, verification| {
                    !verification.identifier.contains(&user_id.to_string())
                });
                inner.two_factors.remove(&user_id);
                inner.two_factor_attempts.remove(&user_id);
                inner.app_devices.retain(|row| row.user_id != user_id);
                inner.introductions.retain(|row| row.user_id != user_id);
                inner.logins.retain(|_, login| login.user_id != user_id);
                Ok(())
            }

            async fn delete_account_by_provider_account(
                &self,
                provider_id: &str,
                account_id: &str,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let key = (provider_id.to_owned(), account_id.to_owned());
                let Some(account) = inner.accounts_by_provider.remove(&key) else {
                    return Ok(());
                };
                if let Some(accounts) = inner.accounts_by_user.get_mut(&account.user_id) {
                    accounts.retain(|stored| {
                        stored.provider_id != provider_id || stored.account_id != account_id
                    });
                }
                Ok(())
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
                let mut inner = self.inner.lock().expect("lock memory storage");
                let key = (provider_id.to_owned(), account_id.to_owned());
                let account = inner
                    .accounts_by_provider
                    .get_mut(&key)
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                account.access_token_ciphertext = access_token_ciphertext;
                if refresh_token_ciphertext.is_some() {
                    account.refresh_token_ciphertext = refresh_token_ciphertext;
                }
                if id_token_ciphertext.is_some() {
                    account.id_token_ciphertext = id_token_ciphertext;
                }
                account.access_token_expires_at = access_token_expires_at;
                if refresh_token_expires_at.is_some() {
                    account.refresh_token_expires_at = refresh_token_expires_at;
                }
                if scope.is_some() {
                    account.scope = scope;
                }
                account.updated_at = Utc::now();
                let updated = account.clone();
                if let Some(accounts) = inner.accounts_by_user.get_mut(&updated.user_id)
                    && let Some(account) = accounts.iter_mut().find(|account| {
                        account.provider_id == provider_id && account.account_id == account_id
                    })
                {
                    *account = updated.clone();
                }
                Ok(updated)
            }

            async fn create_session(
                &self,
                input: AuthSessionCreate,
                why: Because,
            ) -> Result<AuthSession, AuthFlowError> {
                let refused = AuthFlowError::InvalidCredentials;
                let mut inner = self.inner.lock().expect("lock memory storage");
                let user = inner.user(input.user_id)?.clone();
                if !matches!(why, Because::Admin(_)) && super::is_banned(&user) {
                    return Err(AuthFlowError::PermissionDenied);
                }
                let mut login = None;
                match why {
                    Because::Way(way) if inner.has(&user, &way) => {}
                    Because::Guest
                        if user.email.is_none() && inner.ways_in(user.id)?.is_empty() => {}
                    Because::Way(_) | Because::Guest => return Err(refused),
                    Because::Admin(session) => {
                        inner.stands(session).ok_or(AuthFlowError::SessionExpired)?;
                    }
                    Because::SignedIn { session, sign_in } => {
                        let from = inner
                            .stands(session)
                            .filter(|session| session.user_id == user.id)
                            .ok_or(AuthFlowError::SessionExpired)?;
                        if from.impersonated_by.is_some() {
                            return Err(AuthFlowError::PermissionDenied);
                        }
                        login = inner.logins.get(&session).cloned();
                        if let Some(login) = &mut login {
                            login.sign_in = Some(sign_in);
                        }
                    }
                    Because::DeviceCode(answered) => {
                        let its = |answer: &AuthVerification| {
                            Yes::read(&answer.value_hash).filter(|yes| {
                                answer.identifier == answered && yes.user_id == user.id
                            })
                        };
                        let said: Vec<Yes> = inner.verifications.values().filter_map(its).collect();
                        if !said.iter().any(|yes| inner.stands(yes.session).is_some()) {
                            return Err(refused);
                        }
                        inner
                            .verifications
                            .retain(|_, answer| its(answer).is_none());
                    }
                }
                let session = inner.add_session(user.id, input);
                if let Some(login) = login {
                    let login = auth_proto::AuthLogin {
                        session_id: session.id,
                        ..login
                    };
                    inner.logins.insert(session.id, login);
                }
                Ok(session)
            }

            async fn find_session_by_token_hash(
                &self,
                token_hash: &str,
            ) -> Result<Option<AuthSession>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .sessions_by_token_hash
                    .get(token_hash)
                    .cloned())
            }

            async fn list_sessions_by_user_id(
                &self,
                user_id: Uuid,
            ) -> Result<Vec<AuthSession>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .sessions_by_token_hash
                    .values()
                    .filter(|session| session.user_id == user_id)
                    .cloned()
                    .collect())
            }

            async fn find_session_by_id(
                &self,
                id: Uuid,
            ) -> Result<Option<AuthSession>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner.session(id))
            }

            async fn deactivate_session_by_token_hash(
                &self,
                token_hash: &str,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.end_sessions(|session| session.token_hash == token_hash);
                Ok(())
            }

            async fn deactivate_session_by_id(
                &self,
                session_id: Uuid,
            ) -> Result<bool, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let was_on = inner.session(session_id).is_some_and(|it| it.active);
                inner.end_sessions(|session| session.id == session_id);
                Ok(was_on)
            }

            async fn finish_sign_in(&self, token_hash: &str) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let session = inner.sessions_by_token_hash.get_mut(token_hash);
                let session = session.ok_or(AuthFlowError::SessionExpired)?;
                if session.awaits_second_factor() {
                    session.active = true;
                    session.updated_at = Utc::now();
                }
                if session.active {
                    Ok(())
                } else {
                    Err(AuthFlowError::SessionExpired)
                }
            }

            async fn deactivate_other_sessions_by_user_id(
                &self,
                user_id: Uuid,
                except_session_id: Uuid,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.withdraw_approvals(user_id);
                inner.end_sessions(|session| {
                    session.user_id == user_id && session.id != except_session_id
                });
                inner.end_app_devices(|row| {
                    row.user_id == user_id && row.session_id != except_session_id
                });
                Ok(())
            }

            async fn deactivate_sessions_by_user_id(
                &self,
                user_id: Uuid,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.end_sessions_of(user_id);
                Ok(())
            }

            async fn prove_address(
                &self,
                user_id: Uuid,
                email: &str,
                earlier: Earlier,
            ) -> Result<bool, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let user = inner.user(user_id)?.clone();
                let theirs = user.email.as_deref() == Some(email);
                if user.email_verified || user.two_factor_enabled || !theirs {
                    return Ok(false);
                }
                match earlier {
                    Earlier::Unasked => {
                        if !inner.ways_in(user_id)?.is_empty() {
                            return Ok(false);
                        }
                    }
                    Earlier::Keep(hash) => {
                        if !inner.has(&user, &WayUsed::Password(hash)) {
                            return Err(AuthFlowError::InvalidCredentials);
                        }
                    }
                    Earlier::Remove => {
                        inner.remove_set_up(user_id, false);
                        inner.end_sessions_of(user_id);
                    }
                }
                inner.user(user_id)?.email_verified = true;
                Ok(true)
            }

            async fn reset_password(&self, reset: PasswordReset) -> Result<(), AuthFlowError> {
                let user_id = reset.user_id;
                let mut inner = self.inner.lock().expect("lock memory storage");
                let user = inner.user(user_id)?.clone();
                let link = inner.verifications.remove(&reset.link);
                if link.is_none() || user.email != Some(reset.email) {
                    return Err(AuthFlowError::InvalidCredentials);
                }
                inner.put_password(user_id, reset.password_hash);
                if !user.email_verified && !user.two_factor_enabled {
                    let beside = inner.ways_in(user_id)?.beside_password();
                    if reset.before == Some(SetUpBefore::Remove) {
                        inner.remove_set_up(user_id, true);
                    }
                    inner.user(user_id)?.email_verified =
                        reset.before.is_some() || beside.is_empty();
                }
                inner.end_sessions_of(user_id);
                Ok(())
            }

            async fn create_verification(
                &self,
                input: AuthVerificationCreate,
            ) -> Result<AuthVerification, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let now = Utc::now();
                let verification = AuthVerification {
                    id: Uuid::new_v4(),
                    identifier: input.identifier,
                    value_hash: input.value_hash,
                    expires_at: input.expires_at,
                    created_at: now,
                    updated_at: now,
                };
                inner
                    .verifications
                    .insert(verification.id, verification.clone());
                Ok(verification)
            }

            async fn find_verification(
                &self,
                identifier: &str,
                value_hash: &str,
            ) -> Result<Option<AuthVerification>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .verifications
                    .values()
                    .find(|verification| {
                        verification.identifier == identifier
                            && verification.value_hash == value_hash
                    })
                    .cloned())
            }

            async fn find_latest_verification_by_identifier(
                &self,
                identifier: &str,
            ) -> Result<Option<AuthVerification>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .verifications
                    .values()
                    .filter(|verification| verification.identifier == identifier)
                    .max_by_key(|verification| verification.created_at)
                    .cloned())
            }

            async fn delete_verification(&self, id: Uuid) -> Result<(), AuthFlowError> {
                self.inner
                    .lock()
                    .expect("lock memory storage")
                    .verifications
                    .remove(&id);
                Ok(())
            }

            async fn list_verification_values(
                &self,
                identifier: &str,
                now: chrono::DateTime<Utc>,
            ) -> Result<Vec<String>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                let good = inner
                    .verifications
                    .values()
                    .filter(|one| one.identifier == identifier && one.expires_at > now);
                Ok(good.map(|one| one.value_hash.clone()).collect())
            }

            async fn delete_verifications(
                &self,
                identifier: &str,
                value_hash: &str,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner
                    .verifications
                    .retain(|_, one| one.identifier != identifier || one.value_hash != value_hash);
                Ok(())
            }

            async fn delete_expired_verifications(
                &self,
                now: chrono::DateTime<Utc>,
            ) -> Result<u64, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let before = inner.verifications.len();
                inner.verifications.retain(|_, v| v.expires_at > now);
                Ok((before - inner.verifications.len()) as u64)
            }

            async fn swap_verification_value(
                &self,
                id: Uuid,
                expected_value_hash: &str,
                new_value_hash: &str,
            ) -> Result<bool, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                match inner.verifications.get_mut(&id) {
                    Some(record) if record.value_hash == expected_value_hash => {
                        new_value_hash.clone_into(&mut record.value_hash);
                        record.updated_at = Utc::now();
                        Ok(true)
                    }
                    _ => Ok(false),
                }
            }

            async fn find_api_key_by_hash(
                &self,
                key_hash: &str,
            ) -> Result<Option<AuthApiKey>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .api_keys_by_hash
                    .get(key_hash)
                    .cloned())
            }

            async fn find_api_key_by_id(
                &self,
                id: Uuid,
            ) -> Result<Option<AuthApiKey>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .api_keys_by_id
                    .get(&id)
                    .cloned())
            }

            async fn list_api_keys_by_user_id(
                &self,
                user_id: Uuid,
            ) -> Result<Vec<AuthApiKey>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .api_keys_by_id
                    .values()
                    .filter(|api_key| api_key.user_id == user_id)
                    .cloned()
                    .collect())
            }

            async fn delete_api_key(&self, id: Uuid) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                if let Some(api_key) = inner.api_keys_by_id.remove(&id) {
                    inner.api_keys_by_hash.remove(&api_key.key_hash);
                }
                Ok(())
            }

            async fn update_api_key_usage(
                &self,
                id: Uuid,
                request_count: Option<i64>,
                remaining: Option<i64>,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let key_hash = {
                    let api_key = inner
                        .api_keys_by_id
                        .get_mut(&id)
                        .ok_or(AuthFlowError::InvalidCredentials)?;
                    api_key.request_count = request_count;
                    api_key.remaining = remaining;
                    api_key.updated_at = Utc::now();
                    api_key.key_hash.clone()
                };
                if let Some(api_key) = inner.api_keys_by_id.get(&id).cloned() {
                    inner.api_keys_by_hash.insert(key_hash, api_key);
                }
                Ok(())
            }

            async fn disable_api_key(&self, id: Uuid) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let key_hash = {
                    let api_key = inner
                        .api_keys_by_id
                        .get_mut(&id)
                        .ok_or(AuthFlowError::InvalidCredentials)?;
                    api_key.enabled = false;
                    api_key.updated_at = Utc::now();
                    api_key.key_hash.clone()
                };
                if let Some(api_key) = inner.api_keys_by_id.get(&id).cloned() {
                    inner.api_keys_by_hash.insert(key_hash, api_key);
                }
                Ok(())
            }

            async fn find_passkey_by_credential_id(
                &self,
                credential_id: &str,
            ) -> Result<Option<AuthPasskey>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .passkeys_by_credential_id
                    .get(credential_id)
                    .cloned())
            }

            async fn list_passkeys_by_user_id(
                &self,
                user_id: Uuid,
            ) -> Result<Vec<AuthPasskey>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .passkeys_by_credential_id
                    .values()
                    .filter(|passkey| passkey.user_id == user_id)
                    .cloned()
                    .collect())
            }

            async fn update_passkey_counter(
                &self,
                credential_id: &str,
                counter: i64,
            ) -> Result<AuthPasskey, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let passkey = inner
                    .passkeys_by_credential_id
                    .get_mut(credential_id)
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                passkey.counter = counter;
                Ok(passkey.clone())
            }

            async fn delete_passkey_by_credential_id(
                &self,
                credential_id: &str,
            ) -> Result<(), AuthFlowError> {
                self.inner
                    .lock()
                    .expect("lock memory storage")
                    .passkeys_by_credential_id
                    .remove(credential_id);
                Ok(())
            }

            async fn create_organization(
                &self,
                input: AuthOrganizationCreate,
            ) -> Result<AuthOrganization, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let now = Utc::now();
                let organization = AuthOrganization {
                    id: Uuid::new_v4(),
                    name: input.name,
                    slug: input.slug,
                    logo: input.logo,
                    metadata_json: input.metadata_json,
                    created_at: now,
                    updated_at: now,
                };
                inner
                    .organization_ids_by_slug
                    .insert(organization.slug.clone(), organization.id);
                inner
                    .organizations
                    .insert(organization.id, organization.clone());
                Ok(organization)
            }

            async fn find_organization_by_slug(
                &self,
                slug: &str,
            ) -> Result<Option<AuthOrganization>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner
                    .organization_ids_by_slug
                    .get(slug)
                    .and_then(|id| inner.organizations.get(id))
                    .cloned())
            }

            async fn find_organization_by_id(
                &self,
                id: Uuid,
            ) -> Result<Option<AuthOrganization>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner.organizations.get(&id).cloned())
            }

            async fn list_organizations_for_user(
                &self,
                user_id: Uuid,
            ) -> Result<Vec<(AuthOrganization, AuthMember)>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                let mut out: Vec<(AuthOrganization, AuthMember)> = inner
                    .members
                    .values()
                    .filter(|member| member.user_id == user_id)
                    .filter_map(|member| {
                        let org = inner.organizations.get(&member.organization_id)?.clone();
                        Some((org, member.clone()))
                    })
                    .collect();
                out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
                Ok(out)
            }

            async fn update_organization(
                &self,
                id: Uuid,
                name: Option<String>,
                slug: Option<String>,
                logo: Option<Option<String>>,
                metadata_json: Option<Option<String>>,
            ) -> Result<AuthOrganization, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let mut organization = inner
                    .organizations
                    .get(&id)
                    .cloned()
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                if let Some(name) = name {
                    organization.name = name;
                }
                if let Some(slug) = slug {
                    inner.organization_ids_by_slug.remove(&organization.slug);
                    inner.organization_ids_by_slug.insert(slug.clone(), id);
                    organization.slug = slug;
                }
                if let Some(logo) = logo {
                    organization.logo = logo;
                }
                if let Some(metadata_json) = metadata_json {
                    organization.metadata_json = metadata_json;
                }
                organization.updated_at = Utc::now();
                inner.organizations.insert(id, organization.clone());
                Ok(organization)
            }

            async fn delete_organization(&self, id: Uuid) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                if let Some(organization) = inner.organizations.remove(&id) {
                    inner.organization_ids_by_slug.remove(&organization.slug);
                }
                let team_ids: Vec<Uuid> = inner
                    .teams
                    .values()
                    .filter(|team| team.organization_id == id)
                    .map(|team| team.id)
                    .collect();
                inner
                    .team_members
                    .retain(|(team_id, _), _| !team_ids.contains(team_id));
                inner.teams.retain(|_, team| team.organization_id != id);
                inner
                    .invite_links
                    .retain(|_, link| link.organization_id != id);
                inner
                    .invitations
                    .retain(|_, invitation| invitation.organization_id != id);
                inner
                    .organization_roles
                    .retain(|(organization_id, _), _| *organization_id != id);
                inner
                    .members
                    .retain(|(organization_id, _), _| *organization_id != id);
                Ok(())
            }

            async fn delete_member(
                &self,
                organization_id: Uuid,
                user_id: Uuid,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.members.remove(&(organization_id, user_id));
                Ok(())
            }

            async fn list_pending_invitations_for_email(
                &self,
                email: &str,
            ) -> Result<Vec<AuthInvitation>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                let mut out: Vec<AuthInvitation> = inner
                    .invitations
                    .values()
                    .filter(|invitation| {
                        invitation.email == email
                            && invitation.status == auth_proto::InvitationStatus::Pending.as_str()
                    })
                    .cloned()
                    .collect();
                out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
                Ok(out)
            }

            async fn list_invitations_by_organization(
                &self,
                organization_id: Uuid,
            ) -> Result<Vec<AuthInvitation>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                let mut out: Vec<AuthInvitation> = inner
                    .invitations
                    .values()
                    .filter(|invitation| invitation.organization_id == organization_id)
                    .cloned()
                    .collect();
                out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
                Ok(out)
            }

            async fn find_pending_invitation(
                &self,
                organization_id: Uuid,
                email: &str,
            ) -> Result<Option<AuthInvitation>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner
                    .invitations
                    .values()
                    .find(|invitation| {
                        invitation.organization_id == organization_id
                            && invitation.email == email
                            && invitation.status == auth_proto::InvitationStatus::Pending.as_str()
                    })
                    .cloned())
            }

            async fn create_invite_link(
                &self,
                input: auth_proto::AuthInviteLinkCreate,
            ) -> Result<auth_proto::AuthInviteLink, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let link = auth_proto::AuthInviteLink {
                    id: Uuid::new_v4(),
                    organization_id: input.organization_id,
                    token_hash: input.token_hash,
                    label: input.label,
                    role: input.role,
                    created_by: input.created_by,
                    expires_at: input.expires_at,
                    max_uses: input.max_uses,
                    uses: 0,
                    revoked_at: input.revoked_at,
                    created_at: Utc::now(),
                };
                inner.invite_links.insert(link.id, link.clone());
                Ok(link)
            }

            async fn find_invite_link_by_id(
                &self,
                id: Uuid,
            ) -> Result<Option<auth_proto::AuthInviteLink>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner.invite_links.get(&id).cloned())
            }

            async fn find_invite_link_by_token_hash(
                &self,
                token_hash: &str,
            ) -> Result<Option<auth_proto::AuthInviteLink>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner
                    .invite_links
                    .values()
                    .find(|link| link.token_hash == token_hash)
                    .cloned())
            }

            async fn list_invite_links_by_organization(
                &self,
                organization_id: Uuid,
            ) -> Result<Vec<auth_proto::AuthInviteLink>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                let mut out: Vec<auth_proto::AuthInviteLink> = inner
                    .invite_links
                    .values()
                    .filter(|link| link.organization_id == organization_id)
                    .cloned()
                    .collect();
                out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
                Ok(out)
            }

            async fn revoke_invite_link(
                &self,
                id: Uuid,
                revoked_at: DateTime<Utc>,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let link = inner
                    .invite_links
                    .get_mut(&id)
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                link.revoked_at = Some(revoked_at);
                Ok(())
            }

            async fn increment_invite_link_uses(&self, id: Uuid) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                if let Some(link) = inner.invite_links.get_mut(&id) {
                    link.uses = link.uses.saturating_add(1);
                }
                Ok(())
            }

            async fn create_member(
                &self,
                input: AuthMemberCreate,
            ) -> Result<AuthMember, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                if inner
                    .members
                    .contains_key(&(input.organization_id, input.user_id))
                {
                    return Err(AuthFlowError::InvalidInput(
                        "organization member already exists".into(),
                    ));
                }
                let member = AuthMember {
                    id: Uuid::new_v4(),
                    organization_id: input.organization_id,
                    user_id: input.user_id,
                    role: input.role,
                    created_at: Utc::now(),
                };
                inner
                    .members
                    .insert((member.organization_id, member.user_id), member.clone());
                Ok(member)
            }

            async fn list_agent_links_for_owner(
                &self,
                owner_user_id: Uuid,
            ) -> Result<Vec<auth_proto::AuthAgentLink>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                let mut out: Vec<_> = inner
                    .agent_links
                    .values()
                    .filter(|link| link.owner_user_id == owner_user_id)
                    .cloned()
                    .collect();
                out.sort_by_key(|link| link.created_at);
                Ok(out)
            }

            async fn list_agent_links_for_agent(
                &self,
                agent_user_id: Uuid,
            ) -> Result<Vec<auth_proto::AuthAgentLink>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner
                    .agent_links
                    .values()
                    .filter(|link| link.agent_user_id == agent_user_id)
                    .cloned()
                    .collect())
            }

            async fn delete_agent_link(
                &self,
                id: Uuid,
                owner_user_id: Uuid,
            ) -> Result<bool, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let owned = inner
                    .agent_links
                    .get(&id)
                    .is_some_and(|link| link.owner_user_id == owner_user_id);
                if owned {
                    inner.agent_links.remove(&id);
                }
                Ok(owned)
            }

            async fn find_device(
                &self,
                id: Uuid,
            ) -> Result<Option<auth_proto::AuthDevice>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner.devices.get(&id).cloned())
            }

            async fn list_devices_for_user(
                &self,
                user_id: Uuid,
            ) -> Result<Vec<auth_proto::AuthDevice>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                let mut out: Vec<_> = inner
                    .devices
                    .values()
                    .filter(|d| d.user_id == user_id)
                    .cloned()
                    .collect();
                out.sort_by_key(|d| d.created_at);
                Ok(out)
            }

            async fn delete_device(&self, id: Uuid, user_id: Uuid) -> Result<bool, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let owned = inner.devices.get(&id).is_some_and(|d| d.user_id == user_id);
                if owned {
                    inner.devices.remove(&id);
                }
                Ok(owned)
            }

            async fn list_app_devices_by_key(
                &self,
                app: &str,
                key: &str,
            ) -> Result<Vec<auth_proto::AuthAppDevice>, AuthFlowError> {
                Ok(self.app_devices(|row| row.app == app && row.key == key))
            }

            async fn claim_app_introduction(
                &self,
                introduction: auth_proto::AuthAppIntroduction,
            ) -> Result<bool, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let held = inner.introductions.iter().find(|held| {
                    held.app == introduction.app && held.login_id == introduction.login_id
                });
                let ours = held.is_none_or(|held| held.key == introduction.key);
                if held.is_none() {
                    inner.introductions.push(introduction);
                }
                Ok(ours)
            }

            async fn put_app_device(
                &self,
                device: auth_proto::AuthAppDevice,
                login_at: chrono::DateTime<Utc>,
            ) -> Result<bool, AuthFlowError> {
                let of_key = self.app_devices(|row| row.app == device.app && row.key == device.key);
                let refused = of_key.iter().any(|row| {
                    row.proved_at >= device.proved_at
                        || row.taken_off_since(device.user_id, login_at)
                });
                let mut inner = self.inner.lock().expect("lock memory storage");
                let session = inner
                    .sessions_by_token_hash
                    .values()
                    .find(|session| session.id == device.session_id);
                if refused || !session.is_some_and(|session| session.active) {
                    return Ok(false);
                }
                inner.app_devices.retain(|row| {
                    (&row.app, &row.key, row.user_id) != (&device.app, &device.key, device.user_id)
                });
                inner.end_app_devices(|row| row.app == device.app && row.key == device.key);
                inner.app_devices.push(device);
                Ok(true)
            }

            async fn prove_app_device(&self, id: Uuid, at: i64) -> Result<bool, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let held = inner
                    .app_devices
                    .iter_mut()
                    .find(|row| row.id == id && row.ended_at.is_none() && row.proved_at < at);
                Ok(held.is_some_and(|held| {
                    held.proved_at = at;
                    held.last_seen_at = Utc::now();
                    true
                }))
            }

            async fn list_app_devices_for_user(
                &self,
                user_id: Uuid,
                app: &str,
            ) -> Result<Vec<auth_proto::AuthAppDevice>, AuthFlowError> {
                Ok(self.app_devices(|row| {
                    row.user_id == user_id && row.app == app && row.ended_at.is_none()
                }))
            }

            async fn list_app_devices(
                &self,
            ) -> Result<Vec<auth_proto::AuthAppDevice>, AuthFlowError> {
                Ok(self.app_devices(|row| row.ended_at.is_none()))
            }

            async fn end_app_device(
                &self,
                user_id: Uuid,
                app: &str,
                key: &str,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.end_app_devices(|row| {
                    row.user_id == user_id && row.app == app && row.key == key
                });
                Ok(())
            }

            async fn end_app_device_of_session(
                &self,
                device: &auth_proto::AuthAppDevice,
            ) -> Result<bool, AuthFlowError> {
                let as_it_was = |row: &auth_proto::AuthAppDevice| {
                    row.ended_at.is_none()
                        && (row.user_id, &row.app, &row.key)
                            == (device.user_id, &device.app, &device.key)
                        && (row.session_id, &row.sign_in) == (device.session_id, &device.sign_in)
                };
                let mut inner = self.inner.lock().expect("lock memory storage");
                let ended = inner.app_devices.iter().any(as_it_was);
                inner.end_app_devices(as_it_was);
                Ok(ended)
            }

            async fn revoke_sign_in(
                &self,
                sign_in: &str,
                mark: Option<AuthVerificationCreate>,
            ) -> Result<(), AuthFlowError> {
                if let Some(mark) = mark {
                    self.create_verification(mark).await?;
                }
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.end_app_devices(|row| row.sign_in.as_deref() == Some(sign_in));
                Ok(())
            }

            async fn renew_session(
                &self,
                from: Uuid,
                new: AuthSessionCreate,
                again: AuthVerificationCreate,
            ) -> Result<Option<AuthSession>, AuthFlowError> {
                let new = {
                    let mut inner = self.inner.lock().expect("lock memory storage");
                    let Some(old) = inner.stands(from) else {
                        return Ok(None);
                    };
                    if old.impersonated_by.is_none() && super::is_banned(inner.user(old.user_id)?) {
                        return Err(AuthFlowError::PermissionDenied);
                    }
                    let new = inner.add_session(old.user_id, new);
                    if let Some(login) = inner.logins.get(&from).cloned() {
                        let login = auth_proto::AuthLogin {
                            session_id: new.id,
                            ..login
                        };
                        inner.logins.insert(new.id, login);
                    }
                    for row in &mut inner.app_devices {
                        if row.session_id == from && row.ended_at.is_none() {
                            row.session_id = new.id;
                            row.login_ends_at = new.expires_at;
                        }
                    }
                    let was = Yes {
                        user_id: old.user_id,
                        session: from,
                    };
                    let is = Yes {
                        session: new.id,
                        ..was
                    };
                    for answer in inner.verifications.values_mut() {
                        if answer.value_hash == was.text() {
                            answer.value_hash = is.text();
                        }
                    }
                    inner.end_sessions(|session| session.id == from);
                    new
                };
                self.create_verification(again).await?;
                Ok(Some(new))
            }

            async fn record_login(
                &self,
                login: auth_proto::AuthLogin,
            ) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.logins.insert(login.session_id, login);
                Ok(())
            }

            async fn find_login(
                &self,
                session_id: Uuid,
            ) -> Result<Option<auth_proto::AuthLogin>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner.logins.get(&session_id).cloned())
            }

            async fn find_account_org(
                &self,
                user_id: Uuid,
            ) -> Result<Option<auth_proto::AuthAccountOrg>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner.account_orgs.get(&user_id).cloned())
            }

            async fn find_member(
                &self,
                organization_id: Uuid,
                user_id: Uuid,
            ) -> Result<Option<AuthMember>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .members
                    .get(&(organization_id, user_id))
                    .cloned())
            }

            async fn list_members_by_organization(
                &self,
                organization_id: Uuid,
            ) -> Result<Vec<AuthMember>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .members
                    .values()
                    .filter(|member| member.organization_id == organization_id)
                    .cloned()
                    .collect())
            }

            async fn update_member_role(
                &self,
                organization_id: Uuid,
                user_id: Uuid,
                role: String,
            ) -> Result<AuthMember, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let member = inner
                    .members
                    .get_mut(&(organization_id, user_id))
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                member.role = role;
                Ok(member.clone())
            }

            async fn create_organization_role(
                &self,
                input: AuthOrganizationRoleCreate,
            ) -> Result<AuthOrganizationRole, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let now = Utc::now();
                let role = AuthOrganizationRole {
                    id: Uuid::new_v4(),
                    organization_id: input.organization_id,
                    role: input.role,
                    permissions_json: input.permissions_json,
                    created_at: now,
                    updated_at: now,
                };
                let key = (role.organization_id, role.role.clone());
                if inner.organization_roles.contains_key(&key) {
                    return Err(AuthFlowError::InvalidInput(
                        "organization role already exists".into(),
                    ));
                }
                inner.organization_roles.insert(key, role.clone());
                Ok(role)
            }

            async fn find_organization_role(
                &self,
                organization_id: Uuid,
                role: &str,
            ) -> Result<Option<AuthOrganizationRole>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .organization_roles
                    .get(&(organization_id, role.to_string()))
                    .cloned())
            }

            async fn list_organization_roles(
                &self,
                organization_id: Uuid,
            ) -> Result<Vec<AuthOrganizationRole>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .organization_roles
                    .values()
                    .filter(|role| role.organization_id == organization_id)
                    .cloned()
                    .collect())
            }

            async fn update_organization_role(
                &self,
                organization_id: Uuid,
                role: &str,
                permissions_json: String,
            ) -> Result<AuthOrganizationRole, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let role = inner
                    .organization_roles
                    .get_mut(&(organization_id, role.to_string()))
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                role.permissions_json = permissions_json;
                role.updated_at = Utc::now();
                Ok(role.clone())
            }

            async fn delete_organization_role(
                &self,
                organization_id: Uuid,
                role: &str,
            ) -> Result<(), AuthFlowError> {
                self.inner
                    .lock()
                    .expect("lock memory storage")
                    .organization_roles
                    .remove(&(organization_id, role.to_string()));
                Ok(())
            }

            async fn create_team(&self, input: AuthTeamCreate) -> Result<AuthTeam, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let now = Utc::now();
                let team = AuthTeam {
                    id: Uuid::new_v4(),
                    organization_id: input.organization_id,
                    name: input.name,
                    created_at: now,
                    updated_at: now,
                };
                inner.teams.insert(team.id, team.clone());
                Ok(team)
            }

            async fn find_team_by_id(&self, id: Uuid) -> Result<Option<AuthTeam>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .teams
                    .get(&id)
                    .cloned())
            }

            async fn list_teams_by_organization(
                &self,
                organization_id: Uuid,
            ) -> Result<Vec<AuthTeam>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .teams
                    .values()
                    .filter(|team| team.organization_id == organization_id)
                    .cloned()
                    .collect())
            }

            async fn update_team_name(
                &self,
                id: Uuid,
                name: String,
            ) -> Result<AuthTeam, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let team = inner
                    .teams
                    .get_mut(&id)
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                team.name = name;
                team.updated_at = Utc::now();
                Ok(team.clone())
            }

            async fn delete_team(&self, id: Uuid) -> Result<(), AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                inner.teams.remove(&id);
                inner.team_members.retain(|(team_id, _), _| *team_id != id);
                Ok(())
            }

            async fn create_team_member(
                &self,
                input: AuthTeamMemberCreate,
            ) -> Result<AuthTeamMember, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let key = (input.team_id, input.user_id);
                if inner.team_members.contains_key(&key) {
                    return Err(AuthFlowError::InvalidInput(
                        "team member already exists".into(),
                    ));
                }
                let team_member = AuthTeamMember {
                    id: Uuid::new_v4(),
                    team_id: input.team_id,
                    user_id: input.user_id,
                    created_at: Utc::now(),
                };
                inner.team_members.insert(key, team_member.clone());
                Ok(team_member)
            }

            async fn find_team_member(
                &self,
                team_id: Uuid,
                user_id: Uuid,
            ) -> Result<Option<AuthTeamMember>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .team_members
                    .get(&(team_id, user_id))
                    .cloned())
            }

            async fn list_team_members(
                &self,
                team_id: Uuid,
            ) -> Result<Vec<AuthTeamMember>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .team_members
                    .values()
                    .filter(|member| member.team_id == team_id)
                    .cloned()
                    .collect())
            }

            async fn delete_team_member(
                &self,
                team_id: Uuid,
                user_id: Uuid,
            ) -> Result<(), AuthFlowError> {
                self.inner
                    .lock()
                    .expect("lock memory storage")
                    .team_members
                    .remove(&(team_id, user_id));
                Ok(())
            }

            async fn update_session_active_organization(
                &self,
                token_hash: &str,
                organization_id: Option<Uuid>,
            ) -> Result<(), AuthFlowError> {
                if let Some(session) = self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .sessions_by_token_hash
                    .get_mut(token_hash)
                {
                    session.active_organization_id = organization_id;
                    session.updated_at = Utc::now();
                }
                Ok(())
            }

            async fn create_invitation(
                &self,
                input: AuthInvitationCreate,
            ) -> Result<AuthInvitation, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let invitation = AuthInvitation {
                    id: Uuid::new_v4(),
                    organization_id: input.organization_id,
                    email: input.email,
                    role: input.role,
                    status: input.status,
                    inviter_id: input.inviter_id,
                    expires_at: input.expires_at,
                    created_at: Utc::now(),
                };
                inner.invitations.insert(invitation.id, invitation.clone());
                Ok(invitation)
            }

            async fn find_invitation_by_id(
                &self,
                id: Uuid,
            ) -> Result<Option<AuthInvitation>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .invitations
                    .get(&id)
                    .cloned())
            }

            async fn update_invitation_status(
                &self,
                id: Uuid,
                status: String,
            ) -> Result<(), AuthFlowError> {
                if let Some(invitation) = self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .invitations
                    .get_mut(&id)
                {
                    invitation.status = status;
                }
                Ok(())
            }

            async fn create_passkey_ceremony(
                &self,
                input: auth_proto::AuthPasskeyCeremonyCreate,
            ) -> Result<auth_proto::AuthPasskeyCeremony, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let ceremony = auth_proto::AuthPasskeyCeremony {
                    id: Uuid::new_v4(),
                    handle_hash: input.handle_hash,
                    kind: input.kind,
                    user_id: input.user_id,
                    state_json: input.state_json,
                    expires_at: input.expires_at,
                    created_at: Utc::now(),
                };
                inner
                    .passkey_ceremonies
                    .insert(ceremony.id, ceremony.clone());
                Ok(ceremony)
            }

            async fn find_passkey_ceremony_by_handle_hash(
                &self,
                handle_hash: &str,
            ) -> Result<Option<auth_proto::AuthPasskeyCeremony>, AuthFlowError> {
                let inner = self.inner.lock().expect("lock memory storage");
                Ok(inner
                    .passkey_ceremonies
                    .values()
                    .find(|ceremony| ceremony.handle_hash == handle_hash)
                    .cloned())
            }

            async fn delete_passkey_ceremony(&self, id: Uuid) -> Result<(), AuthFlowError> {
                self.inner
                    .lock()
                    .expect("lock memory storage")
                    .passkey_ceremonies
                    .remove(&id);
                Ok(())
            }

            async fn update_passkey_credential(
                &self,
                credential_id: &str,
                public_key: String,
                counter: i64,
                backed_up: bool,
            ) -> Result<AuthPasskey, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let passkey = inner
                    .passkeys_by_credential_id
                    .get_mut(credential_id)
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                passkey.public_key = public_key;
                passkey.counter = counter;
                passkey.backed_up = backed_up;
                Ok(passkey.clone())
            }

            async fn find_two_factor_by_user_id(
                &self,
                user_id: Uuid,
            ) -> Result<Option<AuthTwoFactor>, AuthFlowError> {
                Ok(self
                    .inner
                    .lock()
                    .expect("lock memory storage")
                    .two_factors
                    .get(&user_id)
                    .cloned())
            }

            async fn take_two_factor_backup_code(
                &self,
                id: Uuid,
                had: &str,
                left: Option<String>,
            ) -> Result<bool, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let its = |one: &&mut AuthTwoFactor| {
                    one.id == id && one.backup_codes_hash.as_deref() == Some(had)
                };
                let Some(two_factor) = inner.two_factors.values_mut().find(its) else {
                    return Ok(false);
                };
                two_factor.backup_codes_hash = left;
                two_factor.updated_at = Utc::now();
                Ok(true)
            }

            async fn increment_two_factor_attempts(
                &self,
                user_id: Uuid,
                window_start: DateTime<Utc>,
            ) -> Result<i64, AuthFlowError> {
                let mut inner = self.inner.lock().expect("lock memory storage");
                let (last, attempts) = inner
                    .two_factor_attempts
                    .entry(user_id)
                    .or_insert_with(|| (Utc::now(), 0));
                if *last < window_start {
                    *attempts = 0;
                }
                *last = Utc::now();
                *attempts = attempts.saturating_add(1);
                Ok(*attempts)
            }

            async fn reset_two_factor_attempts(&self, user_id: Uuid) -> Result<(), AuthFlowError> {
                self.inner
                    .lock()
                    .expect("lock memory storage")
                    .two_factor_attempts
                    .remove(&user_id);
                Ok(())
            }
        }

        fn auth() -> ArchitectAuth<MemoryStorage> {
            ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth")
        }

        async fn assert_last_login_method(
            auth: &ArchitectAuth<MemoryStorage>,
            session_token: &str,
            expected: Option<&str>,
        ) {
            let method = auth
                .get_last_login_method(GetLastLoginMethod {
                    session_token: session_token.into(),
                })
                .await
                .expect("get last login method");
            assert_eq!(method.method.as_deref(), expected);
            assert_eq!(method.cookie_name, "better-auth.last_used_login_method");
            assert_eq!(method.max_age_seconds, 60 * 60 * 24 * 30);
        }

        fn auth_with_config(
            email_password_enabled: bool,
            require_email_verification: bool,
        ) -> ArchitectAuth<MemoryStorage> {
            ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .email_password_enabled(email_password_enabled)
                .require_email_verification(require_email_verification)
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth")
        }

        fn auth_with_signup_captcha() -> ArchitectAuth<MemoryStorage> {
            ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .captcha_test_token("captcha-ok")
                .captcha_protected_flow(CaptchaFlow::SignUp)
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth")
        }

        fn auth_with_rotated_jwt_keys() -> ArchitectAuth<MemoryStorage> {
            ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .jwt_issuer("architect-auth-test")
                .jwt_audience("architect-clients")
                .jwt_signing_key("v2", "jwt-secret-v2-at-least-32-bytes")
                .jwt_fallback_key("v1", "jwt-secret-v1-at-least-32-bytes")
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth")
        }

        fn auth_with_oidc_client() -> ArchitectAuth<MemoryStorage> {
            ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .jwt_issuer("https://auth.example.com")
                .jwt_audience("architect-auth")
                .oidc_issuer("https://auth.example.com")
                .oidc_allow_dynamic_client_registration(true)
                .oidc_client(OidcClientConfig {
                    client_id: "dashboard".into(),
                    client_secret: Some("client-secret".into()),
                    name: "Dashboard".into(),
                    redirect_uris: vec!["https://client.example.com/callback".into()],
                    scopes: vec![
                        "openid".into(),
                        "profile".into(),
                        "email".into(),
                        "offline_access".into(),
                    ],
                    public_client: false,
                    skip_consent: true,
                    first_party: false,
                    rotate_refresh_tokens: false,
                    disabled: false,
                    issue_sessions: false,
                    device_apps: Vec::new(),
                })
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth")
        }

        /// A deployment-defined scope (`forge:github`) is refused unless the
        /// builder registers it, and once registered it is advertised in
        /// discovery, accepted at authorize, and carried into the access
        /// token's `scope` claim — which is what a relying party checks
        /// before handing out a linked provider token.
        #[tokio::test]
        async fn extra_oidc_scopes_are_advertised_granted_and_carried_in_the_access_token() {
            let client = OidcClientConfig {
                client_id: "task".into(),
                client_secret: None,
                name: "Task".into(),
                redirect_uris: vec!["https://task.example.com/callback".into()],
                scopes: vec!["openid".into(), "email".into(), "forge:github".into()],
                public_client: true,
                skip_consent: true,
                first_party: false,
                rotate_refresh_tokens: false,
                disabled: false,
                issue_sessions: false,
                device_apps: Vec::new(),
            };
            let without = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .oidc_client(client.clone())
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let with = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .oidc_client(client)
                .oidc_extra_scope("forge:github")
                .oidc_extra_scope("forge:github")
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");

            assert!(
                !without
                    .oidc_discovery()
                    .scopes_supported
                    .contains(&"forge:github".to_string())
            );
            let advertised = with.oidc_discovery().scopes_supported;
            assert_eq!(
                advertised
                    .iter()
                    .filter(|scope| scope.as_str() == "forge:github")
                    .count(),
                1,
                "registered once, listed once: {advertised:?}"
            );

            let verifier = "correct-horse-battery-staple-verifier";
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(verifier.as_bytes()));
            let authorize = |token: String| AuthorizeOidc {
                session_token: token,
                client_id: "task".into(),
                redirect_uri: "https://task.example.com/callback".into(),
                response_type: "code".into(),
                scope: Some("openid email forge:github".into()),
                state: None,
                nonce: None,
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some("S256".into()),
                prompt: None,
            };
            let sign_up = |email: &str| CreateEmailPasswordUser {
                email: email.into(),
                password: "correct horse battery staple".into(),
                name: None,
                username: None,
                image: None,
                metadata_json: None,
                ip_address: None,
                user_agent: None,
            };

            let bundle = without
                .create_email_password_user(sign_up("a@example.com"))
                .await
                .expect("create user");
            let refused = without.authorize_oidc(authorize(bundle.token)).await;
            assert!(
                matches!(refused, Err(AuthFlowError::InvalidInput(ref m)) if m.contains("forge:github")),
                "unregistered scope must be refused, got {refused:?}"
            );

            let bundle = with
                .create_email_password_user(sign_up("b@example.com"))
                .await
                .expect("create user");
            let authorization = with
                .authorize_oidc(authorize(bundle.token))
                .await
                .expect("authorize with the extra scope");
            assert!(authorization.scope.split(' ').any(|s| s == "forge:github"));
            let tokens = with
                .exchange_oidc_token(ExchangeOidcToken {
                    grant_type: "authorization_code".into(),
                    code: Some(authorization.code),
                    redirect_uri: Some("https://task.example.com/callback".into()),
                    client_id: "task".into(),
                    client_secret: None,
                    code_verifier: Some(verifier.into()),
                    refresh_token: None,
                })
                .await
                .expect("exchange");
            let claims = with
                .verify_jwt(VerifyJwt {
                    token: tokens.access_token,
                    audience: None,
                })
                .await
                .expect("verify access token")
                .claims;
            let scope = claims.extra.as_ref().and_then(|e| e.get("scope")).cloned();
            assert_eq!(scope, Some(serde_json::json!("openid email forge:github")));
        }

        /// The web app's access token (client `architect`, first party)
        /// answers `whoami` and `list_organizations` only (what an org's
        /// node asks the issuer for a browser's bearer, #628); a third
        /// party's token, an id token and a token without `openid` are
        /// refused there, and no access token is taken at the device,
        /// refresh or sign-out calls. Signing the session out ends its
        /// access token too.
        // r[verify auth.jwt.first-party-access]
        #[tokio::test]
        async fn only_a_first_party_access_token_answers_whoami_and_the_org_list() {
            let client = |id: &str, first_party: bool| OidcClientConfig {
                client_id: id.into(),
                client_secret: None,
                name: id.into(),
                redirect_uris: vec![format!("https://{id}.example.com/callback")],
                scopes: vec!["openid".into(), "email".into(), "profile".into()],
                public_client: true,
                skip_consent: true,
                first_party,
                rotate_refresh_tokens: false,
                disabled: false,
                issue_sessions: false,
                device_apps: Vec::new(),
            };
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .oidc_client(client("architect", true))
                .oidc_client(client("elsewhere", false))
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "ada@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let verifier = "correct-horse-battery-staple-verifier";
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(verifier.as_bytes()));
            let tokens = |client_id: &'static str, scope: &'static str| {
                let (auth, session, challenge) = (&auth, bundle.token.clone(), challenge.clone());
                async move {
                    let redirect = format!("https://{client_id}.example.com/callback");
                    let authorization = auth
                        .authorize_oidc(AuthorizeOidc {
                            session_token: session,
                            client_id: client_id.into(),
                            redirect_uri: redirect.clone(),
                            response_type: "code".into(),
                            scope: Some(scope.into()),
                            state: None,
                            nonce: None,
                            code_challenge: Some(challenge),
                            code_challenge_method: Some("S256".into()),
                            prompt: None,
                        })
                        .await
                        .expect("authorize");
                    auth.exchange_oidc_token(ExchangeOidcToken {
                        grant_type: "authorization_code".into(),
                        code: Some(authorization.code),
                        redirect_uri: Some(redirect),
                        client_id: client_id.into(),
                        client_secret: None,
                        code_verifier: Some(verifier.into()),
                        refresh_token: None,
                    })
                    .await
                    .expect("exchange")
                }
            };
            let web = tokens("architect", "openid email profile").await;
            let other = tokens("elsewhere", "openid email").await;
            let whoami = |token: &str| auth_proto::AuthService::whoami(&auth, token.to_owned());
            let orgs = |token: &str| {
                auth.list_organizations(ListOrganizations {
                    session_token: token.to_owned(),
                })
            };

            // The session token, as before; the web app's access token too.
            assert_eq!(
                whoami(&bundle.token).await.expect("session").id,
                bundle.user.id
            );
            assert_eq!(
                whoami(&web.access_token).await.expect("access").id,
                bundle.user.id
            );
            assert!(orgs(&web.access_token).await.is_ok());

            // Refused: a third party's access token, an id token (its
            // audience is the client), and JWTs that carry an access
            // token's claims but were not minted as one.
            let session_jwt = |extra: serde_json::Value| {
                let (auth, session) = (&auth, bundle.token.clone());
                async move {
                    auth.sign_session_jwt(session, None, None, Some(extra))
                        .await
                        .expect("sign")
                        .token
                }
            };
            // The web app's own claims, its live grant among them: each
            // case below changes one thing.
            let access_claims = auth
                .verify_jwt(crate::VerifyJwt {
                    token: web.access_token.clone(),
                    audience: None,
                })
                .await
                .expect("verify")
                .claims
                .extra
                .expect("claims");
            assert_eq!(access_claims["token_use"], "access");
            let with = |key: &str, value: serde_json::Value| {
                let mut claims = access_claims.clone();
                claims[key] = value;
                claims
            };
            let without = |key: &str| {
                let mut claims = access_claims.clone();
                claims.as_object_mut().expect("object").remove(key);
                claims
            };
            let plain = auth
                .issue_jwt(IssueJwt {
                    session_token: bundle.token.clone(),
                    audience: None,
                    expires_in_seconds: None,
                    claims_json: None,
                })
                .await
                .expect("issue")
                .token;
            let no_openid = session_jwt(with("scope", serde_json::json!("email"))).await;
            let id_use = session_jwt(with("token_use", serde_json::json!("id"))).await;
            let no_use = session_jwt(without("token_use")).await;
            let no_grant = session_jwt(without("grant")).await;
            // A grant the issuer never made (or revoked).
            let dead_grant =
                session_jwt(with("grant", uuid::Uuid::new_v4().to_string().into())).await;
            // The same claims as the web app's token pass.
            assert!(
                whoami(&session_jwt(access_claims.clone()).await)
                    .await
                    .is_ok()
            );
            for (label, token) in [
                ("third party", &other.access_token),
                ("id token", &web.id_token),
                ("no openid scope", &no_openid),
                ("no client", &plain),
                ("token_use id", &id_use),
                ("no token_use", &no_use),
                ("no grant", &no_grant),
                ("a grant not in force", &dead_grant),
            ] {
                assert!(whoami(token).await.is_err(), "whoami takes the {label}");
                assert!(orgs(token).await.is_err(), "the org list takes the {label}");
            }

            // `issue_jwt` mints none of an access token's claims (L1).
            for reserved in ["client_id", "token_use", "grant"] {
                let refused = auth
                    .issue_jwt(IssueJwt {
                        session_token: bundle.token.clone(),
                        audience: None,
                        expires_in_seconds: None,
                        claims_json: Some(format!(r#"{{"{reserved}":"architect"}}"#)),
                    })
                    .await;
                assert!(
                    matches!(refused, Err(AuthFlowError::InvalidInput(_))),
                    "issue_jwt set `{reserved}`: {refused:?}"
                );
            }
            // Nor one that outlives its session.
            let ten_years = auth
                .issue_jwt(IssueJwt {
                    session_token: bundle.token.clone(),
                    audience: None,
                    expires_in_seconds: Some(10 * 365 * 24 * 3600),
                    claims_json: None,
                })
                .await
                .expect("issue");
            assert!(ten_years.expires_at <= bundle.session.expires_at);

            // Never at the device, refresh or sign-out calls.
            let registration = || auth_proto::DeviceRegistration {
                device_id: uuid::Uuid::new_v4(),
                name: "phone".into(),
                platform: "ios".into(),
                endpoint_id: None,
                relay_url: None,
                offer_org: None,
            };
            assert!(auth.list_devices(&web.access_token).await.is_err());
            assert!(
                auth.register_device(&web.access_token, registration())
                    .await
                    .is_err()
            );
            let device = registration();
            let device_id = device.device_id;
            auth.register_device(&bundle.token, device)
                .await
                .expect("a session registers a device");
            assert!(
                auth.forget_device(&web.access_token, device_id)
                    .await
                    .is_err()
            );
            assert!(auth.list_devices(&bundle.token).await.is_ok());
            auth.forget_device(&bundle.token, device_id)
                .await
                .expect("a session forgets it");
            assert!(
                auth.refresh_session(crate::RefreshSession {
                    token: web.access_token.clone(),
                })
                .await
                .is_err()
            );
            auth.sign_out(SignOut {
                token: web.access_token.clone(),
            })
            .await
            .expect("signing out a non-session is a no-op");
            assert!(
                whoami(&bundle.token).await.is_ok(),
                "the access token signed nothing out"
            );

            // The client disabled: its access token is refused.
            let disabled = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .oidc_client(OidcClientConfig {
                    disabled: true,
                    ..client("architect", true)
                })
                .storage(auth.storage.clone())
                .build()
                .expect("build auth");
            assert!(
                auth_proto::AuthService::whoami(&disabled, web.access_token.clone())
                    .await
                    .is_err(),
                "a disabled client's token answered whoami"
            );
            assert!(
                disabled
                    .list_organizations(ListOrganizations {
                        session_token: web.access_token.clone(),
                    })
                    .await
                    .is_err()
            );

            // The session signed out, its access token is dead too.
            auth.sign_out(SignOut {
                token: bundle.token.clone(),
            })
            .await
            .expect("sign out");
            assert!(whoami(&web.access_token).await.is_err());
            assert!(orgs(&web.access_token).await.is_err());
        }

        /// A first-party app's access token creates an organization, and
        /// its person is the owner (an app signed in by redirect holds no
        /// session: Studio, through Drive's `drive` client). Creating
        /// touches no organization that exists, so it is the one write the
        /// token takes; a third party's token is refused, and so is the
        /// token once its sign-in is over.
        // r[verify auth.jwt.first-party-access]
        #[tokio::test]
        async fn a_first_party_access_token_creates_an_organization_its_person_owns() {
            let client = |id: &str, first_party: bool| OidcClientConfig {
                client_id: id.into(),
                client_secret: None,
                name: id.into(),
                redirect_uris: vec![format!("https://{id}.example.com/callback")],
                scopes: vec!["openid".into(), "email".into()],
                public_client: true,
                skip_consent: true,
                first_party,
                rotate_refresh_tokens: false,
                disabled: false,
                issue_sessions: false,
                device_apps: Vec::new(),
            };
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .oidc_client(client("drive", true))
                .oidc_client(client("elsewhere", false))
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "ada@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let verifier = "correct-horse-battery-staple-verifier";
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(verifier.as_bytes()));
            let access_token = |client_id: &'static str| {
                let (auth, session, challenge) = (&auth, bundle.token.clone(), challenge.clone());
                async move {
                    let redirect = format!("https://{client_id}.example.com/callback");
                    let authorization = auth
                        .authorize_oidc(AuthorizeOidc {
                            session_token: session,
                            client_id: client_id.into(),
                            redirect_uri: redirect.clone(),
                            response_type: "code".into(),
                            scope: Some("openid email".into()),
                            state: None,
                            nonce: None,
                            code_challenge: Some(challenge),
                            code_challenge_method: Some("S256".into()),
                            prompt: None,
                        })
                        .await
                        .expect("authorize");
                    auth.exchange_oidc_token(ExchangeOidcToken {
                        grant_type: "authorization_code".into(),
                        code: Some(authorization.code),
                        redirect_uri: Some(redirect),
                        client_id: client_id.into(),
                        client_secret: None,
                        code_verifier: Some(verifier.into()),
                        refresh_token: None,
                    })
                    .await
                    .expect("exchange")
                    .access_token
                }
            };
            let create = |token: String, slug: &str| {
                auth.create_organization(crate::CreateOrganization {
                    session_token: token,
                    name: "Days to Praise".into(),
                    slug: slug.into(),
                    logo: None,
                    metadata_json: None,
                })
            };

            let drive = access_token("drive").await;
            let made = create(drive.clone(), "days-to-praise")
                .await
                .expect("the first-party token creates an organization");
            assert_eq!(made.organization.slug, "days-to-praise");
            assert_eq!(made.membership.user_id, bundle.user.id);
            assert_eq!(made.membership.role, "owner");
            let listed = auth
                .list_organizations(ListOrganizations {
                    session_token: drive.clone(),
                })
                .await
                .expect("list");
            assert_eq!(
                listed
                    .iter()
                    .map(|b| (b.organization.slug.as_str(), b.membership.role.as_str()))
                    .collect::<Vec<_>>(),
                [("days-to-praise", "owner")]
            );

            let third_party = access_token("elsewhere").await;
            assert!(
                create(third_party, "elsewhere-band").await.is_err(),
                "a third party's token created an organization"
            );

            auth.sign_out(SignOut {
                token: bundle.token.clone(),
            })
            .await
            .expect("sign out");
            assert!(
                create(drive, "after-sign-out").await.is_err(),
                "a signed-out sign-in's token created an organization"
            );
        }

        /// The people of one organization, each signed in to a first-party
        /// app (`drive`) and to a third party (`elsewhere`), for the
        /// member calls that take a first-party access token
        /// (`r[auth.jwt.first-party-access]`, studio#698 and #699).
        struct Band {
            auth: ArchitectAuth<MemoryStorage>,
            org: Uuid,
            owner: Person,
            admin: Person,
            member: Person,
            outsider: Person,
        }

        struct Person {
            id: Uuid,
            email: String,
            session: String,
            /// The first-party app's access token: no session.
            app: String,
            /// A third party's access token.
            elsewhere: String,
        }

        impl Band {
            async fn new() -> Self {
                let client = |id: &str, first_party: bool| OidcClientConfig {
                    client_id: id.into(),
                    client_secret: None,
                    name: id.into(),
                    redirect_uris: vec![format!("https://{id}.example.com/callback")],
                    scopes: vec!["openid".into(), "email".into()],
                    public_client: true,
                    skip_consent: true,
                    first_party,
                    rotate_refresh_tokens: false,
                    disabled: false,
                    issue_sessions: false,
                    device_apps: Vec::new(),
                };
                let auth = ArchitectAuth::builder()
                    .secret("a-secret-at-least-32-bytes-long!!")
                    .base_url("https://auth.example.com")
                    .oidc_client(client("drive", true))
                    .oidc_client(client("elsewhere", false))
                    .storage(MemoryStorage::default())
                    .build()
                    .expect("build auth");
                let owner = Self::person(&auth, "owner@example.com").await;
                let admin = Self::person(&auth, "admin@example.com").await;
                let member = Self::person(&auth, "member@example.com").await;
                let outsider = Self::person(&auth, "outsider@example.com").await;
                let org = auth
                    .create_organization(crate::CreateOrganization {
                        session_token: owner.session.clone(),
                        name: "Days to Praise".into(),
                        slug: "days-to-praise".into(),
                        logo: None,
                        metadata_json: None,
                    })
                    .await
                    .expect("create organization")
                    .organization
                    .id;
                for (who, role) in [(&admin, "admin"), (&member, "member")] {
                    let link = auth
                        .create_invite_link(CreateInviteLink {
                            session_token: owner.session.clone(),
                            organization_id: org,
                            role: role.into(),
                            label: None,
                            expires_at: None,
                            max_uses: Some(1),
                        })
                        .await
                        .expect("mint a link");
                    auth.redeem_invite_link(crate::RedeemInviteLink {
                        session_token: who.session.clone(),
                        token: link.token,
                    })
                    .await
                    .expect("join");
                }
                Self {
                    auth,
                    org,
                    owner,
                    admin,
                    member,
                    outsider,
                }
            }

            async fn person(auth: &ArchitectAuth<MemoryStorage>, email: &str) -> Person {
                let bundle = auth
                    .create_email_password_user(CreateEmailPasswordUser {
                        email: email.into(),
                        password: "correct horse battery staple".into(),
                        name: None,
                        username: None,
                        image: None,
                        metadata_json: None,
                        ip_address: None,
                        user_agent: None,
                    })
                    .await
                    .expect("create user");
                let verifier = "correct-horse-battery-staple-verifier";
                let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(sha2::Sha256::digest(verifier.as_bytes()));
                let mut tokens = Vec::new();
                for client_id in ["drive", "elsewhere"] {
                    let redirect = format!("https://{client_id}.example.com/callback");
                    let authorization = auth
                        .authorize_oidc(AuthorizeOidc {
                            session_token: bundle.token.clone(),
                            client_id: client_id.into(),
                            redirect_uri: redirect.clone(),
                            response_type: "code".into(),
                            scope: Some("openid email".into()),
                            state: None,
                            nonce: None,
                            code_challenge: Some(challenge.clone()),
                            code_challenge_method: Some("S256".into()),
                            prompt: None,
                        })
                        .await
                        .expect("authorize");
                    let token = auth
                        .exchange_oidc_token(ExchangeOidcToken {
                            grant_type: "authorization_code".into(),
                            code: Some(authorization.code),
                            redirect_uri: Some(redirect),
                            client_id: client_id.into(),
                            client_secret: None,
                            code_verifier: Some(verifier.into()),
                            refresh_token: None,
                        })
                        .await
                        .expect("exchange")
                        .access_token;
                    tokens.push(token);
                }
                let elsewhere = tokens.pop().expect("elsewhere's token");
                let app = tokens.pop().expect("drive's token");
                Person {
                    id: bundle.user.id,
                    email: email.into(),
                    session: bundle.token,
                    app,
                    elsewhere,
                }
            }

            async fn members(&self, token: &str) -> Result<Vec<Uuid>, AuthFlowError> {
                let mut ids: Vec<Uuid> = self
                    .auth
                    .list_members(ListMembers {
                        session_token: token.into(),
                        organization_id: self.org,
                    })
                    .await?
                    .into_iter()
                    .map(|m| m.user.id)
                    .collect();
                ids.sort();
                Ok(ids)
            }

            async fn invite(
                &self,
                token: &str,
                email: &str,
            ) -> Result<crate::InvitationToken, AuthFlowError> {
                self.auth
                    .create_invitation(CreateInvitation {
                        session_token: token.into(),
                        organization_id: self.org,
                        email: email.into(),
                        role: "member".into(),
                        expires_at: Utc::now() + Duration::days(7),
                    })
                    .await
            }

            async fn link(&self, token: &str) -> Result<crate::InviteLinkToken, AuthFlowError> {
                self.auth
                    .create_invite_link(CreateInviteLink {
                        session_token: token.into(),
                        organization_id: self.org,
                        role: "member".into(),
                        label: None,
                        expires_at: None,
                        max_uses: None,
                    })
                    .await
            }

            async fn remove(&self, token: &str, user_id: Uuid) -> Result<(), AuthFlowError> {
                self.auth
                    .remove_member(RemoveMember {
                        session_token: token.into(),
                        organization_id: self.org,
                        user_id,
                    })
                    .await
            }
        }

        /// Any member's app token reads the roster; an outsider's and a
        /// third party's do not.
        // r[verify auth.jwt.first-party-access]
        #[tokio::test]
        async fn a_first_party_access_token_lists_the_members_to_a_member_only() {
            let band = Band::new().await;
            let mut everyone = vec![band.owner.id, band.admin.id, band.member.id];
            everyone.sort();
            for who in [&band.owner, &band.admin, &band.member] {
                assert_eq!(band.members(&who.app).await.expect("members"), everyone);
            }
            assert!(matches!(
                band.members(&band.outsider.app).await,
                Err(AuthFlowError::PermissionDenied)
            ));
            assert!(band.members(&band.member.elsewhere).await.is_err());
        }

        /// An owner's or admin's app token invites, by address and by
        /// link; a member's is refused both, and a third party's is too.
        // r[verify auth.jwt.first-party-access]
        #[tokio::test]
        async fn a_first_party_access_token_invites_for_an_owner_or_admin_only() {
            let band = Band::new().await;
            for who in [&band.owner, &band.admin] {
                let invited = band
                    .invite(&who.app, "new@example.com")
                    .await
                    .expect("invite by address");
                assert_eq!(invited.invitation.inviter_id, who.id);
                let link = band.link(&who.app).await.expect("invite by link");
                assert_eq!(link.link.created_by, who.id);
            }
            assert!(matches!(
                band.invite(&band.member.app, "new@example.com").await,
                Err(AuthFlowError::PermissionDenied)
            ));
            assert!(matches!(
                band.link(&band.member.app).await,
                Err(AuthFlowError::PermissionDenied)
            ));
            assert!(matches!(
                band.link(&band.outsider.app).await,
                Err(AuthFlowError::PermissionDenied)
            ));
            assert!(
                band.invite(&band.owner.elsewhere, "x@example.com")
                    .await
                    .is_err()
            );
            assert!(band.link(&band.owner.elsewhere).await.is_err());
        }

        /// An owner's app token removes a member, who then cannot read
        /// the roster; a member's is refused, and a third party's too.
        // r[verify auth.jwt.first-party-access]
        #[tokio::test]
        async fn a_first_party_access_token_removes_a_member_for_an_owner_only() {
            let band = Band::new().await;
            assert!(matches!(
                band.remove(&band.member.app, band.admin.id).await,
                Err(AuthFlowError::PermissionDenied)
            ));
            assert!(
                band.remove(&band.owner.elsewhere, band.member.id)
                    .await
                    .is_err()
            );
            band.remove(&band.owner.app, band.member.id)
                .await
                .expect("the owner removes a member");
            assert!(matches!(
                band.members(&band.member.app).await,
                Err(AuthFlowError::PermissionDenied)
            ));
            let mut left = vec![band.owner.id, band.admin.id];
            left.sort();
            assert_eq!(band.members(&band.owner.app).await.expect("members"), left);
        }

        /// The invited person's app token accepts with the invitation's
        /// token (and not with a wrong one), claims one addressed to them
        /// (and not one addressed to somebody else), and joins by link
        /// (and not by a made-up one).
        // r[verify auth.jwt.first-party-access]
        #[tokio::test]
        async fn a_first_party_access_token_accepts_claims_and_joins() {
            let band = Band::new().await;
            let outsider = &band.outsider;

            // Accept: the invitation's token is the entitlement.
            let invited = band
                .invite(&band.owner.session, "someone@example.com")
                .await
                .expect("invite");
            assert!(
                band.auth
                    .accept_invitation(AcceptInvitation {
                        session_token: outsider.app.clone(),
                        invitation_id: invited.invitation.id,
                        token: "not-the-token".into(),
                    })
                    .await
                    .is_err()
            );
            assert!(
                band.auth
                    .accept_invitation(AcceptInvitation {
                        session_token: outsider.elsewhere.clone(),
                        invitation_id: invited.invitation.id,
                        token: invited.token.clone(),
                    })
                    .await
                    .is_err(),
                "a third party's token accepted an invitation"
            );
            band.auth
                .accept_invitation(AcceptInvitation {
                    session_token: outsider.app.clone(),
                    invitation_id: invited.invitation.id,
                    token: invited.token,
                })
                .await
                .expect("accept with any account");
            assert!(band.members(&outsider.app).await.is_ok());
            band.remove(&band.owner.app, outsider.id)
                .await
                .expect("remove");

            // Claim: the caller's address is the entitlement, once proven.
            let address = SetUp::AddressProven(outsider.email.clone());
            let proven = band.auth.storage.set_up(By::Operator(outsider.id), address);
            proven.await.expect("prove the address");
            let named = band
                .invite(&band.owner.app, &outsider.email)
                .await
                .expect("invite by address");
            let claim = |token: &str| {
                band.auth.claim_invitation(crate::ClaimInvitation {
                    session_token: token.into(),
                    invitation_id: named.invitation.id,
                })
            };
            assert!(
                claim(&band.member.app).await.is_err(),
                "somebody else claimed an invitation not addressed to them"
            );
            assert!(claim(&outsider.elsewhere).await.is_err());
            claim(&outsider.app).await.expect("claim");
            assert!(band.members(&outsider.app).await.is_ok());
            band.remove(&band.owner.app, outsider.id)
                .await
                .expect("remove");

            // Join by link: the link's token is the entitlement.
            let link = band.link(&band.admin.app).await.expect("link");
            let join = |token: &str, link: &str| {
                band.auth.redeem_invite_link(crate::RedeemInviteLink {
                    session_token: token.into(),
                    token: link.into(),
                })
            };
            assert!(join(&outsider.app, "made-up").await.is_err());
            assert!(join(&outsider.elsewhere, &link.token).await.is_err());
            let joined = join(&outsider.app, &link.token).await.expect("join");
            assert_eq!(
                (joined.user_id, joined.role.as_str()),
                (outsider.id, "member")
            );
        }

        /// The rest of an organization's calls still take a session: an
        /// owner's app token renames, re-roles, leaves, deletes, cancels
        /// and lists links nowhere.
        // r[verify auth.jwt.first-party-access]
        #[tokio::test]
        async fn a_first_party_access_token_makes_no_other_organization_change() {
            let band = Band::new().await;
            let app = band.owner.app.clone();
            let org = band.org;
            assert!(
                band.auth
                    .update_organization(crate::UpdateOrganization {
                        session_token: app.clone(),
                        organization_id: org,
                        name: Some("Renamed".into()),
                        slug: None,
                        logo: None,
                        metadata_json: None,
                    })
                    .await
                    .is_err(),
                "renamed"
            );
            assert!(
                band.auth
                    .set_member_role(crate::SetMemberRole {
                        session_token: app.clone(),
                        organization_id: org,
                        user_id: band.member.id,
                        role: "admin".into(),
                    })
                    .await
                    .is_err(),
                "changed a role"
            );
            let invited = band
                .invite(&band.owner.session, "pending@example.com")
                .await
                .expect("invite");
            assert!(
                band.auth
                    .cancel_invitation(CancelInvitation {
                        session_token: app.clone(),
                        invitation_id: invited.invitation.id,
                    })
                    .await
                    .is_err(),
                "cancelled an invitation"
            );
            assert!(
                band.auth
                    .list_invite_links(ListInviteLinks {
                        session_token: app.clone(),
                        organization_id: org,
                    })
                    .await
                    .is_err(),
                "listed links"
            );
            assert!(
                band.auth
                    .leave_organization(LeaveOrganization {
                        session_token: band.admin.app.clone(),
                        organization_id: org,
                    })
                    .await
                    .is_err(),
                "left"
            );
            assert!(
                band.auth
                    .delete_organization(DeleteOrganization {
                        session_token: app,
                        organization_id: org,
                    })
                    .await
                    .is_err(),
                "deleted"
            );
            // The session still can: the refusals were the token's.
            band.auth
                .set_member_role(crate::SetMemberRole {
                    session_token: band.owner.session.clone(),
                    organization_id: org,
                    user_id: band.member.id,
                    role: "admin".into(),
                })
                .await
                .expect("a session changes a role");
        }

        /// No client may be named like the JWT audience: its id tokens
        /// would verify as access tokens (#628 L1).
        #[test]
        fn a_client_named_like_the_jwt_audience_is_refused() {
            let built = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .oidc_client(OidcClientConfig {
                    client_id: "architect-auth".into(),
                    client_secret: None,
                    name: "x".into(),
                    redirect_uris: vec!["https://x.example.com/cb".into()],
                    scopes: vec!["openid".into()],
                    public_client: true,
                    skip_consent: true,
                    first_party: true,
                    rotate_refresh_tokens: false,
                    disabled: false,
                    issue_sessions: false,
                    device_apps: Vec::new(),
                })
                .storage(MemoryStorage::default())
                .build();
            assert!(matches!(
                built,
                Err(crate::config::ConfigError::ClientIsJwtAudience(_))
            ));
        }

        /// The web app's sign-in (`offline_access`, public client
        /// `architect`) and a confidential one, as `(auth, session, web
        /// tokens)`.
        async fn signed_in_with_refresh() -> (
            ArchitectAuth<MemoryStorage>,
            AuthSessionBundle,
            crate::OidcTokenResponse,
        ) {
            signed_in_with_refresh_on(MemoryStorage::default()).await
        }

        /// [`signed_in_with_refresh`] on `storage`.
        async fn signed_in_with_refresh_on<S: AuthStorage>(
            storage: S,
        ) -> (
            ArchitectAuth<S>,
            AuthSessionBundle,
            crate::OidcTokenResponse,
        ) {
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .oidc_client(OidcClientConfig {
                    client_id: "architect".into(),
                    client_secret: None,
                    name: "Architect".into(),
                    redirect_uris: vec!["https://app.example.com/auth/callback".into()],
                    scopes: vec!["openid".into(), "email".into(), "offline_access".into()],
                    public_client: true,
                    skip_consent: true,
                    first_party: true,
                    rotate_refresh_tokens: true,
                    disabled: false,
                    issue_sessions: false,
                    device_apps: Vec::new(),
                })
                .storage(storage)
                .build()
                .expect("build auth");
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "ada@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let verifier = "correct-horse-battery-staple-verifier";
            let redirect = "https://app.example.com/auth/callback".to_owned();
            let authorization = auth
                .authorize_oidc(AuthorizeOidc {
                    session_token: bundle.token.clone(),
                    client_id: "architect".into(),
                    redirect_uri: redirect.clone(),
                    response_type: "code".into(),
                    scope: Some("openid email offline_access".into()),
                    state: None,
                    nonce: None,
                    code_challenge: Some(
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(sha2::Sha256::digest(verifier.as_bytes())),
                    ),
                    code_challenge_method: Some("S256".into()),
                    prompt: None,
                })
                .await
                .expect("authorize");
            let tokens = auth
                .exchange_oidc_token(ExchangeOidcToken {
                    grant_type: "authorization_code".into(),
                    code: Some(authorization.code),
                    redirect_uri: Some(redirect),
                    client_id: "architect".into(),
                    client_secret: None,
                    code_verifier: Some(verifier.into()),
                    refresh_token: None,
                })
                .await
                .expect("exchange");
            (auth, bundle, tokens)
        }

        async fn refreshed<S: AuthStorage>(
            auth: &ArchitectAuth<S>,
            refresh_token: &str,
        ) -> Result<crate::OidcTokenResponse, AuthFlowError> {
            auth.exchange_oidc_token(ExchangeOidcToken {
                grant_type: "refresh_token".into(),
                code: None,
                redirect_uri: None,
                client_id: "architect".into(),
                client_secret: None,
                code_verifier: None,
                refresh_token: Some(refresh_token.to_owned()),
            })
            .await
        }

        /// #628 M2: Sign out in the web app revokes its grant at the
        /// issuer (RFC 7009). Its refresh token mints nothing more, and
        /// its access token is refused at `whoami` and the org list. The
        /// issuer session it signed in from stays, so other apps signed in
        /// from it stay signed in.
        // r[verify auth.oidc.revocation]
        #[tokio::test]
        async fn revoking_a_web_sign_in_ends_its_refresh_and_access_tokens() {
            let (auth, bundle, web) = signed_in_with_refresh().await;
            let refresh = web.refresh_token.clone().expect("offline_access");
            let whoami = |token: &str| auth_proto::AuthService::whoami(&auth, token.to_owned());
            assert!(whoami(&web.access_token).await.is_ok());

            // Another client's revocation of it is refused, and changes nothing.
            assert!(
                auth.revoke_oidc_token(crate::RevokeOidcToken {
                    token: refresh.clone(),
                    client_id: "elsewhere".into(),
                    client_secret: None,
                })
                .await
                .is_err()
            );
            assert!(whoami(&web.access_token).await.is_ok());

            auth.revoke_oidc_token(crate::RevokeOidcToken {
                token: refresh.clone(),
                client_id: "architect".into(),
                client_secret: None,
            })
            .await
            .expect("revoke");
            assert!(
                refreshed(&auth, &refresh).await.is_err(),
                "refreshed after revoke"
            );
            assert!(
                whoami(&web.access_token).await.is_err(),
                "access token outlived revoke"
            );
            assert!(
                auth.list_organizations(ListOrganizations {
                    session_token: web.access_token.clone(),
                })
                .await
                .is_err()
            );
            assert!(
                whoami(&bundle.token).await.is_ok(),
                "the issuer session stays"
            );
            // Again, or an unknown token: not an error (RFC 7009 2.2).
            for token in [refresh.clone(), "not-a-token".to_owned()] {
                auth.revoke_oidc_token(crate::RevokeOidcToken {
                    token,
                    client_id: "architect".into(),
                    client_secret: None,
                })
                .await
                .expect("revoking a dead token");
            }

            // Revoking by the access token (no refresh token kept) ends the
            // grant as well.
            let (auth, _, web) = signed_in_with_refresh().await;
            auth.revoke_oidc_token(crate::RevokeOidcToken {
                token: web.access_token.clone(),
                client_id: "architect".into(),
                client_secret: None,
            })
            .await
            .expect("revoke");
            assert!(
                auth_proto::AuthService::whoami(&auth, web.access_token.clone())
                    .await
                    .is_err()
            );
            assert!(
                refreshed(&auth, &web.refresh_token.expect("offline_access"))
                    .await
                    .is_err()
            );
        }

        /// #628 M2, N1: a rotating client's refresh token is single use.
        /// Presented again within a few seconds (two tabs renewing
        /// together, a response lost on the way) it answers the same
        /// successor, so the chain does not fork and no one is signed out;
        /// presented again later, someone holds a copy, and the whole
        /// sign-in is revoked.
        // r[verify auth.oidc.refresh-rotation]
        #[tokio::test]
        async fn a_refresh_token_rotates_and_a_reused_one_revokes_its_grant() {
            let (auth, _, web) = signed_in_with_refresh().await;
            let first = web.refresh_token.clone().expect("offline_access");
            let second = refreshed(&auth, &first).await.expect("refresh");
            let second_refresh = second.refresh_token.clone().expect("rotated");
            assert_ne!(second_refresh, first);
            // Within the grace: the same successor, nothing revoked.
            let again = refreshed(&auth, &first)
                .await
                .expect("a retry within the grace");
            assert_eq!(
                again.refresh_token.as_deref(),
                Some(second_refresh.as_str()),
                "a retry forked the chain"
            );
            let third = refreshed(&auth, &second_refresh)
                .await
                .expect("the new token works");
            assert!(
                auth_proto::AuthService::whoami(&auth, third.access_token.clone())
                    .await
                    .is_ok()
            );

            // The used token presented again, past the grace.
            auth.storage.lapse_refresh_grace();
            assert!(refreshed(&auth, &first).await.is_err());
            // Every token of the sign-in is dead: the newest refresh token
            // and the access token minted with it, at userinfo too (N6).
            assert!(
                refreshed(&auth, &third.refresh_token.expect("rotated"))
                    .await
                    .is_err(),
                "the sign-in survived a reused refresh token"
            );
            assert!(
                auth_proto::AuthService::whoami(&auth, third.access_token.clone())
                    .await
                    .is_err()
            );
            assert!(
                auth.get_oidc_user_info(GetOidcUserInfo {
                    access_token: third.access_token,
                })
                .await
                .is_err(),
                "userinfo answered a revoked sign-in's access token"
            );
        }

        /// #628 R4: revoking a sign-in that is revoked already, and reusing
        /// one of its rotated refresh tokens past the grace, write no new
        /// record: one mark per sign-in, however often it is asked. A mark
        /// written sweeps the verifications that have expired.
        #[tokio::test]
        async fn a_revoked_sign_in_writes_one_mark_and_expired_records_are_swept() {
            let (auth, _, web) = signed_in_with_refresh().await;
            let first = web.refresh_token.clone().expect("offline_access");
            refreshed(&auth, &first).await.expect("rotated once");
            let revoke = |token: String| {
                auth.revoke_oidc_token(crate::RevokeOidcToken {
                    token,
                    client_id: "architect".into(),
                    client_secret: None,
                })
            };
            let marks = || auth.storage.verifications_named("oidc-grant-revoked:");
            revoke(web.access_token.clone()).await.expect("revoke");
            assert_eq!(marks(), 1);
            for _ in 0..3 {
                revoke(web.access_token.clone())
                    .await
                    .expect("revoke again");
            }
            auth.storage.lapse_refresh_grace();
            for _ in 0..3 {
                assert!(refreshed(&auth, &first).await.is_err());
            }
            assert_eq!(marks(), 1, "a revoked sign-in wrote another mark");

            // Once everything has expired (the mark too), the next mark
            // written sweeps it all: what is left is that mark alone.
            auth.storage.expire_verifications();
            assert!(auth.storage.verifications_named("") > 1);
            revoke(first).await.expect("revoke once its mark expired");
            assert_eq!(marks(), 1);
            assert_eq!(
                auth.storage.verifications_named(""),
                1,
                "expired records were not swept"
            );
        }

        /// N7: a client that has not opted in to rotation (Task's `task`,
        /// which treats any refused refresh as a sign-out) keeps a
        /// reusable refresh token, as before.
        #[tokio::test]
        async fn a_client_without_rotation_keeps_its_refresh_token() {
            let (mut auth, _, web) = signed_in_with_refresh().await;
            auth.config.oidc.clients[0].rotate_refresh_tokens = false;
            let token = web.refresh_token.expect("offline_access");
            for _ in 0..3 {
                refreshed(&auth, &token)
                    .await
                    .expect("the same refresh token, again");
                // Presented again past any reuse grace: still taken.
                auth.storage.lapse_refresh_grace();
            }
        }

        /// `n` refreshes of `token` at once, released together.
        async fn refresh_in_parallel<S: AuthStorage>(
            auth: &Arc<ArchitectAuth<S>>,
            token: &str,
            n: usize,
        ) -> Vec<Result<crate::OidcTokenResponse, AuthFlowError>> {
            let start = Arc::new(tokio::sync::Barrier::new(n));
            let tasks: Vec<_> = (0..n)
                .map(|_| {
                    let (auth, token, start) = (auth.clone(), token.to_owned(), start.clone());
                    tokio::spawn(async move {
                        start.wait().await;
                        refreshed(&auth, &token).await
                    })
                })
                .collect();
            let mut answers = Vec::with_capacity(n);
            for task in tasks {
                answers.push(task.await.expect("refresh task"));
            }
            answers
        }

        /// The distinct refresh tokens `answers` gave.
        fn successors(
            answers: &[Result<crate::OidcTokenResponse, AuthFlowError>],
        ) -> std::collections::HashSet<String> {
            answers
                .iter()
                .filter_map(|answer| answer.as_ref().ok())
                .map(|tokens| tokens.refresh_token.clone().expect("rotated"))
                .collect()
        }

        /// N1: one refresh token refreshed 32 times at once (the review's
        /// scenario: a thief racing the owner, or many tabs). Every answer
        /// is the same successor: the chain never forks.
        async fn one_token_refreshed_in_parallel_answers_one_successor<S: AuthStorage>(storage: S) {
            let (auth, _, web) = signed_in_with_refresh_on(storage).await;
            let auth = Arc::new(auth);
            let first = web.refresh_token.expect("offline_access");
            let answers = refresh_in_parallel(&auth, &first, 32).await;
            let refused: Vec<_> = answers.iter().filter_map(|a| a.as_ref().err()).collect();
            assert!(refused.is_empty(), "refused within the grace: {refused:?}");
            let successors = successors(&answers);
            assert_eq!(
                successors.len(),
                1,
                "the chain forked: {}",
                successors.len()
            );
            let successor = successors.into_iter().next().expect("one");
            refreshed(&auth, &successor)
                .await
                .expect("the successor refreshes");
        }

        /// N1: many rounds of parallel refreshes, then a revoke while yet
        /// another round is in flight: every refresh token and every
        /// access token the sign-in ever answered is dead, at refresh,
        /// `whoami`, the org list and userinfo. The issuer session stays.
        async fn every_chain_dies_with_its_sign_in<S: AuthStorage>(storage: S) {
            let (auth, bundle, web) = signed_in_with_refresh_on(storage).await;
            let auth = Arc::new(auth);
            let first = web.refresh_token.clone().expect("offline_access");
            let mut refresh_tokens = vec![first.clone()];
            let mut access_tokens = vec![web.access_token.clone()];
            let mut newest = first.clone();
            for round in 0..6 {
                let answers = refresh_in_parallel(&auth, &newest, 8).await;
                let successors = successors(&answers);
                assert_eq!(successors.len(), 1, "round {round} forked the chain");
                access_tokens.extend(answers.into_iter().flatten().map(|t| t.access_token));
                newest = successors.into_iter().next().expect("one");
                refresh_tokens.push(newest.clone());
            }

            let racing = tokio::spawn({
                let (auth, newest) = (auth.clone(), newest.clone());
                async move { refresh_in_parallel(&auth, &newest, 8).await }
            });
            auth.revoke_oidc_token(crate::RevokeOidcToken {
                token: first,
                client_id: "architect".into(),
                client_secret: None,
            })
            .await
            .expect("revoke");
            for tokens in racing.await.expect("racing round").into_iter().flatten() {
                refresh_tokens.extend(tokens.refresh_token);
                access_tokens.push(tokens.access_token);
            }

            for token in &refresh_tokens {
                assert!(
                    refreshed(&auth, token).await.is_err(),
                    "a chain outlived the revoke"
                );
            }
            for token in &access_tokens {
                assert!(
                    auth_proto::AuthService::whoami(&*auth, token.clone())
                        .await
                        .is_err(),
                    "an access token outlived the revoke"
                );
                assert!(
                    auth.list_organizations(ListOrganizations {
                        session_token: token.clone(),
                    })
                    .await
                    .is_err()
                );
                assert!(
                    auth.get_oidc_user_info(GetOidcUserInfo {
                        access_token: token.clone(),
                    })
                    .await
                    .is_err(),
                    "userinfo answered a revoked sign-in"
                );
            }
            assert!(
                auth_proto::AuthService::whoami(&*auth, bundle.token)
                    .await
                    .is_ok(),
                "the issuer session stays"
            );
        }

        // r[verify auth.oidc.refresh-rotation]
        #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
        async fn parallel_refreshes_answer_one_successor_in_memory() {
            one_token_refreshed_in_parallel_answers_one_successor(MemoryStorage::default()).await;
        }

        // r[verify auth.oidc.revocation]
        #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
        async fn a_revoke_ends_every_chain_in_memory() {
            every_chain_dies_with_its_sign_in(MemoryStorage::default()).await;
        }

        #[cfg(feature = "backend-db")]
        async fn sqlite_storage() -> crate::backend_db::AuthSeaOrmStorage {
            use sea_orm_migration::MigratorTrait;
            let db = sea_orm::Database::connect("sqlite::memory:")
                .await
                .expect("sqlite");
            crate::backend_db::Migrator::up(&db, None)
                .await
                .expect("migrate");
            crate::backend_db::AuthSeaOrmStorage::new(db)
        }

        // r[verify auth.oidc.refresh-rotation]
        #[cfg(feature = "backend-db")]
        #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
        async fn parallel_refreshes_answer_one_successor_in_sql() {
            one_token_refreshed_in_parallel_answers_one_successor(sqlite_storage().await).await;
        }

        // r[verify auth.oidc.revocation]
        #[cfg(feature = "backend-db")]
        #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
        async fn a_revoke_ends_every_chain_in_sql() {
            every_chain_dies_with_its_sign_in(sqlite_storage().await).await;
        }

        fn auth_with_oauth_proxy() -> ArchitectAuth<MemoryStorage> {
            ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://preview.example.com")
                .oauth_proxy_current_url("https://preview.example.com")
                .oauth_proxy_production_url("https://auth.example.com")
                .oauth_proxy_allowed_redirect_origin("https://preview.example.com")
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth")
        }

        fn auth_with_one_tap(disable_signup: bool) -> ArchitectAuth<MemoryStorage> {
            ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .one_tap_client_id("google-client")
                .one_tap_disable_signup(disable_signup)
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth")
        }

        fn one_tap_id_token(
            email: &str,
            email_verified: bool,
            sub: &str,
            audience: &str,
        ) -> String {
            // Before 1970 (or on a 32-bit target after 2038) the `as`
            // cast wrapped to an absurd `iat`; clamp instead.
            let now = usize::try_from(Utc::now().timestamp()).unwrap_or(0);
            let claims = serde_json::json!({
                "iss": "https://accounts.google.com",
                "aud": audience,
                "sub": sub,
                "email": email,
                "email_verified": email_verified,
                "name": "One Tap User",
                "picture": "https://example.com/photo.jpg",
                "iat": now,
                "exp": now + 300,
            });
            jsonwebtoken::encode(
                &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
                &claims,
                &jsonwebtoken::EncodingKey::from_secret(b"a-secret-at-least-32-bytes-long!!"),
            )
            .expect("sign one tap id token")
        }

        // r[verify auth.email.signup.enabled]
        // r[verify auth.email.email-normalization]
        // r[verify auth.email.email-unique]
        // r[verify auth.email.password-never-returned]
        // r[verify auth.email.signin.success]
        // r[verify auth.sessions.ttl]
        // r[verify auth.sessions.context]
        // r[verify auth.core.timestamps]
        #[tokio::test]
        async fn signup_creates_user_account_and_session() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "User@Example.COM".into(),
                    password: "correct horse battery staple".into(),
                    name: Some("User".into()),
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("test".into()),
                })
                .await
                .expect("create user");

            assert_eq!(bundle.user.email.as_deref(), Some("User@example.com"));
            assert_eq!(bundle.session.ip_address.as_deref(), Some("127.0.0.1"));
            assert_eq!(bundle.session.user_agent.as_deref(), Some("test"));
            assert!(!bundle.token.is_empty());
            assert_ne!(bundle.session.token_hash, bundle.token);

            let password_hash = auth
                .storage
                .inner
                .lock()
                .expect("lock memory storage")
                .accounts_by_user
                .get(&bundle.user.id)
                .and_then(|accounts| {
                    accounts
                        .iter()
                        .find(|account| account.provider_id == super::PASSWORD_PROVIDER_ID)
                })
                .and_then(|account| account.password_hash.clone())
                .expect("password hash");
            assert_ne!(password_hash, "correct horse battery staple");

            let duplicate = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "User@example.com".into(),
                    password: "another password".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(duplicate, Err(AuthFlowError::InvalidInput(_))));

            let signin = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "User@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in");
            assert_eq!(signin.user.id, bundle.user.id);
        }

        // r[verify auth.captcha.verify]
        // r[verify auth.captcha.providers]
        // r[verify auth.captcha.signup-hook]
        // r[verify auth.captcha.errors]
        #[tokio::test]
        async fn captcha_protects_signup_with_test_provider() {
            let auth = auth_with_signup_captcha();

            let missing = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "missing-captcha@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(missing, Err(AuthFlowError::PermissionDenied)));

            let failed = auth
                .verify_captcha(VerifyCaptcha {
                    flow: CaptchaFlow::SignUp,
                    token: Some("wrong".into()),
                })
                .await;
            assert!(matches!(failed, Err(AuthFlowError::PermissionDenied)));

            auth.verify_captcha(VerifyCaptcha {
                flow: CaptchaFlow::SignUp,
                token: Some("captcha-ok".into()),
            })
            .await
            .expect("verify captcha");

            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "captcha@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: Some(
                        r#"{"_captcha_token":"captcha-ok","source":"test"}"#.into(),
                    ),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create captcha-protected user");
            let metadata = serde_json::from_str::<serde_json::Value>(&bundle.user.metadata_json)
                .expect("stored metadata");
            assert_eq!(metadata["source"], "test");
            assert!(metadata.get("_captcha_token").is_none());
        }

        // r[verify auth.email.signin.invalid-generic]
        #[tokio::test]
        async fn signin_rejects_unknown_and_wrong_password_generically() {
            let auth = auth();
            let unknown = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "missing@example.com".into(),
                    password: "wrong".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(unknown, Err(AuthFlowError::InvalidCredentials)));
        }

        // r[verify auth.email.signup.disabled]
        #[tokio::test]
        async fn email_password_disabled_rejects_signup_and_signin() {
            let auth = auth_with_config(false, false);
            let signup = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(signup, Err(AuthFlowError::PermissionDenied)));

            let signin = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(signin, Err(AuthFlowError::PermissionDenied)));
            assert_eq!(auth.storage.inner.lock().expect("lock").users.len(), 0);
        }

        // r[verify auth.email.signin.verification-required]
        #[tokio::test]
        async fn signin_requires_verified_email_when_configured() {
            let auth = auth_with_config(true, true);
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            auth.sign_out(SignOut {
                token: bundle.token,
            })
            .await
            .expect("sign out initial session");

            let unverified = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(
                unverified,
                Err(AuthFlowError::VerificationRequired)
            ));

            auth.storage.proven(&bundle.user);
            auth.sign_in_email_password(SignInEmailPassword {
                email: "user@example.com".into(),
                password: "correct horse battery staple".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("verified sign in");
        }

        // r[verify auth.core.server-authoritative]
        // r[verify auth.sessions.current.valid]
        // r[verify auth.sessions.current.missing]
        // r[verify auth.sessions.current.expired]
        // r[verify auth.sessions.signout]
        // r[verify auth.sessions.signout-idempotence]
        #[tokio::test]
        async fn current_session_and_signout_round_trip() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let current = auth
                .current_session(CurrentSession {
                    token: bundle.token.clone(),
                })
                .await
                .expect("current session");
            assert_eq!(current.user.id, bundle.user.id);

            let missing = auth
                .current_session(CurrentSession {
                    token: "missing".into(),
                })
                .await;
            assert!(matches!(missing, Err(AuthFlowError::InvalidCredentials)));

            auth.sign_out(SignOut {
                token: bundle.token.clone(),
            })
            .await
            .expect("sign out");
            auth.sign_out(SignOut {
                token: "unknown".into(),
            })
            .await
            .expect("unknown signout is idempotent");

            let after_signout = auth
                .current_session(CurrentSession {
                    token: bundle.token,
                })
                .await;
            assert!(matches!(after_signout, Err(AuthFlowError::SessionExpired)));
        }

        #[derive(Clone, Debug, PartialEq, Eq)]
        struct ExampleCustomSession {
            display_name: String,
            active_org: Option<Uuid>,
        }

        struct ExampleCustomSessionEnricher;

        impl CustomSessionEnricher for ExampleCustomSessionEnricher {
            type Output = ExampleCustomSession;

            fn enrich_session<'a>(
                &'a self,
                bundle: &'a AuthSessionBundle,
            ) -> Pin<Box<dyn Future<Output = Result<Self::Output, AuthFlowError>> + Send + 'a>>
            {
                Box::pin(async move {
                    Ok(ExampleCustomSession {
                        display_name: bundle
                            .user
                            .name
                            .clone()
                            .unwrap_or_else(|| "Anonymous".into()),
                        active_org: bundle.session.active_organization_id,
                    })
                })
            }
        }

        // r[verify auth.custom-session.typed-hook]
        // r[verify auth.custom-session.backcompat]
        #[tokio::test]
        async fn custom_session_enrichment_preserves_standard_session_envelope() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "custom-session@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: Some("Custom User".into()),
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let custom = auth
                .current_custom_session(
                    CurrentSession {
                        token: bundle.token.clone(),
                    },
                    &ExampleCustomSessionEnricher,
                )
                .await
                .expect("custom session");

            assert_eq!(custom.user.id, bundle.user.id);
            assert_eq!(custom.session.id, bundle.session.id);
            assert_eq!(custom.token, bundle.token);
            assert_eq!(
                custom.custom,
                ExampleCustomSession {
                    display_name: "Custom User".into(),
                    active_org: None,
                }
            );
        }

        // r[verify auth.sessions.list]
        // r[verify auth.sessions.revoke]
        // r[verify auth.sessions.revoke-other]
        #[tokio::test]
        async fn list_and_revoke_sessions_are_user_scoped() {
            let auth = auth();
            let first = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let second = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("second session");
            let other = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "other@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("other user");

            let sessions = auth
                .list_sessions(ListSessions {
                    session_token: first.token.clone(),
                })
                .await
                .expect("list sessions");
            assert_eq!(sessions.len(), 2);
            assert!(
                sessions
                    .iter()
                    .all(|session| session.user_id == first.user.id)
            );

            let cross_user_revoke = auth
                .revoke_session(RevokeSession {
                    session_token: first.token.clone(),
                    session_id: other.session.id,
                })
                .await;
            assert!(matches!(
                cross_user_revoke,
                Err(AuthFlowError::PermissionDenied)
            ));

            auth.revoke_session(RevokeSession {
                session_token: first.token.clone(),
                session_id: second.session.id,
            })
            .await
            .expect("revoke owned session");
            let second_after_revoke = auth
                .current_session(CurrentSession {
                    token: second.token,
                })
                .await;
            assert!(matches!(
                second_after_revoke,
                Err(AuthFlowError::SessionExpired)
            ));

            let third = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("third session");
            auth.revoke_other_sessions(RevokeOtherSessions {
                session_token: first.token.clone(),
            })
            .await
            .expect("revoke other sessions");
            auth.current_session(CurrentSession { token: first.token })
                .await
                .expect("current preserved");
            let third_after_revoke = auth
                .current_session(CurrentSession { token: third.token })
                .await;
            assert!(matches!(
                third_after_revoke,
                Err(AuthFlowError::SessionExpired)
            ));
        }

        // r[verify auth.account.list]
        // r[verify auth.user.delete]
        #[tokio::test]
        async fn account_listing_and_delete_user_are_user_scoped() {
            let auth = auth();
            let user = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let other = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "other@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create other user");

            let accounts = auth
                .list_accounts(ListAccounts {
                    session_token: user.token.clone(),
                })
                .await
                .expect("list accounts");
            assert_eq!(accounts.len(), 1);
            assert_eq!(accounts[0].user_id, user.user.id);

            auth.delete_user(DeleteUser {
                session_token: user.token.clone(),
            })
            .await
            .expect("delete user");
            assert!(
                auth.storage
                    .find_user_by_id(user.user.id)
                    .await
                    .expect("find deleted user")
                    .is_none()
            );
            assert!(
                auth.current_session(CurrentSession { token: user.token })
                    .await
                    .is_err()
            );
            auth.current_session(CurrentSession { token: other.token })
                .await
                .expect("other user remains signed in");
        }

        // r[verify auth.core.metadata-json]
        // r[verify auth.password.strength-policy]
        #[tokio::test]
        async fn signup_rejects_invalid_metadata_json() {
            let auth = auth();
            let result = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: Some("not json".into()),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(result, Err(AuthFlowError::InvalidInput(_))));

            let weak_password = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "weak@example.com".into(),
                    password: "short".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(weak_password, Err(AuthFlowError::InvalidInput(_))));
        }

        // r[verify auth.additional-fields.persist]
        // r[verify auth.additional-fields.returned]
        // r[verify auth.additional-fields.hidden-metadata]
        // r[verify auth.additional-fields.schema]
        #[tokio::test]
        async fn additional_fields_validate_project_and_hide_metadata() {
            let auth = auth();
            let fields = vec![
                AdditionalFieldSpec {
                    name: "plan",
                    field_type: AdditionalFieldType::String,
                    required: true,
                    input: true,
                    returned: true,
                    default_json: None,
                },
                AdditionalFieldSpec {
                    name: "internal_note",
                    field_type: AdditionalFieldType::String,
                    required: false,
                    input: true,
                    returned: false,
                    default_json: None,
                },
                AdditionalFieldSpec {
                    name: "beta",
                    field_type: AdditionalFieldType::Boolean,
                    required: false,
                    input: true,
                    returned: true,
                    default_json: Some("false"),
                },
            ];

            crate::flows::additional_fields::validate_additional_metadata(
                Some(r#"{"plan":"pro","internal_note":"secret"}"#),
                &fields,
            )
            .expect("valid additional metadata");
            let invalid = crate::flows::additional_fields::validate_additional_metadata(
                Some(r#"{"internal_note":"secret"}"#),
                &fields,
            );
            assert!(matches!(invalid, Err(AuthFlowError::InvalidInput(_))));

            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "additional-fields@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: Some(r#"{"plan":"pro","internal_note":"secret"}"#.into()),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user with additional metadata");

            let view = crate::flows::additional_fields::project_user_additional_fields(
                &bundle.user,
                &fields,
            )
            .expect("project additional fields");
            assert_eq!(view.fields["plan"], "pro");
            assert_eq!(view.fields["beta"], false);
            assert!(view.fields.get("internal_note").is_none());

            let schema = auth.additional_fields_schema(&AdditionalFieldsConfig {
                user: fields.clone(),
                session: vec![],
                account: vec![],
            });
            assert_eq!(schema.user.len(), 3);
            assert!(schema.user.iter().any(|field| !field.returned));
        }

        // r[verify auth.hibp.range-check]
        // r[verify auth.hibp.reject-breached]
        // r[verify auth.hibp.failure-policy]
        // r[verify auth.hibp.password-hooks]
        #[tokio::test]
        async fn haveibeenpwned_rejects_breached_passwords_and_honors_failure_policy() {
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .breached_password_provider(BreachedPasswordProvider::Test {
                    breached_passwords: vec!["correct horse battery staple".into()],
                })
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let check = auth
                .check_password_breach(CheckPasswordBreach {
                    password: "correct horse battery staple".into(),
                })
                .await
                .expect("check breach");
            assert!(check.breached);
            assert_eq!(check.count, 1);
            assert_eq!(check.prefix.len(), 5);

            let signup = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "breached@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(signup, Err(AuthFlowError::InvalidInput(_))));

            let clean = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "clean@example.com".into(),
                    password: "not breached password".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create clean user");
            let change = auth
                .change_password(ChangePassword {
                    session_token: clean.token.clone(),
                    current_password: "not breached password".into(),
                    new_password: "correct horse battery staple".into(),
                })
                .await;
            assert!(matches!(change, Err(AuthFlowError::InvalidInput(_))));

            let deny = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .breached_password_provider(BreachedPasswordProvider::Unavailable)
                .breached_password_failure_policy(BreachedPasswordFailurePolicy::Deny)
                .storage(MemoryStorage::default())
                .build()
                .expect("build deny auth");
            let denied = deny
                .check_password_breach(CheckPasswordBreach {
                    password: "any password".into(),
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));

            let allow = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .breached_password_provider(BreachedPasswordProvider::Unavailable)
                .breached_password_failure_policy(BreachedPasswordFailurePolicy::Allow)
                .storage(MemoryStorage::default())
                .build()
                .expect("build allow auth");
            let allowed = allow
                .check_password_breach(CheckPasswordBreach {
                    password: "any password".into(),
                })
                .await
                .expect("allow unavailable provider");
            assert!(!allowed.breached);
        }

        // r[verify auth.username.validation]
        // r[verify auth.username.reserved]
        // r[verify auth.username.unique]
        // r[verify auth.username.case-insensitive]
        // r[verify auth.username.signin]
        // r[verify auth.username.update]
        #[tokio::test]
        async fn username_signup_signin_update_and_policy_are_enforced() {
            let auth = auth();
            let first = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "username-one@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: Some("Cool_User".into()),
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user with username");
            assert_eq!(first.user.username.as_deref(), Some("cool_user"));
            assert_eq!(first.user.display_username.as_deref(), Some("Cool_User"));

            let signed_in = auth
                .sign_in_username(SignInUsername {
                    username: "COOL_USER".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: Some("username-test".into()),
                })
                .await
                .expect("sign in by case-insensitive username");
            assert_eq!(signed_in.user.id, first.user.id);
            assert_eq!(
                signed_in.session.user_agent.as_deref(),
                Some("username-test")
            );
            assert_last_login_method(&auth, &signed_in.token, Some("username")).await;

            let wrong_password = auth
                .sign_in_username(SignInUsername {
                    username: "cool_user".into(),
                    password: "wrong password".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(
                wrong_password,
                Err(AuthFlowError::InvalidCredentials)
            ));

            let duplicate = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "username-two@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: Some("COOL_USER".into()),
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(duplicate, Err(AuthFlowError::InvalidInput(_))));

            for invalid in ["ad", "root", "has-dash", "space name"] {
                let result = auth
                    .update_username(UpdateUsername {
                        session_token: first.token.clone(),
                        username: invalid.into(),
                        display_username: None,
                    })
                    .await;
                assert!(matches!(result, Err(AuthFlowError::InvalidInput(_))));
            }

            let second = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "username-three@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: Some("third_user".into()),
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create second username");
            let duplicate_update = auth
                .update_username(UpdateUsername {
                    session_token: second.token.clone(),
                    username: "cool_user".into(),
                    display_username: None,
                })
                .await;
            assert!(matches!(
                duplicate_update,
                Err(AuthFlowError::InvalidInput(_))
            ));

            let updated = auth
                .update_username(UpdateUsername {
                    session_token: first.token.clone(),
                    username: "New_Name".into(),
                    display_username: Some("New Name".into()),
                })
                .await
                .expect("update username");
            assert_eq!(updated.username.as_deref(), Some("new_name"));
            assert_eq!(updated.display_username.as_deref(), Some("New Name"));
            auth.sign_in_username(SignInUsername {
                username: "cool_user".into(),
                password: "correct horse battery staple".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect_err("old username no longer signs in");
            auth.sign_in_username(SignInUsername {
                username: "new_name".into(),
                password: "correct horse battery staple".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("new username signs in");
        }

        // r[verify auth.password.change.requires-current]
        // r[verify auth.password.change-invalidates]
        // r[verify auth.password.strength-policy]
        // ── email migration ────────────────────────────────────────

        // Not a test: a helper. Named so it can't be mistaken for one.
        async fn seed_user_with_email(email: &str) -> (ArchitectAuth<MemoryStorage>, Uuid) {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: email.into(),
                    password: "correct horse battery staple".into(),
                    name: Some("Seed".into()),
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let id = bundle.user.id;
            (auth, id)
        }

        #[tokio::test]
        async fn migrating_an_email_keeps_the_user_id() {
            // THE property. The id is what tasks, timers, sessions and
            // authorship are keyed on, so a rename must not mint a new
            // account — doing that would orphan everything silently.
            let (auth, id) = seed_user_with_email("old@example.com").await;
            let moved = auth
                .migrate_user_email(MigrateUserEmail {
                    user_id: id,
                    new_email: "new@example.com".into(),
                    changed_by: None,
                    reason: None,
                })
                .await
                .expect("migrate");
            assert_eq!(moved.id, id, "migration must not change the user id");
            assert_eq!(moved.email.as_deref(), Some("new@example.com"));
        }

        #[tokio::test]
        async fn migration_records_the_trail() {
            let (auth, id) = seed_user_with_email("first@example.com").await;
            for (to, why) in [
                ("second@example.com", "domain move"),
                ("third@example.com", "consolidating"),
            ] {
                auth.migrate_user_email(MigrateUserEmail {
                    user_id: id,
                    new_email: to.into(),
                    changed_by: Some(id),
                    reason: Some(why.into()),
                })
                .await
                .expect("migrate");
            }

            let history = auth.list_email_history(id).await.expect("history");
            assert_eq!(history.len(), 2, "one row per change: {history:?}");
            // Oldest first, and each row links the pair it moved between,
            // so the chain reads end to end.
            assert_eq!(
                history[0].previous_email.as_deref(),
                Some("first@example.com")
            );
            assert_eq!(history[0].new_email, "second@example.com");
            assert_eq!(history[0].reason.as_deref(), Some("domain move"));
            assert_eq!(
                history[1].previous_email.as_deref(),
                Some("second@example.com")
            );
            assert_eq!(history[1].new_email, "third@example.com");
        }

        #[tokio::test]
        async fn a_migrated_address_is_still_resolvable() {
            // The reason the trail exists: after a migration, "who was
            // old@example.com?" must still have an answer.
            let (auth, id) = seed_user_with_email("old@example.com").await;
            auth.migrate_user_email(MigrateUserEmail {
                user_id: id,
                new_email: "new@example.com".into(),
                changed_by: None,
                reason: None,
            })
            .await
            .expect("migrate");

            let found = auth
                .find_user_by_previous_email("old@example.com")
                .await
                .expect("lookup")
                .expect("the old address should still resolve");
            assert_eq!(found.id, id);
            assert_eq!(found.email.as_deref(), Some("new@example.com"));
        }

        #[tokio::test]
        async fn migration_refuses_an_address_another_account_holds() {
            let (auth, id) = seed_user_with_email("mine@example.com").await;
            auth.create_email_password_user(CreateEmailPasswordUser {
                email: "taken@example.com".into(),
                password: "correct horse battery staple".into(),
                name: None,
                username: None,
                image: None,
                metadata_json: None,
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("second user");

            let clash = auth
                .migrate_user_email(MigrateUserEmail {
                    user_id: id,
                    new_email: "taken@example.com".into(),
                    changed_by: None,
                    reason: None,
                })
                .await;
            assert!(
                clash.is_err(),
                "must not collide two accounts onto one address"
            );
            assert!(
                auth.list_email_history(id)
                    .await
                    .expect("history")
                    .is_empty(),
                "a refused migration must not leave a row in the trail"
            );
        }

        #[tokio::test]
        async fn migrating_to_the_same_address_is_a_no_op() {
            // Re-running a bulk migration should be safe, and must not
            // append a row claiming a change that didn't happen.
            let (auth, id) = seed_user_with_email("same@example.com").await;
            let again = auth
                .migrate_user_email(MigrateUserEmail {
                    user_id: id,
                    new_email: "same@example.com".into(),
                    changed_by: None,
                    reason: None,
                })
                .await
                .expect("no-op migrate");
            assert_eq!(again.id, id);
            assert!(
                auth.list_email_history(id)
                    .await
                    .expect("history")
                    .is_empty()
            );
        }

        #[tokio::test]
        async fn migration_resets_verification() {
            // The new address hasn't been proven to belong to anyone;
            // inheriting the old one's verified flag would be a lie the
            // rest of the system trusts.
            let (auth, id) = seed_user_with_email("old@example.com").await;
            let moved = auth
                .migrate_user_email(MigrateUserEmail {
                    user_id: id,
                    new_email: "new@example.com".into(),
                    changed_by: None,
                    reason: None,
                })
                .await
                .expect("migrate");
            assert!(!moved.email_verified);
        }

        #[tokio::test]
        async fn self_service_change_email_also_records() {
            // Every path that changes an address appends, or the trail is
            // "whatever remembered to write" rather than a record.
            let (auth, id) = seed_user_with_email("self@example.com").await;
            let signed_in = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "self@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in");
            auth.confirm_session(&signed_in.token, "correct horse battery staple")
                .await
                .expect("confirm");
            auth.change_email(ChangeEmail {
                session_token: signed_in.token,
                new_email: "self-new@example.com".into(),
            })
            .await
            .expect("change email");

            let history = auth.list_email_history(id).await.expect("history");
            assert_eq!(history.len(), 1);
            assert_eq!(
                history[0].previous_email.as_deref(),
                Some("self@example.com")
            );
            assert_eq!(
                history[0].changed_by, None,
                "self-service changes record no operator"
            );
        }

        #[tokio::test]
        async fn change_password_requires_current_password() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let wrong = auth
                .change_password(ChangePassword {
                    session_token: bundle.token.clone(),
                    current_password: "wrong".into(),
                    new_password: "new correct horse battery staple".into(),
                })
                .await;
            assert!(matches!(wrong, Err(AuthFlowError::InvalidCredentials)));

            let weak = auth
                .change_password(ChangePassword {
                    session_token: bundle.token.clone(),
                    current_password: "correct horse battery staple".into(),
                    new_password: "short".into(),
                })
                .await;
            assert!(matches!(weak, Err(AuthFlowError::InvalidInput(_))));

            auth.change_password(ChangePassword {
                session_token: bundle.token.clone(),
                current_password: "correct horse battery staple".into(),
                new_password: "new correct horse battery staple".into(),
            })
            .await
            .expect("change password");
            assert!(matches!(
                auth.current_session(CurrentSession {
                    token: bundle.token
                })
                .await,
                Err(AuthFlowError::SessionExpired)
            ));

            let old = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(old, Err(AuthFlowError::InvalidCredentials)));

            auth.sign_in_email_password(SignInEmailPassword {
                email: "user@example.com".into(),
                password: "new correct horse battery staple".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("new password works");
        }

        // r[verify auth.password.reset-token-random]
        // r[verify auth.password.reset-token-hash]
        // r[verify auth.password.reset-expiry]
        // r[verify auth.password.reset-single-use]
        // r[verify auth.password.reset-generic-response]
        // r[verify auth.password.strength-policy]
        #[tokio::test]
        async fn password_reset_uses_single_use_hashed_token() {
            let auth = auth();
            auth.create_email_password_user(CreateEmailPasswordUser {
                email: "user@example.com".into(),
                password: "correct horse battery staple".into(),
                name: None,
                username: None,
                image: None,
                metadata_json: None,
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("create user");

            let known = auth
                .request_password_reset(RequestPasswordReset {
                    email: "user@example.com".into(),
                })
                .await
                .expect("request reset");
            let unknown = auth
                .request_password_reset(RequestPasswordReset {
                    email: "missing@example.com".into(),
                })
                .await
                .expect("unknown reset request has same response shape");
            assert!(!known.token.is_empty());
            assert!(!unknown.token.is_empty());
            assert_ne!(known.token, unknown.token);

            let stored = auth
                .storage
                .inner
                .lock()
                .expect("lock memory storage")
                .verifications
                .values()
                .find(|verification| verification.identifier == known.identifier)
                .cloned()
                .expect("stored verification");
            assert_ne!(stored.value_hash, known.token);

            let weak = auth
                .complete_password_reset(CompletePasswordReset {
                    email: "user@example.com".into(),
                    token: known.token.clone(),
                    new_password: "short".into(),
                })
                .await;
            assert!(matches!(weak, Err(AuthFlowError::InvalidInput(_))));

            auth.complete_password_reset(CompletePasswordReset {
                email: "user@example.com".into(),
                token: known.token.clone(),
                new_password: "new correct horse battery staple".into(),
            })
            .await
            .expect("complete reset");

            let reused = auth
                .complete_password_reset(CompletePasswordReset {
                    email: "user@example.com".into(),
                    token: known.token,
                    new_password: "another password".into(),
                })
                .await;
            assert!(matches!(reused, Err(AuthFlowError::InvalidCredentials)));

            auth.sign_in_email_password(SignInEmailPassword {
                email: "user@example.com".into(),
                password: "new correct horse battery staple".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("reset password works");
        }

        // r[verify auth.password.reset-invalidates]
        #[tokio::test]
        async fn a_password_reset_ends_every_session_of_the_account() {
            let auth = auth();
            let person = user(&auth, "ada@example.com").await;
            let other = user(&auth, "other@example.com").await;
            let reset = auth
                .request_password_reset(RequestPasswordReset {
                    email: "ada@example.com".into(),
                })
                .await
                .expect("request reset");
            auth.complete_password_reset(CompletePasswordReset {
                email: "ada@example.com".into(),
                token: reset.token,
                new_password: "new correct horse battery staple".into(),
            })
            .await
            .expect("complete reset");

            let session = |token: String| auth.current_session(CurrentSession { token });
            let ended = session(person.token).await;
            assert!(matches!(ended, Err(AuthFlowError::SessionExpired)));
            session(other.token).await.expect("somebody else's stays");
        }

        // r[verify auth.verify.token-random]
        // r[verify auth.verify.token-hash]
        // r[verify auth.verify.expiry]
        // r[verify auth.verify.identifier]
        // r[verify auth.verify.single-use]
        // r[verify auth.verify.success]
        // r[verify auth.verify.change-email]
        // r[verify auth.verify.resend-throttle]
        #[tokio::test]
        async fn email_verification_marks_user_verified_once() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            assert!(!bundle.user.email_verified);

            let verification = auth
                .request_email_verification(RequestEmailVerification {
                    user_id: bundle.user.id,
                })
                .await
                .expect("request verification");
            assert!(verification.identifier.starts_with("email-verification:"));

            let throttled = auth
                .request_email_verification(RequestEmailVerification {
                    user_id: bundle.user.id,
                })
                .await;
            assert!(matches!(throttled, Err(AuthFlowError::PermissionDenied)));

            // Not by whoever isn't signed in to it.
            let by_nobody = auth
                .verify_email(VerifyEmail {
                    session_token: String::new(),
                    user_id: bundle.user.id,
                    token: verification.token.clone(),
                })
                .await;
            assert!(matches!(
                by_nobody,
                Err(AuthFlowError::VerificationRequired)
            ));

            auth.verify_email(VerifyEmail {
                session_token: bundle.token.clone(),
                user_id: bundle.user.id,
                token: verification.token.clone(),
            })
            .await
            .expect("verify email");

            let user = auth
                .storage
                .find_user_by_id(bundle.user.id)
                .await
                .expect("load user")
                .expect("user exists");
            assert!(user.email_verified);

            let reused = auth
                .verify_email(VerifyEmail {
                    session_token: bundle.token.clone(),
                    user_id: bundle.user.id,
                    token: verification.token,
                })
                .await;
            assert!(matches!(reused, Err(AuthFlowError::InvalidCredentials)));

            auth.confirm_session(&bundle.token, "correct horse battery staple")
                .await
                .expect("confirm");
            let changed = auth
                .change_email(ChangeEmail {
                    session_token: bundle.token,
                    new_email: "changed@example.com".into(),
                })
                .await
                .expect("change email");
            assert_eq!(changed.email.as_deref(), Some("changed@example.com"));
            assert!(!changed.email_verified);
        }

        // r[verify auth.emailotp.send]
        // r[verify auth.emailotp.verify]
        // r[verify auth.emailotp.expiry]
        // r[verify auth.emailotp.resend-limit]
        // r[verify auth.emailotp.single-use]
        // r[verify auth.emailotp.session]
        // r[verify auth.emailotp.test-sink]
        #[tokio::test]
        async fn email_otp_verifies_once_and_optionally_creates_session() {
            let auth = auth();
            let otp = auth
                .send_email_otp(SendEmailOtp {
                    email: "otp@example.com".into(),
                })
                .await
                .expect("send otp");
            assert!(otp.identifier.starts_with("email-otp:"));
            assert_eq!(otp.token.len(), 6);

            let throttled = auth
                .send_email_otp(SendEmailOtp {
                    email: "otp@example.com".into(),
                })
                .await;
            assert!(matches!(throttled, Err(AuthFlowError::PermissionDenied)));

            let wrong = auth
                .verify_email_otp(VerifyEmailOtp {
                    email: "otp@example.com".into(),
                    otp: "wrong".into(),
                    create_session: true,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(wrong, Err(AuthFlowError::InvalidCredentials)));

            let verified = auth
                .verify_email_otp(VerifyEmailOtp {
                    email: "otp@example.com".into(),
                    otp: otp.token.clone(),
                    create_session: true,
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("email-otp-test".into()),
                })
                .await
                .expect("verify otp");
            assert_eq!(verified.user.email.as_deref(), Some("otp@example.com"));
            assert!(verified.session.is_some());
            assert!(verified.token.is_some());
            assert_eq!(
                verified
                    .session
                    .as_ref()
                    .and_then(|session| session.user_agent.as_deref()),
                Some("email-otp-test")
            );

            let reused = auth
                .verify_email_otp(VerifyEmailOtp {
                    email: "otp@example.com".into(),
                    otp: otp.token,
                    create_session: false,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(reused, Err(AuthFlowError::InvalidCredentials)));

            let expired_auth = self::auth();
            let expired = expired_auth
                .send_email_otp(SendEmailOtp {
                    email: "expired@example.com".into(),
                })
                .await
                .expect("send expired otp");
            {
                let mut inner = expired_auth
                    .storage
                    .inner
                    .lock()
                    .expect("lock memory storage");
                for verification in inner.verifications.values_mut() {
                    verification.expires_at = crate::expiry::ago(1);
                    verification.created_at = crate::expiry::ago(120);
                }
            }
            let expired_result = expired_auth
                .verify_email_otp(VerifyEmailOtp {
                    email: "expired@example.com".into(),
                    otp: expired.token,
                    create_session: false,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(
                expired_result,
                Err(AuthFlowError::InvalidCredentials)
            ));
        }

        // r[verify auth.phone.send]
        // r[verify auth.phone.verify]
        // r[verify auth.phone.expiry]
        // r[verify auth.phone.duplicate]
        // r[verify auth.phone.provider]
        // r[verify auth.phone.update]
        // r[verify auth.phone.signin]
        #[tokio::test]
        async fn phone_number_otp_update_duplicate_and_provider_failures_are_enforced() {
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .sms_test_provider()
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");

            let token = auth
                .send_phone_number_otp(SendPhoneNumberOtp {
                    phone_number: "+15555550100".into(),
                })
                .await
                .expect("send phone otp");
            assert!(token.identifier.starts_with("phone-number:+15555550100"));

            let verified = auth
                .verify_phone_number_otp(VerifyPhoneNumberOtp {
                    phone_number: "+15555550100".into(),
                    otp: token.token.clone(),
                    create_session: true,
                    ip_address: None,
                    user_agent: Some("phone-test".into()),
                })
                .await
                .expect("verify phone otp");
            assert_eq!(verified.phone_number, "+15555550100");
            assert!(verified.session.is_some());
            assert_eq!(
                verified
                    .session
                    .as_ref()
                    .and_then(|session| session.user_agent.as_deref()),
                Some("phone-test")
            );
            let metadata = serde_json::from_str::<serde_json::Value>(&verified.user.metadata_json)
                .expect("phone metadata");
            assert_eq!(metadata["phone_number"], "+15555550100");
            assert_eq!(metadata["phone_number_verified"], true);
            assert_last_login_method(
                &auth,
                verified.token.as_deref().expect("phone session token"),
                Some("phone-number"),
            )
            .await;

            let replay = auth
                .verify_phone_number_otp(VerifyPhoneNumberOtp {
                    phone_number: "+15555550100".into(),
                    otp: token.token,
                    create_session: true,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(replay, Err(AuthFlowError::InvalidCredentials)));

            let expired_auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .sms_test_provider()
                .storage(MemoryStorage::default())
                .build()
                .expect("build expired auth");
            let expired = expired_auth
                .send_phone_number_otp(SendPhoneNumberOtp {
                    phone_number: "+15555550101".into(),
                })
                .await
                .expect("send expired phone otp");
            {
                let mut inner = expired_auth
                    .storage
                    .inner
                    .lock()
                    .expect("lock memory storage");
                for verification in inner.verifications.values_mut() {
                    verification.expires_at = crate::expiry::ago(1);
                }
            }
            let expired_result = expired_auth
                .verify_phone_number_otp(VerifyPhoneNumberOtp {
                    phone_number: "+15555550101".into(),
                    otp: expired.token,
                    create_session: false,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(
                expired_result,
                Err(AuthFlowError::InvalidCredentials)
            ));

            let user = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "phone@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            auth.confirm_session(&user.token, "correct horse battery staple")
                .await
                .expect("confirm");
            let updated = auth
                .update_phone_number(UpdatePhoneNumber {
                    session_token: user.token.clone(),
                    phone_number: "+15555550102".into(),
                })
                .await
                .expect("update phone number");
            let metadata = serde_json::from_str::<serde_json::Value>(&updated.metadata_json)
                .expect("updated phone metadata");
            assert_eq!(metadata["phone_number"], "+15555550102");
            assert_eq!(metadata["phone_number_verified"], false);

            let duplicate = auth
                .update_phone_number(UpdatePhoneNumber {
                    session_token: user.token,
                    phone_number: "+15555550100".into(),
                })
                .await;
            assert!(matches!(duplicate, Err(AuthFlowError::InvalidInput(_))));

            let invalid = auth
                .send_phone_number_otp(SendPhoneNumberOtp {
                    phone_number: "555-0100".into(),
                })
                .await;
            assert!(matches!(invalid, Err(AuthFlowError::InvalidInput(_))));

            let fail_closed = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .sms_provider(SmsProvider::FailClosed)
                .storage(MemoryStorage::default())
                .build()
                .expect("build fail-closed auth");
            let provider_failure = fail_closed
                .send_phone_number_otp(SendPhoneNumberOtp {
                    phone_number: "+15555550103".into(),
                })
                .await;
            assert!(matches!(
                provider_failure,
                Err(AuthFlowError::PermissionDenied)
            ));
        }

        // r[verify auth.siwe.nonce]
        // r[verify auth.siwe.verify]
        // r[verify auth.siwe.domain]
        // r[verify auth.siwe.replay]
        // r[verify auth.siwe.linked-account]
        // r[verify auth.siwe.address-link]
        #[tokio::test]
        async fn siwe_nonce_signature_domain_replay_and_linked_accounts_are_enforced() {
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .siwe_domain("auth.example.com")
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let (wallet, address) = crate::flows::siwe::test_wallet(7);
            let address = address.as_str();
            let nonce = auth
                .create_siwe_nonce(CreateSiweNonce)
                .await
                .expect("create siwe nonce");
            let message = format!(
                "auth.example.com\nAddress: {address}\nURI: https://auth.example.com\nVersion: 1\nChain ID: 1\nNonce: {}",
                nonce.token
            );
            let signature = crate::flows::siwe::test_sign(&wallet, &message);
            let session = auth
                .verify_siwe_message(VerifySiweMessage {
                    message: message.clone(),
                    signature: signature.clone(),
                    ip_address: None,
                    user_agent: Some("siwe-test".into()),
                })
                .await
                .expect("verify siwe message");
            assert_eq!(session.session.user_agent.as_deref(), Some("siwe-test"));
            assert_last_login_method(&auth, &session.token, Some("siwe")).await;

            let replay = auth
                .verify_siwe_message(VerifySiweMessage {
                    message: message.clone(),
                    signature,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(replay, Err(AuthFlowError::InvalidCredentials)));

            let linked_nonce = auth
                .create_siwe_nonce(CreateSiweNonce)
                .await
                .expect("create linked nonce");
            let linked_message = format!(
                "auth.example.com\nAddress: {address}\nURI: https://auth.example.com\nVersion: 1\nChain ID: 1\nNonce: {}",
                linked_nonce.token
            );
            let linked_signature = crate::flows::siwe::test_sign(&wallet, &linked_message);
            let linked = auth
                .verify_siwe_message(VerifySiweMessage {
                    message: linked_message,
                    signature: linked_signature,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("linked siwe signin");
            assert_eq!(linked.user.id, session.user.id);

            let wrong_domain_nonce = auth
                .create_siwe_nonce(CreateSiweNonce)
                .await
                .expect("create wrong-domain nonce");
            let wrong_domain_message = format!(
                "evil.example.com\nAddress: {address}\nURI: https://evil.example.com\nVersion: 1\nChain ID: 1\nNonce: {}",
                wrong_domain_nonce.token
            );
            let wrong_domain_signature =
                crate::flows::siwe::test_sign(&wallet, &wrong_domain_message);
            let wrong_domain = auth
                .verify_siwe_message(VerifySiweMessage {
                    message: wrong_domain_message,
                    signature: wrong_domain_signature,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(wrong_domain, Err(AuthFlowError::PermissionDenied)));

            let invalid_nonce = auth
                .create_siwe_nonce(CreateSiweNonce)
                .await
                .expect("create invalid-signature nonce");
            let invalid_message = format!(
                "auth.example.com\nAddress: {address}\nURI: https://auth.example.com\nVersion: 1\nChain ID: 1\nNonce: {}",
                invalid_nonce.token
            );
            let invalid = auth
                .verify_siwe_message(VerifySiweMessage {
                    message: invalid_message,
                    signature: "test:invalid".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(invalid, Err(AuthFlowError::InvalidCredentials)));

            let password_user = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "siwe-link@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create password user");
            auth.confirm_session(&password_user.token, "correct horse battery staple")
                .await
                .expect("confirm");
            let (link_wallet, link_address) = crate::flows::siwe::test_wallet(9);
            let link_address = link_address.as_str();
            let link_nonce = auth
                .create_siwe_nonce(CreateSiweNonce)
                .await
                .expect("create link nonce");
            let link_message = format!(
                "auth.example.com\nAddress: {link_address}\nURI: https://auth.example.com\nVersion: 1\nChain ID: 1\nNonce: {}",
                link_nonce.token
            );
            let link_signature = crate::flows::siwe::test_sign(&link_wallet, &link_message);
            auth.link_siwe_address(LinkSiweAddress {
                session_token: password_user.token.clone(),
                message: link_message,
                signature: link_signature,
            })
            .await
            .expect("link siwe address");

            let relogin_nonce = auth
                .create_siwe_nonce(CreateSiweNonce)
                .await
                .expect("create relogin nonce");
            let relogin_message = format!(
                "auth.example.com\nAddress: {link_address}\nURI: https://auth.example.com\nVersion: 1\nChain ID: 1\nNonce: {}",
                relogin_nonce.token
            );
            let relogin_signature = crate::flows::siwe::test_sign(&link_wallet, &relogin_message);
            let relogin = auth
                .verify_siwe_message(VerifySiweMessage {
                    message: relogin_message,
                    signature: relogin_signature,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in linked siwe address");
            assert_eq!(relogin.user.id, password_user.user.id);
        }

        // r[verify auth.magic.send]
        // r[verify auth.magic.verify]
        // r[verify auth.magic.expiry]
        // r[verify auth.magic.single-use]
        // r[verify auth.magic.session]
        // r[verify auth.magic.redirect-trust]
        #[tokio::test]
        async fn magic_link_verifies_once_and_enforces_redirect_trust() {
            let auth = auth();
            let link = auth
                .send_magic_link(SendMagicLink {
                    email: "magic@example.com".into(),
                    callback_url: Some("http://localhost:3000/auth/callback".into()),
                })
                .await
                .expect("send magic link");
            assert!(link.identifier.starts_with("magic-link:"));
            assert!(link.url.contains("token="));
            assert_eq!(link.callback_url, "http://localhost:3000/auth/callback");

            let untrusted = auth
                .send_magic_link(SendMagicLink {
                    email: "magic@example.com".into(),
                    callback_url: Some("https://evil.example/callback".into()),
                })
                .await;
            assert!(matches!(untrusted, Err(AuthFlowError::PermissionDenied)));

            let mismatch = auth
                .verify_magic_link(VerifyMagicLink {
                    email: "magic@example.com".into(),
                    token: "wrong-token".into(),
                    callback_url: Some("http://localhost:3000/auth/callback".into()),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(mismatch, Err(AuthFlowError::InvalidCredentials)));

            let verified = auth
                .verify_magic_link(VerifyMagicLink {
                    email: "magic@example.com".into(),
                    token: link.token.clone(),
                    callback_url: Some("http://localhost:3000/auth/callback".into()),
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("magic-link-test".into()),
                })
                .await
                .expect("verify magic link");
            assert_eq!(verified.user.email.as_deref(), Some("magic@example.com"));
            assert_eq!(
                verified.session.as_ref().unwrap().user_agent.as_deref(),
                Some("magic-link-test")
            );
            assert_eq!(verified.redirect_url, "http://localhost:3000/auth/callback");

            let reused = auth
                .verify_magic_link(VerifyMagicLink {
                    email: "magic@example.com".into(),
                    token: link.token,
                    callback_url: Some("http://localhost:3000/auth/callback".into()),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(reused, Err(AuthFlowError::InvalidCredentials)));

            let expired_auth = self::auth();
            let expired = expired_auth
                .send_magic_link(SendMagicLink {
                    email: "expired-magic@example.com".into(),
                    callback_url: None,
                })
                .await
                .expect("send expired magic link");
            {
                let mut inner = expired_auth
                    .storage
                    .inner
                    .lock()
                    .expect("lock memory storage");
                for verification in inner.verifications.values_mut() {
                    verification.expires_at = crate::expiry::ago(1);
                }
            }
            let expired_result = expired_auth
                .verify_magic_link(VerifyMagicLink {
                    email: "expired-magic@example.com".into(),
                    token: expired.token,
                    callback_url: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(
                expired_result,
                Err(AuthFlowError::InvalidCredentials)
            ));
        }

        // r[verify auth.jwt.sign]
        // r[verify auth.jwt.verify]
        // r[verify auth.jwt.claims]
        // r[verify auth.jwt.expiry]
        // r[verify auth.jwt.issuer-audience]
        // r[verify auth.jwt.revoked-session]
        // r[verify auth.jwt.rotation]
        // r[verify auth.jwt.jwks]
        #[tokio::test]
        async fn jwt_signing_verification_rotation_and_session_revocation() {
            let auth = auth_with_rotated_jwt_keys();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "jwt@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let token = auth
                .issue_jwt(IssueJwt {
                    session_token: bundle.token.clone(),
                    audience: None,
                    expires_in_seconds: Some(300),
                    claims_json: Some(r#"{"scope":"read"}"#.into()),
                })
                .await
                .expect("issue jwt");
            // Signed EdDSA with the ring's key, never a shared secret.
            let header = jsonwebtoken::decode_header(&token.token).expect("header");
            assert_eq!(header.alg, jsonwebtoken::Algorithm::EdDSA);
            assert_eq!(header.kid.as_deref(), Some(token.key_id.as_str()));
            assert_ne!(token.key_id, "v2");

            let verified = auth
                .verify_jwt(VerifyJwt {
                    token: token.token.clone(),
                    audience: None,
                })
                .await
                .expect("verify jwt");
            assert_eq!(verified.claims.iss, "architect-auth-test");
            assert_eq!(verified.claims.aud, "architect-clients");
            assert_eq!(verified.claims.sub, bundle.user.id.to_string());
            assert_eq!(verified.claims.sid, bundle.session.id.to_string());
            assert_eq!(
                verified
                    .claims
                    .extra
                    .as_ref()
                    .and_then(|extra| extra.get("scope"))
                    .and_then(serde_json::Value::as_str),
                Some("read")
            );

            let wrong_audience = auth
                .verify_jwt(VerifyJwt {
                    token: token.token.clone(),
                    audience: Some("wrong".into()),
                })
                .await;
            assert!(matches!(
                wrong_audience,
                Err(AuthFlowError::InvalidCredentials)
            ));

            let key_set = auth.jwt_key_set().await.expect("key set");
            assert_eq!(key_set.keys.len(), 3);
            assert!(key_set.keys.iter().any(|key| key.kid == token.key_id
                && key.alg == "EdDSA"
                && key.active
                && key.public_jwk.is_some()));
            // The shared-secret keys of old tokens: named, never shown,
            // never signing.
            for kid in ["v2", "v1"] {
                assert!(key_set.keys.iter().any(|key| key.kid == kid
                    && key.alg == "HS256"
                    && !key.active
                    && key.public_jwk.is_none()));
            }

            auth.sign_out(SignOut {
                token: bundle.token.clone(),
            })
            .await
            .expect("revoke session");
            let revoked = auth
                .verify_jwt(VerifyJwt {
                    token: token.token,
                    audience: None,
                })
                .await;
            assert!(matches!(revoked, Err(AuthFlowError::SessionExpired)));

            let expired_auth = self::auth();
            let expired_bundle = expired_auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "expired-jwt@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create expired jwt user");
            let expired = expired_auth
                .issue_jwt(IssueJwt {
                    session_token: expired_bundle.token,
                    audience: None,
                    expires_in_seconds: Some(-1),
                    claims_json: None,
                })
                .await
                .expect("issue expired jwt");
            assert!(matches!(
                expired_auth
                    .verify_jwt(VerifyJwt {
                        token: expired.token,
                        audience: None,
                    })
                    .await,
                Err(AuthFlowError::InvalidCredentials)
            ));
        }

        async fn signed_in(auth: &ArchitectAuth<MemoryStorage>, email: &str) -> String {
            auth.create_email_password_user(CreateEmailPasswordUser {
                email: email.into(),
                password: "correct horse battery staple".into(),
                name: None,
                username: None,
                image: None,
                metadata_json: None,
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("create user")
            .token
        }

        async fn jwt(auth: &ArchitectAuth<MemoryStorage>, session: &str) -> crate::JwtToken {
            auth.issue_jwt(IssueJwt {
                session_token: session.into(),
                audience: None,
                expires_in_seconds: Some(600),
                claims_json: None,
            })
            .await
            .expect("issue jwt")
        }

        async fn verifies(auth: &ArchitectAuth<MemoryStorage>, token: &str) -> bool {
            auth.verify_jwt(VerifyJwt {
                token: token.into(),
                audience: None,
            })
            .await
            .is_ok()
        }

        /// `(kid, active)` of every `EdDSA` key the key set lists.
        async fn listed(auth: &ArchitectAuth<MemoryStorage>) -> Vec<(String, bool)> {
            auth.jwt_key_set()
                .await
                .expect("key set")
                .keys
                .into_iter()
                .filter(|key| key.alg == "EdDSA")
                .map(|key| (key.kid, key.active))
                .collect()
        }

        // r[verify auth.jwt.rotation]
        // r[verify auth.jwt.jwks]
        #[tokio::test]
        async fn a_new_key_is_published_before_it_signs_and_the_old_one_verifies_after() {
            // Seconds instead of a month and a day: a key signs for 3 s,
            // its successor is listed 2 s ahead.
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .jwt_rotation(crate::signing_keys::RotationPolicy {
                    signs_for_seconds: 3,
                    published_ahead_seconds: 2,
                    listed_after_seconds: 3600,
                })
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let session = signed_in(&auth, "rotation@example.com").await;
            let first = jwt(&auth, &session).await;
            assert_eq!(listed(&auth).await, [(first.key_id.clone(), true)]);

            // Within two seconds of its end the successor is listed, and
            // not yet signing.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let successor = loop {
                let keys = listed(&auth).await;
                if let Some((kid, active)) = keys.iter().find(|(kid, _)| *kid != first.key_id) {
                    break (kid.clone(), *active, keys.clone());
                }
                assert!(std::time::Instant::now() < deadline, "no successor listed");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            };
            let (next_kid, next_active, keys) = successor;
            if !next_active {
                assert!(keys.contains(&(first.key_id.clone(), true)));
                assert_eq!(jwt(&auth, &session).await.key_id, first.key_id);
            }

            // Then it signs, and the first key's token still verifies.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let second = loop {
                let token = jwt(&auth, &session).await;
                if token.key_id == next_kid {
                    break token;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the successor never signed"
                );
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            };
            assert!(verifies(&auth, &first.token).await);
            assert!(verifies(&auth, &second.token).await);
            let keys = listed(&auth).await;
            assert!(keys.contains(&(first.key_id.clone(), false)), "{keys:?}");
            assert!(keys.contains(&(next_kid, true)), "{keys:?}");
        }

        #[tokio::test]
        async fn the_key_ring_is_kept_sealed_in_storage_and_shared_by_every_instance() {
            let storage = MemoryStorage::default();
            let build = |storage: MemoryStorage| {
                ArchitectAuth::builder()
                    .secret("a-secret-at-least-32-bytes-long!!")
                    .storage(storage)
                    .build()
                    .expect("build auth")
            };
            let one = build(storage.clone());
            let session = signed_in(&one, "ring@example.com").await;
            let token = jwt(&one, &session).await;

            // Another instance (or the same one restarted) over the same
            // database: the same key, so the same tokens verify.
            let two = build(storage.clone());
            assert!(verifies(&two, &token.token).await);
            assert_eq!(listed(&two).await, listed(&one).await);
            assert_eq!(jwt(&two, &session).await.key_id, token.key_id);
            assert_eq!(
                storage.verifications_named(crate::signing_keys::RING_IDENTIFIER),
                1
            );

            // Sealed with the server secret: the row alone is no key, and a
            // server with another secret refuses to sign rather than
            // starting a ring of its own.
            let record = storage
                .find_latest_verification_by_identifier(crate::signing_keys::RING_IDENTIFIER)
                .await
                .expect("read")
                .expect("a ring");
            assert!(!record.value_hash.contains("\"pkcs8\""));
            assert!(!record.value_hash.contains(&token.key_id));
            let other = ArchitectAuth::builder()
                .secret("another-secret-at-least-32-bytes!!")
                .storage(storage.clone())
                .build()
                .expect("build auth");
            let other_session = signed_in(&other, "other@example.com").await;
            assert!(matches!(
                other
                    .issue_jwt(IssueJwt {
                        session_token: other_session,
                        audience: None,
                        expires_in_seconds: None,
                        claims_json: None,
                    })
                    .await,
                Err(AuthFlowError::Internal(_))
            ));
        }

        // r[verify auth.jwt.vouched-claims]
        #[tokio::test]
        async fn a_session_holder_cannot_mint_what_the_issuer_vouches_for() {
            let auth = auth();
            let session = signed_in(&auth, "mint@example.com").await;
            for name in [
                "orgs",
                "email",
                "email_verified",
                "cnf",
                "sub",
                "iss",
                "exp",
                "extra",
            ] {
                let minted = auth
                    .issue_jwt(IssueJwt {
                        session_token: session.clone(),
                        audience: None,
                        expires_in_seconds: None,
                        claims_json: Some(format!(r#"{{"{name}":"x"}}"#)),
                    })
                    .await;
                assert!(
                    matches!(minted, Err(AuthFlowError::InvalidInput(_))),
                    "{name}: {minted:?}"
                );
            }
        }

        #[test]
        fn claims_are_flat_on_the_wire_and_the_old_nesting_still_reads() {
            let claims = crate::JwtClaims {
                iss: "i".into(),
                aud: "a".into(),
                sub: "s".into(),
                sid: "d".into(),
                iat: 1,
                exp: 2,
                extra: Some(serde_json::json!({ "token_use": "access", "sub": "forged" })),
            };
            let wire = serde_json::to_value(&claims).expect("serialize");
            assert_eq!(wire["token_use"], "access");
            assert_eq!(
                wire["sub"], "s",
                "an extra never overrides a registered claim"
            );
            assert!(wire.get("extra").is_none());
            let read: crate::JwtClaims = serde_json::from_value(wire).expect("deserialize");
            assert_eq!(
                read.extra,
                Some(serde_json::json!({ "token_use": "access" }))
            );

            let old = serde_json::json!({
                "iss": "i", "aud": "a", "sub": "s", "sid": "d", "iat": 1, "exp": 2,
                "extra": { "token_use": "access", "grant": "g" },
            });
            let read: crate::JwtClaims = serde_json::from_value(old).expect("old shape");
            assert_eq!(
                read.extra,
                Some(serde_json::json!({ "token_use": "access", "grant": "g" }))
            );
            let none = serde_json::json!({
                "iss": "i", "aud": "a", "sub": "s", "sid": "d", "iat": 1, "exp": 2, "extra": null,
            });
            assert_eq!(
                serde_json::from_value::<crate::JwtClaims>(none)
                    .expect("null")
                    .extra,
                None
            );
        }

        // r[verify auth.oidc.discovery]
        // r[verify auth.oidc.client-registration]
        // r[verify auth.oidc.authorization-code]
        // r[verify auth.oidc.pkce]
        // r[verify auth.oidc.token]
        // r[verify auth.oidc.refresh-token]
        // r[verify auth.oidc.userinfo]
        // r[verify auth.oidc.jwks]
        #[tokio::test]
        async fn oidc_provider_authorization_code_pkce_tokens_and_userinfo_round_trip() {
            let auth = auth_with_oidc_client();
            let discovery = auth.oidc_discovery();
            assert_eq!(discovery.issuer, "https://auth.example.com");
            assert_eq!(
                discovery.authorization_endpoint,
                "https://auth.example.com/oauth2/authorize"
            );
            assert!(discovery.scopes_supported.contains(&"openid".into()));
            assert!(
                discovery
                    .grant_types_supported
                    .contains(&"refresh_token".into())
            );

            let registered = auth
                .register_oidc_client(RegisterOidcClient {
                    redirect_uris: vec!["https://new-client.example.com/callback".into()],
                    client_name: Some("New client".into()),
                    scope: Some("openid email".into()),
                    token_endpoint_auth_method: Some("client_secret_post".into()),
                })
                .expect("dynamic registration");
            assert_eq!(registered.client_name, "New client");
            assert!(registered.client_secret.is_some());

            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "oidc@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: Some("OIDC User".into()),
                    username: None,
                    image: Some("https://example.com/avatar.png".into()),
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let verifier = "correct-horse-battery-staple-verifier";
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(verifier.as_bytes()));
            let authorization = auth
                .authorize_oidc(AuthorizeOidc {
                    session_token: bundle.token.clone(),
                    client_id: "dashboard".into(),
                    redirect_uri: "https://client.example.com/callback".into(),
                    response_type: "code".into(),
                    scope: Some("openid profile email offline_access".into()),
                    state: Some("state-1".into()),
                    nonce: Some("nonce-1".into()),
                    code_challenge: Some(challenge),
                    code_challenge_method: Some("S256".into()),
                    prompt: None,
                })
                .await
                .expect("authorize");
            assert!(authorization.redirect_uri.contains("code="));
            assert!(authorization.redirect_uri.contains("state=state-1"));

            let wrong_verifier = auth
                .exchange_oidc_token(ExchangeOidcToken {
                    grant_type: "authorization_code".into(),
                    code: Some(authorization.code.clone()),
                    redirect_uri: Some("https://client.example.com/callback".into()),
                    client_id: "dashboard".into(),
                    client_secret: Some("client-secret".into()),
                    code_verifier: Some("wrong".into()),
                    refresh_token: None,
                })
                .await;
            assert!(matches!(
                wrong_verifier,
                Err(AuthFlowError::InvalidCredentials)
            ));

            let tokens = auth
                .exchange_oidc_token(ExchangeOidcToken {
                    grant_type: "authorization_code".into(),
                    code: Some(authorization.code.clone()),
                    redirect_uri: Some("https://client.example.com/callback".into()),
                    client_id: "dashboard".into(),
                    client_secret: Some("client-secret".into()),
                    code_verifier: Some(verifier.into()),
                    refresh_token: None,
                })
                .await
                .expect("exchange code");
            assert_eq!(tokens.token_type, "Bearer");
            assert!(tokens.refresh_token.is_some());

            let id_token = auth
                .verify_jwt(VerifyJwt {
                    token: tokens.id_token.clone(),
                    audience: Some("dashboard".into()),
                })
                .await
                .expect("verify id token");
            assert_eq!(id_token.claims.sub, bundle.user.id.to_string());
            assert_eq!(id_token.claims.iss, "https://auth.example.com");

            let user_info = auth
                .get_oidc_user_info(GetOidcUserInfo {
                    access_token: tokens.access_token,
                })
                .await
                .expect("userinfo");
            assert_eq!(user_info.sub, bundle.user.id.to_string());
            assert_eq!(user_info.email.as_deref(), Some("oidc@example.com"));
            assert_eq!(user_info.name.as_deref(), Some("OIDC User"));

            let refreshed = auth
                .exchange_oidc_token(ExchangeOidcToken {
                    grant_type: "refresh_token".into(),
                    code: None,
                    redirect_uri: None,
                    client_id: "dashboard".into(),
                    client_secret: Some("client-secret".into()),
                    code_verifier: None,
                    refresh_token: tokens.refresh_token,
                })
                .await
                .expect("refresh token");
            assert_eq!(refreshed.scope, "openid profile email offline_access");

            let key_set = auth.jwt_key_set().await.expect("key set");
            assert_eq!(
                key_set
                    .keys
                    .iter()
                    .filter(|key| key.alg == "EdDSA" && key.active)
                    .count(),
                1
            );
        }

        // r[verify auth.oidc.pkce]
        //
        // PKCE is required of PUBLIC clients and optional for
        // confidential ones. The public half is the security property and
        // must never regress; the confidential half exists because
        // correct server-side clients that predate PKCE — Discourse's
        // oauth2-basic among them — are otherwise locked out at
        // /oauth2/authorize before a login page is ever drawn.
        /// The Architect app's sign-in: code + PKCE in the system browser,
        /// back on a loopback port of its choosing (RFC 8252 §7.3), its
        /// fresh access token traded once for an issuer session (what the
        /// issuer's vox services take), and only by a client allowed to.
        #[tokio::test]
        async fn a_native_app_signs_in_by_code_and_pkce_and_trades_its_token_for_a_session() {
            use crate::{ACCESS_TOKEN_TYPE, ExchangeForSession, SESSION_TOKEN_TYPE};
            let client = |id: &str, issue_sessions: bool| OidcClientConfig {
                client_id: id.into(),
                client_secret: None,
                name: id.into(),
                redirect_uris: vec![
                    "http://127.0.0.1/oauth/callback".into(),
                    "app.fasttrackstudio.architect:/oauth/callback".into(),
                ],
                scopes: vec![
                    "openid".into(),
                    "profile".into(),
                    "email".into(),
                    "offline_access".into(),
                ],
                public_client: true,
                skip_consent: true,
                first_party: true,
                rotate_refresh_tokens: false,
                disabled: false,
                issue_sessions,
                device_apps: Vec::new(),
            };
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .jwt_issuer("https://auth.example.com")
                .jwt_audience("architect-auth")
                .oidc_issuer("https://auth.example.com")
                .oidc_client(client("architect", true))
                .oidc_client(client("other", false))
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let browser = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "ada@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: Some("Ada".into()),
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let verifier = "a-native-apps-verifier-of-at-least-43-characters";
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(verifier.as_bytes()));
            let authorize = |client_id: &str, redirect: &str| AuthorizeOidc {
                session_token: browser.token.clone(),
                client_id: client_id.into(),
                redirect_uri: redirect.into(),
                response_type: "code".into(),
                scope: Some("openid profile email offline_access".into()),
                state: Some("state-1".into()),
                nonce: None,
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some("S256".into()),
                prompt: None,
            };
            // A redirect that is not registered, and a name for loopback.
            for bad in [
                "http://127.0.0.1:5000/elsewhere",
                "http://localhost:5000/oauth/callback",
                "https://evil.example/oauth/callback",
            ] {
                assert!(
                    matches!(
                        auth.authorize_oidc(authorize("architect", bad)).await,
                        Err(AuthFlowError::InvalidInput(_))
                    ),
                    "{bad}"
                );
            }
            // The loopback redirect on the app's port.
            let redirect = "http://127.0.0.1:53124/oauth/callback";
            let code = auth
                .authorize_oidc(authorize("architect", redirect))
                .await
                .expect("authorize")
                .code;
            let redeem = |code: &str, redirect: &str, verifier: &str| ExchangeOidcToken {
                grant_type: "authorization_code".into(),
                code: Some(code.into()),
                redirect_uri: Some(redirect.into()),
                client_id: "architect".into(),
                client_secret: None,
                code_verifier: Some(verifier.into()),
                refresh_token: None,
            };
            // Another port than the one it was sent to: refused.
            assert!(
                auth.exchange_oidc_token(redeem(
                    &code,
                    "http://127.0.0.1:1/oauth/callback",
                    verifier
                ))
                .await
                .is_err()
            );
            let tokens = auth
                .exchange_oidc_token(redeem(&code, redirect, verifier))
                .await
                .expect("redeem");
            // The code is used: a replay is refused.
            assert!(
                auth.exchange_oidc_token(redeem(&code, redirect, verifier))
                    .await
                    .is_err()
            );

            let trade = |client_id: &str, token: &str| ExchangeForSession {
                client_id: client_id.into(),
                client_secret: None,
                subject_token: token.into(),
                subject_token_type: ACCESS_TOKEN_TYPE.into(),
                requested_token_type: SESSION_TOKEN_TYPE.into(),
                user_agent: Some("Architect".into()),
            };
            // Another client may not trade it, nor mint sessions at all.
            assert!(matches!(
                auth.exchange_for_session(trade("other", &tokens.access_token))
                    .await,
                Err(AuthFlowError::PermissionDenied)
            ));
            // Not a token: refused. Asking for something else: refused.
            assert!(
                auth.exchange_for_session(trade("architect", "not-a-token"))
                    .await
                    .is_err()
            );
            let mut wrong = trade("architect", &tokens.access_token);
            wrong.requested_token_type = ACCESS_TOKEN_TYPE.into();
            assert!(auth.exchange_for_session(wrong).await.is_err());

            let session = auth
                .exchange_for_session(trade("architect", &tokens.access_token))
                .await
                .expect("trade");
            assert_ne!(
                session.token, browser.token,
                "a new session, not the browser's"
            );
            assert_eq!(session.user.id, browser.user.id);
            let current = auth
                .current_session(CurrentSession {
                    token: session.token.clone(),
                })
                .await
                .expect("the session works");
            assert_eq!(current.user.id, browser.user.id);
            // Once per token.
            assert!(matches!(
                auth.exchange_for_session(trade("architect", &tokens.access_token))
                    .await,
                Err(AuthFlowError::InvalidCredentials)
            ));

            // A token issued to another client is not this one's to trade.
            let other_code = auth
                .authorize_oidc(authorize("other", "http://127.0.0.1:4000/oauth/callback"))
                .await
                .expect("authorize other")
                .code;
            let mut other_redeem = redeem(
                &other_code,
                "http://127.0.0.1:4000/oauth/callback",
                verifier,
            );
            other_redeem.client_id = "other".into();
            let other_tokens = auth
                .exchange_oidc_token(other_redeem)
                .await
                .expect("redeem other");
            assert!(matches!(
                auth.exchange_for_session(trade("architect", &other_tokens.access_token))
                    .await,
                Err(AuthFlowError::InvalidCredentials)
            ));

            // A revoked sign-in's token (the app's Sign out) buys nothing.
            let code = auth
                .authorize_oidc(authorize("architect", redirect))
                .await
                .expect("authorize again")
                .code;
            let revoked = auth
                .exchange_oidc_token(redeem(&code, redirect, verifier))
                .await
                .expect("redeem again");
            auth.revoke_oidc_token(crate::RevokeOidcToken {
                token: revoked.access_token.clone(),
                client_id: "architect".into(),
                client_secret: None,
            })
            .await
            .expect("revoke");
            assert!(matches!(
                auth.exchange_for_session(trade("architect", &revoked.access_token))
                    .await,
                Err(AuthFlowError::InvalidCredentials)
            ));
        }

        #[tokio::test]
        async fn oidc_pkce_is_required_of_public_clients_and_optional_for_confidential_ones() {
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .base_url("https://auth.example.com")
                .jwt_issuer("https://auth.example.com")
                .jwt_audience("architect-auth")
                .oidc_issuer("https://auth.example.com")
                .oidc_client(OidcClientConfig {
                    client_id: "forum".into(),
                    client_secret: Some("forum-secret".into()),
                    name: "Forum".into(),
                    redirect_uris: vec!["https://forum.example.com/callback".into()],
                    scopes: vec!["openid".into(), "profile".into(), "email".into()],
                    public_client: false,
                    skip_consent: true,
                    first_party: false,
                    rotate_refresh_tokens: false,
                    disabled: false,
                    issue_sessions: false,
                    device_apps: Vec::new(),
                })
                .oidc_client(OidcClientConfig {
                    client_id: "native".into(),
                    client_secret: None,
                    name: "Native".into(),
                    redirect_uris: vec!["https://native.example.com/callback".into()],
                    scopes: vec!["openid".into(), "profile".into(), "email".into()],
                    public_client: true,
                    skip_consent: true,
                    first_party: false,
                    rotate_refresh_tokens: false,
                    disabled: false,
                    issue_sessions: false,
                    device_apps: Vec::new(),
                })
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");

            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "pkce@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: Some("PKCE User".into()),
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let authorize = |client_id: &'static str, redirect_uri: &'static str| {
                let session_token = bundle.token.clone();
                auth.authorize_oidc(AuthorizeOidc {
                    session_token,
                    client_id: client_id.into(),
                    redirect_uri: redirect_uri.into(),
                    response_type: "code".into(),
                    scope: Some("openid email".into()),
                    state: None,
                    nonce: None,
                    code_challenge: None,
                    code_challenge_method: None,
                    prompt: None,
                })
            };

            // Public client, no code_challenge: refused.
            assert!(matches!(
                authorize("native", "https://native.example.com/callback").await,
                Err(AuthFlowError::InvalidInput(_))
            ));

            // Confidential client, no code_challenge: allowed, and the
            // secret is still what redeems the code.
            let authorization = authorize("forum", "https://forum.example.com/callback")
                .await
                .expect("authorize confidential client without pkce");

            let wrong_secret = auth
                .exchange_oidc_token(ExchangeOidcToken {
                    grant_type: "authorization_code".into(),
                    code: Some(authorization.code.clone()),
                    redirect_uri: Some("https://forum.example.com/callback".into()),
                    client_id: "forum".into(),
                    client_secret: Some("not-the-secret".into()),
                    code_verifier: None,
                    refresh_token: None,
                })
                .await;
            assert!(matches!(
                wrong_secret,
                Err(AuthFlowError::InvalidCredentials)
            ));

            let tokens = auth
                .exchange_oidc_token(ExchangeOidcToken {
                    grant_type: "authorization_code".into(),
                    code: Some(authorization.code),
                    redirect_uri: Some("https://forum.example.com/callback".into()),
                    client_id: "forum".into(),
                    client_secret: Some("forum-secret".into()),
                    code_verifier: None,
                    refresh_token: None,
                })
                .await
                .expect("exchange code without pkce");

            // The forum reads identity from /oauth2/userinfo, not from the
            // id_token — so that is what has to work.
            let user_info = auth
                .get_oidc_user_info(GetOidcUserInfo {
                    access_token: tokens.access_token,
                })
                .await
                .expect("userinfo");
            assert_eq!(user_info.sub, bundle.user.id.to_string());
            assert_eq!(user_info.email.as_deref(), Some("pkce@example.com"));
        }

        // r[verify auth.oauth-proxy.metadata]
        // r[verify auth.oauth-proxy.state]
        // r[verify auth.oauth-proxy.callback-forwarding]
        // r[verify auth.oauth-proxy.redirect-policy]
        // r[verify auth.oauth-proxy.max-age]
        // r[verify auth.oauth-proxy.provider-composition]
        #[tokio::test]
        async fn oauth_proxy_packages_profile_and_rejects_untrusted_redirects() {
            let auth = auth_with_oauth_proxy();
            let metadata = auth.oauth_proxy_metadata();
            assert!(metadata.should_proxy);
            assert_eq!(
                metadata.proxy_callback_url,
                "https://preview.example.com/auth/oauth-proxy-callback"
            );
            assert!(
                metadata
                    .providers
                    .iter()
                    .any(|provider| provider.id == "google")
            );

            let authorization = auth
                .begin_oauth_proxy_authorization(BeginOAuthProxyAuthorization {
                    provider_id: "google".into(),
                    callback_url: "https://preview.example.com/dashboard".into(),
                })
                .await
                .expect("begin proxy");
            assert_eq!(authorization.provider_id, "google");
            auth.verify_oauth_state(VerifyOAuthState {
                provider_id: "google".into(),
                state: authorization.state.clone(),
            })
            .await
            .expect("proxy state composes with oauth state");

            let forwarding = auth
                .forward_oauth_proxy_callback(ForwardOAuthProxyCallback {
                    provider_id: "google".into(),
                    state: authorization.state.clone(),
                    callback_url: "https://preview.example.com/dashboard".into(),
                    profile_json: r#"{"email":"proxy@example.com"}"#.into(),
                })
                .expect("forward callback");
            assert!(forwarding.redirect_url.contains("callbackURL="));
            assert!(forwarding.redirect_url.contains("profile="));

            let profile = auth
                .consume_oauth_proxy_callback(ConsumeOAuthProxyCallback {
                    callback_url: "https://preview.example.com/dashboard".into(),
                    encrypted_profile: forwarding.encrypted_profile,
                })
                .expect("consume callback");
            assert_eq!(profile.provider_id, "google");
            assert_eq!(profile.profile_json, r#"{"email":"proxy@example.com"}"#);

            let rejected_begin = auth
                .begin_oauth_proxy_authorization(BeginOAuthProxyAuthorization {
                    provider_id: "google".into(),
                    callback_url: "https://evil.example/dashboard".into(),
                })
                .await;
            assert!(matches!(
                rejected_begin,
                Err(AuthFlowError::PermissionDenied)
            ));

            let rejected_forward = auth.forward_oauth_proxy_callback(ForwardOAuthProxyCallback {
                provider_id: "google".into(),
                state: authorization.state,
                callback_url: "https://evil.example/dashboard".into(),
                profile_json: "{}".into(),
            });
            assert!(matches!(
                rejected_forward,
                Err(AuthFlowError::PermissionDenied)
            ));
        }

        // r[verify auth.onetap.token-validation]
        // r[verify auth.onetap.existing-user]
        // r[verify auth.onetap.new-user]
        // r[verify auth.onetap.disabled-signup]
        // r[verify auth.onetap.session]
        #[tokio::test]
        async fn one_tap_validates_tokens_links_existing_users_and_honors_signup_policy() {
            let auth = auth_with_one_tap(false);
            let created = auth
                .one_tap_callback(OneTapCallback {
                    id_token: one_tap_id_token(
                        "one-tap@example.com",
                        true,
                        "google-sub-1",
                        "google-client",
                    ),
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("one-tap".into()),
                })
                .await
                .expect("create one tap user");
            assert_eq!(created.user.email.as_deref(), Some("one-tap@example.com"));
            assert_eq!(created.session.user_agent.as_deref(), Some("one-tap"));

            let existing = auth
                .one_tap_callback(OneTapCallback {
                    id_token: one_tap_id_token(
                        "one-tap@example.com",
                        true,
                        "google-sub-1",
                        "google-client",
                    ),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("existing linked account");
            assert_eq!(existing.user.id, created.user.id);

            let verified_local = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "verified-local@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create local user");
            auth.storage.proven(&verified_local.user);
            let linked = auth
                .one_tap_callback(OneTapCallback {
                    id_token: one_tap_id_token(
                        "verified-local@example.com",
                        true,
                        "google-sub-2",
                        "google-client",
                    ),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("link verified local user");
            assert_eq!(linked.user.id, verified_local.user.id);

            let invalid_audience = auth
                .one_tap_callback(OneTapCallback {
                    id_token: one_tap_id_token(
                        "invalid@example.com",
                        true,
                        "google-sub-3",
                        "wrong-client",
                    ),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(
                invalid_audience,
                Err(AuthFlowError::InvalidCredentials)
            ));

            let disabled = auth_with_one_tap(true)
                .one_tap_callback(OneTapCallback {
                    id_token: one_tap_id_token(
                        "new-disabled@example.com",
                        true,
                        "google-sub-4",
                        "google-client",
                    ),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(disabled, Err(AuthFlowError::InvalidCredentials)));
        }

        // r[verify auth.ott.create]
        // r[verify auth.ott.consume]
        // r[verify auth.ott.expire]
        // r[verify auth.ott.replay]
        // r[verify auth.ott.revoke]
        // r[verify auth.ott.scope]
        // r[verify auth.ott.metadata]
        #[tokio::test]
        async fn one_time_tokens_are_scoped_single_use_expiring_and_revocable() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "ott@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let token = auth
                .generate_one_time_token(GenerateOneTimeToken {
                    session_token: bundle.token.clone(),
                    expires_in_seconds: Some(300),
                    scope: Some("handoff".into()),
                    metadata_json: Some(r#"{"target":"console"}"#.into()),
                })
                .await
                .expect("generate token");
            let wrong_scope = auth
                .verify_one_time_token(VerifyOneTimeToken {
                    token: token.token.clone(),
                    scope: Some("other".into()),
                })
                .await;
            assert!(matches!(wrong_scope, Err(AuthFlowError::PermissionDenied)));
            let replay = auth
                .verify_one_time_token(VerifyOneTimeToken {
                    token: token.token,
                    scope: Some("handoff".into()),
                })
                .await;
            assert!(matches!(replay, Err(AuthFlowError::InvalidCredentials)));

            let token = auth
                .generate_one_time_token(GenerateOneTimeToken {
                    session_token: bundle.token.clone(),
                    expires_in_seconds: Some(300),
                    scope: Some("handoff".into()),
                    metadata_json: Some(r#"{"target":"console"}"#.into()),
                })
                .await
                .expect("generate token");
            let verified = auth
                .verify_one_time_token(VerifyOneTimeToken {
                    token: token.token.clone(),
                    scope: Some("handoff".into()),
                })
                .await
                .expect("verify token");
            assert_eq!(verified.user.id, bundle.user.id);
            assert_eq!(verified.scope.as_deref(), Some("handoff"));
            assert_eq!(
                verified.metadata_json.as_deref(),
                Some(r#"{"target":"console"}"#)
            );
            let replay = auth
                .verify_one_time_token(VerifyOneTimeToken {
                    token: token.token,
                    scope: Some("handoff".into()),
                })
                .await;
            assert!(matches!(replay, Err(AuthFlowError::InvalidCredentials)));

            let expired = auth
                .generate_one_time_token(GenerateOneTimeToken {
                    session_token: bundle.token.clone(),
                    expires_in_seconds: Some(-1),
                    scope: None,
                    metadata_json: None,
                })
                .await
                .expect("generate expired token");
            let expired_result = auth
                .verify_one_time_token(VerifyOneTimeToken {
                    token: expired.token,
                    scope: None,
                })
                .await;
            assert!(matches!(
                expired_result,
                Err(AuthFlowError::InvalidCredentials)
            ));

            let revoked = auth
                .generate_one_time_token(GenerateOneTimeToken {
                    session_token: bundle.token,
                    expires_in_seconds: Some(300),
                    scope: None,
                    metadata_json: None,
                })
                .await
                .expect("generate revoked token");
            auth.revoke_one_time_token(RevokeOneTimeToken {
                token: revoked.token.clone(),
            })
            .await
            .expect("revoke token");
            let revoked_result = auth
                .verify_one_time_token(VerifyOneTimeToken {
                    token: revoked.token,
                    scope: None,
                })
                .await;
            assert!(matches!(
                revoked_result,
                Err(AuthFlowError::InvalidCredentials)
            ));
        }

        // r[verify auth.multisession.list]
        // r[verify auth.multisession.set-active]
        // r[verify auth.multisession.revoke]
        // r[verify auth.multisession.current-session]
        // r[verify auth.multisession.permission-isolation]
        // r[verify auth.multisession.no-forged-sessions]
        #[tokio::test]
        async fn multi_session_switching_revocation_and_current_session_are_isolated() {
            let auth = auth();
            let first = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "multi-one@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: Some("device".into()),
                })
                .await
                .expect("create first user");
            let second = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "multi-two@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: Some("device".into()),
                })
                .await
                .expect("create second user");

            let listed = auth
                .list_device_sessions(ListDeviceSessions {
                    session_tokens: vec![
                        first.token.clone(),
                        second.token.clone(),
                        "forged".into(),
                    ],
                })
                .await
                .expect("list device sessions");
            assert_eq!(listed.sessions.len(), 2);
            assert!(
                listed
                    .sessions
                    .iter()
                    .any(|item| item.user.id == first.user.id)
            );
            assert!(
                listed
                    .sessions
                    .iter()
                    .any(|item| item.user.id == second.user.id)
            );

            let active = auth
                .set_active_device_session(SetActiveDeviceSession {
                    current_session_token: Some(first.token.clone()),
                    session_token: second.token.clone(),
                    session_tokens: vec![first.token.clone(), second.token.clone()],
                })
                .await
                .expect("set active session");
            assert_eq!(active.user.id, second.user.id);

            auth.require_admin(&second.token)
                .await
                .expect_err("second user is not admin");
            auth.storage
                .update_user_role(first.user.id, Some("admin".into()))
                .await
                .expect("make first user admin");
            auth.require_admin(&first.token)
                .await
                .expect("first user is admin");
            auth.require_admin(&second.token)
                .await
                .expect_err("switching active session does not leak admin role");

            let forged = auth
                .set_active_device_session(SetActiveDeviceSession {
                    current_session_token: Some(first.token.clone()),
                    session_token: "forged".into(),
                    session_tokens: vec![first.token.clone(), second.token.clone()],
                })
                .await;
            assert!(matches!(forged, Err(AuthFlowError::InvalidCredentials)));

            let revoked = auth
                .revoke_device_session(RevokeDeviceSession {
                    current_session_token: Some(second.token.clone()),
                    session_token: second.token.clone(),
                    session_tokens: vec![first.token.clone(), second.token.clone()],
                })
                .await
                .expect("revoke active device session");
            assert!(revoked.revoked);
            assert_eq!(
                revoked.next_active.as_ref().map(|session| session.user.id),
                Some(first.user.id)
            );
            auth.current_session(CurrentSession {
                token: second.token,
            })
            .await
            .expect_err("revoked session is inactive");
            auth.current_session(CurrentSession { token: first.token })
                .await
                .expect("next active session remains current");
        }

        // r[verify auth.mcp.session]
        // r[verify auth.mcp.permissions]
        #[tokio::test]
        async fn mcp_authorization_uses_sessions_and_service_permission_checks() {
            let auth = auth();
            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "mcp-owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let outsider = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "mcp-outsider@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create outsider");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token.clone(),
                    name: "MCP Org".into(),
                    slug: "mcp-org".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create organization");
            let allowed = auth
                .authorize_mcp_request(AuthorizeMcpRequest {
                    session_token: Some(owner.token.clone()),
                    authorization_header: None,
                    organization_id: Some(organization.organization.id),
                    resource: Some("organization".into()),
                    action: Some("update".into()),
                })
                .await
                .expect("owner mcp authorization");
            assert!(allowed.allowed);
            assert_eq!(allowed.user_id, owner.user.id);
            assert_eq!(allowed.session_id, Some(owner.session.id));
            assert_eq!(allowed.api_key_id, None);

            let denied = auth
                .authorize_mcp_request(AuthorizeMcpRequest {
                    session_token: Some(outsider.token),
                    authorization_header: None,
                    organization_id: Some(organization.organization.id),
                    resource: Some("organization".into()),
                    action: Some("update".into()),
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));

            let session_bearer = auth
                .authorize_mcp_request(AuthorizeMcpRequest {
                    session_token: None,
                    authorization_header: Some(format!("Bearer {}", owner.token)),
                    organization_id: Some(organization.organization.id),
                    resource: Some("organization".into()),
                    action: Some("update".into()),
                })
                .await
                .expect("session bearer mcp authorization");
            assert_eq!(session_bearer.session_id, Some(owner.session.id));

            confirm(&auth, &owner.token).await;
            let api_key = auth
                .create_api_key(CreateApiKey {
                    session_token: owner.token,
                    name: Some("mcp-key".into()),
                    expires_at: None,
                    permissions_json: Some(r#"{"tool":["call"]}"#.into()),
                    rate_limit_time_window: None,
                    rate_limit_max: None,
                    metadata_json: None,
                })
                .await
                .expect("create mcp api key");
            let api_key_allowed = auth
                .authorize_mcp_request(AuthorizeMcpRequest {
                    session_token: None,
                    authorization_header: Some(format!("Bearer {}", api_key.key.clone())),
                    organization_id: None,
                    resource: Some("tool".into()),
                    action: Some("call".into()),
                })
                .await
                .expect("api key mcp authorization");
            assert_eq!(api_key_allowed.session_id, None);
            assert_eq!(api_key_allowed.api_key_id, Some(api_key.api_key.id));

            let api_key_denied = auth
                .authorize_mcp_request(AuthorizeMcpRequest {
                    session_token: None,
                    authorization_header: Some(format!("Bearer {}", api_key.key)),
                    organization_id: None,
                    resource: Some("tool".into()),
                    action: Some("delete".into()),
                })
                .await;
            assert!(matches!(
                api_key_denied,
                Err(AuthFlowError::PermissionDenied)
            ));
        }

        // r[verify auth.lastlogin.track-email]
        // r[verify auth.lastlogin.track-oauth]
        // r[verify auth.lastlogin.track-passkey]
        // r[verify auth.lastlogin.track-email-otp]
        // r[verify auth.lastlogin.track-magic-link]
        // r[verify auth.lastlogin.track-anonymous-upgrade]
        // r[verify auth.lastlogin.query]
        // r[verify auth.lastlogin.clear]
        // r[verify auth.lastlogin.cookie-config]
        #[tokio::test]
        async fn last_login_method_tracks_query_and_clear_across_login_paths() {
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .oauth_signup_enabled(true)
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");

            let email = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "last-email@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create email user");
            assert_last_login_method(&auth, &email.token, Some("email")).await;

            let signed_in = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "last-email@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in email user");
            assert_last_login_method(&auth, &signed_in.token, Some("email")).await;

            let oauth = auth
                .sign_in_oauth_account(SignInOAuthAccount {
                    provider_id: "github".into(),
                    account_id: "gh-last-login".into(),
                    email: Some("last-oauth@example.com".into()),
                    email_verified: true,
                    name: None,
                    image: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in oauth user");
            assert_last_login_method(&auth, &oauth.token, Some("github")).await;

            let otp = auth
                .send_email_otp(SendEmailOtp {
                    email: "last-otp@example.com".into(),
                })
                .await
                .expect("send email otp");
            let otp = auth
                .verify_email_otp(VerifyEmailOtp {
                    email: "last-otp@example.com".into(),
                    otp: otp.token,
                    create_session: true,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("verify email otp");
            assert_last_login_method(
                &auth,
                otp.token.as_deref().expect("otp session token"),
                Some("email-otp"),
            )
            .await;

            let magic = auth
                .send_magic_link(SendMagicLink {
                    email: "last-magic@example.com".into(),
                    callback_url: None,
                })
                .await
                .expect("send magic link");
            let magic = auth
                .verify_magic_link(VerifyMagicLink {
                    email: "last-magic@example.com".into(),
                    token: magic.token,
                    callback_url: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("verify magic link");
            assert_last_login_method(&auth, magic.token.as_deref().unwrap(), Some("magic-link"))
                .await;

            let anonymous = auth
                .sign_in_anonymous(SignInAnonymous {
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in anonymous");
            assert_last_login_method(&auth, &anonymous.token, Some("anonymous")).await;
            let upgraded = auth
                .link_anonymous_email_password(LinkAnonymousEmailPassword {
                    session_token: anonymous.token,
                    email: "last-anonymous@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                })
                .await
                .expect("upgrade anonymous user");
            assert_last_login_method(&auth, &upgraded.token, Some("email")).await;

            // Passkey sign-in has its own tests, with a software
            // authenticator that really signs — see
            // `a_passkey_registers_and_then_actually_signs_you_in`.
            // Fabricating a credential here is exactly what the old
            // version of this test did, and it is what made an
            // unverified sign-in look tested.

            // Clearing works on any session; `upgraded` is the last
            // one this test signed in with.
            let cleared = auth
                .clear_last_login_method(ClearLastLoginMethod {
                    session_token: upgraded.token.clone(),
                })
                .await
                .expect("clear last login method");
            assert_eq!(cleared.method, None);
            assert_eq!(cleared.cookie_name, "better-auth.last_used_login_method");
            assert_eq!(cleared.max_age_seconds, 60 * 60 * 24 * 30);
            assert_last_login_method(&auth, &upgraded.token, None).await;
        }

        // r[verify auth.oauth.link-authenticated]
        // r[verify auth.oauth.provider-account-unique]
        // r[verify auth.oauth.signin-existing-account]
        // r[verify auth.oauth.unlink-last-credential]
        // r[verify auth.oauth.access-token]
        // r[verify auth.oauth.refresh-token]
        #[tokio::test]
        async fn oauth_link_and_signin_round_trip() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            auth.link_oauth_account(LinkOAuthAccount {
                session_token: bundle.token.clone(),
                provider_id: "github".into(),
                account_id: "123".into(),
                access_token_ciphertext: Some("access-token-one".into()),
                refresh_token_ciphertext: Some("refresh-token-one".into()),
                id_token_ciphertext: None,
                scope: Some("read:user".into()),
            })
            .await
            .expect("link oauth account");

            let duplicate_session = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in")
                .token;
            let duplicate = auth
                .link_oauth_account(LinkOAuthAccount {
                    session_token: duplicate_session,
                    provider_id: "github".into(),
                    account_id: "123".into(),
                    access_token_ciphertext: None,
                    refresh_token_ciphertext: None,
                    id_token_ciphertext: None,
                    scope: None,
                })
                .await;
            assert!(matches!(duplicate, Err(AuthFlowError::InvalidInput(_))));

            let oauth = auth
                .sign_in_oauth_account(SignInOAuthAccount {
                    provider_id: "github".into(),
                    account_id: "123".into(),
                    email: None,
                    email_verified: false,
                    name: None,
                    image: None,
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("oauth-test".into()),
                })
                .await
                .expect("oauth sign in");
            assert_eq!(oauth.user.id, bundle.user.id);
            assert_eq!(oauth.session.user_agent.as_deref(), Some("oauth-test"));
            let access_token = auth
                .get_oauth_access_token(GetOAuthAccessToken {
                    session_token: bundle.token.clone(),
                    provider_id: "github".into(),
                    account_id: "123".into(),
                })
                .await
                .expect("get oauth access token");
            assert_eq!(
                access_token.access_token.as_deref(),
                Some("access-token-one")
            );
            assert_eq!(access_token.scope.as_deref(), Some("read:user"));

            let refreshed = auth
                .refresh_oauth_token(RefreshOAuthToken {
                    session_token: bundle.token.clone(),
                    provider_id: "github".into(),
                    account_id: "123".into(),
                    access_token: "access-token-two".into(),
                    refresh_token: None,
                    id_token: Some("id-token-two".into()),
                    access_token_expires_at: Some(Utc::now() + Duration::hours(1)),
                    refresh_token_expires_at: None,
                    scope: Some("user:email".into()),
                })
                .await
                .expect("refresh oauth token");
            assert_eq!(refreshed.access_token.as_deref(), Some("access-token-two"));
            assert_eq!(refreshed.scope.as_deref(), Some("user:email"));
            let access_token = auth
                .get_oauth_access_token(GetOAuthAccessToken {
                    session_token: bundle.token.clone(),
                    provider_id: "github".into(),
                    account_id: "123".into(),
                })
                .await
                .expect("get refreshed oauth access token");
            assert_eq!(
                access_token.access_token.as_deref(),
                Some("access-token-two")
            );

            auth.unlink_oauth_account(UnlinkOAuthAccount {
                session_token: auth
                    .sign_in_email_password(SignInEmailPassword {
                        email: "user@example.com".into(),
                        password: "correct horse battery staple".into(),
                        ip_address: None,
                        user_agent: None,
                    })
                    .await
                    .expect("password sign in")
                    .token,
                provider_id: "github".into(),
                account_id: "123".into(),
            })
            .await
            .expect("unlink oauth when password remains");
            let unlinked = auth
                .sign_in_oauth_account(SignInOAuthAccount {
                    provider_id: "github".into(),
                    account_id: "123".into(),
                    email: None,
                    email_verified: false,
                    name: None,
                    image: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(unlinked, Err(AuthFlowError::InvalidCredentials)));
        }

        // r[verify auth.oauth.signin-new-account]
        // r[verify auth.oauth.email-trust]
        #[tokio::test]
        async fn oauth_signup_requires_config_and_trusts_only_verified_provider_email() {
            let disabled = auth();
            let rejected = disabled
                .sign_in_oauth_account(SignInOAuthAccount {
                    provider_id: "github".into(),
                    account_id: "new".into(),
                    email: Some("User@Example.COM".into()),
                    email_verified: true,
                    name: Some("User".into()),
                    image: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(rejected, Err(AuthFlowError::InvalidCredentials)));

            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .oauth_signup_enabled(true)
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let unverified = auth
                .sign_in_oauth_account(SignInOAuthAccount {
                    provider_id: "github".into(),
                    account_id: "new".into(),
                    email: Some("User@Example.COM".into()),
                    email_verified: false,
                    name: Some("User".into()),
                    image: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("oauth signup");
            assert_eq!(unverified.user.email.as_deref(), Some("User@example.com"));
            assert!(!unverified.user.email_verified);

            let verified = auth
                .sign_in_oauth_account(SignInOAuthAccount {
                    provider_id: "google".into(),
                    account_id: "new-verified".into(),
                    email: Some("verified@example.com".into()),
                    email_verified: true,
                    name: Some("Verified".into()),
                    image: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("verified oauth signup");
            assert!(verified.user.email_verified);

            let unlink_last = auth
                .unlink_oauth_account(UnlinkOAuthAccount {
                    session_token: unverified.token,
                    provider_id: "github".into(),
                    account_id: "new".into(),
                })
                .await;
            assert!(matches!(unlink_last, Err(AuthFlowError::InvalidInput(_))));
        }

        // r[verify auth.oauth.token-encryption]
        #[tokio::test]
        async fn oauth_token_storage_encrypts_before_persisting() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            auth.link_oauth_account(LinkOAuthAccount {
                session_token: bundle.token,
                provider_id: "github".into(),
                account_id: "123".into(),
                access_token_ciphertext: Some("plain-access-token".into()),
                refresh_token_ciphertext: None,
                id_token_ciphertext: None,
                scope: None,
            })
            .await
            .expect("link oauth account with token storage");

            let account = auth
                .storage
                .find_account_by_provider_account("github", "123")
                .await
                .expect("load oauth account")
                .expect("oauth account exists");
            let stored = account
                .access_token_ciphertext
                .expect("stored access token ciphertext");
            assert_ne!(stored, "plain-access-token");
            assert!(!stored.contains("plain-access-token"));
        }

        // r[verify auth.oauth.state-csrf]
        // r[verify auth.oauth.provider-registry]
        // r[verify auth.oauth.generic-provider]
        #[tokio::test]
        async fn oauth_state_is_hashed_expiring_and_single_use() {
            let providers = crate::flows::oauth::built_in_oauth_providers();
            assert!(providers.iter().any(|provider| provider.id == "google"));
            assert!(providers.iter().any(|provider| provider.id == "github"));
            assert!(providers.iter().any(|provider| provider.id == "discord"));
            let generic = crate::flows::oauth::generic_oauth_provider(
                "custom",
                "https://provider.example/authorize",
                "https://provider.example/token",
                "https://provider.example/userinfo",
                &["openid", "email"],
            );
            assert_eq!(generic.id, "custom");
            assert_eq!(generic.scopes, &["openid", "email"]);

            let auth = auth();
            let state = auth
                .begin_oauth_authorization(BeginOAuthAuthorization {
                    provider_id: "github".into(),
                })
                .await
                .expect("begin oauth authorization");
            assert_eq!(state.identifier, "oauth-state:github");
            assert!(!state.token.is_empty());

            let stored = auth
                .storage
                .inner
                .lock()
                .expect("lock memory storage")
                .verifications
                .values()
                .find(|verification| verification.identifier == state.identifier)
                .cloned()
                .expect("stored oauth state");
            assert_ne!(stored.value_hash, state.token);
            assert!(stored.expires_at > Utc::now());

            let wrong_provider = auth
                .verify_oauth_state(VerifyOAuthState {
                    provider_id: "google".into(),
                    state: state.token.clone(),
                })
                .await;
            assert!(matches!(
                wrong_provider,
                Err(AuthFlowError::InvalidCredentials)
            ));

            let wrong_state = auth
                .verify_oauth_state(VerifyOAuthState {
                    provider_id: "github".into(),
                    state: "wrong-state".into(),
                })
                .await;
            assert!(matches!(
                wrong_state,
                Err(AuthFlowError::InvalidCredentials)
            ));

            auth.verify_oauth_state(VerifyOAuthState {
                provider_id: "github".into(),
                state: state.token.clone(),
            })
            .await
            .expect("verify oauth state");

            let reused = auth
                .verify_oauth_state(VerifyOAuthState {
                    provider_id: "github".into(),
                    state: state.token,
                })
                .await;
            assert!(matches!(reused, Err(AuthFlowError::InvalidCredentials)));
        }

        /// A software authenticator standing in for a phone or a
        /// security key. It really does hold a private key and really
        /// does sign, so these are end-to-end `WebAuthn` ceremonies
        /// rather than fixtures.
        fn authenticator() -> webauthn_authenticator_rs::WebauthnAuthenticator<
            webauthn_authenticator_rs::softpasskey::SoftPasskey,
        > {
            webauthn_authenticator_rs::WebauthnAuthenticator::new(
                webauthn_authenticator_rs::softpasskey::SoftPasskey::new(true),
            )
        }

        fn passkey_origin() -> url::Url {
            url::Url::parse("http://localhost:3000").expect("origin")
        }

        /// An engine configured for passkeys at `localhost:3000`.
        fn passkey_auth() -> ArchitectAuth<MemoryStorage> {
            ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .storage(MemoryStorage::default())
                .passkey_rp_id("localhost")
                .passkey_allowed_origin("http://localhost:3000")
                .passkey_rp_name("FastTrackStudio")
                .build()
                .expect("build auth")
        }

        /// Confirm `session_token`'s person, who has the usual password.
        async fn confirm(auth: &ArchitectAuth<MemoryStorage>, session_token: &str) {
            auth.confirm_session(session_token, "correct horse battery staple")
                .await
                .expect("confirm");
        }

        /// `person`'s address is proven.
        fn prove(auth: &ArchitectAuth<MemoryStorage>, person: &AuthSessionBundle) {
            auth.storage.proven(&person.user);
        }

        /// Register a passkey the way a browser would.
        async fn register_passkey(
            auth: &ArchitectAuth<MemoryStorage>,
            authenticator: &mut webauthn_authenticator_rs::WebauthnAuthenticator<
                webauthn_authenticator_rs::softpasskey::SoftPasskey,
            >,
            session_token: &str,
            name: &str,
        ) -> Result<auth_proto::AuthPasskey, AuthFlowError> {
            let answer = match auth.confirm_with(session_token).await? {
                crate::confirm::ConfirmWith::CodeTo(email) => {
                    auth.send_email_otp(SendEmailOtp { email }).await?.token
                }
                _ => "correct horse battery staple".into(),
            };
            auth.confirm_session(session_token, &answer)
                .await
                .expect("confirm");
            let challenge = auth
                .begin_passkey_registration(BeginPasskeyRegistration {
                    session_token: session_token.to_owned(),
                })
                .await
                .expect("begin registration");
            let options = serde_json::from_str(&challenge.options_json).expect("options");
            let credential = authenticator
                .do_registration(passkey_origin(), options)
                .expect("authenticator registers");
            auth.complete_passkey_registration(CompletePasskeyRegistration {
                session_token: session_token.to_owned(),
                handle: challenge.handle,
                name: name.to_owned(),
                credential_json: serde_json::to_string(&credential).expect("serialise"),
            })
            .await
        }

        // r[verify auth.siwe.verify]
        #[tokio::test]
        async fn a_wallet_address_cannot_be_claimed_without_its_key() {
            // The shape the old placeholder had: the address is read
            // out of the message text, so if the signature is not
            // actually checked against it, writing somebody else's
            // address in is a complete impersonation.
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .siwe_domain("auth.example.com")
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let (mallory_key, _) = crate::flows::siwe::test_wallet(3);
            let (_, victim) = crate::flows::siwe::test_wallet(5);

            let nonce = auth
                .create_siwe_nonce(CreateSiweNonce)
                .await
                .expect("nonce");
            // Mallory's key, the victim's address in the text.
            let message = format!(
                "auth.example.com\nAddress: {victim}\nURI: https://auth.example.com\nVersion: 1\nChain ID: 1\nNonce: {}",
                nonce.token
            );
            let signature = crate::flows::siwe::test_sign(&mallory_key, &message);
            let stolen = auth
                .verify_siwe_message(VerifySiweMessage {
                    message,
                    signature,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(
                matches!(stolen, Err(AuthFlowError::InvalidCredentials)),
                "signing with one key must not claim another address"
            );
        }

        #[tokio::test]
        async fn a_signature_that_is_not_one_is_refused_rather_than_panicking() {
            let auth = ArchitectAuth::builder()
                .secret("a-secret-at-least-32-bytes-long!!")
                .siwe_domain("auth.example.com")
                .storage(MemoryStorage::default())
                .build()
                .expect("build auth");
            let (_, address) = crate::flows::siwe::test_wallet(11);
            let nonce = auth
                .create_siwe_nonce(CreateSiweNonce)
                .await
                .expect("nonce");
            let message = format!(
                "auth.example.com\nAddress: {address}\nURI: https://auth.example.com\nVersion: 1\nChain ID: 1\nNonce: {}",
                nonce.token
            );

            // Everything a wallet might send when something went wrong,
            // and everything an attacker sends on purpose.
            for signature in [
                "",
                "0x",
                "not hex at all",
                "0xdeadbeef",
                // Right length, wrong content.
                &format!("0x{}", "11".repeat(65)),
                // A valid-looking signature with an impossible `v`.
                &format!("0x{}ff", "11".repeat(64)),
                // The old placeholder's shape.
                "test:whatever",
            ] {
                let refused = auth
                    .verify_siwe_message(VerifySiweMessage {
                        message: message.clone(),
                        signature: signature.to_owned(),
                        ip_address: None,
                        user_agent: None,
                    })
                    .await;
                assert!(refused.is_err(), "{signature:?} must not verify");
            }
        }

        // r[verify auth.twofactor.signin-required]
        #[tokio::test]
        async fn every_way_in_owes_the_second_factor_not_just_the_password_form() {
            // Before this, enabling two-factor protected the password
            // form and nothing else: an emailed code, an emailed link, a
            // passkey and a social button each issued an ACTIVE session
            // and walked straight past the challenge. The spec's MUST is
            // unqualified, so all of them owe it.
            let auth = passkey_auth();
            let person = user(&auth, "ada@example.com").await;
            confirm(&auth, &person.token).await;
            prove(&auth, &person);
            let enrollment = auth
                .begin_two_factor_enrollment(BeginTwoFactorEnrollment {
                    session_token: person.token.clone(),
                    account_label: "ada@example.com".into(),
                    issuer: "FastTrackStudio".into(),
                })
                .await
                .expect("enrol");
            auth.confirm_two_factor(ConfirmTwoFactor {
                session_token: person.token.clone(),
                code: totp_code(&enrollment.secret),
            })
            .await
            .expect("confirm");

            // A mailed code.
            let otp = auth
                .send_email_otp(SendEmailOtp {
                    email: "ada@example.com".into(),
                })
                .await
                .expect("send code");
            let bundle = auth
                .verify_email_otp(VerifyEmailOtp {
                    email: "ada@example.com".into(),
                    otp: otp.token,
                    create_session: true,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("verify code");
            let session = bundle.session.expect("a session");
            assert!(
                !session.active,
                "an emailed code must not skip the second factor"
            );

            // A mailed link.
            let link = auth
                .send_magic_link(SendMagicLink {
                    email: "ada@example.com".into(),
                    callback_url: None,
                })
                .await
                .expect("send link");
            let verified = auth
                .verify_magic_link(VerifyMagicLink {
                    email: "ada@example.com".into(),
                    token: link.token,
                    callback_url: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("verify link");
            assert!(
                !verified.session.unwrap().active,
                "an emailed link must not skip the second factor"
            );

            // A passkey. Debatable — the authenticator did verify the
            // person — but the spec does not carve it out, and a route
            // that silently exempts itself is the shape this test
            // exists to catch.
            let mut authenticator = authenticator();
            register_passkey(&auth, &mut authenticator, &person.token, "phone")
                .await
                .expect("register");
            let challenge = auth
                .begin_passkey_authentication(BeginPasskeyAuthentication {
                    email: Some("ada@example.com".into()),
                })
                .await
                .expect("begin");
            let options = serde_json::from_str(&challenge.options_json).expect("options");
            let assertion = authenticator
                .do_authentication(passkey_origin(), options)
                .expect("sign");
            let signed_in = auth
                .complete_passkey_authentication(CompletePasskeyAuthentication {
                    handle: challenge.handle,
                    credential_json: serde_json::to_string(&assertion).expect("serialise"),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("passkey sign-in");
            assert!(
                !signed_in.session.active,
                "a passkey must not skip the second factor"
            );

            // And the challenge really does finish the job.
            auth.verify_two_factor(VerifyTwoFactor {
                session_token: signed_in.token.clone(),
                code: totp_code(&enrollment.secret),
            })
            .await
            .expect("second factor");
            auth.current_session(CurrentSession {
                token: signed_in.token,
            })
            .await
            .expect("the session is usable once the factor is given");
        }

        // r[verify auth.passkey.assertion-signature]
        // r[verify auth.passkey.challenge-random]
        // r[verify auth.passkey.rp-origin]
        #[tokio::test]
        async fn a_passkey_registers_and_then_actually_signs_you_in() {
            let auth = passkey_auth();
            let person = user(&auth, "ada@example.com").await;
            let mut authenticator = authenticator();

            let passkey = register_passkey(&auth, &mut authenticator, &person.token, "My phone")
                .await
                .expect("register");
            assert_eq!(passkey.name, "My phone");
            assert_eq!(passkey.user_id, person.user.id);
            // The stored key is a real serialised credential, not the
            // literal string the old fabricated test passed in.
            assert!(
                passkey.public_key.contains("cred"),
                "{}",
                passkey.public_key
            );

            // Sign in with it. Keyed by address, because the software
            // authenticator does not make resident keys.
            let challenge = auth
                .begin_passkey_authentication(BeginPasskeyAuthentication {
                    email: Some("ada@example.com".into()),
                })
                .await
                .expect("begin authentication");
            let options = serde_json::from_str(&challenge.options_json).expect("options");
            let assertion = authenticator
                .do_authentication(passkey_origin(), options)
                .expect("authenticator signs");
            let bundle = auth
                .complete_passkey_authentication(CompletePasskeyAuthentication {
                    handle: challenge.handle,
                    credential_json: serde_json::to_string(&assertion).expect("serialise"),
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("passkey-test".into()),
                })
                .await
                .expect("a real assertion signs in");
            assert_eq!(bundle.user.id, person.user.id);
            assert_eq!(bundle.session.user_agent.as_deref(), Some("passkey-test"));
        }

        // r[verify auth.passkey.assertion-signature]
        #[tokio::test]
        async fn a_credential_id_alone_no_longer_signs_anybody_in() {
            // The bypass, as a test. Before the assertion was verified,
            // knowing a credential id was enough: ask for a challenge,
            // send it back with a higher counter, receive a session.
            // Now the same moves produce nothing, because none of them
            // involves a signature.
            let auth = passkey_auth();
            let person = user(&auth, "ada@example.com").await;
            let mut authenticator = authenticator();
            let passkey = register_passkey(&auth, &mut authenticator, &person.token, "phone")
                .await
                .expect("register");

            let challenge = auth
                .begin_passkey_authentication(BeginPasskeyAuthentication {
                    email: Some("ada@example.com".into()),
                })
                .await
                .expect("begin authentication");

            // Everything an attacker could know or guess, shaped like a
            // real credential and signed by nobody.
            let forged = serde_json::json!({
                "id": passkey.credential_id,
                "rawId": passkey.credential_id,
                "type": "public-key",
                "extensions": {},
                "response": {
                    "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ",
                    "clientDataJSON": "e30",
                    "signature": "MEUCIQD",
                    "userHandle": null
                }
            });
            let refused = auth
                .complete_passkey_authentication(CompletePasskeyAuthentication {
                    handle: challenge.handle,
                    credential_json: forged.to_string(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(
                refused.is_err(),
                "a credential id and a counter must not be enough"
            );
        }

        #[tokio::test]
        async fn a_challenge_is_single_use() {
            let auth = passkey_auth();
            let person = user(&auth, "ada@example.com").await;
            let mut authenticator = authenticator();
            register_passkey(&auth, &mut authenticator, &person.token, "phone")
                .await
                .expect("register");

            let challenge = auth
                .begin_passkey_authentication(BeginPasskeyAuthentication {
                    email: Some("ada@example.com".into()),
                })
                .await
                .expect("begin");
            let options = serde_json::from_str(&challenge.options_json).expect("options");
            let assertion = authenticator
                .do_authentication(passkey_origin(), options)
                .expect("sign");
            let credential_json = serde_json::to_string(&assertion).expect("serialise");

            auth.complete_passkey_authentication(CompletePasskeyAuthentication {
                handle: challenge.handle.clone(),
                credential_json: credential_json.clone(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("first use");

            // Replaying the very same assertion must not work: the
            // ceremony is deleted when it is taken, whatever the
            // outcome.
            let replayed = auth
                .complete_passkey_authentication(CompletePasskeyAuthentication {
                    handle: challenge.handle,
                    credential_json,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(replayed, Err(AuthFlowError::InvalidCredentials)));
        }

        #[tokio::test]
        async fn a_registration_ceremony_cannot_be_finished_by_somebody_else() {
            let auth = passkey_auth();
            let ada = user(&auth, "ada@example.com").await;
            let mallory = user(&auth, "mallory@example.com").await;
            let mut authenticator = authenticator();

            auth.confirm_session(&ada.token, "correct horse battery staple")
                .await
                .expect("confirm");
            let challenge = auth
                .begin_passkey_registration(BeginPasskeyRegistration {
                    session_token: ada.token.clone(),
                })
                .await
                .expect("begin");
            let options = serde_json::from_str(&challenge.options_json).expect("options");
            let credential = authenticator
                .do_registration(passkey_origin(), options)
                .expect("register");

            // Ada started it; Mallory tries to finish it, which would
            // otherwise attach a credential Mallory holds to Ada's
            // ceremony.
            let stolen = auth
                .complete_passkey_registration(CompletePasskeyRegistration {
                    session_token: mallory.token,
                    handle: challenge.handle,
                    name: "not mine".into(),
                    credential_json: serde_json::to_string(&credential).expect("serialise"),
                })
                .await;
            assert!(matches!(stolen, Err(AuthFlowError::PermissionDenied)));
        }

        #[tokio::test]
        async fn an_unknown_address_is_answered_exactly_like_a_known_one() {
            // Otherwise this endpoint is a way to ask whether somebody
            // has an account here.
            let auth = passkey_auth();
            let person = user(&auth, "ada@example.com").await;
            let mut authenticator = authenticator();
            register_passkey(&auth, &mut authenticator, &person.token, "phone")
                .await
                .expect("register");

            for email in ["ada@example.com", "nobody@example.com", "not-an-address"] {
                let challenge = auth
                    .begin_passkey_authentication(BeginPasskeyAuthentication {
                        email: Some(email.into()),
                    })
                    .await
                    .expect("every address gets a challenge");
                assert!(!challenge.handle.is_empty(), "{email}");
                assert!(challenge.options_json.contains("challenge"), "{email}");
            }
        }

        // r[verify auth.passkey.list]
        #[tokio::test]
        async fn passkeys_are_listed_and_deleted_only_by_their_owner() {
            let auth = passkey_auth();
            let ada = user(&auth, "ada@example.com").await;
            let mallory = user(&auth, "mallory@example.com").await;
            let mut authenticator = authenticator();
            let passkey = register_passkey(&auth, &mut authenticator, &ada.token, "phone")
                .await
                .expect("register");

            assert_eq!(
                auth.list_passkeys(ListPasskeys {
                    session_token: ada.token.clone(),
                })
                .await
                .expect("list")
                .len(),
                1
            );
            assert!(
                auth.list_passkeys(ListPasskeys {
                    session_token: mallory.token.clone(),
                })
                .await
                .expect("list")
                .is_empty()
            );

            let stolen = auth
                .delete_passkey(DeletePasskey {
                    session_token: mallory.token,
                    credential_id: passkey.credential_id.clone(),
                })
                .await;
            assert!(matches!(stolen, Err(AuthFlowError::PermissionDenied)));

            // Ada has a password too, so the passkey is not her last way in.
            auth.delete_passkey(DeletePasskey {
                session_token: ada.token,
                credential_id: passkey.credential_id,
            })
            .await
            .expect("owner deletes their own");
        }

        // r[verify auth.passkey.delete-last-credential]
        #[tokio::test]
        async fn passkey_delete_rejects_last_signin_credential() {
            let auth = auth();
            let user = auth
                .storage
                .create_user(AuthUserCreate {
                    email: Some("passkey@example.com".into()),
                    name: None,
                    email_verified: true,
                    image: None,
                    username: None,
                    display_username: None,
                    two_factor_enabled: false,
                    role: None,
                    banned: false,
                    ban_reason: None,
                    ban_expires: None,
                    metadata_json: "{}".into(),
                })
                .await
                .expect("create passkey-only user");
            let session = auth
                .issue_session(
                    user.clone(),
                    Because::Way(WayUsed::Address("passkey@example.com".into())),
                    None,
                    None,
                )
                .await
                .expect("issue passkey-only setup session");
            let mut authenticator = authenticator();
            let passkey =
                register_passkey(&auth, &mut authenticator, &session.token, "security key")
                    .await
                    .expect("register");

            let rejected = auth
                .delete_passkey(DeletePasskey {
                    session_token: session.token.clone(),
                    credential_id: passkey.credential_id.clone(),
                })
                .await;
            assert!(matches!(rejected, Err(AuthFlowError::InvalidInput(_))));

            let password =
                super::password_account(user.id, "passkey@example.com".into(), "a hash".into());
            auth.storage
                .set_up(By::Operator(user.id), SetUp::LinkedAccount(password))
                .await
                .expect("add password credential");
            auth.delete_passkey(DeletePasskey {
                session_token: session.token,
                credential_id: passkey.credential_id,
            })
            .await
            .expect("delete passkey when password remains");
        }

        // r[verify auth.device.create]
        // r[verify auth.device.verify]
        // r[verify auth.device.approve-deny]
        // r[verify auth.device.polling]
        // r[verify auth.device.expiry]
        #[tokio::test]
        async fn device_authorization_handles_polling_approval_denial_and_expiry() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "device@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let pending = auth
                .create_device_authorization(CreateDeviceAuthorization {
                    client_id: "television".into(),
                    scope: Some("openid profile".into()),
                    expires_in_seconds: Some(60),
                    interval_seconds: Some(5),
                })
                .await
                .expect("create device authorization");
            assert_eq!(pending.expires_in_seconds, 60);
            assert_eq!(pending.interval_seconds, 5);
            assert!(
                pending
                    .verification_uri_complete
                    .contains(&pending.user_code)
            );

            let verification = auth
                .verify_device_code(VerifyDeviceCode {
                    user_code: pending.user_code.clone(),
                })
                .await
                .expect("verify user code");
            assert_eq!(verification.client_id, "television");
            assert_eq!(verification.scope.as_deref(), Some("openid profile"));

            let authorization_pending = auth
                .poll_device_token(PollDeviceToken {
                    device_code: pending.device_code.clone(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(
                authorization_pending,
                Err(AuthFlowError::VerificationRequired)
            ));
            let slow_down = auth
                .poll_device_token(PollDeviceToken {
                    device_code: pending.device_code,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(
                slow_down,
                Err(AuthFlowError::InvalidInput(message)) if message == "slow_down"
            ));

            let approved = auth
                .create_device_authorization(CreateDeviceAuthorization {
                    client_id: "cli".into(),
                    scope: None,
                    expires_in_seconds: Some(60),
                    interval_seconds: Some(5),
                })
                .await
                .expect("create approval device authorization");
            auth.approve_device_code(ApproveDeviceCode {
                session_token: bundle.token.clone(),
                user_code: approved.user_code,
            })
            .await
            .expect("approve device code");
            let session = auth
                .poll_device_token(PollDeviceToken {
                    device_code: approved.device_code,
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("device-client".into()),
                })
                .await
                .expect("poll approved token");
            assert_eq!(session.user.id, bundle.user.id);
            assert_eq!(session.session.user_agent.as_deref(), Some("device-client"));

            let denied = auth
                .create_device_authorization(CreateDeviceAuthorization {
                    client_id: "denied-client".into(),
                    scope: None,
                    expires_in_seconds: Some(60),
                    interval_seconds: Some(5),
                })
                .await
                .expect("create denied device authorization");
            auth.deny_device_code(DenyDeviceCode {
                user_code: denied.user_code,
            })
            .await
            .expect("deny device code");
            let denied_poll = auth
                .poll_device_token(PollDeviceToken {
                    device_code: denied.device_code,
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(denied_poll, Err(AuthFlowError::PermissionDenied)));

            let expired_auth = self::auth();
            let expired = expired_auth
                .create_device_authorization(CreateDeviceAuthorization {
                    client_id: "expired-client".into(),
                    scope: None,
                    expires_in_seconds: Some(60),
                    interval_seconds: Some(5),
                })
                .await
                .expect("create expired device authorization");
            {
                let mut inner = expired_auth
                    .storage
                    .inner
                    .lock()
                    .expect("lock memory storage");
                for verification in inner.verifications.values_mut() {
                    verification.expires_at = crate::expiry::ago(1);
                }
            }
            assert!(matches!(
                expired_auth
                    .verify_device_code(VerifyDeviceCode {
                        user_code: expired.user_code
                    })
                    .await,
                Err(AuthFlowError::InvalidCredentials)
            ));
            assert!(matches!(
                expired_auth
                    .poll_device_token(PollDeviceToken {
                        device_code: expired.device_code,
                        ip_address: None,
                        user_agent: None,
                    })
                    .await,
                Err(AuthFlowError::InvalidCredentials)
            ));
        }

        // r[verify auth.anonymous.signin]
        // r[verify auth.anonymous.policy]
        // r[verify auth.anonymous.link]
        // r[verify auth.anonymous.revoke-obsolete]
        // r[verify auth.anonymous.cleanup]
        #[tokio::test]
        async fn anonymous_user_upgrades_without_bypassing_policy() {
            let auth = auth();
            let anonymous = auth
                .sign_in_anonymous(SignInAnonymous {
                    metadata_json: Some(r#"{"cart_id":"cart-1"}"#.into()),
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("anon-test".into()),
                })
                .await
                .expect("sign in anonymous");
            assert!(anonymous.user.email.is_none());
            assert_eq!(anonymous.user.role.as_deref(), Some("anonymous"));
            let metadata = serde_json::from_str::<serde_json::Value>(&anonymous.user.metadata_json)
                .expect("anonymous metadata");
            assert_eq!(metadata["anonymous"], true);
            assert_eq!(metadata["cart_id"], "cart-1");

            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token,
                    name: "Owner Org".into(),
                    slug: "owner-org".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create owner org");
            let denied = auth
                .authorize_organization_action(AuthorizeOrganizationAction {
                    session_token: anonymous.token.clone(),
                    organization_id: organization.organization.id,
                    resource: "organization".into(),
                    action: "update".into(),
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));

            let upgraded = auth
                .link_anonymous_email_password(LinkAnonymousEmailPassword {
                    session_token: anonymous.token.clone(),
                    email: "upgraded@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: Some("Upgraded".into()),
                    username: Some("upgraded".into()),
                    image: Some("https://example.com/avatar.png".into()),
                })
                .await
                .expect("upgrade anonymous");
            assert_eq!(upgraded.user.id, anonymous.user.id);
            assert_eq!(upgraded.user.email.as_deref(), Some("upgraded@example.com"));
            let upgraded_metadata =
                serde_json::from_str::<serde_json::Value>(&upgraded.user.metadata_json)
                    .expect("upgraded metadata");
            assert_eq!(upgraded_metadata["anonymous"], false);
            assert_eq!(upgraded_metadata["upgraded_from_anonymous"], true);
            assert_eq!(upgraded_metadata["cart_id"], "cart-1");
            assert!(matches!(
                auth.current_session(CurrentSession {
                    token: anonymous.token
                })
                .await,
                Err(AuthFlowError::SessionExpired)
            ));
            auth.sign_in_email_password(SignInEmailPassword {
                email: "upgraded@example.com".into(),
                password: "correct horse battery staple".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("upgraded credential signs in");

            let stale = auth
                .sign_in_anonymous(SignInAnonymous {
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("stale anonymous");
            let recent = auth
                .sign_in_anonymous(SignInAnonymous {
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("recent anonymous");
            {
                let mut inner = auth.storage.inner.lock().expect("lock memory storage");
                inner
                    .users
                    .get_mut(&stale.user.id)
                    .expect("stale user")
                    .created_at = Utc::now() - Duration::days(30);
            }
            let admin = auth
                .storage
                .create_user(AuthUserCreate {
                    email: Some("admin@example.com".into()),
                    name: None,
                    email_verified: true,
                    image: None,
                    username: None,
                    display_username: None,
                    two_factor_enabled: false,
                    role: Some("admin".into()),
                    banned: false,
                    ban_reason: None,
                    ban_expires: None,
                    metadata_json: "{}".into(),
                })
                .await
                .expect("create admin");
            let admin_session = auth
                .issue_session(
                    admin,
                    Because::Way(WayUsed::Address("admin@example.com".into())),
                    None,
                    None,
                )
                .await
                .expect("issue admin session");
            let cleanup = auth
                .cleanup_anonymous_users(CleanupAnonymousUsers {
                    session_token: admin_session.token,
                    older_than_seconds: 60 * 60 * 24,
                })
                .await
                .expect("cleanup anonymous");
            assert_eq!(cleanup.deleted, 1);
            assert!(
                auth.storage
                    .find_user_by_id(stale.user.id)
                    .await
                    .expect("find stale")
                    .is_none()
            );
            assert!(
                auth.storage
                    .find_user_by_id(recent.user.id)
                    .await
                    .expect("find recent")
                    .is_some()
            );
        }

        // r[verify auth.apikey.random]
        // r[verify auth.apikey.hash-storage]
        // r[verify auth.apikey.prefix]
        // r[verify auth.apikey.raw-return-once]
        // r[verify auth.apikey.list]
        // r[verify auth.apikey.get]
        // r[verify auth.apikey.update]
        // r[verify auth.apikey.delete]
        // r[verify auth.apikey.verify]
        // r[verify auth.apikey.disabled]
        // r[verify auth.apikey.expired]
        // r[verify auth.apikey.permissions]
        // r[verify auth.apikey.rate-limit]
        // r[verify auth.apikey.revoke]
        #[tokio::test]
        async fn api_key_create_and_authenticate_checks_state() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            confirm(&auth, &bundle.token).await;
            let created = auth
                .create_api_key(CreateApiKey {
                    session_token: bundle.token.clone(),
                    name: Some("ci".into()),
                    expires_at: Some(Utc::now() + Duration::hours(1)),
                    permissions_json: Some(r#"{"repo":"read"}"#.into()),
                    rate_limit_time_window: None,
                    rate_limit_max: None,
                    metadata_json: None,
                })
                .await
                .expect("create api key");
            assert!(created.key.starts_with("ak_"));
            assert_ne!(created.api_key.key_hash, created.key);
            assert_eq!(created.api_key.prefix.as_deref(), Some(&created.key[..12]));

            let listed = auth
                .list_api_keys(ListApiKeys {
                    session_token: bundle.token.clone(),
                })
                .await
                .expect("list api keys");
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].id, created.api_key.id);

            let fetched = auth
                .get_api_key(GetApiKey {
                    session_token: bundle.token.clone(),
                    api_key_id: created.api_key.id,
                })
                .await
                .expect("get api key");
            assert_eq!(fetched.id, created.api_key.id);

            let updated = auth
                .update_api_key(UpdateApiKey {
                    session_token: bundle.token.clone(),
                    api_key_id: created.api_key.id,
                    name: Some("renamed".into()),
                    enabled: Some(true),
                    expires_at: None,
                    permissions_json: Some(r#"{"repo":["read","write"]}"#.into()),
                    rate_limit_time_window: None,
                    rate_limit_max: None,
                    metadata_json: Some(r#"{"env":"ci"}"#.into()),
                })
                .await
                .expect("update api key");
            assert_eq!(updated.name.as_deref(), Some("renamed"));
            assert_eq!(
                updated.permissions_json.as_deref(),
                Some(r#"{"repo":["read","write"]}"#)
            );
            assert_eq!(updated.key_hash, created.api_key.key_hash);

            let authenticated = auth
                .authenticate_api_key(AuthenticateApiKey {
                    key: created.key.clone(),
                })
                .await
                .expect("authenticate api key");
            assert_eq!(authenticated.user.id, created.user.id);
            auth.authorize_api_key(AuthorizeApiKey {
                key: created.key.clone(),
                permission: "repo:read".into(),
            })
            .await
            .expect("authorized api key");
            let denied_permission = auth
                .authorize_api_key(AuthorizeApiKey {
                    key: created.key.clone(),
                    permission: "repo:delete".into(),
                })
                .await;
            assert!(matches!(
                denied_permission,
                Err(AuthFlowError::PermissionDenied)
            ));
            auth.verify_api_key(VerifyApiKey {
                key: created.key.clone(),
                permission: Some("repo:write".into()),
            })
            .await
            .expect("verify api key with updated permission");

            auth.revoke_api_key(RevokeApiKey {
                session_token: bundle.token.clone(),
                api_key_id: created.api_key.id,
            })
            .await
            .expect("revoke api key");
            let disabled = auth
                .authenticate_api_key(AuthenticateApiKey {
                    key: created.key.clone(),
                })
                .await;
            assert!(matches!(disabled, Err(AuthFlowError::InvalidCredentials)));

            confirm(&auth, &bundle.token).await;
            let delete_me = auth
                .create_api_key(CreateApiKey {
                    session_token: bundle.token.clone(),
                    name: Some("delete-me".into()),
                    expires_at: None,
                    permissions_json: None,
                    rate_limit_time_window: None,
                    rate_limit_max: None,
                    metadata_json: None,
                })
                .await
                .expect("create api key to delete");
            auth.delete_api_key(DeleteApiKey {
                session_token: bundle.token.clone(),
                api_key_id: delete_me.api_key.id,
            })
            .await
            .expect("delete api key");
            let deleted = auth
                .get_api_key(GetApiKey {
                    session_token: bundle.token.clone(),
                    api_key_id: delete_me.api_key.id,
                })
                .await;
            assert!(matches!(deleted, Err(AuthFlowError::InvalidCredentials)));

            {
                let mut inner = auth.storage.inner.lock().expect("lock memory storage");
                let by_hash = inner
                    .api_keys_by_hash
                    .get_mut(&created.api_key.key_hash)
                    .expect("stored api key");
                by_hash.enabled = true;
                by_hash.expires_at = Some(crate::expiry::ago(1));
                let by_id = inner
                    .api_keys_by_id
                    .get_mut(&created.api_key.id)
                    .expect("stored api key by id");
                by_id.enabled = true;
                by_id.expires_at = Some(crate::expiry::ago(1));
            }
            let expired = auth
                .authenticate_api_key(AuthenticateApiKey { key: created.key })
                .await;
            assert!(matches!(expired, Err(AuthFlowError::InvalidCredentials)));

            confirm(&auth, &bundle.token).await;
            let limited = auth
                .create_api_key(CreateApiKey {
                    session_token: bundle.token,
                    name: Some("limited".into()),
                    expires_at: None,
                    permissions_json: None,
                    rate_limit_time_window: Some(60),
                    rate_limit_max: Some(1),
                    metadata_json: None,
                })
                .await
                .expect("create limited api key");
            auth.authenticate_api_key(AuthenticateApiKey {
                key: limited.key.clone(),
            })
            .await
            .expect("first limited request");
            let limited_again = auth
                .authenticate_api_key(AuthenticateApiKey { key: limited.key })
                .await;
            assert!(matches!(
                limited_again,
                Err(AuthFlowError::PermissionDenied)
            ));
        }

        // r[verify auth.bearer.parse]
        // r[verify auth.bearer.session]
        // r[verify auth.bearer.api-key]
        // r[verify auth.bearer.errors]
        #[tokio::test]
        async fn bearer_authenticates_sessions_and_api_keys_with_stable_errors() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "bearer@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let session_bearer = auth
                .authenticate_bearer_token(AuthenticateBearerToken {
                    authorization_header: Some(format!("Bearer {}", bundle.token)),
                })
                .await
                .expect("authenticate session bearer");
            assert_eq!(session_bearer.user.id, bundle.user.id);
            assert_eq!(session_bearer.strategy, BearerTokenStrategy::Session);
            assert!(session_bearer.session.is_some());
            assert!(session_bearer.api_key.is_none());

            confirm(&auth, &bundle.token).await;
            let api_key = auth
                .create_api_key(CreateApiKey {
                    session_token: bundle.token.clone(),
                    name: Some("bearer-key".into()),
                    expires_at: None,
                    permissions_json: None,
                    rate_limit_time_window: None,
                    rate_limit_max: None,
                    metadata_json: None,
                })
                .await
                .expect("create api key");
            let api_key_bearer = auth
                .authenticate_bearer_token(AuthenticateBearerToken {
                    authorization_header: Some(format!("Bearer {}", api_key.key.clone())),
                })
                .await
                .expect("authenticate api key bearer");
            assert_eq!(api_key_bearer.user.id, bundle.user.id);
            assert_eq!(api_key_bearer.strategy, BearerTokenStrategy::ApiKey);
            assert!(api_key_bearer.session.is_none());
            assert_eq!(
                api_key_bearer.api_key.as_ref().map(|key| key.id),
                Some(api_key.api_key.id)
            );

            let missing = auth
                .authenticate_bearer_token(AuthenticateBearerToken {
                    authorization_header: None,
                })
                .await;
            assert_eq!(
                crate::transport::map_auth_error(&missing.expect_err("missing bearer")).code,
                "invalid_credentials"
            );

            let malformed = auth
                .authenticate_bearer_token(AuthenticateBearerToken {
                    authorization_header: Some("Basic abc".into()),
                })
                .await;
            assert_eq!(
                crate::transport::map_auth_error(&malformed.expect_err("malformed bearer")).code,
                "invalid_input"
            );

            auth.revoke_api_key(RevokeApiKey {
                session_token: bundle.token.clone(),
                api_key_id: api_key.api_key.id,
            })
            .await
            .expect("revoke api key");
            let revoked_api_key = auth
                .authenticate_bearer_token(AuthenticateBearerToken {
                    authorization_header: Some(format!("Bearer {}", api_key.key)),
                })
                .await;
            assert_eq!(
                crate::transport::map_auth_error(
                    &revoked_api_key.expect_err("revoked api key bearer")
                )
                .code,
                "invalid_credentials"
            );

            auth.sign_out(SignOut {
                token: bundle.token.clone(),
            })
            .await
            .expect("revoke session");
            let revoked_session = auth
                .authenticate_bearer_token(AuthenticateBearerToken {
                    authorization_header: Some(format!("Bearer {}", bundle.token)),
                })
                .await;
            assert_eq!(
                crate::transport::map_auth_error(
                    &revoked_session.expect_err("revoked session bearer")
                )
                .code,
                "session_expired"
            );
        }

        // r[verify auth.org.slug-unique]
        // r[verify auth.org.create-owner]
        // r[verify auth.org.member-unique]
        // r[verify auth.org.active-session]
        // r[verify auth.org.role-authoritative]
        // r[verify auth.org.rbac-deny-default]
        #[tokio::test]
        async fn organization_create_active_and_rbac_round_trip() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: bundle.token.clone(),
                    name: "Acme".into(),
                    slug: "ACME".into(),
                    logo: None,
                    metadata_json: Some(r#"{"tier":"pro"}"#.into()),
                })
                .await
                .expect("create org");

            assert_eq!(organization.organization.slug, "acme");
            assert_eq!(organization.membership.role, "owner");
            assert_eq!(organization.membership.user_id, bundle.user.id);

            let duplicate = auth
                .create_organization(CreateOrganization {
                    session_token: bundle.token.clone(),
                    name: "Acme 2".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await;
            assert!(matches!(duplicate, Err(AuthFlowError::InvalidInput(_))));

            auth.set_active_organization(SetActiveOrganization {
                session_token: bundle.token.clone(),
                organization_id: organization.organization.id,
            })
            .await
            .expect("set active org");
            let current = auth
                .current_session(CurrentSession {
                    token: bundle.token.clone(),
                })
                .await
                .expect("current session");
            assert_eq!(
                current.session.active_organization_id,
                Some(organization.organization.id)
            );

            auth.require_organization_role(RequireOrganizationRole {
                session_token: bundle.token.clone(),
                organization_id: organization.organization.id,
                allowed_roles: vec!["owner".into()],
            })
            .await
            .expect("owner authorized");

            let denied = auth
                .require_organization_role(RequireOrganizationRole {
                    session_token: bundle.token,
                    organization_id: organization.organization.id,
                    allowed_roles: vec!["member".into()],
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));
        }

        /// A signed-up user, for tests that need several people.
        async fn user(
            auth: &ArchitectAuth<MemoryStorage>,
            email: &str,
        ) -> crate::AuthSessionBundle {
            auth.create_email_password_user(CreateEmailPasswordUser {
                email: email.into(),
                password: "correct horse battery staple".into(),
                name: None,
                username: None,
                image: None,
                metadata_json: None,
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("create user")
        }

        /// An owner with an organization already made.
        async fn owned_org(
            auth: &ArchitectAuth<MemoryStorage>,
        ) -> (crate::AuthSessionBundle, OrganizationBundle) {
            let owner = user(auth, "owner@example.com").await;
            let org = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token.clone(),
                    name: "Acme".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create org");
            (owner, org)
        }

        #[tokio::test]
        async fn enrolling_in_two_factor_mints_everything_the_page_must_show() {
            let auth = auth();
            let person = user(&auth, "ada@example.com").await;

            confirm(&auth, &person.token).await;
            prove(&auth, &person);
            let enrollment = auth
                .begin_two_factor_enrollment(BeginTwoFactorEnrollment {
                    session_token: person.token.clone(),
                    account_label: "ada@example.com".into(),
                    issuer: "FastTrackStudio".into(),
                })
                .await
                .expect("begin enrollment");

            assert!(enrollment.otpauth_url.starts_with("otpauth://totp/"));
            assert!(enrollment.otpauth_url.contains("FastTrackStudio"));
            assert_eq!(enrollment.backup_codes.len(), 10);
            // Distinct, and typeable: no separators, because the stored
            // hash is over exactly the string that was shown.
            let unique: std::collections::HashSet<_> = enrollment.backup_codes.iter().collect();
            assert_eq!(unique.len(), 10);
            for code in &enrollment.backup_codes {
                assert!(
                    code.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                    "{code:?} is not typeable without thinking"
                );
            }

            // Enrolment is not enabled until a code from the app
            // confirms it, so closing the page leaves nothing switched on.
            let session = auth
                .current_session(CurrentSession {
                    token: person.token.clone(),
                })
                .await
                .expect("session");
            assert!(!session.user.two_factor_enabled);

            // A backup code does NOT confirm enrolment: confirming has
            // to prove you hold the app, not the printed sheet.
            let printed = enrollment.backup_codes.first().expect("a code").clone();
            let refused = auth
                .confirm_two_factor(ConfirmTwoFactor {
                    session_token: person.token.clone(),
                    code: printed,
                })
                .await;
            assert!(matches!(refused, Err(AuthFlowError::InvalidCredentials)));

            // The secret we handed out really does drive the codes the
            // server accepts — which is the whole point of the page.
            auth.confirm_two_factor(ConfirmTwoFactor {
                session_token: person.token.clone(),
                code: totp_code(&enrollment.secret),
            })
            .await
            .expect("a code from the app confirms enrolment");
            let session = auth
                .current_session(CurrentSession {
                    token: person.token,
                })
                .await
                .expect("session");
            assert!(session.user.two_factor_enabled);
        }

        /// The code an authenticator app would be showing right now for
        /// this secret.
        fn totp_code(secret: &str) -> String {
            use totp_rs::{Algorithm, Secret, TOTP};
            TOTP::new(
                Algorithm::SHA1,
                6,
                1,
                30,
                Secret::Encoded(secret.to_owned())
                    .to_bytes()
                    .expect("decode secret"),
                None,
                "architect-auth".into(),
            )
            .expect("build totp")
            .generate_current()
            .expect("generate code")
        }

        // r[verify auth.twofactor.ended-session]
        #[tokio::test]
        async fn a_second_factor_does_not_bring_an_ended_session_back() {
            let auth = auth();
            let person = user(&auth, "ada@example.com").await;
            confirm(&auth, &person.token).await;
            prove(&auth, &person);
            let enrollment = auth
                .begin_two_factor_enrollment(BeginTwoFactorEnrollment {
                    session_token: person.token.clone(),
                    account_label: "ada@example.com".into(),
                    issuer: "FastTrackStudio".into(),
                })
                .await
                .expect("begin enrollment");
            auth.confirm_two_factor(ConfirmTwoFactor {
                session_token: person.token.clone(),
                code: totp_code(&enrollment.secret),
            })
            .await
            .expect("confirm");
            let sign_in = || async {
                let input = SignInEmailPassword {
                    email: "ada@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                };
                auth.sign_in_email_password(input).await.expect("sign in")
            };
            let mut codes = enrollment.backup_codes.into_iter();
            let mut verify = |token: &str| {
                auth.verify_two_factor(VerifyTwoFactor {
                    session_token: token.to_owned(),
                    code: codes.next().expect("a code"),
                })
            };
            let sign_out = |token: &str| {
                auth.sign_out(SignOut {
                    token: token.to_owned(),
                })
            };

            // One that was on, and one given up while it was owed.
            sign_out(&person.token).await.expect("sign out");
            let given_up = sign_in().await;
            sign_out(&given_up.token).await.expect("sign out");
            for token in [&person.token, &given_up.token] {
                let refused = verify(token).await;
                assert!(matches!(refused, Err(AuthFlowError::SessionExpired)));
                let current = auth.current_session(CurrentSession {
                    token: token.clone(),
                });
                assert!(current.await.is_err());
            }

            // One that is owed still comes on, and may be asked again.
            let owed = sign_in().await;
            for _ in 0..2 {
                verify(&owed.token).await.expect("the second factor");
            }
        }

        // r[verify auth.twofactor.rate-limit]
        #[tokio::test]
        async fn fumbling_the_second_factor_locks_you_out_only_for_a_while() {
            let auth = auth();
            let person = user(&auth, "ada@example.com").await;
            confirm(&auth, &person.token).await;
            prove(&auth, &person);
            let enrollment = auth
                .begin_two_factor_enrollment(BeginTwoFactorEnrollment {
                    session_token: person.token.clone(),
                    account_label: "ada@example.com".into(),
                    issuer: "FastTrackStudio".into(),
                })
                .await
                .expect("begin enrollment");
            auth.confirm_two_factor(ConfirmTwoFactor {
                session_token: person.token,
                code: totp_code(&enrollment.secret),
            })
            .await
            .expect("confirm");

            // Sign in: the session is issued but not active until the
            // second factor is given.
            let pending = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "ada@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in");
            assert!(!pending.session.active);

            for _ in 0..5 {
                let wrong = auth
                    .verify_two_factor(VerifyTwoFactor {
                        session_token: pending.token.clone(),
                        code: "000000".into(),
                    })
                    .await;
                assert!(matches!(wrong, Err(AuthFlowError::InvalidCredentials)));
            }
            let refused = auth
                .verify_two_factor(VerifyTwoFactor {
                    session_token: pending.token.clone(),
                    code: "000000".into(),
                })
                .await;
            assert!(matches!(refused, Err(AuthFlowError::PermissionDenied)));

            // Even a CORRECT code is refused while the run is live —
            // that is what the limit is for.
            let good = enrollment.backup_codes.first().expect("a code").clone();
            let refused = auth
                .verify_two_factor(VerifyTwoFactor {
                    session_token: pending.token.clone(),
                    code: good.clone(),
                })
                .await;
            assert!(matches!(refused, Err(AuthFlowError::PermissionDenied)));

            // The counter used to be monotonic, so this was the end of
            // the account: six fumbles and only an operator with
            // database access could undo it. Once the window lapses,
            // the run starts again.
            auth.storage.lapse_two_factor_window(person.user.id);
            auth.verify_two_factor(VerifyTwoFactor {
                session_token: pending.token,
                code: good,
            })
            .await
            .expect("the window lapsed, so this is a fresh run");
        }

        #[tokio::test]
        async fn listing_organizations_is_how_a_switcher_finds_the_first_one() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;

            let mine = auth
                .list_organizations(ListOrganizations {
                    session_token: owner.token.clone(),
                })
                .await
                .expect("list organizations");
            assert_eq!(mine.len(), 1);
            let first = mine.first().expect("one organization");
            assert_eq!(first.organization.id, org.organization.id);
            assert_eq!(first.membership.role, "owner");

            // Somebody else's organization is not in their list.
            let stranger = user(&auth, "stranger@example.com").await;
            let theirs = auth
                .list_organizations(ListOrganizations {
                    session_token: stranger.token,
                })
                .await
                .expect("list organizations");
            assert!(theirs.is_empty());
        }

        // r[verify auth.org.remove-last-owner]
        #[tokio::test]
        async fn the_last_owner_can_neither_be_removed_nor_leave() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;

            let removed = auth
                .remove_member(RemoveMember {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    user_id: owner.user.id,
                })
                .await;
            assert!(matches!(removed, Err(AuthFlowError::InvalidInput(_))));

            let left = auth
                .leave_organization(LeaveOrganization {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                })
                .await;
            assert!(matches!(left, Err(AuthFlowError::InvalidInput(_))));

            // Still there.
            assert_eq!(
                auth.list_members(ListMembers {
                    session_token: owner.token,
                    organization_id: org.organization.id,
                })
                .await
                .expect("list members")
                .len(),
                1
            );
        }

        #[tokio::test]
        async fn a_member_may_leave_but_may_not_remove_anybody_else() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let joiner = user(&auth, "joiner@example.com").await;

            let link = auth
                .create_invite_link(CreateInviteLink {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    role: "member".into(),
                    label: None,
                    expires_at: None,
                    max_uses: None,
                })
                .await
                .expect("create link");
            auth.redeem_invite_link(RedeemInviteLink {
                session_token: joiner.token.clone(),
                token: link.token.clone(),
            })
            .await
            .expect("redeem");

            // No `member:delete` for a plain member.
            let denied = auth
                .remove_member(RemoveMember {
                    session_token: joiner.token.clone(),
                    organization_id: org.organization.id,
                    user_id: owner.user.id,
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));

            // But nobody needs permission to stop being in a room.
            auth.leave_organization(LeaveOrganization {
                session_token: joiner.token,
                organization_id: org.organization.id,
            })
            .await
            .expect("leave");
            assert_eq!(
                auth.list_members(ListMembers {
                    session_token: owner.token,
                    organization_id: org.organization.id,
                })
                .await
                .expect("list members")
                .len(),
                1
            );
        }

        // r[verify auth.org.slug-unique]
        #[tokio::test]
        async fn renaming_to_your_own_slug_is_not_a_conflict() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            auth.create_organization(CreateOrganization {
                session_token: owner.token.clone(),
                name: "Other".into(),
                slug: "other".into(),
                logo: None,
                metadata_json: None,
            })
            .await
            .expect("create second org");

            // Its own slug, with only the name changing.
            let renamed = auth
                .update_organization(UpdateOrganization {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    name: Some("Acme Inc".into()),
                    slug: Some("acme".into()),
                    ..UpdateOrganization::default()
                })
                .await
                .expect("rename");
            assert_eq!(renamed.name, "Acme Inc");
            assert_eq!(renamed.slug, "acme");

            // Somebody else's slug is still a conflict.
            let clash = auth
                .update_organization(UpdateOrganization {
                    session_token: owner.token,
                    organization_id: org.organization.id,
                    slug: Some("other".into()),
                    ..UpdateOrganization::default()
                })
                .await;
            assert!(matches!(clash, Err(AuthFlowError::InvalidInput(_))));
        }

        #[tokio::test]
        async fn deleting_an_organization_takes_its_members_and_links_with_it() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let link = auth
                .create_invite_link(CreateInviteLink {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    role: "member".into(),
                    label: None,
                    expires_at: None,
                    max_uses: None,
                })
                .await
                .expect("create link");

            auth.delete_organization(DeleteOrganization {
                session_token: owner.token.clone(),
                organization_id: org.organization.id,
            })
            .await
            .expect("delete org");

            assert!(
                auth.list_organizations(ListOrganizations {
                    session_token: owner.token,
                })
                .await
                .expect("list")
                .is_empty()
            );
            // The link must not outlive the organization it points at.
            let orphan = auth
                .preview_invite_link(PreviewInviteLink { token: link.token })
                .await;
            assert!(matches!(orphan, Err(AuthFlowError::InvalidCredentials)));
        }

        // r[verify auth.org.invite-token]
        #[tokio::test]
        async fn an_invite_link_admits_exactly_its_allowance() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let link = auth
                .create_invite_link(CreateInviteLink {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    role: "member".into(),
                    label: Some("launch week".into()),
                    expires_at: None,
                    max_uses: Some(1),
                })
                .await
                .expect("create link");

            let preview = auth
                .preview_invite_link(PreviewInviteLink {
                    token: link.token.clone(),
                })
                .await
                .expect("preview");
            assert_eq!(preview.organization_name, "Acme");
            assert_eq!(preview.role, "member");
            assert_eq!(preview.uses_remaining, Some(1));

            let first = user(&auth, "first@example.com").await;
            let member = auth
                .redeem_invite_link(RedeemInviteLink {
                    session_token: first.token,
                    token: link.token.clone(),
                })
                .await
                .expect("first redeem");
            assert_eq!(member.role, "member");

            // The allowance is spent; the next person is turned away, and
            // told no more than that.
            let second = user(&auth, "second@example.com").await;
            let refused = auth
                .redeem_invite_link(RedeemInviteLink {
                    session_token: second.token,
                    token: link.token,
                })
                .await;
            assert!(matches!(refused, Err(AuthFlowError::InvalidCredentials)));
        }

        #[tokio::test]
        async fn following_a_link_you_already_used_does_not_spend_another_use() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let link = auth
                .create_invite_link(CreateInviteLink {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    role: "member".into(),
                    label: None,
                    expires_at: None,
                    max_uses: Some(2),
                })
                .await
                .expect("create link");

            let joiner = user(&auth, "joiner@example.com").await;
            for _ in 0..3 {
                auth.redeem_invite_link(RedeemInviteLink {
                    session_token: joiner.token.clone(),
                    token: link.token.clone(),
                })
                .await
                .expect("redeem is idempotent");
            }

            // One use spent, not three — otherwise a refresh-happy
            // browser burns a link nobody else got to use.
            let links = auth
                .list_invite_links(ListInviteLinks {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                })
                .await
                .expect("list links");
            assert_eq!(links.first().expect("one link").uses, 1);
            assert_eq!(
                auth.list_members(ListMembers {
                    session_token: owner.token,
                    organization_id: org.organization.id,
                })
                .await
                .expect("list members")
                .len(),
                2
            );
        }

        #[tokio::test]
        async fn a_revoked_link_stops_admitting_immediately() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let link = auth
                .create_invite_link(CreateInviteLink {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    role: "member".into(),
                    label: None,
                    expires_at: None,
                    max_uses: None,
                })
                .await
                .expect("create link");

            auth.revoke_invite_link(RevokeInviteLink {
                session_token: owner.token.clone(),
                link_id: link.link.id,
            })
            .await
            .expect("revoke");
            // Twice, because a second click of a button that worked
            // should agree rather than error.
            auth.revoke_invite_link(RevokeInviteLink {
                session_token: owner.token,
                link_id: link.link.id,
            })
            .await
            .expect("revoking twice is a no-op");

            let joiner = user(&auth, "joiner@example.com").await;
            let refused = auth
                .redeem_invite_link(RedeemInviteLink {
                    session_token: joiner.token,
                    token: link.token,
                })
                .await;
            assert!(matches!(refused, Err(AuthFlowError::InvalidCredentials)));
        }

        #[tokio::test]
        async fn only_someone_who_can_invite_can_mint_a_link() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let link = auth
                .create_invite_link(CreateInviteLink {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    role: "member".into(),
                    label: None,
                    expires_at: None,
                    max_uses: None,
                })
                .await
                .expect("create link");
            let joiner = user(&auth, "joiner@example.com").await;
            auth.redeem_invite_link(RedeemInviteLink {
                session_token: joiner.token.clone(),
                token: link.token,
            })
            .await
            .expect("redeem");

            // A plain member cannot open the door for anyone else.
            let denied = auth
                .create_invite_link(CreateInviteLink {
                    session_token: joiner.token,
                    organization_id: org.organization.id,
                    role: "member".into(),
                    label: None,
                    expires_at: None,
                    max_uses: None,
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));
        }

        // r[verify auth.org.owner-by-owner]
        #[tokio::test]
        async fn only_an_owner_gives_or_takes_the_owner_role() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let org = org.organization.id;
            let admin = user(&auth, "admin@example.com").await;
            let member = user(&auth, "member@example.com").await;
            for (person, role) in [(&admin, "admin"), (&member, "member")] {
                let input = AuthMemberCreate {
                    organization_id: org,
                    user_id: person.user.id,
                    role: role.into(),
                };
                auth.storage.create_member(input).await.expect("join");
            }
            let set = |by: &str, who: Uuid, role: &str| {
                auth.set_member_role(SetMemberRole {
                    session_token: by.to_owned(),
                    organization_id: org,
                    user_id: who,
                    role: role.to_owned(),
                })
            };
            let invite = |by: &str, role: &str| {
                auth.create_invitation(CreateInvitation {
                    session_token: by.to_owned(),
                    organization_id: org,
                    email: "invitee@example.com".into(),
                    role: role.to_owned(),
                    expires_at: Utc::now() + chrono::Duration::days(7),
                })
            };
            let link = |by: &str, role: &str| {
                auth.create_invite_link(CreateInviteLink {
                    session_token: by.to_owned(),
                    organization_id: org,
                    role: role.to_owned(),
                    label: None,
                    expires_at: None,
                    max_uses: None,
                })
            };
            let own_role = |by: &str, role: &str, permissions: &str| {
                auth.create_organization_role(CreateOrganizationRole {
                    session_token: by.to_owned(),
                    organization_id: org,
                    role: role.to_owned(),
                    permissions_json: permissions.to_owned(),
                })
            };
            let remove = |by: &str, who: Uuid| {
                auth.remove_member(RemoveMember {
                    session_token: by.to_owned(),
                    organization_id: org,
                    user_id: who,
                })
            };
            let closes = r#"{"organization":["delete"]}"#;
            own_role(&owner.token, "closer", closes)
                .await
                .expect("an owner makes a role that may delete");
            own_role(&admin.token, "helper", r#"{"team":["create"]}"#)
                .await
                .expect("an admin makes a lesser one");

            let no = Some(AuthFlowError::PermissionDenied);
            for role in ["owner", "member,owner", " owner ", "closer"] {
                for who in [admin.user.id, member.user.id] {
                    assert_eq!(set(&admin.token, who, role).await.err(), no, "{role}");
                }
                assert_eq!(invite(&admin.token, role).await.err(), no, "{role}");
                assert_eq!(link(&admin.token, role).await.err(), no, "{role}");
            }
            assert_eq!(own_role(&admin.token, "mine", closes).await.err(), no);
            let widened = auth.update_organization_role(UpdateOrganizationRole {
                session_token: admin.token.clone(),
                organization_id: org,
                role: "helper".into(),
                permissions_json: closes.into(),
            });
            assert_eq!(widened.await.err(), no);

            // What an admin does stays an admin's.
            for role in ["admin", "member", "helper"] {
                set(&admin.token, member.user.id, role).await.expect(role);
                invite(&admin.token, role).await.expect(role);
                link(&admin.token, role).await.expect(role);
            }
            // An owner gives it, and an admin takes it from nobody, though
            // there is another owner left.
            invite(&owner.token, "owner").await.expect("invite");
            link(&owner.token, "owner").await.expect("link");
            set(&owner.token, member.user.id, "owner")
                .await
                .expect("a second owner");
            for role in ["member", "admin"] {
                assert_eq!(set(&admin.token, member.user.id, role).await.err(), no);
            }
            assert_eq!(remove(&admin.token, member.user.id).await.err(), no);
            set(&owner.token, member.user.id, "member")
                .await
                .expect("an owner takes it");
            remove(&admin.token, member.user.id)
                .await
                .expect("an admin removes a member");
        }

        // r[verify auth.org.invite-status]
        #[tokio::test]
        async fn an_invitation_moves_out_of_pending_exactly_once() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let invitation = auth
                .create_invitation(CreateInvitation {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                    email: "invitee@example.com".into(),
                    role: "member".into(),
                    expires_at: Utc::now() + chrono::Duration::days(7),
                })
                .await
                .expect("create invitation");

            let listed = auth
                .list_invitations(ListInvitations {
                    session_token: owner.token.clone(),
                    organization_id: org.organization.id,
                })
                .await
                .expect("list invitations");
            assert_eq!(listed.len(), 1);

            auth.cancel_invitation(CancelInvitation {
                session_token: owner.token.clone(),
                invitation_id: invitation.invitation.id,
            })
            .await
            .expect("cancel");

            // Cancelled is a terminal state: it cannot be cancelled
            // again, nor previewed, nor accepted.
            let again = auth
                .cancel_invitation(CancelInvitation {
                    session_token: owner.token,
                    invitation_id: invitation.invitation.id,
                })
                .await;
            assert!(matches!(again, Err(AuthFlowError::InvalidInput(_))));

            let preview = auth
                .preview_invitation(PreviewInvitation {
                    invitation_id: invitation.invitation.id,
                    token: invitation.token,
                })
                .await;
            assert!(matches!(preview, Err(AuthFlowError::InvalidCredentials)));
        }

        #[tokio::test]
        async fn previewing_an_invitation_needs_the_token_not_a_session() {
            let auth = auth();
            let (owner, org) = owned_org(&auth).await;
            let invitation = auth
                .create_invitation(CreateInvitation {
                    session_token: owner.token,
                    organization_id: org.organization.id,
                    email: "invitee@example.com".into(),
                    role: "member".into(),
                    expires_at: Utc::now() + chrono::Duration::days(7),
                })
                .await
                .expect("create invitation");

            // Nobody is signed in here — that is the point.
            let preview = auth
                .preview_invitation(PreviewInvitation {
                    invitation_id: invitation.invitation.id,
                    token: invitation.token,
                })
                .await
                .expect("preview");
            assert_eq!(preview.organization_name, "Acme");
            assert_eq!(preview.email, "invitee@example.com");

            let guessed = auth
                .preview_invitation(PreviewInvitation {
                    invitation_id: invitation.invitation.id,
                    token: "not-the-token".into(),
                })
                .await;
            assert!(matches!(guessed, Err(AuthFlowError::InvalidCredentials)));
        }

        // r[verify auth.org.invite-token]
        // r[verify auth.org.invite-status]
        #[tokio::test]
        async fn organization_invitation_acceptance_is_single_use() {
            let auth = auth();
            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let member = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "member@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create member");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token,
                    name: "Acme".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create organization");

            let invitation = auth
                .create_invitation(CreateInvitation {
                    session_token: auth
                        .sign_in_email_password(SignInEmailPassword {
                            email: "owner@example.com".into(),
                            password: "correct horse battery staple".into(),
                            ip_address: None,
                            user_agent: None,
                        })
                        .await
                        .expect("owner sign in")
                        .token,
                    organization_id: organization.organization.id,
                    email: "Member@Example.COM".into(),
                    role: "member".into(),
                    expires_at: Utc::now() + Duration::hours(1),
                })
                .await
                .expect("create invitation");
            assert_eq!(invitation.invitation.email, "Member@example.com");
            assert_ne!(invitation.invitation.status, invitation.token);

            auth.accept_invitation(AcceptInvitation {
                session_token: member.token,
                invitation_id: invitation.invitation.id,
                token: invitation.token.clone(),
            })
            .await
            .expect("accept invitation");

            let accepted = auth
                .storage
                .find_invitation_by_id(invitation.invitation.id)
                .await
                .expect("load invitation")
                .expect("invitation exists");
            assert_eq!(
                accepted.status,
                auth_proto::InvitationStatus::Accepted.as_str()
            );
            let member_record = auth
                .storage
                .find_member(organization.organization.id, member.user.id)
                .await
                .expect("load membership")
                .expect("membership exists");
            assert_eq!(member_record.role, "member");

            let reused = auth
                .accept_invitation(AcceptInvitation {
                    session_token: auth
                        .sign_in_email_password(SignInEmailPassword {
                            email: "member@example.com".into(),
                            password: "correct horse battery staple".into(),
                            ip_address: None,
                            user_agent: None,
                        })
                        .await
                        .expect("member sign in")
                        .token,
                    invitation_id: invitation.invitation.id,
                    token: invitation.token,
                })
                .await;
            assert!(matches!(reused, Err(AuthFlowError::InvalidInput(_))));
        }

        // r[verify auth.org.remove-last-owner]
        #[tokio::test]
        async fn organization_rejects_demoting_last_owner() {
            let auth = auth();
            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let member = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "member@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create member");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token.clone(),
                    name: "Acme".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create organization");
            auth.storage
                .create_member(AuthMemberCreate {
                    organization_id: organization.organization.id,
                    user_id: member.user.id,
                    role: "member".into(),
                })
                .await
                .expect("add member");

            let demote_last_owner = auth
                .set_member_role(SetMemberRole {
                    session_token: owner.token.clone(),
                    organization_id: organization.organization.id,
                    user_id: owner.user.id,
                    role: "admin".into(),
                })
                .await;
            assert!(matches!(
                demote_last_owner,
                Err(AuthFlowError::InvalidInput(_))
            ));

            auth.set_member_role(SetMemberRole {
                session_token: owner.token.clone(),
                organization_id: organization.organization.id,
                user_id: member.user.id,
                role: "owner".into(),
            })
            .await
            .expect("promote second owner");
            let demoted = auth
                .set_member_role(SetMemberRole {
                    session_token: owner.token,
                    organization_id: organization.organization.id,
                    user_id: owner.user.id,
                    role: "admin".into(),
                })
                .await
                .expect("demote when another owner exists");
            assert_eq!(demoted.role, "admin");
        }

        // r[verify auth.org.permission-resources]
        // r[verify auth.org.default-permission-roles]
        // r[verify auth.org.rbac-deny-default]
        #[tokio::test]
        async fn organization_permissions_match_better_auth_defaults() {
            let auth = auth();
            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let admin = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "admin@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create admin");
            let member = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "member@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create member");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token.clone(),
                    name: "Acme".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create organization");
            auth.storage
                .create_member(AuthMemberCreate {
                    organization_id: organization.organization.id,
                    user_id: admin.user.id,
                    role: "admin".into(),
                })
                .await
                .expect("add admin");
            auth.storage
                .create_member(AuthMemberCreate {
                    organization_id: organization.organization.id,
                    user_id: member.user.id,
                    role: "member".into(),
                })
                .await
                .expect("add member");

            auth.authorize_organization_action(AuthorizeOrganizationAction {
                session_token: owner.token,
                organization_id: organization.organization.id,
                resource: "organization".into(),
                action: "delete".into(),
            })
            .await
            .expect("owner can delete organization");
            auth.authorize_organization_action(AuthorizeOrganizationAction {
                session_token: admin.token.clone(),
                organization_id: organization.organization.id,
                resource: "team".into(),
                action: "create".into(),
            })
            .await
            .expect("admin can create teams");
            let admin_delete_org = auth
                .authorize_organization_action(AuthorizeOrganizationAction {
                    session_token: admin.token,
                    organization_id: organization.organization.id,
                    resource: "organization".into(),
                    action: "delete".into(),
                })
                .await;
            assert!(matches!(
                admin_delete_org,
                Err(AuthFlowError::PermissionDenied)
            ));
            auth.authorize_organization_action(AuthorizeOrganizationAction {
                session_token: member.token.clone(),
                organization_id: organization.organization.id,
                resource: "ac".into(),
                action: "read".into(),
            })
            .await
            .expect("member can read ac");
            let member_create_team = auth
                .authorize_organization_action(AuthorizeOrganizationAction {
                    session_token: member.token,
                    organization_id: organization.organization.id,
                    resource: "team".into(),
                    action: "create".into(),
                })
                .await;
            assert!(matches!(
                member_create_team,
                Err(AuthFlowError::PermissionDenied)
            ));
        }

        // r[verify auth.org.permission-resources]
        // r[verify auth.org.default-permission-roles]
        // r[verify auth.org.rbac-deny-default]
        #[tokio::test]
        async fn organization_permissions_match_better_auth_role_matrix_fixture() {
            let auth = auth();
            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let admin = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "admin@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create admin");
            let member = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "member@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create member");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token.clone(),
                    name: "Acme".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create organization");
            auth.storage
                .create_member(AuthMemberCreate {
                    organization_id: organization.organization.id,
                    user_id: admin.user.id,
                    role: "admin".into(),
                })
                .await
                .expect("add admin");
            auth.storage
                .create_member(AuthMemberCreate {
                    organization_id: organization.organization.id,
                    user_id: member.user.id,
                    role: "member".into(),
                })
                .await
                .expect("add member");

            let cases = [
                ("owner", &owner.token, "organization", "update", true),
                ("owner", &owner.token, "organization", "delete", true),
                ("owner", &owner.token, "member", "create", true),
                ("owner", &owner.token, "invitation", "cancel", true),
                ("owner", &owner.token, "team", "delete", true),
                ("owner", &owner.token, "ac", "delete", true),
                ("admin", &admin.token, "organization", "update", true),
                ("admin", &admin.token, "organization", "delete", false),
                ("admin", &admin.token, "member", "delete", true),
                ("admin", &admin.token, "invitation", "create", true),
                ("admin", &admin.token, "team", "update", true),
                ("admin", &admin.token, "ac", "update", true),
                ("member", &member.token, "organization", "update", false),
                ("member", &member.token, "member", "create", false),
                ("member", &member.token, "invitation", "create", false),
                ("member", &member.token, "team", "create", false),
                ("member", &member.token, "ac", "read", true),
                ("member", &member.token, "ac", "create", false),
            ];

            for (role, token, resource, action, allowed) in cases {
                let result = auth
                    .authorize_organization_action(AuthorizeOrganizationAction {
                        session_token: token.clone(),
                        organization_id: organization.organization.id,
                        resource: resource.into(),
                        action: action.into(),
                    })
                    .await;
                assert_eq!(
                    result.is_ok(),
                    allowed,
                    "{role} {resource}:{action} expected allowed={allowed}"
                );
            }
        }

        // r[verify auth.org.composite-roles]
        #[tokio::test]
        async fn organization_permissions_allow_composite_roles() {
            let auth = auth();
            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let user = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token,
                    name: "Acme".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create organization");
            auth.storage
                .create_member(AuthMemberCreate {
                    organization_id: organization.organization.id,
                    user_id: user.user.id,
                    role: "member,admin".into(),
                })
                .await
                .expect("add composite member");

            auth.authorize_organization_action(AuthorizeOrganizationAction {
                session_token: user.token,
                organization_id: organization.organization.id,
                resource: "organization".into(),
                action: "update".into(),
            })
            .await
            .expect("admin half of composite role grants update");
        }

        // r[verify auth.org.dynamic-access-control]
        #[tokio::test]
        async fn organization_dynamic_roles_extend_default_permissions() {
            let auth = auth();
            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let billing = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "billing@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create billing user");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token.clone(),
                    name: "Acme".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create organization");
            auth.storage
                .create_member(AuthMemberCreate {
                    organization_id: organization.organization.id,
                    user_id: billing.user.id,
                    role: "billing".into(),
                })
                .await
                .expect("add billing member");

            let denied = auth
                .create_team(CreateTeam {
                    session_token: billing.token.clone(),
                    organization_id: organization.organization.id,
                    name: "Finance".into(),
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));

            let role = auth
                .create_organization_role(CreateOrganizationRole {
                    session_token: owner.token,
                    organization_id: organization.organization.id,
                    role: "billing".into(),
                    permissions_json: r#"{"team":["create"]}"#.into(),
                })
                .await
                .expect("create dynamic role");
            assert_eq!(role.role, "billing");

            let team = auth
                .create_team(CreateTeam {
                    session_token: billing.token,
                    organization_id: organization.organization.id,
                    name: "Finance".into(),
                })
                .await
                .expect("dynamic role can create team");
            assert_eq!(team.name, "Finance");
        }

        // r[verify auth.org.teams]
        #[tokio::test]
        async fn organization_team_crud_and_membership_round_trip() {
            let auth = auth();
            let owner = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "owner@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create owner");
            let member = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "member@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create member");
            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: owner.token.clone(),
                    name: "Acme".into(),
                    slug: "acme".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create organization");
            auth.storage
                .create_member(AuthMemberCreate {
                    organization_id: organization.organization.id,
                    user_id: member.user.id,
                    role: "member".into(),
                })
                .await
                .expect("add org member");

            let team = auth
                .create_team(CreateTeam {
                    session_token: owner.token.clone(),
                    organization_id: organization.organization.id,
                    name: "Platform".into(),
                })
                .await
                .expect("create team");
            let teams = auth
                .list_teams(ListTeams {
                    session_token: member.token.clone(),
                    organization_id: organization.organization.id,
                })
                .await
                .expect("member can list teams");
            assert_eq!(teams.len(), 1);

            let team_member = auth
                .add_team_member(AddTeamMember {
                    session_token: owner.token.clone(),
                    organization_id: organization.organization.id,
                    team_id: team.id,
                    user_id: member.user.id,
                })
                .await
                .expect("add team member");
            assert_eq!(team_member.user_id, member.user.id);
            let duplicate = auth
                .add_team_member(AddTeamMember {
                    session_token: owner.token.clone(),
                    organization_id: organization.organization.id,
                    team_id: team.id,
                    user_id: member.user.id,
                })
                .await;
            assert!(matches!(duplicate, Err(AuthFlowError::InvalidInput(_))));

            let listed = auth
                .list_team_members(ListTeamMembers {
                    session_token: member.token,
                    organization_id: organization.organization.id,
                    team_id: team.id,
                })
                .await
                .expect("list team members");
            assert_eq!(listed.len(), 1);

            let updated = auth
                .update_team(UpdateTeam {
                    session_token: owner.token.clone(),
                    organization_id: organization.organization.id,
                    team_id: team.id,
                    name: "Core Platform".into(),
                })
                .await
                .expect("update team");
            assert_eq!(updated.name, "Core Platform");

            auth.remove_team_member(RemoveTeamMember {
                session_token: owner.token.clone(),
                organization_id: organization.organization.id,
                team_id: team.id,
                user_id: member.user.id,
            })
            .await
            .expect("remove team member");
            auth.delete_team(DeleteTeam {
                session_token: owner.token,
                organization_id: organization.organization.id,
                team_id: team.id,
            })
            .await
            .expect("delete team");
            let teams = auth
                .storage
                .list_teams_by_organization(organization.organization.id)
                .await
                .expect("list teams");
            assert!(teams.is_empty());
        }

        // r[verify auth.admin.requires-role]
        // r[verify auth.admin.list-users]
        // r[verify auth.admin.create-user]
        // r[verify auth.admin.set-user-password]
        // r[verify auth.admin.no-self-lockout]
        #[tokio::test]
        async fn admin_list_users_and_role_changes_require_admin() {
            let auth = auth();
            let admin = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "admin@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create admin");
            auth.storage
                .update_user_role(admin.user.id, Some("admin".into()))
                .await
                .expect("promote admin");
            let user = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let denied = auth
                .list_users(ListUsers {
                    session_token: user.token.clone(),
                    offset: 0,
                    limit: 10,
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));

            let listed = auth
                .list_users(ListUsers {
                    session_token: admin.token.clone(),
                    offset: 0,
                    limit: 10,
                })
                .await
                .expect("list users");
            assert_eq!(listed.total, 2);
            assert_eq!(listed.users.len(), 2);

            let admin_created = auth
                .admin_create_user(AdminCreateUser {
                    session_token: admin.token.clone(),
                    email: "created@example.com".into(),
                    password: Some("temporary password".into()),
                    name: Some("Created User".into()),
                    role: Some("user".into()),
                    metadata_json: Some(r#"{"source":"admin"}"#.into()),
                })
                .await
                .expect("admin create user");
            assert_eq!(admin_created.email.as_deref(), Some("created@example.com"));
            assert!(admin_created.email_verified);
            assert_eq!(admin_created.role.as_deref(), Some("user"));
            auth.sign_in_email_password(SignInEmailPassword {
                email: "created@example.com".into(),
                password: "temporary password".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("admin created credential signs in");

            let duplicate = auth
                .admin_create_user(AdminCreateUser {
                    session_token: admin.token.clone(),
                    email: "created@EXAMPLE.com".into(),
                    password: None,
                    name: Some("Duplicate".into()),
                    role: None,
                    metadata_json: None,
                })
                .await;
            assert!(matches!(duplicate, Err(AuthFlowError::InvalidInput(_))));

            let passwordless = auth
                .admin_create_user(AdminCreateUser {
                    session_token: admin.token.clone(),
                    email: "passwordless@example.com".into(),
                    password: None,
                    name: Some("Passwordless".into()),
                    role: None,
                    metadata_json: None,
                })
                .await
                .expect("admin create passwordless user");
            assert!(
                auth.storage
                    .find_password_account_by_user_id(passwordless.id)
                    .await
                    .expect("find password account")
                    .is_none()
            );
            auth.admin_set_user_password(AdminSetUserPassword {
                session_token: admin.token.clone(),
                user_id: passwordless.id,
                new_password: "new password value".into(),
            })
            .await
            .expect("admin set user password");
            auth.sign_in_email_password(SignInEmailPassword {
                email: "passwordless@example.com".into(),
                password: "new password value".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("admin set password signs in");

            let promoted = auth
                .set_user_role(SetUserRole {
                    session_token: admin.token.clone(),
                    user_id: user.user.id,
                    role: Some("admin".into()),
                })
                .await
                .expect("set user role");
            assert_eq!(promoted.role.as_deref(), Some("admin"));

            let self_lockout = auth
                .set_user_role(SetUserRole {
                    session_token: admin.token,
                    user_id: admin.user.id,
                    role: Some("user".into()),
                })
                .await;
            assert!(matches!(self_lockout, Err(AuthFlowError::PermissionDenied)));
        }

        // r[verify auth.admin.ban]
        // r[verify auth.admin.ban-expiry]
        // r[verify auth.admin.revoke-sessions]
        // r[verify auth.admin.list-user-sessions]
        // r[verify auth.admin.revoke-session]
        // r[verify auth.admin.impersonate]
        // r[verify auth.admin.stop-impersonating]
        // r[verify auth.admin.remove-user]
        // r[verify auth.admin.has-permission]
        // r[verify auth.admin.audit]
        // r[verify auth.email.signin.banned]
        // r[verify auth.sessions.current.expired]
        // r[verify auth.sessions.impersonation]
        #[tokio::test]
        async fn admin_ban_revoke_and_impersonate_flows() {
            let auth = auth();
            let admin = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "admin@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create admin");
            auth.storage
                .update_user_role(admin.user.id, Some("admin".into()))
                .await
                .expect("promote admin");
            let user = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");

            let impersonated = auth
                .impersonate_user(ImpersonateUser {
                    session_token: admin.token.clone(),
                    user_id: user.user.id,
                    ip_address: Some("127.0.0.1".into()),
                    user_agent: Some("admin-test".into()),
                })
                .await
                .expect("impersonate user");
            assert_eq!(impersonated.user.id, user.user.id);
            assert_eq!(impersonated.session.impersonated_by, Some(admin.user.id));

            let user_sessions = auth
                .list_user_sessions(ListUserSessions {
                    session_token: admin.token.clone(),
                    user_id: user.user.id,
                })
                .await
                .expect("list user sessions");
            assert!(
                user_sessions
                    .iter()
                    .any(|session| session.id == impersonated.session.id)
            );

            auth.stop_impersonating(StopImpersonating {
                session_token: impersonated.token.clone(),
            })
            .await
            .expect("stop impersonating");
            assert!(matches!(
                auth.current_session(CurrentSession {
                    token: impersonated.token
                })
                .await,
                Err(AuthFlowError::SessionExpired)
            ));

            let second_user_session = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("second user session");

            auth.revoke_user_session(RevokeUserSession {
                session_token: admin.token.clone(),
                user_id: user.user.id,
                session_id: second_user_session.session.id,
            })
            .await
            .expect("revoke one user session");
            assert!(matches!(
                auth.current_session(CurrentSession {
                    token: second_user_session.token
                })
                .await,
                Err(AuthFlowError::SessionExpired)
            ));

            let third_user_session = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("third user session");

            auth.revoke_user_sessions(RevokeUserSessions {
                session_token: admin.token.clone(),
                user_id: user.user.id,
            })
            .await
            .expect("revoke user sessions");
            assert!(matches!(
                auth.current_session(CurrentSession {
                    token: third_user_session.token
                })
                .await,
                Err(AuthFlowError::SessionExpired)
            ));

            let banned = auth
                .ban_user(BanUser {
                    session_token: admin.token.clone(),
                    user_id: user.user.id,
                    reason: Some("policy".into()),
                    expires_at: Some(Utc::now() + Duration::hours(1)),
                })
                .await
                .expect("ban user");
            assert!(banned.banned);
            assert_eq!(banned.ban_reason.as_deref(), Some("policy"));
            let denied = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await;
            assert!(matches!(denied, Err(AuthFlowError::PermissionDenied)));

            auth.storage
                .update_user_ban(
                    user.user.id,
                    true,
                    Some("expired".into()),
                    Some(crate::expiry::ago(1)),
                )
                .await
                .expect("expire ban");
            auth.sign_in_email_password(SignInEmailPassword {
                email: "user@example.com".into(),
                password: "correct horse battery staple".into(),
                ip_address: None,
                user_agent: None,
            })
            .await
            .expect("expired ban allows sign in");

            let unbanned = auth
                .unban_user(UnbanUser {
                    session_token: admin.token.clone(),
                    user_id: user.user.id,
                })
                .await
                .expect("unban user");
            assert!(!unbanned.banned);
            assert!(unbanned.ban_reason.is_none());
            assert!(unbanned.ban_expires.is_none());

            let organization = auth
                .create_organization(CreateOrganization {
                    session_token: admin.token.clone(),
                    name: "Admin Org".into(),
                    slug: "admin-org".into(),
                    logo: None,
                    metadata_json: None,
                })
                .await
                .expect("create admin org");
            let permission = auth
                .admin_has_permission(AdminHasPermission {
                    session_token: admin.token.clone(),
                    organization_id: organization.organization.id,
                    resource: "organization".into(),
                    action: "update".into(),
                })
                .await
                .expect("check admin permission");
            assert!(permission.allowed);

            auth.remove_user(RemoveUser {
                session_token: admin.token.clone(),
                user_id: user.user.id,
            })
            .await
            .expect("remove user");
            assert!(
                auth.storage
                    .find_user_by_id(user.user.id)
                    .await
                    .expect("find removed user")
                    .is_none()
            );

            let audit_events = auth
                .storage
                .inner
                .lock()
                .expect("lock memory storage")
                .audit_events
                .clone();
            assert!(audit_events.iter().any(|event| {
                event.actor_id == admin.user.id
                    && event.target_id == Some(user.user.id)
                    && event.action == "admin.impersonate_user"
            }));
            assert!(audit_events.iter().any(|event| {
                event.actor_id == admin.user.id
                    && event.target_id == Some(user.user.id)
                    && event.action == "admin.ban_user"
            }));
            assert!(
                audit_events
                    .iter()
                    .all(|event| event.created_at <= Utc::now())
            );
        }

        // r[verify auth.twofactor.enable-requires-session]
        // r[verify auth.twofactor.secret-encryption]
        // r[verify auth.twofactor.confirm-before-enabled]
        // r[verify auth.twofactor.backup-codes-hash]
        // r[verify auth.twofactor.disable-requires-proof]
        #[tokio::test]
        async fn two_factor_setup_confirm_verify_and_disable_round_trip() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let secret = "OBWGC2LOFVZXI4TJNZTS243FMNZGK5BNGEZDG";
            let totp = test_totp(secret);

            confirm(&auth, &bundle.token).await;
            prove(&auth, &bundle);
            auth.start_two_factor_setup(StartTwoFactorSetup {
                session_token: bundle.token.clone(),
                secret_ciphertext: secret.into(),
                backup_codes: vec!["recovery-code".into()],
            })
            .await
            .expect("start two factor setup");

            let pending_user = auth
                .storage
                .find_user_by_id(bundle.user.id)
                .await
                .expect("load user")
                .expect("user exists");
            assert!(!pending_user.two_factor_enabled);
            let stored = auth
                .storage
                .find_two_factor_by_user_id(bundle.user.id)
                .await
                .expect("load two factor")
                .expect("two factor exists");
            assert_ne!(stored.secret_ciphertext, secret);
            assert!(!stored.secret_ciphertext.contains(secret));
            assert!(
                !stored
                    .backup_codes_hash
                    .as_deref()
                    .expect("backup hashes")
                    .contains("recovery-code")
            );

            let code = totp.generate_current().expect("generate totp");
            auth.confirm_two_factor(ConfirmTwoFactor {
                session_token: bundle.token.clone(),
                code: code.clone(),
            })
            .await
            .expect("confirm two factor");
            let enabled_user = auth
                .storage
                .find_user_by_id(bundle.user.id)
                .await
                .expect("load enabled user")
                .expect("user exists");
            assert!(enabled_user.two_factor_enabled);

            auth.verify_two_factor(VerifyTwoFactor {
                session_token: bundle.token.clone(),
                code: code.clone(),
            })
            .await
            .expect("verify two factor");

            auth.disable_two_factor(DisableTwoFactor {
                session_token: bundle.token,
                code,
            })
            .await
            .expect("disable two factor");
            let disabled_user = auth
                .storage
                .find_user_by_id(bundle.user.id)
                .await
                .expect("load disabled user")
                .expect("user exists");
            assert!(!disabled_user.two_factor_enabled);
            assert!(
                auth.storage
                    .find_two_factor_by_user_id(bundle.user.id)
                    .await
                    .expect("load deleted two factor")
                    .is_none()
            );
        }

        // r[verify auth.twofactor.signin-required]
        // r[verify auth.twofactor.backup-codes-single-use]
        // r[verify auth.twofactor.rate-limit]
        #[tokio::test]
        async fn two_factor_signin_requires_second_factor_and_consumes_backup_code() {
            let auth = auth();
            let bundle = auth
                .create_email_password_user(CreateEmailPasswordUser {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    name: None,
                    username: None,
                    image: None,
                    metadata_json: None,
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("create user");
            let secret = "OBWGC2LOFVZXI4TJNZTS243FMNZGK5BNGEZDG";
            let code = test_totp(secret).generate_current().expect("generate totp");

            confirm(&auth, &bundle.token).await;
            prove(&auth, &bundle);
            auth.start_two_factor_setup(StartTwoFactorSetup {
                session_token: bundle.token.clone(),
                secret_ciphertext: secret.into(),
                backup_codes: vec!["first-backup".into(), "second-backup".into()],
            })
            .await
            .expect("start two factor setup");
            auth.confirm_two_factor(ConfirmTwoFactor {
                session_token: bundle.token,
                code,
            })
            .await
            .expect("confirm two factor");

            let pending = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in with 2fa enabled");
            assert!(!pending.session.active);
            assert!(matches!(
                auth.current_session(CurrentSession {
                    token: pending.token.clone()
                })
                .await,
                Err(AuthFlowError::SessionExpired)
            ));

            for _ in 0..2 {
                let wrong = auth
                    .verify_two_factor(VerifyTwoFactor {
                        session_token: pending.token.clone(),
                        code: "wrong-code".into(),
                    })
                    .await;
                assert!(matches!(wrong, Err(AuthFlowError::InvalidCredentials)));
            }
            auth.verify_two_factor(VerifyTwoFactor {
                session_token: pending.token.clone(),
                code: "first-backup".into(),
            })
            .await
            .expect("verify backup code");
            auth.current_session(CurrentSession {
                token: pending.token.clone(),
            })
            .await
            .expect("backup code activates session");

            let remaining_hashes = auth
                .storage
                .find_two_factor_by_user_id(pending.user.id)
                .await
                .expect("load two factor")
                .expect("two factor exists")
                .backup_codes_hash
                .expect("remaining backup code");
            assert_eq!(remaining_hashes.lines().count(), 1);

            let second_pending = auth
                .sign_in_email_password(SignInEmailPassword {
                    email: "user@example.com".into(),
                    password: "correct horse battery staple".into(),
                    ip_address: None,
                    user_agent: None,
                })
                .await
                .expect("sign in again with 2fa enabled");
            let reused = auth
                .verify_two_factor(VerifyTwoFactor {
                    session_token: second_pending.token.clone(),
                    code: "first-backup".into(),
                })
                .await;
            assert!(matches!(reused, Err(AuthFlowError::InvalidCredentials)));

            for _ in 0..4 {
                let wrong = auth
                    .verify_two_factor(VerifyTwoFactor {
                        session_token: second_pending.token.clone(),
                        code: "wrong-code".into(),
                    })
                    .await;
                assert!(matches!(wrong, Err(AuthFlowError::InvalidCredentials)));
            }
            let blocked = auth
                .verify_two_factor(VerifyTwoFactor {
                    session_token: second_pending.token,
                    code: "wrong-code".into(),
                })
                .await;
            assert!(matches!(blocked, Err(AuthFlowError::PermissionDenied)));
        }

        fn test_totp(secret: &str) -> TOTP {
            TOTP::new(
                Algorithm::SHA1,
                6,
                1,
                30,
                Secret::Encoded(secret.to_owned())
                    .to_bytes()
                    .expect("decode secret"),
                None,
                "architect-auth".into(),
            )
            .expect("build totp")
        }
    }
}
pub mod email_otp {
    use auth_proto::{AuthFlowError, AuthUserCreate, AuthVerificationCreate};
    use chrono::Utc;

    use super::email_password::normalize_email;
    use crate::first_proof::Holder;
    use crate::guesses::{CODES, SENT_CODES};
    use crate::storage::WayUsed;
    use crate::{
        ArchitectAuth, AuthStorage, EmailOtpVerification, SendEmailOtp, VerificationToken,
        VerifyEmailOtp,
        crypto::{generate_token, hash_token},
        flows::last_login_method::record_last_login_method,
    };

    const EMAIL_OTP_TTL_SECONDS: i64 = 300;
    const EMAIL_OTP_RESEND_SECONDS: i64 = 60;

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.emailotp.send]
        // r[impl auth.emailotp.expiry]
        // r[impl auth.emailotp.resend-limit]
        // r[impl auth.emailotp.test-sink]
        pub async fn send_email_otp(
            &self,
            input: SendEmailOtp,
        ) -> Result<VerificationToken, AuthFlowError> {
            let canonical_email = normalize_email(&input.email)?;
            let identifier = email_otp_identifier(&canonical_email);
            if let Some(existing) = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                && crate::expiry::after(existing.created_at, EMAIL_OTP_RESEND_SECONDS) > Utc::now()
            {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.count_try(&SENT_CODES, &canonical_email).await?;
            self.start_again(&CODES, &canonical_email).await?;
            let otp = generate_otp()?;
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: identifier.clone(),
                    value_hash: hash_token(&self.config.secret, &otp),
                    expires_at: crate::expiry::expires_in(EMAIL_OTP_TTL_SECONDS),
                })
                .await?;
            Ok(VerificationToken {
                identifier,
                token: otp,
            })
        }

        // r[impl auth.emailotp.verify]
        // r[impl auth.emailotp.single-use]
        // r[impl auth.emailotp.session]
        pub async fn verify_email_otp(
            &self,
            input: VerifyEmailOtp,
        ) -> Result<EmailOtpVerification, AuthFlowError> {
            let canonical_email = normalize_email(&input.email)?;
            let identifier = email_otp_identifier(&canonical_email);
            let guess = self.count_try(&CODES, &canonical_email).await?;
            let value_hash = hash_token(&self.config.secret, &input.otp);
            let verification = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }

            let user = if let Some(user) = self.storage.find_user_by_email(&canonical_email).await?
            {
                user
            } else {
                self.storage
                    .create_user(AuthUserCreate {
                        email: Some(canonical_email.clone()),
                        name: None,
                        email_verified: true,
                        image: None,
                        username: None,
                        display_username: None,
                        two_factor_enabled: false,
                        role: None,
                        banned: false,
                        ban_reason: None,
                        ban_expires: None,
                        metadata_json: "{}".into(),
                    })
                    .await?
            };
            self.storage.delete_verification(verification.id).await?;
            self.forgive(guess).await?;

            if input.create_session {
                let way = WayUsed::Address(canonical_email);
                let user = match self.holder(user.clone()).await? {
                    Holder::Known(user) => user,
                    Holder::Asked(ticket) => {
                        return Ok(EmailOtpVerification {
                            user,
                            session: None,
                            token: None,
                            asked: Some(ticket),
                        });
                    }
                };
                let bundle = self
                    .issue_login(user, way, input.ip_address, input.user_agent)
                    .await?;
                let bundle = record_last_login_method(self, bundle, "email-otp").await?;
                Ok(EmailOtpVerification {
                    user: bundle.user,
                    session: Some(bundle.session),
                    token: Some(bundle.token),
                    asked: None,
                })
            } else {
                Ok(EmailOtpVerification {
                    user,
                    session: None,
                    token: None,
                    asked: None,
                })
            }
        }
    }

    fn generate_otp() -> Result<String, AuthFlowError> {
        let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
        Ok(token
            .chars()
            .take(6)
            .collect::<String>()
            .to_ascii_uppercase())
    }

    fn email_otp_identifier(canonical_email: &str) -> String {
        format!("email-otp:{canonical_email}")
    }
}
pub mod phone_number {
    use auth_proto::{
        AuthFlowError, AuthSession, AuthSessionBundle, AuthUser, AuthUserCreate,
        AuthVerificationCreate,
    };
    use chrono::Utc;
    use serde_json::Value;

    use crate::guesses::{CODES, SENT_CODES};
    use crate::{
        ArchitectAuth, AuthStorage, CurrentSession, PhoneNumberVerification, SendPhoneNumberOtp,
        UpdatePhoneNumber, VerificationToken, VerifyPhoneNumberOtp,
        config::SmsProvider,
        crypto::{generate_token, hash_token},
        flows::last_login_method::{record_last_login_method, with_metadata},
        storage::{By, SetUp, WayUsed},
    };

    const PHONE_OTP_TTL_SECONDS: i64 = 300;
    const PHONE_METADATA_KEY: &str = "phone_number";
    const PHONE_VERIFIED_METADATA_KEY: &str = "phone_number_verified";

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.phone.send]
        // r[impl auth.phone.provider]
        pub async fn send_phone_number_otp(
            &self,
            input: SendPhoneNumberOtp,
        ) -> Result<VerificationToken, AuthFlowError> {
            let phone_number = normalize_phone_number(&input.phone_number)?;
            self.count_try(&SENT_CODES, &phone_number).await?;
            self.start_again(&CODES, &phone_number).await?;
            self.deliver_phone_otp(&phone_number).await?;
            let otp = generate_phone_otp()?;
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: phone_identifier(&phone_number),
                    value_hash: hash_token(&self.config.secret, &otp),
                    expires_at: crate::expiry::expires_in(PHONE_OTP_TTL_SECONDS),
                })
                .await?;
            Ok(VerificationToken {
                identifier: phone_identifier(&phone_number),
                token: otp,
            })
        }

        // r[impl auth.phone.verify]
        // r[impl auth.phone.expiry]
        // r[impl auth.phone.signin]
        pub async fn verify_phone_number_otp(
            &self,
            input: VerifyPhoneNumberOtp,
        ) -> Result<PhoneNumberVerification, AuthFlowError> {
            let phone_number = normalize_phone_number(&input.phone_number)?;
            self.use_phone_code(&phone_number, &input.otp).await?;

            let user = if let Some(user) = self.whose_phone_number(&phone_number).await? {
                user
            } else {
                self.storage
                    .create_user(AuthUserCreate {
                        email: None,
                        name: None,
                        email_verified: false,
                        image: None,
                        username: None,
                        display_username: None,
                        two_factor_enabled: false,
                        role: None,
                        banned: false,
                        ban_reason: None,
                        ban_expires: None,
                        metadata_json: phone_metadata_json(&phone_number, true)?,
                    })
                    .await?
            };

            if input.create_session {
                let way = WayUsed::Phone(phone_number.clone());
                let bundle = self
                    .issue_login(user, way, input.ip_address, input.user_agent)
                    .await?;
                let bundle = record_last_login_method(self, bundle, "phone-number").await?;
                Ok(PhoneNumberVerification {
                    user: bundle.user,
                    session: Some(bundle.session),
                    token: Some(bundle.token),
                    phone_number,
                })
            } else {
                Ok(PhoneNumberVerification {
                    user,
                    session: None,
                    token: None,
                    phone_number,
                })
            }
        }

        /// Prove with a texted `code` that the number is the signed-in
        /// person's, and put it on their account.
        ///
        /// # Errors
        ///
        /// `InvalidCredentials` when the code isn't right. `InvalidInput`
        /// when the number is another account's.
        // r[impl auth.phone.proven]
        pub async fn confirm_phone_number(
            &self,
            session_token: &str,
            phone_number: &str,
            code: &str,
        ) -> Result<AuthUser, AuthFlowError> {
            let token = session_token.to_owned();
            let AuthSessionBundle { user, session, .. } =
                self.current_session(CurrentSession { token }).await?;
            let phone_number = normalize_phone_number(phone_number)?;
            // Only what was put on the account with a confirmation first
            // (`update_phone_number`): a new way in.
            if user_phone_number(&user)?.as_deref() != Some(&phone_number) {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.use_phone_code(&phone_number, code).await?;
            self.refuse_anothers_number(&user, &phone_number).await?;
            self.set_phone_number(session, phone_number, true).await
        }

        /// The texted `code`, used up.
        async fn use_phone_code(
            &self,
            phone_number: &str,
            code: &str,
        ) -> Result<(), AuthFlowError> {
            let guess = self.count_try(&CODES, phone_number).await?;
            let value_hash = hash_token(&self.config.secret, code);
            let verification = self
                .storage
                .find_verification(&phone_identifier(phone_number), &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.storage.delete_verification(verification.id).await?;
            self.forgive(guess).await
        }

        // r[impl auth.phone.duplicate]
        async fn refuse_anothers_number(
            &self,
            user: &AuthUser,
            phone_number: &str,
        ) -> Result<(), AuthFlowError> {
            match self.whose_phone_number(phone_number).await? {
                Some(other) if other.id != user.id => Err(AuthFlowError::InvalidInput(
                    "phone number already exists".into(),
                )),
                _ => Ok(()),
            }
        }

        // r[impl auth.phone.update]
        // r[impl auth.phone.duplicate]
        pub async fn update_phone_number(
            &self,
            input: UpdatePhoneNumber,
        ) -> Result<AuthUser, AuthFlowError> {
            self.require_confirmed(&input.session_token).await?;
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let phone_number = normalize_phone_number(&input.phone_number)?;
            self.refuse_anothers_number(&bundle.user, &phone_number)
                .await?;
            self.set_phone_number(bundle.session, phone_number, false)
                .await
        }

        async fn set_phone_number(
            &self,
            session: AuthSession,
            number: String,
            proven: bool,
        ) -> Result<AuthUser, AuthFlowError> {
            let phone = SetUp::Phone { number, proven };
            self.storage.set_up(By::Session(session.id), phone).await?;
            let user = self.storage.find_user_by_id(session.user_id).await?;
            user.ok_or(AuthFlowError::InvalidCredentials)
        }

        #[allow(clippy::unused_async)]
        async fn deliver_phone_otp(&self, _phone_number: &str) -> Result<(), AuthFlowError> {
            match self.config.sms.provider {
                SmsProvider::Disabled | SmsProvider::Test => Ok(()),
                SmsProvider::FailClosed => Err(AuthFlowError::PermissionDenied),
            }
        }

        /// The account the number was proven for. One that only says it has
        /// it is not found.
        async fn whose_phone_number(
            &self,
            phone_number: &str,
        ) -> Result<Option<AuthUser>, AuthFlowError> {
            let (users, _) = self.storage.list_users(0, 10_000).await?;
            for user in users {
                if user_phone_number_proven(&user, phone_number) {
                    return Ok(Some(user));
                }
            }
            Ok(None)
        }
    }

    pub fn normalize_phone_number(phone_number: &str) -> Result<String, AuthFlowError> {
        let trimmed = phone_number.trim();
        let Some(digits) = trimmed.strip_prefix('+') else {
            return Err(AuthFlowError::InvalidInput(
                "phone number must be E.164".into(),
            ));
        };
        if digits.len() < 8 || digits.len() > 15 || !digits.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(AuthFlowError::InvalidInput(
                "phone number must be E.164".into(),
            ));
        }
        Ok(trimmed.to_owned())
    }

    fn generate_phone_otp() -> Result<String, AuthFlowError> {
        let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
        Ok(token
            .chars()
            .take(6)
            .collect::<String>()
            .to_ascii_uppercase())
    }

    /// The phone number on an account, if it has one.
    ///
    /// Public for the same reason `last_login_method_from_user` is: it
    /// reads a field the entity does not have a column for, and a
    /// consumer that had to re-parse `metadata_json` itself would be
    /// duplicating a key it could get wrong.
    ///
    /// # Errors
    ///
    /// If `metadata_json` is not JSON.
    pub fn user_phone_number(user: &AuthUser) -> Result<Option<String>, AuthFlowError> {
        let metadata = serde_json::from_str::<Value>(&user.metadata_json)
            .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?;
        Ok(metadata
            .get(PHONE_METADATA_KEY)
            .and_then(Value::as_str)
            .map(str::to_owned))
    }

    fn phone_metadata_json(phone_number: &str, verified: bool) -> Result<String, AuthFlowError> {
        update_phone_metadata("{}", phone_number, verified)
    }

    /// `metadata_json` without a phone number.
    pub(crate) fn without_phone(metadata_json: &str) -> String {
        let Ok(Value::Object(mut fields)) = serde_json::from_str(metadata_json) else {
            return metadata_json.to_owned();
        };
        fields.remove(PHONE_METADATA_KEY);
        fields.remove(PHONE_VERIFIED_METADATA_KEY);
        Value::Object(fields).to_string()
    }

    pub(crate) fn update_phone_metadata(
        metadata_json: &str,
        phone_number: &str,
        verified: bool,
    ) -> Result<String, AuthFlowError> {
        let number = Some(Value::String(phone_number.into()));
        let with_number = with_metadata(metadata_json, PHONE_METADATA_KEY, number)?;
        let proven = Some(Value::Bool(verified));
        with_metadata(&with_number, PHONE_VERIFIED_METADATA_KEY, proven)
    }

    /// Whether `phone_number` is the account's, and proven.
    pub(crate) fn user_phone_number_proven(user: &AuthUser, phone_number: &str) -> bool {
        let its = matches!(user_phone_number(user), Ok(Some(number)) if number == phone_number);
        its && matches!(user_phone_number_verified(user), Ok(true))
    }

    /// Whether the number on an account has been confirmed.
    ///
    /// `update_phone_number` attaches a number *unverified*, and any
    /// account may say it has it; one account proves it. A page that
    /// showed the two states identically would be telling somebody a
    /// recovery route works when it has never been tested.
    ///
    /// # Errors
    ///
    /// If `metadata_json` is not JSON.
    pub fn user_phone_number_verified(user: &AuthUser) -> Result<bool, AuthFlowError> {
        let metadata = serde_json::from_str::<Value>(&user.metadata_json)
            .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?;
        Ok(metadata
            .get(PHONE_VERIFIED_METADATA_KEY)
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn phone_identifier(phone_number: &str) -> String {
        format!("phone-number:{phone_number}")
    }
}
pub mod siwe {
    use auth_proto::{AuthAccountCreate, AuthFlowError, AuthSessionBundle, AuthUserCreate};
    use chrono::Utc;

    use crate::storage::{By, SetUp, WayUsed};
    use crate::{
        ArchitectAuth, AuthStorage, CreateSiweNonce, CurrentSession, LinkSiweAddress,
        VerificationToken, VerifySiweMessage,
        crypto::{generate_token, hash_token},
        flows::last_login_method::record_last_login_method,
    };

    const SIWE_PROVIDER_ID: &str = "siwe";
    const SIWE_NONCE_TTL_SECONDS: i64 = 300;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ParsedSiweMessage {
        domain: String,
        address: String,
        nonce: String,
    }

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.siwe.nonce]
        pub async fn create_siwe_nonce(
            &self,
            _input: CreateSiweNonce,
        ) -> Result<VerificationToken, AuthFlowError> {
            let nonce = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            self.storage
                .create_verification(auth_proto::AuthVerificationCreate {
                    identifier: siwe_nonce_identifier(&nonce),
                    value_hash: hash_token(&self.config.secret, &nonce),
                    expires_at: crate::expiry::expires_in(SIWE_NONCE_TTL_SECONDS),
                })
                .await?;
            Ok(VerificationToken {
                identifier: siwe_nonce_identifier(&nonce),
                token: nonce,
            })
        }

        // r[impl auth.siwe.verify]
        // r[impl auth.siwe.domain]
        // r[impl auth.siwe.replay]
        // r[impl auth.siwe.linked-account]
        // r[impl auth.siwe.signup]
        pub async fn verify_siwe_message(
            &self,
            input: VerifySiweMessage,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let parsed = self
                .consume_valid_siwe_message(&input.message, &input.signature)
                .await?;
            let address = parsed.address;
            let user = if let Some(account) = self
                .storage
                .find_account_by_provider_account(SIWE_PROVIDER_ID, &address)
                .await?
            {
                self.storage
                    .find_user_by_id(account.user_id)
                    .await?
                    .ok_or(AuthFlowError::InvalidCredentials)?
            } else {
                if !self.config.siwe.signup_enabled {
                    return Err(AuthFlowError::InvalidCredentials);
                }
                let new = AuthUserCreate {
                    email: None,
                    name: None,
                    email_verified: false,
                    image: None,
                    username: None,
                    display_username: None,
                    two_factor_enabled: false,
                    role: None,
                    banned: false,
                    ban_reason: None,
                    ban_expires: None,
                    metadata_json: format!(r#"{{"siwe_address":"{address}"}}"#),
                };
                let wallet = siwe_account(uuid::Uuid::nil(), address.clone());
                self.storage.create_user_with(new, wallet).await?
            };
            let way = WayUsed::LinkedAccount {
                provider_id: SIWE_PROVIDER_ID.into(),
                account_id: address,
            };
            let bundle = self
                .issue_login(user, way, input.ip_address, input.user_agent)
                .await?;
            record_last_login_method(self, bundle, "siwe").await
        }

        // r[impl auth.siwe.address-link]
        pub async fn link_siwe_address(&self, input: LinkSiweAddress) -> Result<(), AuthFlowError> {
            self.require_confirmed(&input.session_token).await?;
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let parsed = self
                .consume_valid_siwe_message(&input.message, &input.signature)
                .await?;
            if self
                .storage
                .find_account_by_provider_account(SIWE_PROVIDER_ID, &parsed.address)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "siwe address already linked".into(),
                ));
            }
            let wallet = siwe_account(bundle.user.id, parsed.address);
            self.storage
                .set_up(By::Session(bundle.session.id), SetUp::LinkedAccount(wallet))
                .await
        }

        async fn consume_valid_siwe_message(
            &self,
            message: &str,
            signature: &str,
        ) -> Result<ParsedSiweMessage, AuthFlowError> {
            let parsed = parse_siwe_message(message)?;
            if parsed.domain != self.config.siwe.domain {
                return Err(AuthFlowError::PermissionDenied);
            }
            verify_siwe_signature(message, &parsed.address, signature)?;
            let identifier = siwe_nonce_identifier(&parsed.nonce);
            let value_hash = hash_token(&self.config.secret, &parsed.nonce);
            let verification = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.storage.delete_verification(verification.id).await?;
            Ok(parsed)
        }
    }

    /// The wallet of an account, as it is kept.
    fn siwe_account(user_id: uuid::Uuid, address: String) -> AuthAccountCreate {
        AuthAccountCreate {
            account_id: address,
            provider_id: SIWE_PROVIDER_ID.into(),
            user_id,
            access_token_ciphertext: None,
            refresh_token_ciphertext: None,
            id_token_ciphertext: None,
            access_token_expires_at: None,
            refresh_token_expires_at: None,
            scope: None,
            password_hash: None,
        }
    }

    /// Check that `signature` really is `address` signing `message`.
    ///
    /// # What this replaces
    ///
    /// A placeholder: signatures had to start with `test:` and be an
    /// HMAC of the server's own secret. That was not exploitable — only
    /// the server could compute one — but it meant no wallet on earth
    /// could sign in, because a wallet produces an ECDSA signature and
    /// not an HMAC of a secret it has never seen. The feature was a
    /// stub with a working-looking test.
    ///
    /// # How it works
    ///
    /// A wallet's `personal_sign` does not sign the message directly.
    /// It signs `keccak256("\x19Ethereum Signed Message:\n" || len ||
    /// message)` — the EIP-191 prefix, which exists so that a signature
    /// obtained by tricking somebody into signing a "login message" can
    /// never also be a valid *transaction*. Getting that prefix wrong
    /// is the classic way to build a signing oracle, so it is not
    /// optional.
    ///
    /// The signature is 65 bytes: `r || s || v`. `v` names which of the
    /// two possible public keys to recover, and Ethereum has spelled it
    /// 27/28 since long before it also spelled it 0/1, so both are
    /// accepted. The address is the last twenty bytes of the keccak of
    /// the recovered key.
    fn verify_siwe_signature(
        message: &str,
        address: &str,
        signature: &str,
    ) -> Result<(), AuthFlowError> {
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
        use sha3::{Digest as _, Keccak256};

        let bytes = hex::decode(
            signature
                .trim()
                .strip_prefix("0x")
                .unwrap_or_else(|| signature.trim()),
        )
        .map_err(|_| AuthFlowError::InvalidCredentials)?;
        let Some((v, rs)) = bytes.split_last() else {
            return Err(AuthFlowError::InvalidCredentials);
        };
        if rs.len() != 64 {
            return Err(AuthFlowError::InvalidCredentials);
        }
        // 27/28 is the original spelling and still what most wallets
        // send; 0/1 is the raw recovery id. Anything else is not a
        // signature this scheme produced.
        let recovery = match v {
            0 | 27 => 0,
            1 | 28 => 1,
            _ => return Err(AuthFlowError::InvalidCredentials),
        };
        let recovery_id =
            RecoveryId::from_byte(recovery).ok_or(AuthFlowError::InvalidCredentials)?;
        let signature = Signature::from_slice(rs).map_err(|_| AuthFlowError::InvalidCredentials)?;

        let digest = Keccak256::new_with_prefix(eip191(message));
        let key = VerifyingKey::recover_from_digest(digest, &signature, recovery_id)
            .map_err(|_| AuthFlowError::InvalidCredentials)?;

        // The uncompressed key is `04 || X || Y`; the address is the
        // last twenty bytes of the keccak of `X || Y`.
        let encoded = key.to_sec1_point(false);
        let public = encoded
            .as_bytes()
            .get(1..)
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let hashed = Keccak256::digest(public);
        let recovered = hashed.get(12..).ok_or(AuthFlowError::InvalidCredentials)?;
        let recovered = format!("0x{}", hex::encode(recovered));

        // Constant-time is not the concern — the answer is public — but
        // case is: an address is hex and wallets disagree about
        // capitalisation.
        if recovered.eq_ignore_ascii_case(address) {
            Ok(())
        } else {
            Err(AuthFlowError::InvalidCredentials)
        }
    }

    /// A wallet, for tests: a real secp256k1 key and its address.
    ///
    /// Real rather than a fixture, so these tests exercise the same
    /// recovery a browser wallet's signature goes through. The previous
    /// version signed with an HMAC of the server secret, which passed
    /// while no wallet on earth could have.
    #[cfg(test)]
    pub(crate) fn test_wallet(seed: u8) -> (k256::ecdsa::SigningKey, String) {
        use sha3::{Digest as _, Keccak256};

        let key = k256::ecdsa::SigningKey::from_slice(&[seed.max(1); 32]).expect("a key");
        let encoded = key.verifying_key().to_sec1_point(false);
        let public = encoded.as_bytes().get(1..).expect("a public key");
        let hashed = Keccak256::digest(public);
        let address = format!("0x{}", hex::encode(hashed.get(12..).expect("an address")));
        (key, address)
    }

    /// Sign a message the way `personal_sign` would.
    #[cfg(test)]
    pub(crate) fn test_sign(key: &k256::ecdsa::SigningKey, message: &str) -> String {
        use k256::ecdsa::signature::hazmat::PrehashSigner;
        use sha3::{Digest as _, Keccak256};

        let digest: [u8; 32] = Keccak256::digest(eip191(message)).into();
        let (signature, recovery): (k256::ecdsa::Signature, k256::ecdsa::RecoveryId) =
            key.sign_prehash(&digest).expect("sign");
        let mut bytes = signature.to_bytes().to_vec();
        // 27 is the spelling wallets use.
        bytes.push(recovery.to_byte().saturating_add(27));
        format!("0x{}", hex::encode(bytes))
    }

    /// The bytes a wallet's `personal_sign` actually hashes.
    fn eip191(message: &str) -> Vec<u8> {
        let mut prefixed = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
        prefixed.extend_from_slice(message.as_bytes());
        prefixed
    }

    fn parse_siwe_message(message: &str) -> Result<ParsedSiweMessage, AuthFlowError> {
        let mut lines = message.lines();
        let domain = lines
            .next()
            .ok_or_else(|| AuthFlowError::InvalidInput("siwe domain is required".into()))?
            .trim()
            .to_owned();
        let address = lines
            .find_map(|line| line.strip_prefix("Address: "))
            .ok_or_else(|| AuthFlowError::InvalidInput("siwe address is required".into()))?
            .trim()
            .to_ascii_lowercase();
        if !is_ethereum_address(&address) {
            return Err(AuthFlowError::InvalidInput(
                "siwe address is invalid".into(),
            ));
        }
        let nonce = message
            .lines()
            .find_map(|line| line.strip_prefix("Nonce: "))
            .ok_or_else(|| AuthFlowError::InvalidInput("siwe nonce is required".into()))?
            .trim()
            .to_owned();
        Ok(ParsedSiweMessage {
            domain,
            address,
            nonce,
        })
    }

    fn is_ethereum_address(address: &str) -> bool {
        address.len() == 42
            && address
                .strip_prefix("0x")
                .is_some_and(|body| body.chars().all(|ch| ch.is_ascii_hexdigit()))
    }

    fn siwe_nonce_identifier(nonce: &str) -> String {
        format!("siwe-nonce:{nonce}")
    }
}
pub mod haveibeenpwned {
    use auth_proto::AuthFlowError;
    use sha1::{Digest, Sha1};

    use crate::{
        ArchitectAuth, AuthStorage, CheckPasswordBreach, PasswordBreachCheck,
        config::{BreachedPasswordFailurePolicy, BreachedPasswordProvider},
    };

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.hibp.range-check]
        // r[impl auth.hibp.failure-policy]
        // `async` because the non-test provider is an HTTP range query.
        #[allow(clippy::unused_async)]
        pub async fn check_password_breach(
            &self,
            input: CheckPasswordBreach,
        ) -> Result<PasswordBreachCheck, AuthFlowError> {
            check_password_breach_with_config(&self.config.breached_passwords, &input.password)
        }

        #[allow(clippy::unused_async)]
        pub(crate) async fn reject_breached_password(
            &self,
            password: &str,
        ) -> Result<(), AuthFlowError> {
            let check =
                check_password_breach_with_config(&self.config.breached_passwords, password)?;
            if check.breached {
                Err(AuthFlowError::InvalidInput(
                    "password has been breached".into(),
                ))
            } else {
                Ok(())
            }
        }
    }

    /// The k-anonymity split a Have-I-Been-Pwned range query needs: the
    /// first 5 hex characters of the password's SHA-1, and the rest.
    #[must_use]
    pub fn sha1_prefix_suffix(password: &str) -> (String, String) {
        use std::fmt::Write as _;
        let mut hasher = Sha1::new();
        hasher.update(password.as_bytes());
        let digest = hasher.finalize();
        let mut hash = String::with_capacity(40);
        for byte in &digest {
            // `write!` to a `String` is infallible; the result is
            // discarded rather than unwrapped.
            let _ = write!(hash, "{byte:02X}");
        }
        // SHA-1 hex is 40 ASCII characters, so `split_at` can neither
        // panic on a char boundary nor run past the end — but reading it
        // fallibly keeps the guarantee local instead of assumed.
        let (prefix, suffix) = hash.split_at_checked(5).unwrap_or((&hash, ""));
        (prefix.to_owned(), suffix.to_owned())
    }

    fn check_password_breach_with_config(
        config: &crate::config::BreachedPasswordConfig,
        password: &str,
    ) -> Result<PasswordBreachCheck, AuthFlowError> {
        let (prefix, suffix) = sha1_prefix_suffix(password);
        match &config.provider {
            BreachedPasswordProvider::Disabled => Ok(PasswordBreachCheck {
                breached: false,
                count: 0,
                prefix,
            }),
            BreachedPasswordProvider::Unavailable => match config.failure_policy {
                BreachedPasswordFailurePolicy::Allow => Ok(PasswordBreachCheck {
                    breached: false,
                    count: 0,
                    prefix,
                }),
                BreachedPasswordFailurePolicy::Deny => Err(AuthFlowError::PermissionDenied),
            },
            BreachedPasswordProvider::Test { breached_passwords } => {
                let count = breached_passwords
                    .iter()
                    .filter(|candidate| {
                        let (candidate_prefix, candidate_suffix) = sha1_prefix_suffix(candidate);
                        candidate_prefix == prefix && candidate_suffix == suffix
                    })
                    .count();
                let count = u64::try_from(count).unwrap_or(u64::MAX);
                Ok(PasswordBreachCheck {
                    breached: count > 0,
                    count,
                    prefix,
                })
            }
        }
    }
}
pub mod mcp {
    use auth_proto::AuthFlowError;

    use crate::{
        ArchitectAuth, AuthStorage, AuthenticateBearerToken, AuthorizeMcpRequest,
        AuthorizeOrganizationAction, BearerTokenStrategy, CurrentSession, McpAuthorization,
        VerifyApiKey,
    };

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.mcp.session]
        // r[impl auth.mcp.permissions]
        pub async fn authorize_mcp_request(
            &self,
            input: AuthorizeMcpRequest,
        ) -> Result<McpAuthorization, AuthFlowError> {
            if let Some(session_token) = input.session_token {
                let bundle = self
                    .current_session(CurrentSession {
                        token: session_token.clone(),
                    })
                    .await?;
                if let (Some(organization_id), Some(resource), Some(action)) =
                    (input.organization_id, input.resource, input.action)
                {
                    self.authorize_organization_action(AuthorizeOrganizationAction {
                        session_token,
                        organization_id,
                        resource,
                        action,
                    })
                    .await?;
                }
                return Ok(McpAuthorization {
                    allowed: true,
                    user_id: bundle.user.id,
                    session_id: Some(bundle.session.id),
                    api_key_id: None,
                });
            }

            let bundle = self
                .authenticate_bearer_token(AuthenticateBearerToken {
                    authorization_header: input.authorization_header,
                })
                .await?;
            match bundle.strategy {
                BearerTokenStrategy::Session => {
                    if let (Some(organization_id), Some(resource), Some(action)) =
                        (input.organization_id, input.resource, input.action)
                    {
                        self.authorize_organization_action(AuthorizeOrganizationAction {
                            session_token: bundle.token,
                            organization_id,
                            resource,
                            action,
                        })
                        .await?;
                    }
                }
                BearerTokenStrategy::ApiKey => {
                    if let (Some(resource), Some(action)) = (input.resource, input.action) {
                        self.verify_api_key(VerifyApiKey {
                            key: bundle.token,
                            permission: Some(format!("{resource}:{action}")),
                        })
                        .await?;
                    }
                }
            }

            Ok(McpAuthorization {
                allowed: true,
                user_id: bundle.user.id,
                session_id: bundle.session.map(|session| session.id),
                api_key_id: bundle.api_key.map(|api_key| api_key.id),
            })
        }
    }
}
pub mod magic_link {
    use auth_proto::{AuthFlowError, AuthUserCreate, AuthVerificationCreate};
    use chrono::Utc;

    use super::email_password::normalize_email;
    use crate::first_proof::Holder;
    use crate::storage::WayUsed;
    use crate::{
        ArchitectAuth, AuthStorage, MagicLinkToken, MagicLinkVerification, SendMagicLink,
        VerifyMagicLink,
        crypto::{generate_token, hash_token},
        flows::last_login_method::record_last_login_method,
    };

    const MAGIC_LINK_TTL_SECONDS: i64 = 600;
    const MAGIC_LINK_RESEND_SECONDS: i64 = 60;

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.magic.send]
        // r[impl auth.magic.expiry]
        // r[impl auth.magic.redirect-trust]
        pub async fn send_magic_link(
            &self,
            input: SendMagicLink,
        ) -> Result<MagicLinkToken, AuthFlowError> {
            let canonical_email = normalize_email(&input.email)?;
            let callback_url = self.trusted_magic_link_callback(input.callback_url.as_deref())?;
            let identifier = magic_link_identifier(&canonical_email);
            if let Some(existing) = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                && crate::expiry::after(existing.created_at, MAGIC_LINK_RESEND_SECONDS) > Utc::now()
            {
                return Err(AuthFlowError::PermissionDenied);
            }

            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: identifier.clone(),
                    value_hash: hash_token(&self.config.secret, &token),
                    expires_at: crate::expiry::expires_in(MAGIC_LINK_TTL_SECONDS),
                })
                .await?;
            let url = format!(
                "{}?token={}&email={}",
                callback_url,
                token,
                canonical_email.replace('@', "%40")
            );
            Ok(MagicLinkToken {
                identifier,
                token,
                url,
                callback_url,
            })
        }

        // r[impl auth.magic.verify]
        // r[impl auth.magic.single-use]
        // r[impl auth.magic.session]
        // r[impl auth.magic.redirect-trust]
        pub async fn verify_magic_link(
            &self,
            input: VerifyMagicLink,
        ) -> Result<MagicLinkVerification, AuthFlowError> {
            let canonical_email = normalize_email(&input.email)?;
            let redirect_url = self.trusted_magic_link_callback(input.callback_url.as_deref())?;
            let identifier = magic_link_identifier(&canonical_email);
            let value_hash = hash_token(&self.config.secret, &input.token);
            let verification = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }

            let user = if let Some(user) = self.storage.find_user_by_email(&canonical_email).await?
            {
                user
            } else {
                self.storage
                    .create_user(AuthUserCreate {
                        email: Some(canonical_email.clone()),
                        name: None,
                        email_verified: true,
                        image: None,
                        username: None,
                        display_username: None,
                        two_factor_enabled: false,
                        role: None,
                        banned: false,
                        ban_reason: None,
                        ban_expires: None,
                        metadata_json: "{}".into(),
                    })
                    .await?
            };
            self.storage.delete_verification(verification.id).await?;
            let way = WayUsed::Address(canonical_email);
            let user = match self.holder(user.clone()).await? {
                Holder::Known(user) => user,
                Holder::Asked(ticket) => {
                    return Ok(MagicLinkVerification {
                        user,
                        session: None,
                        token: None,
                        redirect_url,
                        asked: Some(ticket),
                    });
                }
            };
            let bundle = self
                .issue_login(user, way, input.ip_address, input.user_agent)
                .await?;
            let bundle = record_last_login_method(self, bundle, "magic-link").await?;
            Ok(MagicLinkVerification {
                user: bundle.user,
                session: Some(bundle.session),
                token: Some(bundle.token),
                redirect_url,
                asked: None,
            })
        }

        fn trusted_magic_link_callback(
            &self,
            callback_url: Option<&str>,
        ) -> Result<String, AuthFlowError> {
            let callback_url = callback_url.unwrap_or(self.config.base_url.as_str());
            if callback_url == self.config.base_url
                || callback_url
                    .starts_with(&format!("{}/", self.config.base_url.trim_end_matches('/')))
            {
                Ok(callback_url.to_owned())
            } else {
                Err(AuthFlowError::PermissionDenied)
            }
        }
    }

    fn magic_link_identifier(canonical_email: &str) -> String {
        format!("magic-link:{canonical_email}")
    }
}
pub mod jwt {
    use auth_proto::AuthFlowError;
    use chrono::Utc;
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

    use crate::{
        ArchitectAuth, AuthStorage, IssueJwt, JwtClaims, JwtKeyDescriptor, JwtKeySet, JwtToken,
        JwtVerification, VerifyJwt,
        commands::{CurrentSession, REGISTERED_JWT_CLAIMS},
        signing_keys::SIGNING_ALG,
    };

    const DEFAULT_JWT_TTL_SECONDS: i64 = 900;

    /// Claims only the OIDC code flow sets (`issue_oidc_tokens`): what
    /// tells an access token from an id token or a JWT minted by
    /// [`ArchitectAuth::issue_jwt`], and which grant it belongs to.
    pub(crate) const RESERVED_CLAIMS: &[&str] = &["client_id", "token_use", "grant"];

    /// Claims the issuer vouches for from its own records (who the person
    /// is, which orgs they are in, which device key is theirs): a relying
    /// party that verifies a token offline takes them as true, so no
    /// session holder may set them.
    pub(crate) const VOUCHED_CLAIMS: &[&str] = &["orgs", "email", "email_verified", "cnf"];

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.jwt.sign]
        // r[impl auth.jwt.claims]
        // r[impl auth.jwt.rotation]
        pub async fn issue_jwt(&self, input: IssueJwt) -> Result<JwtToken, AuthFlowError> {
            let extra = input
                .claims_json
                .map(|claims| {
                    serde_json::from_str::<serde_json::Value>(&claims)
                        .map_err(|_| AuthFlowError::InvalidInput("claims_json must be JSON".into()))
                })
                .transpose()?;
            // The claims that make an OIDC token what it is are the code
            // flow's alone (`issue_oidc_tokens`): a session holder cannot
            // mint a token that passes for one, nor one that says what
            // only the issuer may (a registered claim, an org, an email).
            if let Some(reserved) = extra
                .as_ref()
                .and_then(serde_json::Value::as_object)
                .and_then(|claims| {
                    RESERVED_CLAIMS
                        .iter()
                        .chain(VOUCHED_CLAIMS)
                        .chain(REGISTERED_JWT_CLAIMS)
                        .find(|name| claims.contains_key(**name))
                })
            {
                return Err(AuthFlowError::InvalidInput(format!(
                    "claims_json may not set `{reserved}`"
                )));
            }
            self.sign_session_jwt(
                input.session_token,
                input.audience,
                input.expires_in_seconds,
                extra,
            )
            .await
        }

        /// A JWT for the session behind `session_token`, with `extra`
        /// claims as given (the code flow's own, unchecked). It lives
        /// `expires_in_seconds` (default 15 minutes), never past the
        /// session's own end.
        pub(crate) async fn sign_session_jwt(
            &self,
            session_token: String,
            audience: Option<String>,
            expires_in_seconds: Option<i64>,
            extra: Option<serde_json::Value>,
        ) -> Result<JwtToken, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: session_token,
                })
                .await?;
            self.sign_bundle_jwt(&bundle, audience, expires_in_seconds, extra)
                .await
        }

        /// [`Self::sign_session_jwt`] for a session already read. Signed
        /// `EdDSA` with the key that signs now, its `kid` in the header.
        pub(crate) async fn sign_bundle_jwt(
            &self,
            bundle: &auth_proto::AuthSessionBundle,
            audience: Option<String>,
            expires_in_seconds: Option<i64>,
            extra: Option<serde_json::Value>,
        ) -> Result<JwtToken, AuthFlowError> {
            let now = Utc::now();
            let expires_at =
                crate::expiry::after(now, expires_in_seconds.unwrap_or(DEFAULT_JWT_TTL_SECONDS))
                    .min(bundle.session.expires_at);
            let claims = crate::JwtClaims {
                iss: self.config.jwt.issuer.clone(),
                aud: audience.unwrap_or_else(|| self.config.jwt.audience.clone()),
                sub: bundle.user.id.to_string(),
                sid: bundle.session.id.to_string(),
                iat: now.timestamp(),
                exp: expires_at.timestamp(),
                extra,
            };
            let signed = self.sign_with_current_key(None, &claims).await?;
            Ok(JwtToken {
                token: signed.token,
                key_id: signed.kid,
                expires_at,
            })
        }

        /// The key and the one algorithm a token named by `header` may
        /// verify with: `EdDSA` with a listed key, or (while
        /// `accept_hs256`) HS256 with a shared-secret key, by `kid`.
        /// Anything else (`none`, another algorithm, an unknown `kid`, a
        /// `kid` of one family under the other's `alg`) has no key.
        async fn verifying_key(
            &self,
            header: &jsonwebtoken::Header,
        ) -> Result<Option<(DecodingKey, Algorithm)>, AuthFlowError> {
            let Some(kid) = header.kid.as_deref() else {
                return Ok(None);
            };
            match header.alg {
                Algorithm::EdDSA => Ok(match self.listed_key(kid).await? {
                    Some(key) => Some((key.decoding_key()?, Algorithm::EdDSA)),
                    None => None,
                }),
                Algorithm::HS256 if self.config.jwt.accept_hs256 => Ok(self
                    .config
                    .jwt
                    .keys
                    .iter()
                    .find(|key| key.id == kid)
                    .map(|key| {
                        (
                            DecodingKey::from_secret(key.secret.as_bytes()),
                            Algorithm::HS256,
                        )
                    })),
                _ => Ok(None),
            }
        }

        // r[impl auth.jwt.verify]
        // r[impl auth.jwt.expiry]
        // r[impl auth.jwt.issuer-audience]
        // r[impl auth.jwt.revoked-session]
        // r[impl auth.jwt.rotation]
        // r[impl auth.jwt.algorithms]
        pub async fn verify_jwt(&self, input: VerifyJwt) -> Result<JwtVerification, AuthFlowError> {
            let header =
                decode_header(&input.token).map_err(|_| AuthFlowError::InvalidCredentials)?;
            let (key, algorithm) = self
                .verifying_key(&header)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            // One algorithm, the key's own: the header cannot pick another.
            let mut validation = Validation::new(algorithm);
            validation.leeway = 0;
            validation.set_issuer(&[self.config.jwt.issuer.as_str()]);
            let audience = input
                .audience
                .as_deref()
                .unwrap_or(self.config.jwt.audience.as_str());
            validation.set_audience(&[audience]);
            let token_data = decode::<JwtClaims>(&input.token, &key, &validation)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;

            let user_id: uuid::Uuid = token_data
                .claims
                .sub
                .parse()
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            let session_id: uuid::Uuid = token_data
                .claims
                .sid
                .parse()
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            let session = self
                .storage
                .find_session_by_id(session_id)
                .await?
                .filter(|session| session.user_id == user_id)
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if !session.active || session.expires_at <= Utc::now() {
                return Err(AuthFlowError::SessionExpired);
            }
            Ok(JwtVerification {
                claims: token_data.claims,
            })
        }

        /// Every key a token may verify with: the published `EdDSA` keys
        /// (the one signing `active`, each with its public JWK), then the
        /// shared-secret keys of old tokens (no key material) while they
        /// are accepted.
        // r[impl auth.jwt.jwks]
        pub async fn jwt_key_set(&self) -> Result<JwtKeySet, AuthFlowError> {
            let published = self.published_keys().await?;
            let mut keys: Vec<JwtKeyDescriptor> = published
                .keys
                .into_iter()
                .map(|(kid, jwk)| JwtKeyDescriptor {
                    active: published.signing.as_deref() == Some(kid.as_str()),
                    kid,
                    alg: SIGNING_ALG.into(),
                    public_jwk: Some(jwk),
                })
                .collect();
            if self.config.jwt.accept_hs256 {
                keys.extend(self.config.jwt.keys.iter().map(|key| JwtKeyDescriptor {
                    kid: key.id.clone(),
                    alg: "HS256".into(),
                    active: false,
                    public_jwk: None,
                }));
            }
            Ok(JwtKeySet { keys })
        }
    }
}
pub mod oidc_provider {
    use auth_proto::{AuthFlowError, AuthVerificationCreate};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use chrono::Utc;
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use sha2::{Digest, Sha256};

    use crate::storage::Because;
    use crate::{
        ArchitectAuth, AuthStorage, CurrentSession, VerifyJwt,
        commands::{
            ACCESS_TOKEN_TYPE, AuthorizeOidc, EXCHANGE_WINDOW_SECONDS, ExchangeForSession,
            ExchangeOidcToken, GetOidcUserInfo, OidcAuthorization, OidcClientRegistration,
            OidcDiscovery, OidcTokenResponse, OidcUserInfo, RegisterOidcClient, RevokeOidcToken,
            SESSION_TOKEN_TYPE,
        },
        config::OidcClientConfig,
        crypto::{decrypt_secret, encrypt_secret, generate_token, hash_token},
    };

    const SUPPORTED_SCOPES: &[&str] = &["openid", "profile", "email", "offline_access"];

    /// How long a rotated refresh token, presented again, still answers
    /// the token it was exchanged for: two tabs of one app renewing at
    /// the same moment, or a response lost on the way. Past it, a second
    /// use means the token was copied, and the sign-in is revoked.
    pub(crate) const REFRESH_REUSE_GRACE_SECONDS: i64 = 10;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct OidcCodeState {
        session_token: String,
        client_id: String,
        redirect_uri: String,
        scope: String,
        nonce: Option<String>,
        code_challenge: Option<String>,
        code_challenge_method: Option<String>,
        /// The grant every token of this sign-in belongs to (one per code
        /// exchange, kept across refreshes); revoking it ends them all.
        /// `None` in a code or refresh entry stored before grants.
        #[serde(default)]
        grant: Option<String>,
    }

    /// What a rotating client's refresh token becomes once exchanged, in
    /// the same record (one conditional write, [`AuthStorage::swap_verification_value`]):
    /// presented again within [`REFRESH_REUSE_GRACE_SECONDS`] it answers
    /// the same successor; later, the sign-in is revoked.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct RotatedRefresh {
        /// The sign-in, as it was when exchanged (always with a grant).
        rotated: OidcCodeState,
        /// The successor refresh token, sealed with a key only the
        /// presented token derives ([`successor_key`]): the store alone
        /// cannot open it.
        sealed_successor: String,
        at: i64,
    }

    /// A stored refresh entry: live, or already used.
    enum RefreshEntry {
        Live(OidcCodeState),
        Rotated(RotatedRefresh),
    }

    fn refresh_entry(value: &str) -> Result<RefreshEntry, AuthFlowError> {
        if let Ok(rotated) = serde_json::from_str::<RotatedRefresh>(value) {
            return Ok(RefreshEntry::Rotated(rotated));
        }
        serde_json::from_str::<OidcCodeState>(value)
            .map(RefreshEntry::Live)
            .map_err(|_| AuthFlowError::InvalidCredentials)
    }

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.oidc.discovery]
        pub fn oidc_discovery(&self) -> OidcDiscovery {
            let base_url = self.config.base_url.trim_end_matches('/');
            OidcDiscovery {
                issuer: self.config.oidc.issuer.clone(),
                authorization_endpoint: format!("{base_url}/oauth2/authorize"),
                token_endpoint: format!("{base_url}/oauth2/token"),
                userinfo_endpoint: format!("{base_url}/oauth2/userinfo"),
                jwks_uri: format!("{base_url}/auth/jwt/jwks"),
                registration_endpoint: format!("{base_url}/oauth2/register"),
                revocation_endpoint: format!("{base_url}/oauth2/revoke"),
                scopes_supported: SUPPORTED_SCOPES
                    .iter()
                    .map(|scope| (*scope).into())
                    .chain(self.config.oidc.extra_scopes.iter().cloned())
                    .collect(),
                response_types_supported: vec!["code".into()],
                grant_types_supported: vec![
                    "authorization_code".into(),
                    "refresh_token".into(),
                    crate::TOKEN_EXCHANGE.into(),
                ],
                token_endpoint_auth_methods_supported: vec![
                    "client_secret_post".into(),
                    "none".into(),
                ],
                id_token_signing_alg_values_supported: vec![
                    crate::signing_keys::SIGNING_ALG.into(),
                ],
                code_challenge_methods_supported: vec!["S256".into()],
                claims_supported: vec![
                    "sub".into(),
                    "iss".into(),
                    "aud".into(),
                    "exp".into(),
                    "iat".into(),
                    "email".into(),
                    "email_verified".into(),
                    "name".into(),
                    "picture".into(),
                ],
            }
        }

        // r[impl auth.oidc.client-registration]
        pub fn register_oidc_client(
            &self,
            input: RegisterOidcClient,
        ) -> Result<OidcClientRegistration, AuthFlowError> {
            if !self.config.oidc.allow_dynamic_client_registration {
                return Err(AuthFlowError::PermissionDenied);
            }
            if input.redirect_uris.is_empty()
                || input.redirect_uris.iter().any(|uri| {
                    !(uri.starts_with("https://") || uri.starts_with("http://localhost"))
                })
            {
                return Err(AuthFlowError::InvalidInput(
                    "redirect_uris must contain registered http localhost or https URLs".into(),
                ));
            }
            let public_client = input
                .token_endpoint_auth_method
                .as_deref()
                .is_some_and(|method| method == "none");
            Ok(OidcClientRegistration {
                client_id: generate_token()
                    .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                client_secret: if public_client {
                    None
                } else {
                    Some(generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?)
                },
                client_name: input.client_name.unwrap_or_else(|| "OIDC client".into()),
                redirect_uris: input.redirect_uris,
                scope: normalize_scope(input.scope.as_deref(), &self.config.oidc.extra_scopes)?,
                token_endpoint_auth_method: input
                    .token_endpoint_auth_method
                    .unwrap_or_else(|| "client_secret_post".into()),
            })
        }

        // r[impl auth.oidc.authorization-code]
        // r[impl auth.oidc.pkce]
        // r[impl auth.oidc.consent]
        pub async fn authorize_oidc(
            &self,
            input: AuthorizeOidc,
        ) -> Result<OidcAuthorization, AuthFlowError> {
            self.current_session(CurrentSession {
                token: input.session_token.clone(),
            })
            .await?;
            let client = self.oidc_client(&input.client_id)?;
            if client.disabled {
                return Err(AuthFlowError::PermissionDenied);
            }
            if input.response_type != "code" {
                return Err(AuthFlowError::InvalidInput(
                    "response_type must be code".into(),
                ));
            }
            if !client
                .redirect_uris
                .iter()
                .any(|uri| redirect_matches(uri, &input.redirect_uri))
            {
                return Err(AuthFlowError::InvalidInput(
                    "redirect_uri is not registered".into(),
                ));
            }
            let scope = normalize_scope(input.scope.as_deref(), &self.config.oidc.extra_scopes)?;
            ensure_client_scopes(client, &scope)?;
            // PKCE is mandatory for PUBLIC clients and optional for
            // confidential ones. A public client ships its whole
            // configuration to the user's device, so the authorization
            // code is the only thing standing between an attacker who
            // can intercept the redirect and a session — PKCE is what
            // binds the code to the requester. A confidential client
            // proves itself at the token endpoint with a secret the
            // attacker does not have, which is the same protection by
            // other means; RFC 9700 recommends PKCE there too, but
            // requiring it locks out correct, widely-deployed
            // server-side clients that never implemented it.
            //
            // `require_pkce` therefore still governs, but only where it
            // is load-bearing. Never relax this for public clients.
            if self.config.oidc.require_pkce
                && client.public_client
                && input.code_challenge.is_none()
            {
                return Err(AuthFlowError::InvalidInput("pkce is required".into()));
            }
            if input.code_challenge.is_some()
                && input.code_challenge_method.as_deref() != Some("S256")
            {
                return Err(AuthFlowError::InvalidInput(
                    "code_challenge_method must be S256".into(),
                ));
            }
            if input.prompt.as_deref() == Some("consent") && !client.skip_consent {
                return Err(AuthFlowError::VerificationRequired);
            }

            let code = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let state = OidcCodeState {
                session_token: input.session_token,
                client_id: client.client_id.clone(),
                redirect_uri: input.redirect_uri.clone(),
                scope: scope.clone(),
                nonce: input.nonce,
                code_challenge: input.code_challenge,
                code_challenge_method: input.code_challenge_method,
                grant: None,
            };
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: oidc_code_identifier(&self.config.secret, &code),
                    value_hash: serde_json::to_string(&state)
                        .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                    expires_at: crate::expiry::expires_in(self.config.oidc.code_ttl_seconds),
                })
                .await?;

            Ok(OidcAuthorization {
                redirect_uri: append_query(&input.redirect_uri, &code, input.state.as_deref()),
                code,
                state: input.state,
                scope,
            })
        }

        // r[impl auth.oidc.token]
        // r[impl auth.oidc.refresh-token]
        // r[impl auth.oidc.pkce]
        pub async fn exchange_oidc_token(
            &self,
            input: ExchangeOidcToken,
        ) -> Result<OidcTokenResponse, AuthFlowError> {
            match input.grant_type.as_str() {
                "authorization_code" => self.exchange_oidc_authorization_code(input).await,
                "refresh_token" => self.exchange_oidc_refresh_token(input).await,
                _ => Err(AuthFlowError::InvalidInput("unsupported grant_type".into())),
            }
        }

        // r[impl auth.oidc.userinfo]
        pub async fn get_oidc_user_info(
            &self,
            input: GetOidcUserInfo,
        ) -> Result<OidcUserInfo, AuthFlowError> {
            let verification = self
                .verify_signed_in_jwt(VerifyJwt {
                    token: input.access_token,
                    audience: None,
                })
                .await?;
            let user_id = verification
                .claims
                .sub
                .parse()
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            let user = self
                .storage
                .find_user_by_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let scopes = verification
                .claims
                .extra
                .as_ref()
                .and_then(|extra| extra.get("scope"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("openid");
            Ok(OidcUserInfo {
                sub: user.id.to_string(),
                email: scopes.contains("email").then_some(user.email).flatten(),
                email_verified: scopes.contains("email").then_some(user.email_verified),
                name: scopes.contains("profile").then_some(user.name).flatten(),
                picture: scopes.contains("profile").then_some(user.image).flatten(),
            })
        }

        /// [`ExchangeForSession`]: a fresh access token, issued to a client
        /// with `issue_sessions`, traded once for a new issuer session of
        /// its person (not the browser's own: signing the app out leaves
        /// the browser signed in).
        pub async fn exchange_for_session(
            &self,
            input: ExchangeForSession,
        ) -> Result<auth_proto::AuthSessionBundle, AuthFlowError> {
            if input.subject_token_type != ACCESS_TOKEN_TYPE
                || input.requested_token_type != SESSION_TOKEN_TYPE
            {
                return Err(AuthFlowError::InvalidInput(
                    "only an access token is traded, and only for a session".into(),
                ));
            }
            let client = self.oidc_client(&input.client_id)?;
            if client.disabled || !client.issue_sessions {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.validate_oidc_client_secret(&input.client_id, input.client_secret.as_deref())?;
            let verification = self
                .verify_jwt(VerifyJwt {
                    token: input.subject_token.clone(),
                    audience: None,
                })
                .await?;
            let claims = verification.claims;
            let claim = |name: &str| {
                claims
                    .extra
                    .as_ref()
                    .and_then(|extra| extra.get(name))
                    .and_then(serde_json::Value::as_str)
            };
            if claim("client_id") != Some(input.client_id.as_str()) {
                return Err(AuthFlowError::InvalidCredentials);
            }
            // An access token (not an id token) of a sign-in still in
            // force: a revoked grant's token (the app's Sign out, a reused
            // refresh token) buys no session.
            if claim("token_use") != Some("access") {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let Some(grant) = claim("grant") else {
                return Err(AuthFlowError::InvalidCredentials);
            };
            if !self.oidc_grant_live(grant).await? {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let now = Utc::now().timestamp();
            if now.saturating_sub(claims.iat) > EXCHANGE_WINDOW_SECONDS || claims.exp <= now {
                return Err(AuthFlowError::InvalidCredentials);
            }
            // Once per token: a copy of it, taken later, buys nothing.
            let identifier = format!(
                "oidc-exchange:{}",
                hash_token(&self.config.secret, &input.subject_token)
            );
            if self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier,
                    value_hash: String::new(),
                    expires_at: chrono::DateTime::from_timestamp(claims.exp, 0)
                        .unwrap_or_else(Utc::now),
                })
                .await?;
            let user_id = claims
                .sub
                .parse()
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            let user = self
                .storage
                .find_user_by_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let from: uuid::Uuid = claims
                .sid
                .parse()
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            let because = Because::SignedIn {
                session: from,
                sign_in: grant.to_owned(),
            };
            let traded = self.issue_session(user, because, None, input.user_agent);
            traded.await.map_err(|error| match error {
                AuthFlowError::SessionExpired => AuthFlowError::InvalidCredentials,
                error => error,
            })
        }

        fn oidc_client(&self, client_id: &str) -> Result<&OidcClientConfig, AuthFlowError> {
            self.config
                .oidc
                .clients
                .iter()
                .find(|client| client.client_id == client_id)
                .ok_or(AuthFlowError::InvalidCredentials)
        }

        async fn exchange_oidc_authorization_code(
            &self,
            input: ExchangeOidcToken,
        ) -> Result<OidcTokenResponse, AuthFlowError> {
            let code = input
                .code
                .as_deref()
                .ok_or_else(|| AuthFlowError::InvalidInput("code is required".into()))?;
            let identifier = oidc_code_identifier(&self.config.secret, code);
            let verification = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let state: OidcCodeState = serde_json::from_str(&verification.value_hash)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            self.validate_oidc_client_secret(&input.client_id, input.client_secret.as_deref())?;
            if state.client_id != input.client_id
                || input.redirect_uri.as_deref() != Some(&state.redirect_uri)
            {
                return Err(AuthFlowError::InvalidCredentials);
            }
            validate_pkce(&state, input.code_verifier.as_deref())?;
            self.storage.delete_verification(verification.id).await?;
            self.issue_oidc_tokens(state).await
        }

        // r[impl auth.oidc.refresh-rotation]
        async fn exchange_oidc_refresh_token(
            &self,
            input: ExchangeOidcToken,
        ) -> Result<OidcTokenResponse, AuthFlowError> {
            self.validate_oidc_client_secret(&input.client_id, input.client_secret.as_deref())?;
            let refresh_token = input
                .refresh_token
                .as_deref()
                .ok_or_else(|| AuthFlowError::InvalidInput("refresh_token is required".into()))?;
            let identifier = oidc_refresh_identifier(&self.config.secret, refresh_token);
            let verification = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let mut state = match refresh_entry(&verification.value_hash)? {
                RefreshEntry::Live(state) => state,
                RefreshEntry::Rotated(rotated) => {
                    return self
                        .reuse_rotated_refresh(rotated, refresh_token, &input.client_id)
                        .await;
                }
            };
            if state.client_id != input.client_id {
                return Err(AuthFlowError::InvalidCredentials);
            }
            if let Some(grant) = state.grant.as_deref()
                && !self.oidc_grant_live(grant).await?
            {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let client = self.oidc_client(&input.client_id)?;
            // A confidential client proves itself with its secret, and a
            // client that has not opted in keeps reusable refresh tokens
            // (Task's `task` treats any refused refresh as a sign-out).
            if !(client.public_client && client.rotate_refresh_tokens) {
                return self.issue_oidc_tokens(state).await;
            }

            // Rotation (RFC 9700 4.14.2). The successor is made first,
            // then the presented token is consumed by one conditional
            // write that exactly one caller wins; a caller that loses
            // answers the winner's successor, so two tabs or a retried
            // request never fork the chain.
            let grant = state
                .grant
                .get_or_insert_with(|| new_grant_id(&self.config.secret))
                .clone();
            let successor =
                generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let successor_entry = self.create_refresh_entry(&state, &successor).await?;
            let rotated = RotatedRefresh {
                rotated: state.clone(),
                sealed_successor: encrypt_secret(
                    &successor_key(&self.config.secret, refresh_token),
                    &successor,
                )
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                at: Utc::now().timestamp(),
            };
            let consumed = self
                .storage
                .swap_verification_value(
                    verification.id,
                    &verification.value_hash,
                    &serde_json::to_string(&rotated)
                        .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                )
                .await?;
            if !consumed {
                self.storage.delete_verification(successor_entry).await?;
                let now = self
                    .storage
                    .find_latest_verification_by_identifier(&identifier)
                    .await?
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                return match refresh_entry(&now.value_hash)? {
                    RefreshEntry::Rotated(rotated) => {
                        self.reuse_rotated_refresh(rotated, refresh_token, &input.client_id)
                            .await
                    }
                    RefreshEntry::Live(_) => Err(AuthFlowError::InvalidCredentials),
                };
            }
            // Revoked while this request was in flight: nothing it made
            // survives, and nothing is answered.
            if !self.oidc_grant_live(&grant).await? {
                self.storage.delete_verification(successor_entry).await?;
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.oidc_response(&state, &grant, Some(successor)).await
        }

        /// A rotated refresh token presented again: within
        /// [`REFRESH_REUSE_GRACE_SECONDS`] of its exchange it answers the
        /// same successor (and fresh access tokens of the same sign-in);
        /// later, someone holds a copy, and the sign-in is revoked.
        async fn reuse_rotated_refresh(
            &self,
            rotated: RotatedRefresh,
            presented: &str,
            client_id: &str,
        ) -> Result<OidcTokenResponse, AuthFlowError> {
            let state = rotated.rotated;
            if state.client_id != client_id {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let grant = state
                .grant
                .clone()
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if Utc::now().timestamp().saturating_sub(rotated.at) > REFRESH_REUSE_GRACE_SECONDS {
                self.revoke_oidc_grant(&grant).await?;
                return Err(AuthFlowError::InvalidCredentials);
            }
            if !self.oidc_grant_live(&grant).await? {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let successor = decrypt_secret(
                &successor_key(&self.config.secret, presented),
                &rotated.sealed_successor,
            )
            .map_err(|_| AuthFlowError::InvalidCredentials)?;
            self.oidc_response(&state, &grant, Some(successor)).await
        }

        /// RFC 7009: ends the sign-in (grant) `input.token` belongs to (a
        /// refresh token, used or not, or an access token), so neither its
        /// refresh tokens nor its access tokens are taken any more. The
        /// issuer session the person signed in with stays: other apps
        /// signed in from it are not signed out. A token that is unknown,
        /// expired or already revoked is not an error.
        ///
        /// # Errors
        ///
        /// The client's credentials are wrong, or the token was issued to
        /// another client.
        // r[impl auth.oidc.revocation]
        pub async fn revoke_oidc_token(&self, input: RevokeOidcToken) -> Result<(), AuthFlowError> {
            self.validate_oidc_client_secret(&input.client_id, input.client_secret.as_deref())?;
            let identifier = oidc_refresh_identifier(&self.config.secret, &input.token);
            if let Some(entry) = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
            {
                let state = match refresh_entry(&entry.value_hash)? {
                    RefreshEntry::Live(state) => state,
                    RefreshEntry::Rotated(rotated) => rotated.rotated,
                };
                if state.client_id != input.client_id {
                    return Err(AuthFlowError::PermissionDenied);
                }
                // A token minted before sign-ins had an id: it alone.
                self.storage.delete_verification(entry.id).await?;
                if let Some(grant) = state.grant {
                    self.revoke_oidc_grant(&grant).await?;
                }
                return Ok(());
            }
            // An access token: its signature is enough to name its grant
            // (a token whose session already ended is dead anyway).
            let Ok(verification) = self
                .verify_jwt(VerifyJwt {
                    token: input.token,
                    audience: None,
                })
                .await
            else {
                return Ok(());
            };
            let claim = |name: &str| {
                verification
                    .claims
                    .extra
                    .as_ref()
                    .and_then(|extra| extra.get(name))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            };
            if let Some(grant) = claim("grant") {
                if claim("client_id").as_deref() != Some(input.client_id.as_str()) {
                    return Err(AuthFlowError::PermissionDenied);
                }
                self.revoke_oidc_grant(&grant).await?;
            }
            Ok(())
        }

        /// [`Self::verify_jwt`], and the sign-in the token belongs to still
        /// in force: a token that names a sign-in (every token the code
        /// flow mints) is refused once that sign-in is revoked (the app's
        /// Sign out, a reused refresh token). What every endpoint that
        /// takes an access token verifies it with (userinfo, the linked
        /// provider token, …).
        ///
        /// # Errors
        ///
        /// [`AuthFlowError::InvalidCredentials`] for a token that does not
        /// verify or whose sign-in has ended.
        pub async fn verify_signed_in_jwt(
            &self,
            input: VerifyJwt,
        ) -> Result<crate::JwtVerification, AuthFlowError> {
            let verification = self.verify_jwt(input).await?;
            if let Some(grant) = verification
                .claims
                .extra
                .as_ref()
                .and_then(|extra| extra.get("grant"))
            {
                let live = match grant.as_str() {
                    Some(grant) => self.oidc_grant_live(grant).await?,
                    None => false,
                };
                if !live {
                    return Err(AuthFlowError::InvalidCredentials);
                }
            }
            Ok(verification)
        }

        /// Whether sign-in `grant` is in force: one this issuer made, and
        /// not revoked. Every use of any of its tokens asks this.
        pub(crate) async fn oidc_grant_live(&self, grant: &str) -> Result<bool, AuthFlowError> {
            if !grant_is_ours(&self.config.secret, grant) {
                return Ok(false);
            }
            Ok(!self
                .storage
                .find_latest_verification_by_identifier(&oidc_revoked_grant_identifier(
                    &self.config.secret,
                    grant,
                ))
                .await?
                .is_some_and(|mark| mark.expires_at > Utc::now()))
        }

        /// Revokes sign-in `grant`: ONE record, its revocation mark, which
        /// every use of its tokens checks ([`Self::oidc_grant_live`]), so
        /// it cannot miss a token however many the sign-in minted. The
        /// mark outlives every token the sign-in has: a refresh token
        /// lives `refresh_token_ttl_seconds` from its minting (none is
        /// minted once the mark is written: a refresh in flight checks
        /// again before it answers), and an access token less.
        ///
        /// A sign-in revoked already writes nothing new: a second Sign out,
        /// or a stolen token reused again, adds no record. Writing a mark
        /// also deletes the verifications that have expired (marks, refresh
        /// tokens, codes, links), so they do not pile up.
        ///
        /// The app devices the sign-in introduced end with it, in the same
        /// step and for good: they outlive the mark.
        async fn revoke_oidc_grant(&self, grant: &str) -> Result<(), AuthFlowError> {
            if self.oidc_grant_live(grant).await? {
                self.storage
                    .delete_expired_verifications(Utc::now())
                    .await?;
                let mark = AuthVerificationCreate {
                    identifier: oidc_revoked_grant_identifier(&self.config.secret, grant),
                    value_hash: String::new(),
                    expires_at: crate::expiry::expires_in(
                        self.config
                            .oidc
                            .refresh_token_ttl_seconds
                            .saturating_add(self.config.oidc.access_token_ttl_seconds)
                            .saturating_add(300),
                    ),
                };
                self.storage.revoke_sign_in(grant, Some(mark)).await?;
            }
            // Again with the mark there for all to see: a device that was
            // being introduced as it was written.
            self.storage.revoke_sign_in(grant, None).await
        }

        fn validate_oidc_client_secret(
            &self,
            client_id: &str,
            client_secret: Option<&str>,
        ) -> Result<(), AuthFlowError> {
            let client = self.oidc_client(client_id)?;
            if client.public_client {
                return Ok(());
            }
            if client.client_secret.as_deref() != client_secret {
                return Err(AuthFlowError::InvalidCredentials);
            }
            Ok(())
        }

        /// The tokens of sign-in `state.grant` (a new one on a code
        /// exchange, or for an entry stored before sign-ins had ids): an
        /// access token and an id token, told apart by `token_use`, and a
        /// new refresh token with `offline_access`.
        async fn issue_oidc_tokens(
            &self,
            mut state: OidcCodeState,
        ) -> Result<OidcTokenResponse, AuthFlowError> {
            let grant = state
                .grant
                .get_or_insert_with(|| new_grant_id(&self.config.secret))
                .clone();
            let refresh_token = if state
                .scope
                .split_whitespace()
                .any(|scope| scope == "offline_access")
            {
                let token =
                    generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
                self.create_refresh_entry(&state, &token).await?;
                Some(token)
            } else {
                None
            };
            self.oidc_response(&state, &grant, refresh_token).await
        }

        /// Stores refresh token `token` of `state`, live for
        /// `refresh_token_ttl_seconds`; the record's id.
        async fn create_refresh_entry(
            &self,
            state: &OidcCodeState,
            token: &str,
        ) -> Result<uuid::Uuid, AuthFlowError> {
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: oidc_refresh_identifier(&self.config.secret, token),
                    value_hash: serde_json::to_string(state)
                        .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                    expires_at: crate::expiry::expires_in(
                        self.config.oidc.refresh_token_ttl_seconds,
                    ),
                })
                .await
                .map(|record| record.id)
        }

        /// A token response for sign-in `grant`: a new access token and
        /// id token, and `refresh_token` as given.
        async fn oidc_response(
            &self,
            state: &OidcCodeState,
            grant: &str,
            refresh_token: Option<String>,
        ) -> Result<OidcTokenResponse, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: state.session_token.clone(),
                })
                .await?;
            let base = json!({
                "scope": state.scope.clone(),
                "client_id": state.client_id.clone(),
                "nonce": state.nonce.clone(),
                "grant": grant,
            });
            let mut access = base.clone();
            let mut id = base;
            // What the issuer vouches for, so a relying party that verifies
            // the token offline needs to ask nothing: the address (with
            // the `email` scope, as userinfo gives it) on both, and, on a
            // first-party app's access token, the orgs and roles
            // `organization/list` answers that token (and no other: a
            // third party's token learns nothing of anyone's orgs).
            // r[impl auth.jwt.vouched-claims]
            let email_scope = state.scope.split_whitespace().any(|scope| scope == "email");
            let orgs = if self.first_party_client(&state.client_id) {
                Some(self.org_claims(bundle.user.id).await?)
            } else {
                None
            };
            for (claims, token_use) in [(&mut access, "access"), (&mut id, "id")] {
                let Some(claims) = claims.as_object_mut() else {
                    continue;
                };
                claims.insert("token_use".into(), json!(token_use));
                if email_scope && let Some(email) = &bundle.user.email {
                    claims.insert("email".into(), json!(email));
                    claims.insert("email_verified".into(), json!(bundle.user.email_verified));
                }
                if token_use == "access"
                    && let Some(orgs) = &orgs
                {
                    claims.insert("orgs".into(), json!(orgs));
                }
            }
            let access_token = self
                .sign_bundle_jwt(
                    &bundle,
                    None,
                    Some(self.config.oidc.access_token_ttl_seconds),
                    Some(access),
                )
                .await?;
            let id_token = self
                .sign_bundle_jwt(
                    &bundle,
                    Some(state.client_id.clone()),
                    Some(self.config.oidc.access_token_ttl_seconds),
                    Some(id),
                )
                .await?;
            Ok(OidcTokenResponse {
                access_token: access_token.token,
                id_token: id_token.token,
                refresh_token,
                token_type: "Bearer".into(),
                expires_in: self.config.oidc.access_token_ttl_seconds,
                scope: state.scope.clone(),
            })
        }
    }

    fn normalize_scope(scope: Option<&str>, extra: &[String]) -> Result<String, AuthFlowError> {
        let scopes = scope.unwrap_or("openid");
        let mut normalized = Vec::new();
        for scope in scopes.split_whitespace() {
            if !SUPPORTED_SCOPES.contains(&scope) && !extra.iter().any(|e| e == scope) {
                return Err(AuthFlowError::InvalidInput(format!(
                    "unsupported scope: {scope}"
                )));
            }
            if !normalized.contains(&scope) {
                normalized.push(scope);
            }
        }
        if !normalized.contains(&"openid") {
            normalized.insert(0, "openid");
        }
        Ok(normalized.join(" "))
    }

    /// Whether `requested` is `registered`: the same, or (RFC 8252 §7.3) a
    /// loopback IP redirect (`http://127.0.0.1` or `http://[::1]`) that
    /// differs only in its port, which a native app picks when it listens.
    /// `localhost` is not loopback here: a name can be made to resolve
    /// anywhere.
    pub(crate) fn redirect_matches(registered: &str, requested: &str) -> bool {
        if registered == requested {
            return true;
        }
        let (Ok(reg), Ok(req)) = (url::Url::parse(registered), url::Url::parse(requested)) else {
            return false;
        };
        let loopback = |u: &url::Url| {
            u.scheme() == "http"
                && matches!(
                    u.host(),
                    Some(url::Host::Ipv4(ip)) if ip.is_loopback()
                )
                || u.scheme() == "http"
                    && matches!(u.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback())
        };
        loopback(&reg)
            && loopback(&req)
            && reg.host() == req.host()
            && reg.path() == req.path()
            && reg.query() == req.query()
            && reg.fragment().is_none()
            && req.fragment().is_none()
            && req.username().is_empty()
            && req.password().is_none()
    }

    fn ensure_client_scopes(client: &OidcClientConfig, scope: &str) -> Result<(), AuthFlowError> {
        for requested in scope.split_whitespace() {
            if !client.scopes.iter().any(|allowed| allowed == requested) {
                return Err(AuthFlowError::PermissionDenied);
            }
        }
        Ok(())
    }

    fn validate_pkce(state: &OidcCodeState, verifier: Option<&str>) -> Result<(), AuthFlowError> {
        let Some(challenge) = state.code_challenge.as_deref() else {
            return Ok(());
        };
        let verifier = verifier.ok_or(AuthFlowError::InvalidCredentials)?;
        let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        if state.code_challenge_method.as_deref() == Some("S256") && computed == challenge {
            Ok(())
        } else {
            Err(AuthFlowError::InvalidCredentials)
        }
    }

    fn append_query(redirect_uri: &str, code: &str, state: Option<&str>) -> String {
        let separator = if redirect_uri.contains('?') { '&' } else { '?' };
        let mut url = format!("{redirect_uri}{separator}code={code}");
        if let Some(state) = state {
            url.push_str("&state=");
            url.push_str(state);
        }
        url
    }

    fn oidc_code_identifier(secret: &str, code: &str) -> String {
        format!("oidc-code:{}", hash_token(secret, code))
    }

    fn oidc_refresh_identifier(secret: &str, refresh_token: &str) -> String {
        format!("oidc-refresh:{}", hash_token(secret, refresh_token))
    }

    /// The record that marks sign-in `grant` revoked: one per sign-in,
    /// however many tokens it minted.
    fn oidc_revoked_grant_identifier(secret: &str, grant: &str) -> String {
        format!("oidc-grant-revoked:{}", hash_token(secret, grant))
    }

    /// A new sign-in's id: random, tagged with the issuer's secret so an
    /// id the issuer never made is told by its tag alone.
    fn new_grant_id(secret: &str) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let tag = grant_tag(secret, &id);
        format!("{id}.{tag}")
    }

    /// HMAC-SHA256 under the issuer's secret ([`crate::crypto::hmac_token`]).
    fn grant_tag(secret: &str, id: &str) -> String {
        crate::crypto::hmac_token(secret, &format!("oidc-grant-id:{id}"))
    }

    fn grant_is_ours(secret: &str, grant: &str) -> bool {
        grant
            .split_once('.')
            .is_some_and(|(id, tag)| crate::crypto::tags_match(&grant_tag(secret, id), tag))
    }

    /// The key a rotated refresh token's successor is sealed with:
    /// derived from the presented (old) refresh token, which the store
    /// holds only as a hash, so only its holder can open the successor.
    fn successor_key(secret: &str, refresh_token: &str) -> String {
        hash_token(secret, &format!("oidc-refresh-successor:{refresh_token}"))
    }

    #[cfg(test)]
    mod redirect_tests {
        use super::redirect_matches;

        #[test]
        fn a_loopback_redirect_takes_any_port_and_nothing_else_does() {
            let reg = "http://127.0.0.1/oauth/callback";
            assert!(redirect_matches(
                reg,
                "http://127.0.0.1:53124/oauth/callback"
            ));
            assert!(redirect_matches(reg, "http://127.0.0.1/oauth/callback"));
            assert!(redirect_matches(
                "http://[::1]/oauth/callback",
                "http://[::1]:4000/oauth/callback"
            ));
            // Another path, host, scheme or a name: refused.
            assert!(!redirect_matches(reg, "http://127.0.0.1:53124/other"));
            assert!(!redirect_matches(
                reg,
                "http://127.0.0.2:53124/oauth/callback"
            ));
            assert!(!redirect_matches(
                reg,
                "https://127.0.0.1:53124/oauth/callback"
            ));
            assert!(!redirect_matches(
                reg,
                "http://localhost:53124/oauth/callback"
            ));
            assert!(!redirect_matches(
                reg,
                "http://evil@127.0.0.1:1/oauth/callback"
            ));
            assert!(!redirect_matches(
                reg,
                "http://127.0.0.1:1/oauth/callback?x=1"
            ));
            // Not loopback: exact only.
            let web = "https://architect.fasttrackstudio.app/auth/callback";
            assert!(redirect_matches(web, web));
            assert!(!redirect_matches(
                web,
                "https://architect.fasttrackstudio.app:444/auth/callback"
            ));
            let app = "app.fasttrackstudio.architect:/oauth/callback";
            assert!(redirect_matches(app, app));
            assert!(!redirect_matches(
                app,
                "app.fasttrackstudio.architect:/other"
            ));
        }
    }
}
pub mod anonymous {
    use auth_proto::{AuthFlowError, AuthSessionBundle, AuthUser, AuthUserCreate};

    use serde_json::{Value, json};

    use super::email_password::{normalize_email, validate_metadata, validate_password_strength};
    use crate::storage::{Because, By, NewPerson, SetUp, WayUsed};
    use crate::{
        ArchitectAuth, AuthStorage, CleanupAnonymousUsers, CleanupAnonymousUsersResult,
        LinkAnonymousEmailPassword, SignInAnonymous,
        commands::CurrentSession,
        crypto::hash_password,
        flows::{
            last_login_method::record_last_login_method, username::normalize_optional_username,
        },
    };

    const ANONYMOUS_ROLE: &str = "anonymous";

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.anonymous.signin]
        // r[impl auth.anonymous.policy]
        pub async fn sign_in_anonymous(
            &self,
            input: SignInAnonymous,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let metadata_json = anonymous_metadata(input.metadata_json.as_deref())?;
            let user = self
                .storage
                .create_user(AuthUserCreate {
                    email: None,
                    name: None,
                    email_verified: false,
                    image: None,
                    username: None,
                    display_username: None,
                    two_factor_enabled: false,
                    role: Some(ANONYMOUS_ROLE.into()),
                    banned: false,
                    ban_reason: None,
                    ban_expires: None,
                    metadata_json,
                })
                .await?;
            let bundle = self
                .issue_session(user, Because::Guest, input.ip_address, input.user_agent)
                .await?;
            record_last_login_method(self, bundle, "anonymous").await
        }

        // r[impl auth.anonymous.link]
        // r[impl auth.anonymous.revoke-obsolete]
        pub async fn link_anonymous_email_password(
            &self,
            input: LinkAnonymousEmailPassword,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            require_anonymous_user(&bundle.user)?;
            let canonical_email = normalize_email(&input.email)?;
            validate_password_strength(&input.password)?;
            self.reject_breached_password(&input.password).await?;
            let (username, display_username) = normalize_optional_username(input.username)?;
            if let Some(username) = username.as_deref()
                && self
                    .storage
                    .find_user_by_username(username)
                    .await?
                    .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "username already exists".into(),
                ));
            }

            if self
                .storage
                .find_user_by_email(&canonical_email)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput("email already exists".into()));
            }
            if self
                .storage
                .find_password_account_by_user_id(bundle.user.id)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "anonymous user already has a password credential".into(),
                ));
            }

            let password_hash = hash_password(&input.password)
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let person = NewPerson {
                email: canonical_email,
                password_hash: password_hash.clone(),
                name: input.name,
                username,
                display_username,
                image: input.image,
            };
            self.storage
                .set_up(By::Session(bundle.session.id), SetUp::Person(person))
                .await?;
            let user = self.storage.find_user_by_id(bundle.user.id).await?;
            let user = user.ok_or(AuthFlowError::InvalidCredentials)?;
            let because = Because::Way(WayUsed::Password(password_hash));
            let bundle = self.issue_session(user, because, None, None).await?;
            record_last_login_method(self, bundle, "email").await
        }

        // r[impl auth.anonymous.cleanup]
        pub async fn cleanup_anonymous_users(
            &self,
            input: CleanupAnonymousUsers,
        ) -> Result<CleanupAnonymousUsersResult, AuthFlowError> {
            self.require_admin(&input.session_token).await?;
            let older_than = crate::expiry::ago(input.older_than_seconds.max(0));
            let (users, _) = self.storage.list_users(0, 10_000).await?;
            let mut deleted = 0usize;
            for user in users {
                if user.created_at < older_than && is_anonymous_user(&user) {
                    self.storage.delete_user_by_id(user.id).await?;
                    deleted = deleted.saturating_add(1);
                }
            }
            Ok(CleanupAnonymousUsersResult { deleted })
        }
    }

    fn anonymous_metadata(metadata_json: Option<&str>) -> Result<String, AuthFlowError> {
        validate_metadata(metadata_json)?;
        let mut metadata = metadata_json
            .map(serde_json::from_str::<Value>)
            .transpose()
            .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?
            .unwrap_or_else(|| json!({}));
        let Value::Object(object) = &mut metadata else {
            return Err(AuthFlowError::InvalidInput(
                "metadata_json must be a JSON object".into(),
            ));
        };
        object.insert("anonymous".into(), Value::Bool(true));
        serde_json::to_string(&metadata).map_err(|err| AuthFlowError::Internal(err.to_string()))
    }

    pub(crate) fn mark_permanent_metadata(metadata_json: &str) -> Result<String, AuthFlowError> {
        let mut metadata = serde_json::from_str::<Value>(metadata_json)
            .map_err(|_| AuthFlowError::InvalidInput("metadata_json must be JSON".into()))?;
        let Value::Object(object) = &mut metadata else {
            return Err(AuthFlowError::InvalidInput(
                "metadata_json must be a JSON object".into(),
            ));
        };
        object.insert("anonymous".into(), Value::Bool(false));
        object.insert("upgraded_from_anonymous".into(), Value::Bool(true));
        serde_json::to_string(&metadata).map_err(|err| AuthFlowError::Internal(err.to_string()))
    }

    fn require_anonymous_user(user: &AuthUser) -> Result<(), AuthFlowError> {
        if is_anonymous_user(user) {
            Ok(())
        } else {
            Err(AuthFlowError::PermissionDenied)
        }
    }

    fn is_anonymous_user(user: &AuthUser) -> bool {
        user.email.is_none()
            && user.role.as_deref() == Some(ANONYMOUS_ROLE)
            && serde_json::from_str::<Value>(&user.metadata_json)
                .ok()
                .and_then(|metadata| metadata.get("anonymous").and_then(Value::as_bool))
                .unwrap_or(false)
    }
}
pub mod email_verification {}
pub mod oauth {
    use auth_proto::{
        AuthAccountCreate, AuthFlowError, AuthSessionBundle, AuthUserCreate, AuthVerificationCreate,
    };
    use chrono::Utc;

    use crate::storage::{By, SetUp, WayUsed};
    use crate::{
        ArchitectAuth, AuthStorage, BeginOAuthAuthorization, GetOAuthAccessToken, LinkOAuthAccount,
        OAuthAccessToken, OAuthProviderDescriptor, RefreshOAuthToken, SignInOAuthAccount,
        UnlinkOAuthAccount, VerificationToken, VerifyOAuthState,
        commands::CurrentSession,
        crypto::{decrypt_secret, encrypt_secret, generate_token, hash_token},
        flows::last_login_method::record_last_login_method,
    };

    const OAUTH_STATE_TTL_SECONDS: i64 = 600;
    pub const GOOGLE_OAUTH_PROVIDER: OAuthProviderDescriptor = OAuthProviderDescriptor {
        id: "google",
        auth_url: "https://accounts.google.com/o/oauth2/v2/auth",
        token_url: "https://oauth2.googleapis.com/token",
        user_info_url: "https://www.googleapis.com/oauth2/v3/userinfo",
        scopes: &["openid", "email", "profile"],
    };
    pub const GITHUB_OAUTH_PROVIDER: OAuthProviderDescriptor = OAuthProviderDescriptor {
        id: "github",
        auth_url: "https://github.com/login/oauth/authorize",
        token_url: "https://github.com/login/oauth/access_token",
        user_info_url: "https://api.github.com/user",
        scopes: &["user:email"],
    };
    pub const DISCORD_OAUTH_PROVIDER: OAuthProviderDescriptor = OAuthProviderDescriptor {
        id: "discord",
        auth_url: "https://discord.com/api/oauth2/authorize",
        token_url: "https://discord.com/api/oauth2/token",
        user_info_url: "https://discord.com/api/users/@me",
        scopes: &["identify", "email"],
    };
    pub const BUILT_IN_OAUTH_PROVIDERS: &[OAuthProviderDescriptor] = &[
        GOOGLE_OAUTH_PROVIDER,
        GITHUB_OAUTH_PROVIDER,
        DISCORD_OAUTH_PROVIDER,
    ];

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.oauth.state-csrf]
        pub async fn begin_oauth_authorization(
            &self,
            input: BeginOAuthAuthorization,
        ) -> Result<VerificationToken, AuthFlowError> {
            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let identifier = oauth_state_identifier(&input.provider_id);
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: identifier.clone(),
                    value_hash: hash_token(&self.config.secret, &token),
                    expires_at: crate::expiry::expires_in(OAUTH_STATE_TTL_SECONDS),
                })
                .await?;
            Ok(VerificationToken { identifier, token })
        }

        // r[impl auth.oauth.state-csrf]
        pub async fn verify_oauth_state(
            &self,
            input: VerifyOAuthState,
        ) -> Result<(), AuthFlowError> {
            let identifier = oauth_state_identifier(&input.provider_id);
            let value_hash = hash_token(&self.config.secret, &input.state);
            let verification = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            self.storage.delete_verification(verification.id).await
        }

        // r[impl auth.oauth.link-authenticated]
        // r[impl auth.oauth.provider-account-unique]
        pub async fn link_oauth_account(
            &self,
            input: LinkOAuthAccount,
        ) -> Result<(), AuthFlowError> {
            let access_token_ciphertext =
                encrypt_optional_secret(&self.config.secret, input.access_token_ciphertext)?;
            let refresh_token_ciphertext =
                encrypt_optional_secret(&self.config.secret, input.refresh_token_ciphertext)?;
            let id_token_ciphertext =
                encrypt_optional_secret(&self.config.secret, input.id_token_ciphertext)?;
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            if self
                .storage
                .find_account_by_provider_account(&input.provider_id, &input.account_id)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "provider account already linked".into(),
                ));
            }

            let account = AuthAccountCreate {
                account_id: input.account_id,
                provider_id: input.provider_id,
                user_id: bundle.user.id,
                access_token_ciphertext,
                refresh_token_ciphertext,
                id_token_ciphertext,
                access_token_expires_at: None,
                refresh_token_expires_at: None,
                scope: input.scope,
                password_hash: None,
            };
            self.storage
                .set_up(
                    By::Session(bundle.session.id),
                    SetUp::LinkedAccount(account),
                )
                .await
        }

        // r[impl auth.oauth.unlink-last-credential]
        pub async fn unlink_oauth_account(
            &self,
            input: UnlinkOAuthAccount,
        ) -> Result<(), AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let account = self
                .storage
                .find_account_by_provider_account(&input.provider_id, &input.account_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if account.user_id != bundle.user.id {
                return Err(AuthFlowError::PermissionDenied);
            }
            let has_password = self
                .storage
                .find_password_account_by_user_id(bundle.user.id)
                .await?
                .is_some();
            let oauth_account_count = self
                .storage
                .list_accounts_by_user_id(bundle.user.id)
                .await?
                .into_iter()
                .filter(|account| account.provider_id != "credential")
                .count();
            if !has_password && oauth_account_count <= 1 {
                return Err(AuthFlowError::InvalidInput(
                    "cannot unlink the last sign-in credential".into(),
                ));
            }
            self.storage
                .delete_account_by_provider_account(&input.provider_id, &input.account_id)
                .await
        }

        // r[impl auth.oauth.signin-existing-account]
        // r[impl auth.oauth.signin-new-account]
        // r[impl auth.oauth.email-trust]
        pub async fn sign_in_oauth_account(
            &self,
            input: SignInOAuthAccount,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let method = input.provider_id.clone();
            let way = WayUsed::LinkedAccount {
                provider_id: input.provider_id.clone(),
                account_id: input.account_id.clone(),
            };
            if let Some(account) = self
                .storage
                .find_account_by_provider_account(&input.provider_id, &input.account_id)
                .await?
            {
                let user = self
                    .storage
                    .find_user_by_id(account.user_id)
                    .await?
                    .ok_or(AuthFlowError::InvalidCredentials)?;
                let bundle = self
                    .issue_login(user, way, input.ip_address, input.user_agent)
                    .await?;
                return record_last_login_method(self, bundle, method).await;
            }
            if !self.config.oauth_signup_enabled {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let email = normalize_email(
                input
                    .email
                    .as_deref()
                    .ok_or_else(|| AuthFlowError::InvalidInput("email is required".into()))?,
            )?;
            if self.storage.find_user_by_email(&email).await?.is_some() {
                return Err(AuthFlowError::InvalidInput("email already exists".into()));
            }
            let new = AuthUserCreate {
                email: Some(email),
                name: input.name,
                email_verified: input.email_verified,
                image: input.image,
                username: None,
                display_username: None,
                two_factor_enabled: false,
                role: None,
                banned: false,
                ban_reason: None,
                ban_expires: None,
                metadata_json: "{}".into(),
            };
            let account = AuthAccountCreate {
                account_id: input.account_id,
                provider_id: input.provider_id,
                user_id: uuid::Uuid::nil(),
                access_token_ciphertext: None,
                refresh_token_ciphertext: None,
                id_token_ciphertext: None,
                access_token_expires_at: None,
                refresh_token_expires_at: None,
                scope: None,
                password_hash: None,
            };
            let user = self.storage.create_user_with(new, account).await?;
            let bundle = self
                .issue_login(user, way, input.ip_address, input.user_agent)
                .await?;
            record_last_login_method(self, bundle, method).await
        }

        // r[impl auth.oauth.access-token]
        pub async fn get_oauth_access_token(
            &self,
            input: GetOAuthAccessToken,
        ) -> Result<OAuthAccessToken, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let account = self
                .storage
                .find_account_by_provider_account(&input.provider_id, &input.account_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if account.user_id != bundle.user.id {
                return Err(AuthFlowError::PermissionDenied);
            }
            let access_token = account
                .access_token_ciphertext
                .as_deref()
                .map(|ciphertext| decrypt_secret(&self.config.secret, ciphertext))
                .transpose()
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            Ok(OAuthAccessToken {
                access_token,
                access_token_expires_at: account.access_token_expires_at,
                scope: account.scope,
            })
        }

        // r[impl auth.oauth.refresh-token]
        pub async fn refresh_oauth_token(
            &self,
            input: RefreshOAuthToken,
        ) -> Result<OAuthAccessToken, AuthFlowError> {
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let account = self
                .storage
                .find_account_by_provider_account(&input.provider_id, &input.account_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if account.user_id != bundle.user.id {
                return Err(AuthFlowError::PermissionDenied);
            }
            if account.refresh_token_ciphertext.is_none() && input.refresh_token.is_none() {
                return Err(AuthFlowError::InvalidInput(
                    "refresh token is required".into(),
                ));
            }
            let access_token_ciphertext =
                encrypt_optional_secret(&self.config.secret, Some(input.access_token.clone()))?;
            let refresh_token_ciphertext =
                encrypt_optional_secret(&self.config.secret, input.refresh_token)?;
            let id_token_ciphertext = encrypt_optional_secret(&self.config.secret, input.id_token)?;
            let updated = self
                .storage
                .update_oauth_account_tokens(
                    &input.provider_id,
                    &input.account_id,
                    access_token_ciphertext,
                    refresh_token_ciphertext,
                    id_token_ciphertext,
                    input.access_token_expires_at,
                    input.refresh_token_expires_at,
                    input.scope.clone(),
                )
                .await?;
            Ok(OAuthAccessToken {
                access_token: Some(input.access_token),
                access_token_expires_at: updated.access_token_expires_at,
                scope: updated.scope,
            })
        }
    }

    // r[impl auth.oauth.provider-registry]
    // r[impl auth.oauth.generic-provider]
    #[must_use]
    pub const fn built_in_oauth_providers() -> &'static [OAuthProviderDescriptor] {
        BUILT_IN_OAUTH_PROVIDERS
    }

    #[must_use]
    pub const fn generic_oauth_provider(
        id: &'static str,
        auth_url: &'static str,
        token_url: &'static str,
        user_info_url: &'static str,
        scopes: &'static [&'static str],
    ) -> OAuthProviderDescriptor {
        OAuthProviderDescriptor {
            id,
            auth_url,
            token_url,
            user_info_url,
            scopes,
        }
    }

    fn normalize_email(email: &str) -> Result<String, AuthFlowError> {
        let trimmed = email.trim();
        let Some((local, domain)) = trimmed.split_once('@') else {
            return Err(AuthFlowError::InvalidInput("email is invalid".into()));
        };
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return Err(AuthFlowError::InvalidInput("email is invalid".into()));
        }
        Ok(format!("{local}@{}", domain.to_ascii_lowercase()))
    }

    fn oauth_state_identifier(provider_id: &str) -> String {
        format!("oauth-state:{provider_id}")
    }

    // r[impl auth.oauth.token-encryption]
    fn encrypt_optional_secret(
        secret: &str,
        value: Option<String>,
    ) -> Result<Option<String>, AuthFlowError> {
        value
            .map(|value| {
                encrypt_secret(secret, &value)
                    .map_err(|err| AuthFlowError::Internal(err.to_string()))
            })
            .transpose()
    }
}
pub mod oauth_proxy {
    use auth_proto::AuthFlowError;
    use chrono::Utc;
    use serde::{Deserialize, Serialize};

    use super::oauth::built_in_oauth_providers;
    use crate::{
        ArchitectAuth, AuthStorage, BeginOAuthAuthorization, BeginOAuthProxyAuthorization,
        ConsumeOAuthProxyCallback, ForwardOAuthProxyCallback, OAuthProxyAuthorization,
        OAuthProxyForwarding, OAuthProxyMetadata, OAuthProxyProfile,
        crypto::{decrypt_secret, encrypt_secret},
    };

    #[derive(Debug, Serialize, Deserialize)]
    struct OAuthProxyPayload {
        provider_id: String,
        state: String,
        callback_url: String,
        profile_json: String,
        timestamp: i64,
    }

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.oauth-proxy.metadata]
        pub fn oauth_proxy_metadata(&self) -> OAuthProxyMetadata {
            OAuthProxyMetadata {
                current_url: self.config.oauth_proxy.current_url.clone(),
                production_url: self.config.oauth_proxy.production_url.clone(),
                proxy_callback_url: self.oauth_proxy_callback_url(),
                should_proxy: normalized_origin(&self.config.oauth_proxy.current_url)
                    != normalized_origin(&self.config.oauth_proxy.production_url),
                providers: built_in_oauth_providers().to_vec(),
            }
        }

        // r[impl auth.oauth-proxy.state]
        // r[impl auth.oauth-proxy.provider-composition]
        // r[impl auth.oauth-proxy.redirect-policy]
        pub async fn begin_oauth_proxy_authorization(
            &self,
            input: BeginOAuthProxyAuthorization,
        ) -> Result<OAuthProxyAuthorization, AuthFlowError> {
            self.ensure_oauth_proxy_redirect_allowed(&input.callback_url)?;
            let state = self
                .begin_oauth_authorization(BeginOAuthAuthorization {
                    provider_id: input.provider_id.clone(),
                })
                .await?;
            let production = self.config.oauth_proxy.production_url.trim_end_matches('/');
            Ok(OAuthProxyAuthorization {
                provider_id: input.provider_id,
                state: state.token,
                production_callback_url: format!("{production}/auth/callback"),
                proxy_callback_url: self.oauth_proxy_callback_url(),
            })
        }

        // r[impl auth.oauth-proxy.callback-forwarding]
        // r[impl auth.oauth-proxy.redirect-policy]
        pub fn forward_oauth_proxy_callback(
            &self,
            input: ForwardOAuthProxyCallback,
        ) -> Result<OAuthProxyForwarding, AuthFlowError> {
            self.ensure_oauth_proxy_redirect_allowed(&input.callback_url)?;
            let payload = OAuthProxyPayload {
                provider_id: input.provider_id,
                state: input.state,
                callback_url: input.callback_url.clone(),
                profile_json: input.profile_json,
                timestamp: Utc::now().timestamp(),
            };
            let encrypted_profile = encrypt_secret(
                &self.config.secret,
                &serde_json::to_string(&payload)
                    .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
            )
            .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let redirect_url = format!(
                "{}?callbackURL={}&profile={}",
                self.oauth_proxy_callback_url(),
                input.callback_url,
                encrypted_profile
            );
            Ok(OAuthProxyForwarding {
                redirect_url,
                encrypted_profile,
            })
        }

        // r[impl auth.oauth-proxy.callback-forwarding]
        // r[impl auth.oauth-proxy.max-age]
        // r[impl auth.oauth-proxy.redirect-policy]
        // Command structs are handed over by value across the whole flow
        // surface; taking this one by reference would make it the odd one.
        #[allow(clippy::needless_pass_by_value)]
        pub fn consume_oauth_proxy_callback(
            &self,
            input: ConsumeOAuthProxyCallback,
        ) -> Result<OAuthProxyProfile, AuthFlowError> {
            self.ensure_oauth_proxy_redirect_allowed(&input.callback_url)?;
            let plaintext = decrypt_secret(&self.config.secret, &input.encrypted_profile)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            let payload: OAuthProxyPayload =
                serde_json::from_str(&plaintext).map_err(|_| AuthFlowError::InvalidCredentials)?;
            if payload.callback_url != input.callback_url {
                return Err(AuthFlowError::PermissionDenied);
            }
            // `saturating_sub`: `payload.timestamp` is attacker-supplied.
            let age = Utc::now().timestamp().saturating_sub(payload.timestamp);
            if age > self.config.oauth_proxy.max_age_seconds || age < -10 {
                return Err(AuthFlowError::InvalidCredentials);
            }
            Ok(OAuthProxyProfile {
                provider_id: payload.provider_id,
                state: payload.state,
                callback_url: payload.callback_url,
                profile_json: payload.profile_json,
            })
        }

        fn oauth_proxy_callback_url(&self) -> String {
            format!(
                "{}{}",
                self.config.oauth_proxy.current_url.trim_end_matches('/'),
                self.config.oauth_proxy.callback_path
            )
        }

        fn ensure_oauth_proxy_redirect_allowed(
            &self,
            callback_url: &str,
        ) -> Result<(), AuthFlowError> {
            let origin = normalized_origin(callback_url);
            if origin.is_empty()
                || !self
                    .config
                    .oauth_proxy
                    .allowed_redirect_origins
                    .iter()
                    .any(|allowed| origin == normalized_origin(allowed))
            {
                return Err(AuthFlowError::PermissionDenied);
            }
            Ok(())
        }
    }

    fn normalized_origin(url: &str) -> String {
        let trimmed = url.trim_end_matches('/');
        let Some((scheme, rest)) = trimmed.split_once("://") else {
            return String::new();
        };
        let host = rest.split('/').next().unwrap_or_default();
        if scheme.is_empty() || host.is_empty() {
            String::new()
        } else {
            format!(
                "{}://{}",
                scheme.to_ascii_lowercase(),
                host.to_ascii_lowercase()
            )
        }
    }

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
    mod boundary_tests {
        use proptest::prelude::*;

        proptest! {
            // r[verify auth.boundary.property-tests]
            #[test]
            fn normalized_origin_is_case_insensitive_and_path_independent(
                scheme in "(https|http|HTTPS|HTTP)",
                host in "[A-Za-z0-9][A-Za-z0-9.-]{0,48}",
                path in "[A-Za-z0-9/_.,~-]{0,48}",
            ) {
                let input = format!("{scheme}://{host}/{path}");
                let expected = format!(
                    "{}://{}",
                    scheme.to_ascii_lowercase(),
                    host.to_ascii_lowercase()
                );

                // The clone is NOT redundant — `prop_assert_eq!` moves its
                // operands, and `expected` is used again on the next line.
                // clippy's `redundant_clone` misreads the macro expansion.
                #[allow(clippy::redundant_clone)]
                {
                    prop_assert_eq!(super::normalized_origin(&input), expected.clone());
                }
                prop_assert_eq!(super::normalized_origin(&format!("{input}/")), expected);
            }

            // r[verify auth.boundary.property-tests]
            #[test]
            fn normalized_origin_rejects_strings_without_scheme(input in "[^:]{0,128}") {
                prop_assert_eq!(super::normalized_origin(&input), "");
            }
        }
    }
}
pub mod one_tap {
    use auth_proto::{AuthAccountCreate, AuthFlowError, AuthUserCreate};
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
    use serde::{Deserialize, Serialize};

    use super::email_password::normalize_email;
    use crate::storage::{By, SetUp, WayUsed};
    use crate::{
        ArchitectAuth, AuthStorage, OneTapCallback, OneTapVerification, crypto::encrypt_secret,
        flows::last_login_method::record_last_login_method,
    };

    const GOOGLE_PROVIDER_ID: &str = "google";

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct OneTapClaims {
        iss: String,
        aud: String,
        sub: String,
        email: Option<String>,
        email_verified: Option<bool>,
        name: Option<String>,
        picture: Option<String>,
        exp: usize,
        iat: Option<usize>,
    }

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.onetap.token-validation]
        // r[impl auth.onetap.existing-user]
        // r[impl auth.onetap.new-user]
        // r[impl auth.onetap.disabled-signup]
        pub async fn one_tap_callback(
            &self,
            input: OneTapCallback,
        ) -> Result<OneTapVerification, AuthFlowError> {
            let claims = self.verify_one_tap_token(&input.id_token)?;
            let raw_email = claims
                .email
                .as_deref()
                .ok_or_else(|| AuthFlowError::InvalidInput("email is required".into()))?;
            let email = normalize_email(raw_email)?;
            let provider_email_verified = claims.email_verified.unwrap_or(false);

            let account = AuthAccountCreate {
                account_id: claims.sub.clone(),
                provider_id: GOOGLE_PROVIDER_ID.into(),
                user_id: uuid::Uuid::nil(),
                access_token_ciphertext: None,
                refresh_token_ciphertext: None,
                id_token_ciphertext: Some(
                    encrypt_secret(&self.config.secret, &input.id_token)
                        .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                ),
                access_token_expires_at: None,
                refresh_token_expires_at: None,
                scope: Some("openid profile email".into()),
                password_hash: None,
            };
            let linked = self
                .storage
                .find_account_by_provider_account(GOOGLE_PROVIDER_ID, &claims.sub);
            let user = if let Some(linked) = linked.await? {
                self.storage
                    .find_user_by_id(linked.user_id)
                    .await?
                    .ok_or(AuthFlowError::InvalidCredentials)?
            } else if let Some(user) = self.storage.find_user_by_email(&email).await? {
                if !user.email_verified || !provider_email_verified {
                    return Err(AuthFlowError::PermissionDenied);
                }
                let holder = By::Address {
                    user_id: user.id,
                    email,
                };
                self.storage
                    .set_up(holder, SetUp::LinkedAccount(account))
                    .await?;
                user
            } else {
                if self.config.one_tap.disable_signup {
                    return Err(AuthFlowError::InvalidCredentials);
                }
                let new = AuthUserCreate {
                    email: Some(email),
                    name: claims.name,
                    email_verified: provider_email_verified,
                    image: claims.picture,
                    username: None,
                    display_username: None,
                    two_factor_enabled: false,
                    role: None,
                    banned: false,
                    ban_reason: None,
                    ban_expires: None,
                    metadata_json: "{}".into(),
                };
                self.storage.create_user_with(new, account).await?
            };
            let way = WayUsed::LinkedAccount {
                provider_id: GOOGLE_PROVIDER_ID.into(),
                account_id: claims.sub,
            };
            let bundle = self
                .issue_one_tap_session(user, way, input.ip_address, input.user_agent)
                .await?;
            let bundle = record_last_login_method(self, bundle, GOOGLE_PROVIDER_ID).await?;
            Ok(OneTapVerification {
                user: bundle.user,
                session: bundle.session,
                token: bundle.token,
            })
        }

        fn verify_one_tap_token(&self, id_token: &str) -> Result<OneTapClaims, AuthFlowError> {
            let mut validation = Validation::new(Algorithm::HS256);
            validation.leeway = 0;
            validation.set_issuer(&[self.config.one_tap.issuer.as_str()]);
            validation.set_audience(&[self.config.one_tap.client_id.as_str()]);
            decode::<OneTapClaims>(
                id_token,
                &DecodingKey::from_secret(self.config.secret.as_bytes()),
                &validation,
            )
            .map(|token| token.claims)
            .map_err(|_| AuthFlowError::InvalidCredentials)
        }
    }
}
pub mod one_time_token {
    use auth_proto::{AuthFlowError, AuthVerificationCreate};
    use chrono::Utc;
    use serde::{Deserialize, Serialize};

    use crate::{
        ArchitectAuth, AuthStorage, CurrentSession, GenerateOneTimeToken, OneTimeToken,
        OneTimeTokenVerification, RevokeOneTimeToken, VerifyOneTimeToken,
        crypto::{generate_token, hash_token},
    };

    const DEFAULT_ONE_TIME_TOKEN_TTL_SECONDS: i64 = 180;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct OneTimeTokenState {
        session_token: String,
        scope: Option<String>,
        metadata_json: Option<String>,
    }

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.ott.create]
        // r[impl auth.ott.scope]
        // r[impl auth.ott.metadata]
        pub async fn generate_one_time_token(
            &self,
            input: GenerateOneTimeToken,
        ) -> Result<OneTimeToken, AuthFlowError> {
            self.current_session(CurrentSession {
                token: input.session_token.clone(),
            })
            .await?;
            if let Some(metadata) = input.metadata_json.as_deref() {
                serde_json::from_str::<serde_json::Value>(metadata).map_err(|_| {
                    AuthFlowError::InvalidInput("metadata_json must be JSON".into())
                })?;
            }
            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let expires_at = crate::expiry::expires_in(
                input
                    .expires_in_seconds
                    .unwrap_or(DEFAULT_ONE_TIME_TOKEN_TTL_SECONDS),
            );
            let state = OneTimeTokenState {
                session_token: input.session_token,
                scope: input.scope.clone(),
                metadata_json: input.metadata_json.clone(),
            };
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: one_time_token_identifier(&self.config.secret, &token),
                    value_hash: serde_json::to_string(&state)
                        .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                    expires_at,
                })
                .await?;
            Ok(OneTimeToken {
                token,
                expires_at,
                scope: input.scope,
                metadata_json: input.metadata_json,
            })
        }

        // r[impl auth.ott.consume]
        // r[impl auth.ott.expire]
        // r[impl auth.ott.scope]
        pub async fn verify_one_time_token(
            &self,
            input: VerifyOneTimeToken,
        ) -> Result<OneTimeTokenVerification, AuthFlowError> {
            let identifier = one_time_token_identifier(&self.config.secret, &input.token);
            let verification = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.storage.delete_verification(verification.id).await?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let state: OneTimeTokenState = serde_json::from_str(&verification.value_hash)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            if input.scope.is_some() && input.scope != state.scope {
                return Err(AuthFlowError::PermissionDenied);
            }
            let bundle = self
                .current_session(CurrentSession {
                    token: state.session_token,
                })
                .await?;
            Ok(OneTimeTokenVerification {
                user: bundle.user,
                session: bundle.session,
                token: bundle.token,
                scope: state.scope,
                metadata_json: state.metadata_json,
            })
        }

        // r[impl auth.ott.revoke]
        pub async fn revoke_one_time_token(
            &self,
            input: RevokeOneTimeToken,
        ) -> Result<(), AuthFlowError> {
            let identifier = one_time_token_identifier(&self.config.secret, &input.token);
            let verification = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.storage.delete_verification(verification.id).await
        }
    }

    fn one_time_token_identifier(secret: &str, token: &str) -> String {
        format!("one-time-token:{}", hash_token(secret, token))
    }
}
pub mod multi_session {
    use auth_proto::{AuthFlowError, AuthSessionBundle};

    use crate::{
        ActiveDeviceSession, ArchitectAuth, AuthStorage, CurrentSession, DeviceSession,
        DeviceSessions, ListDeviceSessions, RevokeDeviceSession, RevokeDeviceSessionResult,
        SetActiveDeviceSession, SignOut,
    };

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.multisession.list]
        // r[impl auth.multisession.no-forged-sessions]
        pub async fn list_device_sessions(
            &self,
            input: ListDeviceSessions,
        ) -> Result<DeviceSessions, AuthFlowError> {
            let mut sessions = Vec::new();
            let mut seen_users = Vec::new();
            for token in input.session_tokens {
                let Ok(bundle) = self
                    .current_session(CurrentSession {
                        token: token.clone(),
                    })
                    .await
                else {
                    continue;
                };
                if seen_users.contains(&bundle.user.id) {
                    continue;
                }
                seen_users.push(bundle.user.id);
                sessions.push(DeviceSession {
                    user: bundle.user,
                    session: bundle.session,
                    token,
                    active: sessions.is_empty(),
                });
            }
            Ok(DeviceSessions { sessions })
        }

        // r[impl auth.multisession.set-active]
        // r[impl auth.multisession.permission-isolation]
        pub async fn set_active_device_session(
            &self,
            input: SetActiveDeviceSession,
        ) -> Result<ActiveDeviceSession, AuthFlowError> {
            if !input
                .session_tokens
                .iter()
                .any(|token| token == &input.session_token)
            {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let bundle = self
                .current_session(CurrentSession {
                    token: input.session_token.clone(),
                })
                .await?;
            Ok(ActiveDeviceSession {
                user: bundle.user,
                session: bundle.session,
                token: input.session_token,
            })
        }

        // r[impl auth.multisession.revoke]
        // r[impl auth.multisession.current-session]
        pub async fn revoke_device_session(
            &self,
            input: RevokeDeviceSession,
        ) -> Result<RevokeDeviceSessionResult, AuthFlowError> {
            if !input
                .session_tokens
                .iter()
                .any(|token| token == &input.session_token)
            {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let active_before = input
                .current_session_token
                .as_deref()
                .is_some_and(|token| token == input.session_token);
            self.sign_out(SignOut {
                token: input.session_token.clone(),
            })
            .await?;

            let next_active = if active_before {
                first_valid_session(self, input.session_tokens, Some(&input.session_token)).await?
            } else {
                None
            };
            Ok(RevokeDeviceSessionResult {
                revoked: true,
                next_active,
            })
        }
    }

    async fn first_valid_session<S>(
        auth: &ArchitectAuth<S>,
        session_tokens: Vec<String>,
        except: Option<&str>,
    ) -> Result<Option<ActiveDeviceSession>, AuthFlowError>
    where
        S: AuthStorage,
    {
        for token in session_tokens {
            if except.is_some_and(|except| except == token) {
                continue;
            }
            if let Ok(AuthSessionBundle {
                user,
                session,
                token,
            }) = auth.current_session(CurrentSession { token }).await
            {
                return Ok(Some(ActiveDeviceSession {
                    user,
                    session,
                    token,
                }));
            }
        }
        Ok(None)
    }
}
pub mod organizations {
    use chrono::Utc;

    use crate::flows::email_password::is_banned;
    use crate::storage::{By, SetUp};
    use crate::{
        AcceptInvitation, AddTeamMember, ArchitectAuth, AuthStorage, AuthorizeOrganizationAction,
        CancelInvitation, ClaimInvitation, CreateInvitation, CreateInviteLink, CreateOrganization,
        CreateOrganizationRole, CreateTeam, DeclineInvitation, DeleteOrganization,
        DeleteOrganizationRole, DeleteTeam, GetOrganization, InvitationPreview, InvitationToken,
        InviteLinkPreview, InviteLinkToken, LeaveOrganization, LinkAgent, LinkedAgent, ListAgents,
        ListInvitations, ListInviteLinks, ListMembers, ListMyInvitations, ListOrganizationRoles,
        ListOrganizations, ListTeamMembers, ListTeams, OrganizationBundle, OrganizationMember,
        PreviewInvitation, PreviewInviteLink, RedeemInviteLink, RejectInvitation, RemoveMember,
        RemoveTeamMember, RequireOrganizationRole, RevokeInviteLink, SetActiveOrganization,
        SetMemberRole, UnlinkAgent, UpdateOrganization, UpdateOrganizationRole, UpdateTeam,
        commands::CurrentSession,
        crypto::{generate_token, hash_token},
    };
    use auth_proto::{
        AuthAgentLinkCreate, AuthFlowError, AuthInvitationCreate, AuthMember, AuthMemberCreate,
        AuthOrganization, AuthOrganizationCreate, AuthOrganizationRole, AuthOrganizationRoleCreate,
        AuthTeam, AuthTeamCreate, AuthTeamMember, AuthTeamMemberCreate,
    };

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.org.slug-unique]
        // r[impl auth.org.create-owner]
        // r[impl auth.org.member-unique]
        pub async fn create_organization(
            &self,
            input: CreateOrganization,
        ) -> Result<OrganizationBundle, AuthFlowError> {
            validate_json(input.metadata_json.as_deref(), "metadata_json")?;
            // A session, or a first-party app's access token (see
            // `organization_caller`): creating changes no organization
            // that exists, it only makes one the caller owns, so an app
            // signed in by redirect may do it. Every write to an existing
            // organization still asks for a session.
            let caller = self.organization_caller(&input.session_token).await?;
            let slug = normalize_slug(&input.slug)?;
            if self
                .storage
                .find_organization_by_slug(&slug)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "organization slug already exists".into(),
                ));
            }

            let (organization, membership) = self
                .storage
                .create_organization_with_owner(
                    AuthOrganizationCreate {
                        name: input.name,
                        slug,
                        logo: input.logo,
                        metadata_json: input.metadata_json,
                    },
                    caller.id,
                )
                .await?;

            Ok(OrganizationBundle {
                organization,
                membership,
            })
        }

        // r[impl auth.org.active-session]
        pub async fn set_active_organization(
            &self,
            input: SetActiveOrganization,
        ) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token.clone(),
                })
                .await?;
            self.storage
                .find_member(input.organization_id, session.user.id)
                .await?
                .ok_or(AuthFlowError::PermissionDenied)?;
            let token_hash = hash_token(&self.config.secret, &input.session_token);
            self.storage
                .update_session_active_organization(&token_hash, Some(input.organization_id))
                .await
        }
        // r[impl auth.org.role-authoritative]
        // r[impl auth.org.rbac-deny-default]
        pub async fn require_organization_role(
            &self,
            input: RequireOrganizationRole,
        ) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let member = self
                .storage
                .find_member(input.organization_id, session.user.id)
                .await?
                .ok_or(AuthFlowError::PermissionDenied)?;
            if input.allowed_roles.iter().any(|role| role == &member.role) {
                Ok(())
            } else {
                Err(AuthFlowError::PermissionDenied)
            }
        }

        // r[impl auth.org.permission-resources]
        // r[impl auth.org.default-permission-roles]
        // r[impl auth.org.composite-roles]
        // r[impl auth.org.dynamic-access-control]
        // r[impl auth.org.rbac-deny-default]
        pub async fn authorize_organization_action(
            &self,
            input: AuthorizeOrganizationAction,
        ) -> Result<(), AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                &input.resource,
                &input.action,
            )
            .await
            .map(|_| ())
        }

        // r[impl auth.org.remove-last-owner]
        // r[impl auth.org.owner-by-owner]
        pub async fn set_member_role(
            &self,
            input: SetMemberRole,
        ) -> Result<AuthMember, AuthFlowError> {
            let caller = self
                .authorize_member_action(
                    &input.session_token,
                    input.organization_id,
                    "member",
                    "update",
                )
                .await?;
            let member = self
                .storage
                .find_member(input.organization_id, input.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.require_may_give(&caller, &member.role).await?;
            self.require_may_give(&caller, &input.role).await?;
            if is_owner(&member.role) && !is_owner(&input.role) {
                reject_if_last_owner(&self.storage, input.organization_id).await?;
            }
            self.storage
                .update_member_role(input.organization_id, input.user_id, input.role)
                .await
        }

        /// Every organization the caller belongs to, with their role.
        ///
        /// The one query an org switcher needs, and the one that did not
        /// exist: without it a client can only reach an organization it
        /// already knows the id of, which means the first one is
        /// unreachable.
        pub async fn list_organizations(
            &self,
            input: ListOrganizations,
        ) -> Result<Vec<OrganizationBundle>, AuthFlowError> {
            // An organization read an OIDC client's access token may
            // call — see `organization_caller`. Everything that *changes*
            // an existing organization still asks for a session.
            let caller = self.organization_caller(&input.session_token).await?;
            self.organizations_of(caller.id).await
        }

        /// The organizations `user_id` is in and their role in each: their
        /// own memberships, then what they inherit as somebody's agent.
        /// What `list_organizations` answers, and what a token's `orgs`
        /// claim says.
        pub(crate) async fn organizations_of(
            &self,
            user_id: uuid::Uuid,
        ) -> Result<Vec<OrganizationBundle>, AuthFlowError> {
            let caller_id = user_id;
            let mut bundles: Vec<OrganizationBundle> = self
                .storage
                .list_organizations_for_user(caller_id)
                .await?
                .into_iter()
                .map(|(organization, membership)| OrganizationBundle {
                    organization,
                    membership,
                })
                .collect();

            // r[impl auth.org.linked-agent]
            // What the caller inherits as somebody's agent. Their own
            // membership in an organization always wins: it was granted
            // to them by name, and a link must not quietly lower it.
            // Everything else comes across with the role capped, and
            // under the caller's own id — the membership is theirs to
            // act on; only its origin is the owner's.
            for link in self.storage.list_agent_links_for_agent(caller_id).await? {
                let owner = self.storage.find_user_by_id(link.owner_user_id).await?;
                if owner.is_none_or(|owner| is_banned(&owner)) {
                    continue;
                }
                for (organization, owned) in self
                    .storage
                    .list_organizations_for_user(link.owner_user_id)
                    .await?
                {
                    if bundles
                        .iter()
                        .any(|bundle| bundle.organization.id == organization.id)
                    {
                        continue;
                    }
                    let membership = AuthMember {
                        id: owned.id,
                        organization_id: owned.organization_id,
                        user_id: caller_id,
                        role: inherited_role(&owned.role, &link.max_role).to_owned(),
                        created_at: link.created_at,
                    };
                    bundles.push(OrganizationBundle {
                        organization,
                        membership,
                    });
                }
            }
            Ok(bundles)
        }

        // r[impl auth.org.active-session]
        pub async fn get_organization(
            &self,
            input: GetOrganization,
        ) -> Result<OrganizationBundle, AuthFlowError> {
            let membership = self
                .require_member(&input.session_token, input.organization_id)
                .await?;
            let organization = self
                .storage
                .find_organization_by_id(input.organization_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            Ok(OrganizationBundle {
                organization,
                membership,
            })
        }

        // r[impl auth.org.slug-unique]
        pub async fn update_organization(
            &self,
            input: UpdateOrganization,
        ) -> Result<AuthOrganization, AuthFlowError> {
            if let Some(metadata_json) = input.metadata_json.as_ref().and_then(Option::as_deref) {
                validate_json(Some(metadata_json), "metadata_json")?;
            }
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "organization",
                "update",
            )
            .await?;
            let slug = match input.slug {
                None => None,
                Some(slug) => {
                    let slug = normalize_slug(&slug)?;
                    // Taken by somebody else is a conflict; taken by this
                    // organization is a no-op rename it should not trip on.
                    if let Some(existing) = self.storage.find_organization_by_slug(&slug).await? {
                        if existing.id != input.organization_id {
                            return Err(AuthFlowError::InvalidInput(
                                "organization slug already exists".into(),
                            ));
                        }
                    }
                    Some(slug)
                }
            };
            self.storage
                .update_organization(
                    input.organization_id,
                    input.name,
                    slug,
                    input.logo,
                    input.metadata_json,
                )
                .await
        }

        // r[impl auth.org.remove-last-owner]
        pub async fn delete_organization(
            &self,
            input: DeleteOrganization,
        ) -> Result<(), AuthFlowError> {
            // The last-owner rule explicitly does not apply here: an
            // organization being deleted is meant to end up with no
            // owners. Requiring `organization:delete` — which only an
            // owner has by default — is what guards this instead.
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "organization",
                "delete",
            )
            .await?;
            self.storage
                .delete_organization(input.organization_id)
                .await
        }

        /// The members of an organization, each with their user record.
        ///
        /// Any member may read the roster: knowing who else is in a room
        /// you are in is not privileged, and a member list gated behind
        /// `member:read` would be invisible to the `member` role, which
        /// is everybody.
        pub async fn list_members(
            &self,
            input: ListMembers,
        ) -> Result<Vec<OrganizationMember>, AuthFlowError> {
            // A session, or a first-party app's access token
            // (`organization_caller`): the roster is a read.
            let caller = self.organization_caller(&input.session_token).await?;
            self.member_of(caller.id, input.organization_id).await?;
            let members = self
                .storage
                .list_members_by_organization(input.organization_id)
                .await?;
            let mut out = Vec::with_capacity(members.len());
            for member in members {
                // A membership whose user has since been deleted is a
                // dangling row, not an error worth failing the page over.
                if let Some(user) = self.storage.find_user_by_id(member.user_id).await? {
                    out.push(OrganizationMember { member, user });
                }
            }
            Ok(out)
        }

        // r[impl auth.org.remove-last-owner]
        pub async fn remove_member(&self, input: RemoveMember) -> Result<(), AuthFlowError> {
            // A session, or a first-party app's access token: an owner
            // removes people from inside an app signed in by redirect
            // (studio#698). Still `member:delete`, whichever it is.
            let caller = self.organization_caller(&input.session_token).await?;
            let caller = self
                .authorize_user_action(caller.id, input.organization_id, "member", "delete")
                .await?;
            let member = self
                .storage
                .find_member(input.organization_id, input.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.require_may_give(&caller, &member.role).await?;
            if is_owner(&member.role) {
                reject_if_last_owner(&self.storage, input.organization_id).await?;
            }
            self.storage
                .delete_member(input.organization_id, input.user_id)
                .await
        }

        /// Leave under your own steam.
        ///
        /// Separate from [`Self::remove_member`] because the permission
        /// is different: removing *somebody else* needs `member:delete`,
        /// which a plain member does not have, but nobody should need
        /// permission to stop being in a room. The last-owner rule still
        /// applies — an organization with no owner cannot be
        /// administered or deleted by anyone.
        // r[impl auth.org.remove-last-owner]
        pub async fn leave_organization(
            &self,
            input: LeaveOrganization,
        ) -> Result<(), AuthFlowError> {
            let member = self
                .require_member(&input.session_token, input.organization_id)
                .await?;
            if is_owner(&member.role) {
                reject_if_last_owner(&self.storage, input.organization_id).await?;
            }
            self.storage
                .delete_member(input.organization_id, member.user_id)
                .await
        }

        pub async fn list_invitations(
            &self,
            input: ListInvitations,
        ) -> Result<Vec<auth_proto::AuthInvitation>, AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "invitation",
                "create",
            )
            .await?;
            self.storage
                .list_invitations_by_organization(input.organization_id)
                .await
        }

        /// What the signed-in person has been invited to, anywhere.
        ///
        /// No organization parameter and no permission check, because
        /// the answer is scoped by the caller's own address: the session
        /// says who they are, and they see invitations addressed to them
        /// and nothing else. That is the security argument too — the
        /// address comes from the validated session, never from the
        /// caller, so this cannot be pointed at somebody else's mail.
        ///
        /// An account with no address (a guest) is invited to nothing
        /// rather than an error: there is no address an invitation could
        /// have been sent to.
        ///
        /// # Errors
        ///
        /// `VerificationRequired`: nobody has shown yet that the address is
        /// theirs ([`Self::confirm_address`]).
        // r[impl auth.org.invite-address]
        pub async fn list_my_invitations(
            &self,
            input: ListMyInvitations,
        ) -> Result<Vec<auth_proto::AuthInvitation>, AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let Some(email) = session.user.email else {
                return Ok(Vec::new());
            };
            if !session.user.email_verified {
                return Err(AuthFlowError::VerificationRequired);
            }
            self.storage
                .list_pending_invitations_for_email(&email)
                .await
        }

        // r[impl auth.org.invite-status]
        pub async fn cancel_invitation(
            &self,
            input: CancelInvitation,
        ) -> Result<(), AuthFlowError> {
            let invitation = self
                .storage
                .find_invitation_by_id(input.invitation_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.authorize_member_action(
                &input.session_token,
                invitation.organization_id,
                "invitation",
                "cancel",
            )
            .await?;
            if invitation.status != auth_proto::InvitationStatus::Pending.as_str() {
                return Err(AuthFlowError::InvalidInput(
                    "invitation is not pending".into(),
                ));
            }
            self.storage
                .update_invitation_status(
                    invitation.id,
                    auth_proto::InvitationStatus::Canceled.as_str().into(),
                )
                .await
        }

        /// Decline an invitation you were sent.
        ///
        /// Authorized by the token, not by a role: the person declining
        /// is by definition not a member yet, so there is no membership
        /// to check. Requiring the token stops one person from declining
        /// invitations addressed to others.
        // r[impl auth.org.invite-status]
        // r[impl auth.org.invite-token]
        pub async fn reject_invitation(
            &self,
            input: RejectInvitation,
        ) -> Result<(), AuthFlowError> {
            let invitation = self
                .storage
                .find_invitation_by_id(input.invitation_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if invitation.status != auth_proto::InvitationStatus::Pending.as_str() {
                return Err(AuthFlowError::InvalidInput(
                    "invitation is not pending".into(),
                ));
            }
            let identifier = invitation_identifier(invitation.id);
            let value_hash = hash_token(&self.config.secret, &input.token);
            let verification = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.storage
                .update_invitation_status(
                    invitation.id,
                    auth_proto::InvitationStatus::Rejected.as_str().into(),
                )
                .await?;
            self.storage.delete_verification(verification.id).await
        }

        /// What an invitation is *for*, without needing a session.
        // r[impl auth.org.invite-token]
        pub async fn preview_invitation(
            &self,
            input: PreviewInvitation,
        ) -> Result<InvitationPreview, AuthFlowError> {
            let invitation = self
                .storage
                .find_invitation_by_id(input.invitation_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if invitation.status != auth_proto::InvitationStatus::Pending.as_str()
                || invitation.expires_at <= Utc::now()
            {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let identifier = invitation_identifier(invitation.id);
            let value_hash = hash_token(&self.config.secret, &input.token);
            let verification = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let organization = self
                .storage
                .find_organization_by_id(invitation.organization_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            Ok(InvitationPreview {
                invitation_id: invitation.id,
                organization_name: organization.name,
                organization_slug: organization.slug,
                email: invitation.email,
                role: invitation.role,
                expires_at: invitation.expires_at,
            })
        }

        // r[impl auth.org.invite-token]
        pub async fn create_invitation(
            &self,
            input: CreateInvitation,
        ) -> Result<InvitationToken, AuthFlowError> {
            // A session, or a first-party app's access token (studio#698);
            // still `invitation:create`.
            let caller = self.organization_caller(&input.session_token).await?;
            let member = self
                .authorize_user_action(caller.id, input.organization_id, "invitation", "create")
                .await?;
            self.require_may_give(&member, &input.role).await?;
            let canonical_email = normalize_email(&input.email)?;
            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let invitation = self
                .storage
                .create_invitation(AuthInvitationCreate {
                    organization_id: input.organization_id,
                    email: canonical_email,
                    role: input.role,
                    status: auth_proto::InvitationStatus::Pending.as_str().into(),
                    inviter_id: caller.id,
                    expires_at: input.expires_at,
                })
                .await?;
            self.storage
                .create_verification(auth_proto::AuthVerificationCreate {
                    identifier: invitation_identifier(invitation.id),
                    value_hash: hash_token(&self.config.secret, &token),
                    expires_at: invitation.expires_at,
                })
                .await?;
            Ok(InvitationToken { invitation, token })
        }

        // r[impl auth.org.invite-token]
        // r[impl auth.org.invite-status]
        // r[impl auth.org.member-unique]
        pub async fn accept_invitation(
            &self,
            input: AcceptInvitation,
        ) -> Result<(), AuthFlowError> {
            // A session, or a first-party app's access token: the
            // invitation's own token is the entitlement either way.
            let caller = self.organization_caller(&input.session_token).await?;
            let invitation = self
                .storage
                .find_invitation_by_id(input.invitation_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if invitation.status != auth_proto::InvitationStatus::Pending.as_str() {
                return Err(AuthFlowError::InvalidInput(
                    "invitation is not pending".into(),
                ));
            }
            if invitation.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let identifier = invitation_identifier(invitation.id);
            let value_hash = hash_token(&self.config.secret, &input.token);
            let verification = self
                .storage
                .find_verification(&identifier, &value_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            if self
                .storage
                .find_member(invitation.organization_id, caller.id)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "organization member already exists".into(),
                ));
            }
            self.storage
                .accept_invitation_membership(
                    AuthMemberCreate {
                        organization_id: invitation.organization_id,
                        user_id: caller.id,
                        role: invitation.role,
                    },
                    invitation.id,
                    auth_proto::InvitationStatus::Accepted.as_str().into(),
                    verification.id,
                )
                .await
        }

        /// Accept an invitation addressed to you, without the link.
        ///
        /// [`Self::accept_invitation`] proves entitlement with the
        /// emailed token, which is right for an invite *link*: the token
        /// is the only thing separating its holder from a stranger. It
        /// is the wrong proof for a named invitation reached from the
        /// account page, where there is no link in hand and the person
        /// is already signed in.
        ///
        /// So this proves it the other way round — the invitation's
        /// address must equal the session's. That is strictly stronger
        /// than the token path, which never checks the address at all:
        /// anyone holding a link can accept an invitation meant for
        /// somebody else. Here only the named person can, and a lost
        /// link stops being a lost invitation.
        ///
        /// The verification row is left to expire rather than deleted.
        /// The invitation is marked accepted, so the token it belongs to
        /// cannot be redeemed through the other path either.
        pub async fn claim_invitation(&self, input: ClaimInvitation) -> Result<(), AuthFlowError> {
            let (caller, invitation) = self
                .invitation_for_caller(&input.session_token, input.invitation_id)
                .await?;
            if self
                .storage
                .find_member(invitation.organization_id, caller.id)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "organization member already exists".into(),
                ));
            }
            self.storage
                .create_member(AuthMemberCreate {
                    organization_id: invitation.organization_id,
                    user_id: caller.id,
                    role: invitation.role,
                })
                .await?;
            self.storage
                .update_invitation_status(
                    invitation.id,
                    auth_proto::InvitationStatus::Accepted.as_str().into(),
                )
                .await
        }

        /// Decline an invitation by being the person it names.
        ///
        /// The other half of [`Self::claim_invitation`], and proven the same
        /// way: the account page lists the invitation without its link.
        // r[impl auth.org.invite-address]
        // r[impl auth.org.invite-status]
        pub async fn decline_invitation(
            &self,
            input: DeclineInvitation,
        ) -> Result<(), AuthFlowError> {
            let (_, invitation) = self
                .invitation_for_caller(&input.session_token, input.invitation_id)
                .await?;
            self.storage
                .update_invitation_status(
                    invitation.id,
                    auth_proto::InvitationStatus::Rejected.as_str().into(),
                )
                .await
        }

        /// The caller, and the open invitation sent to their proven address.
        async fn invitation_for_caller(
            &self,
            session_token: &str,
            invitation_id: uuid::Uuid,
        ) -> Result<(auth_proto::AuthUser, auth_proto::AuthInvitation), AuthFlowError> {
            // A session, or a first-party app's access token: the
            // caller's own address is the entitlement either way.
            let caller = self.organization_caller(session_token).await?;
            let invitation = self
                .storage
                .find_invitation_by_id(invitation_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if invitation.status != auth_proto::InvitationStatus::Pending.as_str() {
                return Err(AuthFlowError::InvalidInput(
                    "invitation is not pending".into(),
                ));
            }
            if invitation.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            // The address is the entitlement. Compared case-insensitively
            // because an operator typing an invitation and an identity
            // provider reporting an address are two different people's
            // idea of capitalisation.
            let addressed_to_me = caller
                .email
                .as_deref()
                .is_some_and(|mine| mine.eq_ignore_ascii_case(&invitation.email));
            if !addressed_to_me {
                return Err(AuthFlowError::InvalidCredentials);
            }
            // r[impl auth.org.invite-address]
            if !caller.email_verified {
                return Err(AuthFlowError::VerificationRequired);
            }
            Ok((caller, invitation))
        }

        /// Mint a shareable link into this organization.
        ///
        /// The token is returned once and stored only as a hash, so this
        /// return value is the only chance to show it. A caller that
        /// drops it has to mint another link, which is the correct
        /// outcome — the alternative is a server that can reconstruct
        /// every live invite URL from its own database.
        // r[impl auth.org.invite-token]
        pub async fn create_invite_link(
            &self,
            input: CreateInviteLink,
        ) -> Result<InviteLinkToken, AuthFlowError> {
            // A link grants a role, so minting one is `invitation:create`
            // — the same permission as inviting a named person, because
            // it is the same act with the address left blank.
            // A session, or a first-party app's access token (studio#698).
            let caller = self.organization_caller(&input.session_token).await?;
            let member = self
                .authorize_user_action(caller.id, input.organization_id, "invitation", "create")
                .await?;
            self.require_may_give(&member, &input.role).await?;
            if input.max_uses.is_some_and(|max| max < 1) {
                return Err(AuthFlowError::InvalidInput(
                    "max_uses must be at least 1".into(),
                ));
            }
            if input.expires_at.is_some_and(|at| at <= Utc::now()) {
                return Err(AuthFlowError::InvalidInput(
                    "expires_at is already in the past".into(),
                ));
            }
            let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let link = self
                .storage
                .create_invite_link(auth_proto::AuthInviteLinkCreate {
                    organization_id: input.organization_id,
                    token_hash: hash_token(&self.config.secret, &token),
                    label: input.label,
                    role: input.role,
                    created_by: caller.id,
                    expires_at: input.expires_at,
                    max_uses: input.max_uses,
                    revoked_at: None,
                })
                .await?;
            Ok(InviteLinkToken { link, token })
        }

        pub async fn list_invite_links(
            &self,
            input: ListInviteLinks,
        ) -> Result<Vec<auth_proto::AuthInviteLink>, AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "invitation",
                "create",
            )
            .await?;
            self.storage
                .list_invite_links_by_organization(input.organization_id)
                .await
        }

        pub async fn revoke_invite_link(
            &self,
            input: RevokeInviteLink,
        ) -> Result<(), AuthFlowError> {
            let link = self
                .storage
                .find_invite_link_by_id(input.link_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.authorize_member_action(
                &input.session_token,
                link.organization_id,
                "invitation",
                "cancel",
            )
            .await?;
            // Revoking twice is not an error: the second click of a
            // button whose first click already worked should agree.
            if link.revoked_at.is_some() {
                return Ok(());
            }
            self.storage.revoke_invite_link(link.id, Utc::now()).await
        }

        /// Where a link leads, for somebody who is not signed in yet.
        // r[impl auth.org.invite-token]
        pub async fn preview_invite_link(
            &self,
            input: PreviewInviteLink,
        ) -> Result<InviteLinkPreview, AuthFlowError> {
            let link = self.usable_invite_link(&input.token).await?;
            let organization = self
                .storage
                .find_organization_by_id(link.organization_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let uses_remaining = link.uses_remaining();
            Ok(InviteLinkPreview {
                organization_name: organization.name,
                organization_slug: organization.slug,
                role: link.role,
                uses_remaining,
            })
        }

        /// Join the organization a link points at.
        // r[impl auth.org.invite-token]
        // r[impl auth.org.member-unique]
        pub async fn redeem_invite_link(
            &self,
            input: RedeemInviteLink,
        ) -> Result<AuthMember, AuthFlowError> {
            // A session, or a first-party app's access token: the link's
            // token is the entitlement either way.
            let caller = self.organization_caller(&input.session_token).await?;
            let link = self.usable_invite_link(&input.token).await?;
            if let Some(existing) = self
                .storage
                .find_member(link.organization_id, caller.id)
                .await?
            {
                // Already in: following the link a second time is a
                // no-op, not a failure, and must not spend a use.
                return Ok(existing);
            }
            self.storage
                .redeem_invite_link(
                    link.id,
                    AuthMemberCreate {
                        organization_id: link.organization_id,
                        user_id: caller.id,
                        role: link.role,
                    },
                )
                .await
        }

        /// Resolve a link token to a link that will still admit someone.
        ///
        /// Every rejection is the same error on purpose: "revoked",
        /// "expired" and "used up" would each tell a stranger holding a
        /// guessed token something true about it.
        async fn usable_invite_link(
            &self,
            token: &str,
        ) -> Result<auth_proto::AuthInviteLink, AuthFlowError> {
            let token_hash = hash_token(&self.config.secret, token);
            let link = self
                .storage
                .find_invite_link_by_token_hash(&token_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if link.is_usable_at(Utc::now()) {
                Ok(link)
            } else {
                Err(AuthFlowError::InvalidCredentials)
            }
        }

        // r[impl auth.org.dynamic-access-control]
        pub async fn create_organization_role(
            &self,
            input: CreateOrganizationRole,
        ) -> Result<AuthOrganizationRole, AuthFlowError> {
            validate_permissions_json(&input.permissions_json)?;
            let caller = self
                .authorize_member_action(
                    &input.session_token,
                    input.organization_id,
                    "ac",
                    "create",
                )
                .await?;
            if is_owners_power(&input.permissions_json)? && !is_owner(&caller.role) {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.storage
                .create_organization_role(AuthOrganizationRoleCreate {
                    organization_id: input.organization_id,
                    role: input.role,
                    permissions_json: input.permissions_json,
                })
                .await
        }

        // r[impl auth.org.dynamic-access-control]
        pub async fn update_organization_role(
            &self,
            input: UpdateOrganizationRole,
        ) -> Result<AuthOrganizationRole, AuthFlowError> {
            validate_permissions_json(&input.permissions_json)?;
            let caller = self
                .authorize_member_action(
                    &input.session_token,
                    input.organization_id,
                    "ac",
                    "update",
                )
                .await?;
            if is_owners_power(&input.permissions_json)? && !is_owner(&caller.role) {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.storage
                .update_organization_role(
                    input.organization_id,
                    &input.role,
                    input.permissions_json,
                )
                .await
        }

        // r[impl auth.org.dynamic-access-control]
        pub async fn delete_organization_role(
            &self,
            input: DeleteOrganizationRole,
        ) -> Result<(), AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "ac",
                "delete",
            )
            .await?;
            self.storage
                .delete_organization_role(input.organization_id, &input.role)
                .await
        }

        // r[impl auth.org.dynamic-access-control]
        pub async fn list_organization_roles(
            &self,
            input: ListOrganizationRoles,
        ) -> Result<Vec<AuthOrganizationRole>, AuthFlowError> {
            self.authorize_member_action(&input.session_token, input.organization_id, "ac", "read")
                .await?;
            self.storage
                .list_organization_roles(input.organization_id)
                .await
        }

        // r[impl auth.org.teams]
        pub async fn create_team(&self, input: CreateTeam) -> Result<AuthTeam, AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "team",
                "create",
            )
            .await?;
            self.storage
                .create_team(AuthTeamCreate {
                    organization_id: input.organization_id,
                    name: input.name,
                })
                .await
        }

        // r[impl auth.org.teams]
        pub async fn update_team(&self, input: UpdateTeam) -> Result<AuthTeam, AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "team",
                "update",
            )
            .await?;
            self.require_team_in_organization(input.team_id, input.organization_id)
                .await?;
            self.storage
                .update_team_name(input.team_id, input.name)
                .await
        }

        // r[impl auth.org.teams]
        pub async fn delete_team(&self, input: DeleteTeam) -> Result<(), AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "team",
                "delete",
            )
            .await?;
            self.require_team_in_organization(input.team_id, input.organization_id)
                .await?;
            self.storage.delete_team(input.team_id).await
        }

        // r[impl auth.org.teams]
        pub async fn list_teams(&self, input: ListTeams) -> Result<Vec<AuthTeam>, AuthFlowError> {
            self.require_member(&input.session_token, input.organization_id)
                .await?;
            self.storage
                .list_teams_by_organization(input.organization_id)
                .await
        }

        // r[impl auth.org.teams]
        pub async fn add_team_member(
            &self,
            input: AddTeamMember,
        ) -> Result<AuthTeamMember, AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "team",
                "update",
            )
            .await?;
            self.require_team_in_organization(input.team_id, input.organization_id)
                .await?;
            self.storage
                .find_member(input.organization_id, input.user_id)
                .await?
                .ok_or(AuthFlowError::PermissionDenied)?;
            if self
                .storage
                .find_team_member(input.team_id, input.user_id)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "team member already exists".into(),
                ));
            }
            self.storage
                .create_team_member(AuthTeamMemberCreate {
                    team_id: input.team_id,
                    user_id: input.user_id,
                })
                .await
        }

        // r[impl auth.org.teams]
        pub async fn remove_team_member(
            &self,
            input: RemoveTeamMember,
        ) -> Result<(), AuthFlowError> {
            self.authorize_member_action(
                &input.session_token,
                input.organization_id,
                "team",
                "update",
            )
            .await?;
            self.require_team_in_organization(input.team_id, input.organization_id)
                .await?;
            self.storage
                .delete_team_member(input.team_id, input.user_id)
                .await
        }

        // r[impl auth.org.teams]
        pub async fn list_team_members(
            &self,
            input: ListTeamMembers,
        ) -> Result<Vec<AuthTeamMember>, AuthFlowError> {
            self.require_member(&input.session_token, input.organization_id)
                .await?;
            self.require_team_in_organization(input.team_id, input.organization_id)
                .await?;
            self.storage.list_team_members(input.team_id).await
        }

        /// Let another account act wherever the caller can, up to
        /// `max_role`. See [`auth_proto::AuthAgentLink`] for why.
        pub async fn link_agent(
            &self,
            input: LinkAgent,
        ) -> Result<auth_proto::AuthAgentLink, AuthFlowError> {
            self.require_confirmed(&input.session_token).await?;
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let max_role = input.max_role.trim().to_ascii_lowercase();
            if !matches!(max_role.as_str(), "admin" | "member") {
                return Err(AuthFlowError::InvalidInput(
                    "max_role must be admin or member".into(),
                ));
            }
            let email = normalize_email(&input.agent_email)?;
            let agent = self
                .storage
                .find_user_by_email(&email)
                .await?
                .ok_or_else(|| AuthFlowError::InvalidInput("no account has that address".into()))?;
            if agent.id == session.user.id {
                return Err(AuthFlowError::InvalidInput(
                    "an account cannot be its own agent".into(),
                ));
            }
            let already = self
                .storage
                .list_agent_links_for_owner(session.user.id)
                .await?
                .into_iter()
                .any(|link| link.agent_user_id == agent.id);
            if already {
                return Err(AuthFlowError::InvalidInput(
                    "that account is already linked".into(),
                ));
            }
            let link = AuthAgentLinkCreate {
                owner_user_id: session.user.id,
                agent_user_id: agent.id,
                max_role,
            };
            self.storage
                .set_up(By::Session(session.session.id), SetUp::Agent(link))
                .await?;
            let links = self.storage.list_agent_links_for_owner(session.user.id);
            let mut links = links.await?.into_iter();
            links
                .find(|link| link.agent_user_id == agent.id)
                .ok_or(AuthFlowError::SessionExpired)
        }

        /// Withdraw a link. Only its owner can.
        pub async fn unlink_agent(&self, input: UnlinkAgent) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            if self
                .storage
                .delete_agent_link(input.link_id, session.user.id)
                .await?
            {
                Ok(())
            } else {
                Err(AuthFlowError::PermissionDenied)
            }
        }

        /// The agents the caller has linked, with who they are.
        pub async fn list_agents(
            &self,
            input: ListAgents,
        ) -> Result<Vec<LinkedAgent>, AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let links = self
                .storage
                .list_agent_links_for_owner(session.user.id)
                .await?;
            let mut out = Vec::with_capacity(links.len());
            for link in links {
                let agent = self.storage.find_user_by_id(link.agent_user_id).await?;
                out.push(LinkedAgent {
                    agent_email: agent.as_ref().and_then(|user| user.email.clone()),
                    agent_name: agent.and_then(|user| user.name),
                    link,
                });
            }
            Ok(out)
        }

        /// The account behind a credential presented to one of the calls
        /// that take one of this issuer's own access tokens as well as a
        /// session token, and only those (`r[auth.jwt.first-party-access]`):
        /// `whoami`, `list_organizations`, `create_organization`,
        /// `list_members`, `create_invitation`, `create_invite_link`,
        /// `remove_member`, `accept_invitation`, `claim_invitation` and
        /// `redeem_invite_link`. Each still holds the account to its own
        /// check (its role, the invitation's token or address). The shared
        /// [`Self::require_member`] and [`Self::authorize_member_action`]
        /// take a session alone, so every other organization call does.
        ///
        /// Two kinds of caller reach it. The issuer's own pages, the
        /// desktop clients and an org's node relaying a person's bearer
        /// hold a **session token**. A first-party web app that signed the
        /// person in through `/oauth2/authorize` (the browser app, client
        /// `architect`) holds only the short-lived **access token**
        /// `/oauth2/token` minted, a JWT, and no session.
        ///
        /// The session is tried first because it is the common case and
        /// the cheaper check. A JWT is only tried when the token is shaped
        /// like one, so a bad session token still fails as a bad session
        /// token; it is then held to [`Self::access_token_caller`]. The
        /// refresh, issue, sign-out and device calls never come here: they
        /// take a session token alone ([`Self::session_caller`]).
        pub(crate) async fn organization_caller(
            &self,
            token: &str,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            match self.session_caller(token).await {
                Ok(user) => Ok(user),
                Err(error) => {
                    let is_jwt = token.split('.').filter(|part| !part.is_empty()).count() == 3;
                    if !is_jwt {
                        return Err(error);
                    }
                    self.access_token_caller(token).await
                }
            }
        }

        /// Whether `client_id` is an enabled client registered
        /// `first_party`: the one whose access tokens stand in for a
        /// session at the calls of `r[auth.jwt.first-party-access]`, and
        /// carry the person's orgs.
        pub(crate) fn first_party_client(&self, client_id: &str) -> bool {
            self.config
                .oidc
                .clients
                .iter()
                .any(|c| c.client_id == client_id && !c.disabled && c.first_party)
        }

        /// The account behind a session token, and nothing else.
        pub(crate) async fn session_caller(
            &self,
            token: &str,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            self.current_session(CurrentSession {
                token: token.to_owned(),
            })
            .await
            .map(|bundle| bundle.user)
        }

        /// The account behind one of this issuer's own OIDC access tokens:
        /// the same verification `/oauth2/userinfo` performs (this
        /// server's keys and issuer, the **default audience**, expiry, the
        /// session it was minted from still active), and the token must
        /// name a **registered first-party client** (enabled, and
        /// registered with `first_party`: the issuer's own app, which the
        /// person signed in to and granted no third party anything;
        /// `skip_consent` alone grants nothing here) and
        /// carry the **`openid`** scope. An id token (its audience is the
        /// client) or a JWT minted outside the code flow (no client) is
        /// refused.
        // r[impl auth.jwt.first-party-access]
        pub(crate) async fn access_token_caller(
            &self,
            token: &str,
        ) -> Result<auth_proto::AuthUser, AuthFlowError> {
            let verification = self
                .verify_jwt(crate::VerifyJwt {
                    token: token.to_owned(),
                    audience: None,
                })
                .await?;
            let extra = verification
                .claims
                .extra
                .as_ref()
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let client_id = extra
                .get("client_id")
                .and_then(serde_json::Value::as_str)
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if !self.first_party_client(client_id) {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let openid = extra
                .get("scope")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|scope| scope.split_whitespace().any(|s| s == "openid"));
            if !openid {
                return Err(AuthFlowError::InvalidCredentials);
            }
            // An access token, not an id token (or anything else the issuer
            // signs), of a grant that was not revoked (sign-out).
            if extra.get("token_use").and_then(serde_json::Value::as_str) != Some("access") {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let grant = extra
                .get("grant")
                .and_then(serde_json::Value::as_str)
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if !self.oidc_grant_live(grant).await? {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let user_id: uuid::Uuid = verification
                .claims
                .sub
                .parse()
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            self.storage
                .find_user_by_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)
        }

        /// The session's membership in an org. A session token only: the
        /// calls that also take a first-party access token resolve their
        /// caller with [`Self::organization_caller`] and ask
        /// [`Self::member_of`] instead.
        async fn require_member(
            &self,
            session_token: &str,
            organization_id: uuid::Uuid,
        ) -> Result<AuthMember, AuthFlowError> {
            let user = self.session_caller(session_token).await?;
            self.member_of(user.id, organization_id).await
        }

        /// An account's membership in an org, however the caller was
        /// established.
        async fn member_of(
            &self,
            user_id: uuid::Uuid,
            organization_id: uuid::Uuid,
        ) -> Result<AuthMember, AuthFlowError> {
            self.storage
                .find_member(organization_id, user_id)
                .await?
                .ok_or(AuthFlowError::PermissionDenied)
        }

        /// The session may do `action` on `resource` in the org. A
        /// session token only (see [`Self::require_member`]).
        async fn authorize_member_action(
            &self,
            session_token: &str,
            organization_id: uuid::Uuid,
            resource: &str,
            action: &str,
        ) -> Result<AuthMember, AuthFlowError> {
            let user = self.session_caller(session_token).await?;
            self.authorize_user_action(user.id, organization_id, resource, action)
                .await
        }

        /// The account may do `action` on `resource` in the org: its
        /// role grants it, by default or by the org's own roles.
        async fn authorize_user_action(
            &self,
            user_id: uuid::Uuid,
            organization_id: uuid::Uuid,
            resource: &str,
            action: &str,
        ) -> Result<AuthMember, AuthFlowError> {
            let member = self.member_of(user_id, organization_id).await?;
            let held = member.role.clone();
            for role in roles(&held) {
                if default_role_grants(role, resource, action)
                    || self
                        .dynamic_role_grants(organization_id, role, resource, action)
                        .await?
                {
                    return Ok(member);
                }
            }
            Err(AuthFlowError::PermissionDenied)
        }

        /// `caller` may give somebody `role`, or take it from them: an
        /// owner's is an owner's to give, by its name or by a role of the
        /// organization's own that may do what only an owner may.
        async fn require_may_give(
            &self,
            caller: &AuthMember,
            role: &str,
        ) -> Result<(), AuthFlowError> {
            if is_owner(&caller.role) {
                return Ok(());
            }
            let own_roles = self
                .storage
                .list_organization_roles(caller.organization_id)
                .await?;
            for own in own_roles {
                if roles(role).any(|one| one == own.role) && is_owners_power(&own.permissions_json)?
                {
                    return Err(AuthFlowError::PermissionDenied);
                }
            }
            if is_owner(role) {
                return Err(AuthFlowError::PermissionDenied);
            }
            Ok(())
        }

        async fn dynamic_role_grants(
            &self,
            organization_id: uuid::Uuid,
            role: &str,
            resource: &str,
            action: &str,
        ) -> Result<bool, AuthFlowError> {
            let Some(role) = self
                .storage
                .find_organization_role(organization_id, role)
                .await?
            else {
                return Ok(false);
            };
            permissions_json_grants(&role.permissions_json, resource, action)
        }

        async fn require_team_in_organization(
            &self,
            team_id: uuid::Uuid,
            organization_id: uuid::Uuid,
        ) -> Result<AuthTeam, AuthFlowError> {
            let team = self
                .storage
                .find_team_by_id(team_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if team.organization_id == organization_id {
                Ok(team)
            } else {
                Err(AuthFlowError::PermissionDenied)
            }
        }
    }

    fn normalize_slug(slug: &str) -> Result<String, AuthFlowError> {
        let slug = slug.trim().to_ascii_lowercase();
        let valid = !slug.is_empty()
            && slug
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if valid {
            Ok(slug)
        } else {
            Err(AuthFlowError::InvalidInput(
                "organization slug is invalid".into(),
            ))
        }
    }

    fn validate_json(input: Option<&str>, field: &str) -> Result<(), AuthFlowError> {
        if let Some(input) = input {
            serde_json::from_str::<serde_json::Value>(input)
                .map_err(|_| AuthFlowError::InvalidInput(format!("{field} must be JSON")))?;
        }
        Ok(())
    }

    fn validate_permissions_json(input: &str) -> Result<(), AuthFlowError> {
        permissions_json_grants(input, "ac", "read").map(|_| ())
    }

    fn permissions_json_grants(
        input: &str,
        resource: &str,
        action: &str,
    ) -> Result<bool, AuthFlowError> {
        let value = serde_json::from_str::<serde_json::Value>(input)
            .map_err(|_| AuthFlowError::InvalidInput("permissions_json must be JSON".into()))?;
        let object = value.as_object().ok_or_else(|| {
            AuthFlowError::InvalidInput("permissions_json must be a JSON object".into())
        })?;
        let Some(actions) = object.get(resource) else {
            return Ok(false);
        };
        let actions = actions.as_array().ok_or_else(|| {
            AuthFlowError::InvalidInput("permissions_json values must be arrays".into())
        })?;
        Ok(actions
            .iter()
            .any(|value| value.as_str().is_some_and(|candidate| candidate == action)))
    }

    /// The role an agent holds through a link: the owner's, lowered to
    /// the link's cap where the owner's is higher. Owner never comes
    /// across — a cap of `owner` is not offered and would read as
    /// `member` here — and a role this server does not rank (a custom
    /// one) is treated as the least, because inheriting an unknown
    /// amount of power is the one thing a cap must not do.
    fn inherited_role<'a>(owned: &'a str, max_role: &'a str) -> &'a str {
        fn rank(role: &str) -> u8 {
            match role {
                "owner" => 3,
                "admin" => 2,
                _ => 1,
            }
        }
        let cap = if max_role == "admin" {
            "admin"
        } else {
            "member"
        };
        if rank(owned) <= rank(cap) && owned != "owner" {
            owned
        } else {
            cap
        }
    }

    #[cfg(test)]
    mod inherited_role_tests {
        use super::inherited_role;

        /// The owner's role comes across as it is when it fits under the
        /// cap, and lowered to the cap when it does not.
        #[test]
        fn the_cap_lowers_and_never_raises() {
            assert_eq!(inherited_role("member", "admin"), "member");
            assert_eq!(inherited_role("admin", "admin"), "admin");
            assert_eq!(inherited_role("admin", "member"), "member");
            assert_eq!(inherited_role("member", "member"), "member");
        }

        /// Owner is never inheritable, whatever the cap says.
        #[test]
        fn owner_never_comes_across() {
            assert_eq!(inherited_role("owner", "admin"), "admin");
            assert_eq!(inherited_role("owner", "member"), "member");
            assert_eq!(inherited_role("owner", "owner"), "member");
            assert_eq!(inherited_role("admin", "owner"), "member");
        }

        /// A role this server does not rank is the least, not the most.
        #[test]
        fn an_unknown_role_is_the_least() {
            assert_eq!(inherited_role("stagehand", "admin"), "stagehand");
            assert_eq!(inherited_role("stagehand", "member"), "stagehand");
        }
    }

    /// The roles in a membership's `role`, which may name several.
    fn roles(role: &str) -> impl Iterator<Item = &str> {
        role.split(',')
            .map(str::trim)
            .filter(|role| !role.is_empty())
    }

    fn is_owner(role: &str) -> bool {
        roles(role).any(|role| role == "owner")
    }

    /// Whether permissions reach what an owner may and an admin may not.
    fn is_owners_power(permissions_json: &str) -> Result<bool, AuthFlowError> {
        permissions_json_grants(permissions_json, "organization", "delete")
    }

    fn default_role_grants(role: &str, resource: &str, action: &str) -> bool {
        match role {
            "owner" => matches!(
                (resource, action),
                ("organization", "update" | "delete")
                    | ("member" | "team", "create" | "update" | "delete")
                    | ("invitation", "create" | "cancel")
                    | ("ac", "create" | "read" | "update" | "delete")
            ),
            "admin" => matches!(
                (resource, action),
                ("organization", "update")
                    | ("member" | "team", "create" | "update" | "delete")
                    | ("invitation", "create" | "cancel")
                    | ("ac", "create" | "read" | "update" | "delete")
            ),
            "member" => matches!((resource, action), ("ac", "read")),
            _ => false,
        }
    }

    fn normalize_email(email: &str) -> Result<String, AuthFlowError> {
        let trimmed = email.trim();
        let Some((local, domain)) = trimmed.split_once('@') else {
            return Err(AuthFlowError::InvalidInput("email is invalid".into()));
        };
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return Err(AuthFlowError::InvalidInput("email is invalid".into()));
        }
        Ok(format!("{local}@{}", domain.to_ascii_lowercase()))
    }

    fn invitation_identifier(invitation_id: uuid::Uuid) -> String {
        format!("organization-invitation:{invitation_id}")
    }

    async fn reject_if_last_owner<S>(
        storage: &S,
        organization_id: uuid::Uuid,
    ) -> Result<(), AuthFlowError>
    where
        S: AuthStorage,
    {
        let owner_count = storage
            .list_members_by_organization(organization_id)
            .await?
            .into_iter()
            .filter(|member| is_owner(&member.role))
            .count();
        if owner_count <= 1 {
            Err(AuthFlowError::InvalidInput(
                "cannot demote the last organization owner".into(),
            ))
        } else {
            Ok(())
        }
    }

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
    mod boundary_tests {
        use proptest::prelude::*;
        use serde_json::json;

        proptest! {
            // r[verify auth.boundary.property-tests]
            #[test]
            fn permissions_json_grants_only_matching_string_actions(
                resource in "[a-z][a-z0-9_-]{0,24}",
                action in "[a-z][a-z0-9_.:-]{0,24}",
                other_action in "[A-Z][A-Za-z0-9_.:-]{0,24}",
            ) {
                let grants = json!({ resource.clone(): [action, other_action] }).to_string();

                prop_assert!(
                    super::permissions_json_grants(&grants, &resource, &action)
                        .expect("valid permissions json grants")
                );
                prop_assert!(
                    !super::permissions_json_grants(&grants, &resource, "missing")
                        .expect("valid permissions json rejects missing action")
                );
                prop_assert!(
                    !super::permissions_json_grants(&grants, "missing", &action)
                        .expect("valid permissions json rejects missing resource")
                );
            }

            // r[verify auth.boundary.property-tests]
            #[test]
            fn permissions_json_rejects_non_object_or_non_array_values(input in "\\PC{0,128}") {
                let arbitrary_json_string = serde_json::to_string(&input).expect("json string");
                prop_assert!(super::permissions_json_grants(&arbitrary_json_string, "ac", "read").is_err());

                let object_with_string = json!({ "ac": input }).to_string();
                prop_assert!(super::permissions_json_grants(&object_with_string, "ac", "read").is_err());
            }
        }
    }
}
pub mod passkeys {
    //! Passkeys, over `webauthn-rs`.
    //!
    //! # What this used to be
    //!
    //! An earlier version of this module took `credential_id`,
    //! `public_key`, `counter` and a challenge as plain fields and
    //! trusted every one of them. It checked the relying party, the
    //! challenge and the counter, and never read the stored public key
    //! — so nothing proved possession of the private key. Since a
    //! credential id is not a secret and the challenge endpoint needed
    //! no session, anyone who knew an id could ask for a challenge,
    //! send it back with `counter + 1`, and be signed in as somebody
    //! else.
    //!
    //! Everything below therefore has one rule: the browser hands over
    //! one opaque blob, and every field the server records is read out
    //! of that blob *after* `webauthn-rs` has verified its signature.
    //! No caller supplies a credential id, a public key or a counter.
    //!
    //! # Sign-in is discoverable
    //!
    //! [`ArchitectAuth::begin_passkey_authentication`] takes no input.
    //! The browser offers whichever passkeys it holds for this site and
    //! the server learns who it is from the signed response. Naming an
    //! address or a credential up front would tell a stranger whether
    //! an account exists — and asking for a challenge on somebody
    //! else's behalf is the exact shape the old bypass exploited.
    //!
    //! # Ceremony state
    //!
    //! A ceremony is two round trips, and the server has to remember
    //! precisely what it issued. That state lives in
    //! `auth_passkey_ceremonies`, keyed by the hash of a handle, and is
    //! deleted the moment the ceremony ends — successfully or not, so a
    //! captured assertion cannot be replayed against a challenge that
    //! stayed open.

    use auth_proto::{AuthFlowError, AuthPasskey, AuthPasskeyCreate, PasskeyCeremonyKind};
    use chrono::Utc;
    use serde::{Deserialize, Serialize};
    use webauthn_rs::prelude::{
        DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyAuthentication,
        PublicKeyCredential, RegisterPublicKeyCredential, Url, Webauthn, WebauthnBuilder,
    };

    use crate::storage::{By, SetUp, WayUsed};
    use crate::{
        ArchitectAuth, AuthSessionBundle, AuthStorage, BeginPasskeyAuthentication,
        BeginPasskeyRegistration, CompletePasskeyAuthentication, CompletePasskeyRegistration,
        DeletePasskey, ListPasskeys, PasskeyChallenge, commands::CurrentSession,
        crypto::generate_token, crypto::hash_token,
        flows::last_login_method::record_last_login_method,
    };

    /// How long a browser has to answer a challenge.
    ///
    /// Five minutes covers finding a phone, unlocking it and approving
    /// the prompt. Longer widens the window in which a stolen handle is
    /// worth something.
    const PASSKEY_CHALLENGE_TTL_SECONDS: i64 = 300;

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.passkey.challenge-random]
        // r[impl auth.passkey.challenge-expiry]
        // r[impl auth.passkey.user-match]
        /// Begin registering a passkey for the signed-in person.
        ///
        /// # Errors
        ///
        /// If the session is invalid, the relying party is
        /// misconfigured, or storage fails.
        pub async fn begin_passkey_registration(
            &self,
            input: BeginPasskeyRegistration,
        ) -> Result<PasskeyChallenge, AuthFlowError> {
            self.require_confirmed(&input.session_token).await?;
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let webauthn = self.webauthn()?;

            // Credentials the person already has, so an authenticator
            // offers to *replace* rather than silently making a second
            // entry for the same site.
            let existing = self
                .storage
                .list_passkeys_by_user_id(session.user.id)
                .await?;
            let exclude: Vec<_> = existing
                .iter()
                .filter_map(|row| stored_passkey(row).ok())
                .map(|passkey| passkey.cred_id().clone())
                .collect();

            let label = session
                .user
                .email
                .clone()
                .or_else(|| session.user.name.clone())
                .unwrap_or_else(|| session.user.id.to_string());
            let (options, state) = webauthn
                .start_passkey_registration(
                    session.user.id,
                    &label,
                    session.user.name.as_deref().unwrap_or(&label),
                    Some(exclude),
                )
                .map_err(|err| webauthn_internal(&err))?;

            let handle = self
                .park_ceremony(
                    PasskeyCeremonyKind::Registration,
                    Some(session.user.id),
                    to_json(&state)?,
                )
                .await?;
            Ok(PasskeyChallenge {
                options_json: to_json(&options)?,
                handle,
            })
        }

        // r[impl auth.passkey.assertion-signature]
        // r[impl auth.passkey.rp-origin]
        // r[impl auth.passkey.credential-unique]
        // r[impl auth.passkey.user-match]
        /// Finish registering.
        ///
        /// The credential id, public key, counter and backup state are
        /// all read out of the verified attestation. Nothing the caller
        /// sent about the credential is trusted.
        ///
        /// # Errors
        ///
        /// If the ceremony is unknown, expired, or belongs to somebody
        /// else; if the attestation does not verify; or if the
        /// credential is already registered.
        pub async fn complete_passkey_registration(
            &self,
            input: CompletePasskeyRegistration,
        ) -> Result<AuthPasskey, AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let webauthn = self.webauthn()?;
            let ceremony = self
                .take_ceremony(&input.handle, PasskeyCeremonyKind::Registration)
                .await?;
            // The ceremony was started by a session; it must be
            // finished by the same person, or one person could register
            // a credential onto another's account.
            if ceremony.user_id != Some(session.user.id) {
                return Err(AuthFlowError::PermissionDenied);
            }
            let state = from_json(&ceremony.state_json)?;

            let credential: RegisterPublicKeyCredential =
                serde_json::from_str(&input.credential_json)
                    .map_err(|err| AuthFlowError::InvalidInput(format!("credential: {err}")))?;
            // Everything is checked in here: the attestation, the
            // challenge, the origin, the relying-party id, and that the
            // credential is not already known to this ceremony.
            let passkey = webauthn
                .finish_passkey_registration(&credential, &state)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;

            let credential_id = encode_credential_id(passkey.cred_id().as_ref());
            if self
                .storage
                .find_passkey_by_credential_id(&credential_id)
                .await?
                .is_some()
            {
                return Err(AuthFlowError::InvalidInput(
                    "passkey is already registered".into(),
                ));
            }

            let name = input.name.trim();
            let kept = credential_id.clone();
            let passkey = AuthPasskeyCreate {
                name: if name.is_empty() {
                    "Passkey".to_owned()
                } else {
                    name.to_owned()
                },
                user_id: session.user.id,
                public_key: to_json(&passkey)?,
                credential_id,
                counter: 0,
                // Reported by the authenticator, and only meaningful
                // as a hint in a list: "the one on my phone".
                device_type: if credential.response.transports.is_some() {
                    "multi-device".to_owned()
                } else {
                    "platform".to_owned()
                },
                backed_up: false,
                transports: credential
                    .response
                    .transports
                    .as_ref()
                    .and_then(|t| serde_json::to_string(t).ok()),
            };
            self.storage
                .set_up(By::Session(session.session.id), SetUp::Passkey(passkey))
                .await?;
            let passkey = self.storage.find_passkey_by_credential_id(&kept).await?;
            passkey.ok_or(AuthFlowError::SessionExpired)
        }

        // r[impl auth.passkey.challenge-random]
        // r[impl auth.passkey.challenge-expiry]
        /// Begin a passkey sign-in.
        ///
        /// Discoverable when no address is given; narrowed to one
        /// person's credentials when there is one. An unknown address
        /// gets a discoverable challenge rather than an error, so the
        /// two cases are indistinguishable from outside.
        ///
        /// # Errors
        ///
        /// If the relying party is misconfigured or storage fails.
        pub async fn begin_passkey_authentication(
            &self,
            input: BeginPasskeyAuthentication,
        ) -> Result<PasskeyChallenge, AuthFlowError> {
            let webauthn = self.webauthn()?;

            // An address that does not resolve to somebody with
            // passkeys falls through to the discoverable branch, which
            // is the whole point: no answer here distinguishes "no such
            // account" from "no passkeys" from "here you are".
            let narrowed = match input.email.as_deref() {
                None => None,
                Some(email) => self.passkeys_for_email(email).await?,
            };

            let (options_json, state_json) = if let Some((user_id, keys)) = narrowed {
                let (options, state) = webauthn
                    .start_passkey_authentication(&keys)
                    .map_err(|err| webauthn_internal(&err))?;
                (
                    to_json(&options)?,
                    to_json(&AuthCeremony::Keyed { user_id, state })?,
                )
            } else {
                let (options, state) = webauthn
                    .start_discoverable_authentication()
                    .map_err(|err| webauthn_internal(&err))?;
                (
                    to_json(&options)?,
                    to_json(&AuthCeremony::Discoverable(state))?,
                )
            };

            let handle = self
                .park_ceremony(PasskeyCeremonyKind::Authentication, None, state_json)
                .await?;
            Ok(PasskeyChallenge {
                options_json,
                handle,
            })
        }

        /// The passkeys belonging to an address, if it has any.
        async fn passkeys_for_email(
            &self,
            email: &str,
        ) -> Result<Option<(uuid::Uuid, Vec<Passkey>)>, AuthFlowError> {
            let Ok(canonical) = super::email_password::normalize_email(email) else {
                return Ok(None);
            };
            let Some(user) = self.storage.find_user_by_email(&canonical).await? else {
                return Ok(None);
            };
            let keys: Vec<Passkey> = self
                .storage
                .list_passkeys_by_user_id(user.id)
                .await?
                .iter()
                .filter_map(|row| stored_passkey(row).ok())
                .collect();
            if keys.is_empty() {
                return Ok(None);
            }
            Ok(Some((user.id, keys)))
        }

        // r[impl auth.passkey.assertion-signature]
        // r[impl auth.passkey.rp-origin]
        // r[impl auth.passkey.counter]
        /// Finish a passkey sign-in.
        ///
        /// The signature is verified against the stored credential, and
        /// the person signed in is whoever that credential belongs to —
        /// never whoever the caller said.
        ///
        /// # Errors
        ///
        /// If the ceremony is unknown or expired, if the assertion does
        /// not verify, or if the credential is not registered here.
        pub async fn complete_passkey_authentication(
            &self,
            input: CompletePasskeyAuthentication,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let webauthn = self.webauthn()?;
            let ceremony = self
                .take_ceremony(&input.handle, PasskeyCeremonyKind::Authentication)
                .await?;
            let state: AuthCeremony = from_json(&ceremony.state_json)?;

            let credential: PublicKeyCredential = serde_json::from_str(&input.credential_json)
                .map_err(|err| AuthFlowError::InvalidInput(format!("credential: {err}")))?;

            // THE check, in both branches: `webauthn-rs` verifies the
            // assertion signature against the stored public key, the
            // challenge against the parked state, and the origin and
            // relying-party id against the configuration. Everything
            // afterwards reads out of the *verified* result.
            let (result, expected_user) = match state {
                AuthCeremony::Keyed { user_id, state } => {
                    let result = webauthn
                        .finish_passkey_authentication(&credential, &state)
                        .map_err(|_| AuthFlowError::InvalidCredentials)?;
                    (result, Some(user_id))
                }
                AuthCeremony::Discoverable(state) => {
                    // Who the authenticator says this is. Unverified so
                    // far — used only to find the candidate credentials
                    // the signature is then checked against.
                    let (claimed, _) = webauthn
                        .identify_discoverable_authentication(&credential)
                        .map_err(|_| AuthFlowError::InvalidCredentials)?;
                    let keys: Vec<DiscoverableKey> = self
                        .storage
                        .list_passkeys_by_user_id(claimed)
                        .await?
                        .iter()
                        .filter_map(|row| stored_passkey(row).ok())
                        .map(|passkey| DiscoverableKey::from(&passkey))
                        .collect();
                    if keys.is_empty() {
                        return Err(AuthFlowError::InvalidCredentials);
                    }
                    let result = webauthn
                        .finish_discoverable_authentication(&credential, state, &keys)
                        .map_err(|_| AuthFlowError::InvalidCredentials)?;
                    (result, Some(claimed))
                }
            };

            let credential_id = encode_credential_id(result.cred_id().as_ref());
            let row = self
                .storage
                .find_passkey_by_credential_id(&credential_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            // The credential the signature proves must belong to the
            // person the ceremony was for. Without this, a valid
            // assertion could be paired with somebody else's user
            // handle and resolve to the wrong account.
            if expected_user.is_some_and(|expected| expected != row.user_id) {
                return Err(AuthFlowError::InvalidCredentials);
            }

            // A counter that moved, or a backup state that changed, has
            // to be written down: a counter going *backwards* later is
            // how a cloned authenticator is noticed.
            if result.needs_update() {
                let mut passkey = stored_passkey(&row)?;
                passkey.update_credential(&result);
                // `u32` into `i64` cannot fail, so the fallible form was
                // carrying an `unwrap_or` branch nothing could reach.
                let counter = i64::from(result.counter());
                self.storage
                    .update_passkey_credential(
                        &credential_id,
                        to_json(&passkey)?,
                        counter,
                        result.backup_state(),
                    )
                    .await?;
            }

            let user = self
                .storage
                .find_user_by_id(row.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let way = WayUsed::Passkey(credential_id);
            let bundle = self
                .issue_login(user, way, input.ip_address, input.user_agent)
                .await?;
            record_last_login_method(self, bundle, "passkey").await
        }

        // r[impl auth.passkey.list]
        pub async fn list_passkeys(
            &self,
            input: ListPasskeys,
        ) -> Result<Vec<AuthPasskey>, AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            self.storage.list_passkeys_by_user_id(session.user.id).await
        }

        // r[impl auth.passkey.delete-last-credential]
        pub async fn delete_passkey(&self, input: DeletePasskey) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let passkey = self
                .storage
                .find_passkey_by_credential_id(&input.credential_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if passkey.user_id != session.user.id {
                return Err(AuthFlowError::PermissionDenied);
            }
            self.reject_if_last_signin_credential(session.user.id, &input.credential_id)
                .await?;
            self.storage
                .delete_passkey_by_credential_id(&input.credential_id)
                .await
        }

        /// The configured relying party, as `webauthn-rs` wants it.
        fn webauthn(&self) -> Result<Webauthn, AuthFlowError> {
            let origins = &self.config.passkey_allowed_origins;
            let primary = origins.first().ok_or_else(|| {
                AuthFlowError::Internal(
                    "no passkey origin is configured; passkeys cannot be used".into(),
                )
            })?;
            let url = Url::parse(primary).map_err(|err| {
                AuthFlowError::Internal(format!("passkey origin {primary:?} is not a URL: {err}"))
            })?;
            let mut builder = WebauthnBuilder::new(&self.config.passkey_rp_id, &url)
                .map_err(|err| webauthn_internal(&err))?
                .rp_name(
                    self.config
                        .passkey_rp_name
                        .as_deref()
                        .unwrap_or(&self.config.passkey_rp_id),
                );
            // Anything after the first is an additional allowed origin —
            // a staging host, or the same site on another port.
            for extra in origins.iter().skip(1) {
                let extra = Url::parse(extra).map_err(|err| {
                    AuthFlowError::Internal(format!("passkey origin {extra:?} is not a URL: {err}"))
                })?;
                builder = builder.append_allowed_origin(&extra);
            }
            builder.build().map_err(|err| webauthn_internal(&err))
        }

        /// Store ceremony state and return the handle that finds it.
        ///
        /// Takes the state already serialised: `webauthn-rs`'s state
        /// types are not `Send`, and holding one across the storage
        /// `await` would make every caller's future non-`Send` — which
        /// an axum handler cannot be.
        async fn park_ceremony(
            &self,
            kind: PasskeyCeremonyKind,
            user_id: Option<uuid::Uuid>,
            state_json: String,
        ) -> Result<String, AuthFlowError> {
            let handle =
                generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            self.storage
                .create_passkey_ceremony(auth_proto::AuthPasskeyCeremonyCreate {
                    handle_hash: hash_token(&self.config.secret, &handle),
                    kind: kind.as_str().to_owned(),
                    user_id,
                    state_json,
                    expires_at: crate::expiry::expires_in(PASSKEY_CHALLENGE_TTL_SECONDS),
                })
                .await?;
            Ok(handle)
        }

        /// Fetch a ceremony and delete it, whatever happens next.
        ///
        /// Deleted before the answer is checked, not after: a challenge
        /// that survived a failed attempt could be tried against again.
        async fn take_ceremony(
            &self,
            handle: &str,
            expected: PasskeyCeremonyKind,
        ) -> Result<auth_proto::AuthPasskeyCeremony, AuthFlowError> {
            let handle_hash = hash_token(&self.config.secret, handle);
            let ceremony = self
                .storage
                .find_passkey_ceremony_by_handle_hash(&handle_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            self.storage.delete_passkey_ceremony(ceremony.id).await?;
            if ceremony.kind != expected.as_str() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            if ceremony.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            Ok(ceremony)
        }

        async fn reject_if_last_signin_credential(
            &self,
            user_id: uuid::Uuid,
            credential_id: &str,
        ) -> Result<(), AuthFlowError> {
            let remaining = self
                .storage
                .list_passkeys_by_user_id(user_id)
                .await?
                .into_iter()
                .filter(|passkey| passkey.credential_id != credential_id)
                .count();
            if remaining > 0 {
                return Ok(());
            }
            let has_other = self
                .storage
                .list_accounts_by_user_id(user_id)
                .await?
                .into_iter()
                .any(|account| {
                    account.password_hash.is_some() || account.provider_id != "credential"
                });
            if has_other {
                Ok(())
            } else {
                Err(AuthFlowError::InvalidInput(
                    "cannot delete the last sign-in credential".into(),
                ))
            }
        }
    }

    /// Which kind of sign-in ceremony is parked.
    ///
    /// Both are opaque `webauthn-rs` state; wrapping them in one enum
    /// keeps the ceremony row a single column and makes it impossible
    /// to finish a discoverable ceremony with keyed state or the other
    /// way round — the deserialise simply fails.
    #[derive(Serialize, Deserialize)]
    enum AuthCeremony {
        Discoverable(DiscoverableAuthentication),
        Keyed {
            user_id: uuid::Uuid,
            state: PasskeyAuthentication,
        },
    }

    /// The stored credential, back as a `webauthn-rs` type.
    fn stored_passkey(row: &AuthPasskey) -> Result<Passkey, AuthFlowError> {
        from_json(&row.public_key)
    }

    /// Credential ids are bytes; the column is text.
    ///
    /// `webauthn-rs` serialises them as base64url, and matching that
    /// keeps a stored id the same string the browser and the logs use.
    fn encode_credential_id(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn to_json<T: serde::Serialize>(value: &T) -> Result<String, AuthFlowError> {
        serde_json::to_string(value).map_err(|err| AuthFlowError::Internal(err.to_string()))
    }

    fn from_json<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, AuthFlowError> {
        serde_json::from_str(json).map_err(|err| AuthFlowError::Internal(err.to_string()))
    }

    /// A `webauthn-rs` error at *setup* time is a misconfiguration, not
    /// a bad credential, so it must not be reported as one.
    fn webauthn_internal(err: &webauthn_rs::prelude::WebauthnError) -> AuthFlowError {
        AuthFlowError::Internal(format!("webauthn: {err}"))
    }
}
pub mod device_authorization {
    use auth_proto::{AuthFlowError, AuthSessionBundle, AuthVerificationCreate};
    use chrono::Utc;

    use crate::storage::{Because, By, SetUp};
    use crate::{
        ApproveDeviceCode, ArchitectAuth, AuthStorage, CreateDeviceAuthorization, DenyDeviceCode,
        DeviceAuthorization, DeviceCodeVerification, PollDeviceToken, VerifyDeviceCode,
        commands::CurrentSession,
        crypto::{generate_token, hash_token},
    };

    const DEFAULT_DEVICE_CODE_TTL_SECONDS: i64 = 600;
    const DEFAULT_DEVICE_CODE_INTERVAL_SECONDS: i64 = 5;
    const DEVICE_VERIFICATION_URI: &str = "/auth/device";

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.device.create]
        pub async fn create_device_authorization(
            &self,
            input: CreateDeviceAuthorization,
        ) -> Result<DeviceAuthorization, AuthFlowError> {
            if input.client_id.trim().is_empty() {
                return Err(AuthFlowError::InvalidInput("client_id is required".into()));
            }
            let expires_in_seconds = input
                .expires_in_seconds
                .unwrap_or(DEFAULT_DEVICE_CODE_TTL_SECONDS)
                .clamp(60, 1800);
            let interval_seconds = input
                .interval_seconds
                .unwrap_or(DEFAULT_DEVICE_CODE_INTERVAL_SECONDS)
                .clamp(1, 60);
            let device_code =
                generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
            let user_code = generate_user_code()?;
            let device_hash = hash_token(&self.config.secret, &device_code);
            let expires_at = crate::expiry::expires_in(expires_in_seconds);
            let value = encode_device_value(
                &device_hash,
                &input.client_id,
                input.scope.as_deref(),
                interval_seconds,
            );

            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: device_identifier(&device_hash),
                    value_hash: value.clone(),
                    expires_at,
                })
                .await?;
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: device_user_identifier(&user_code),
                    value_hash: value,
                    expires_at,
                })
                .await?;

            Ok(DeviceAuthorization {
                verification_uri_complete: format!(
                    "{DEVICE_VERIFICATION_URI}?user_code={user_code}"
                ),
                verification_uri: DEVICE_VERIFICATION_URI.into(),
                device_code,
                user_code,
                expires_in_seconds,
                interval_seconds,
            })
        }

        // r[impl auth.device.verify]
        pub async fn verify_device_code(
            &self,
            input: VerifyDeviceCode,
        ) -> Result<DeviceCodeVerification, AuthFlowError> {
            let verification = self
                .storage
                .find_latest_verification_by_identifier(&device_user_identifier(&input.user_code))
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let state = decode_device_value(&verification.value_hash)?;
            Ok(DeviceCodeVerification {
                user_code: input.user_code,
                client_id: state.client_id,
                scope: state.scope,
            })
        }

        // r[impl auth.device.approve-deny]
        // r[impl auth.device.own-session]
        pub async fn approve_device_code(
            &self,
            input: ApproveDeviceCode,
        ) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            if session.session.impersonated_by.is_some() {
                return Err(AuthFlowError::PermissionDenied);
            }
            let verification = self
                .storage
                .find_latest_verification_by_identifier(&device_user_identifier(&input.user_code))
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let state = decode_device_value(&verification.value_hash)?;
            let said = Yes {
                user_id: session.user.id,
                session: session.session.id,
            };
            let yes = SetUp::DeviceCode(AuthVerificationCreate {
                identifier: device_status_identifier(&state.device_hash),
                value_hash: said.text(),
                expires_at: verification.expires_at,
            });
            self.storage
                .set_up(By::Session(session.session.id), yes)
                .await
        }

        // r[impl auth.device.approve-deny]
        pub async fn deny_device_code(&self, input: DenyDeviceCode) -> Result<(), AuthFlowError> {
            let verification = self
                .storage
                .find_latest_verification_by_identifier(&device_user_identifier(&input.user_code))
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let state = decode_device_value(&verification.value_hash)?;
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier: device_status_identifier(&state.device_hash),
                    value_hash: "denied".into(),
                    expires_at: verification.expires_at,
                })
                .await
                .map(|_| ())
        }

        // r[impl auth.device.polling]
        // r[impl auth.device.expiry]
        pub async fn poll_device_token(
            &self,
            input: PollDeviceToken,
        ) -> Result<AuthSessionBundle, AuthFlowError> {
            let device_hash = hash_token(&self.config.secret, &input.device_code);
            let verification = self
                .storage
                .find_latest_verification_by_identifier(&device_identifier(&device_hash))
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            if verification.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            let state = decode_device_value(&verification.value_hash)?;
            self.enforce_device_poll_interval(&state).await?;

            let status = self
                .storage
                .find_latest_verification_by_identifier(&device_status_identifier(&device_hash))
                .await?;
            let Some(status) = status else {
                return Err(AuthFlowError::VerificationRequired);
            };
            if status.expires_at <= Utc::now() {
                return Err(AuthFlowError::InvalidCredentials);
            }
            if status.value_hash == "denied" {
                return Err(AuthFlowError::PermissionDenied);
            }
            let yes = Yes::read(&status.value_hash).ok_or(AuthFlowError::InvalidCredentials)?;
            let user = self
                .storage
                .find_user_by_id(yes.user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            // The yes is used up, by this poll only. One that is gone was used
            // by another, or withdrawn with its person's sessions; and it
            // ends with the session it was said in.
            // r[impl auth.device.approval-session]
            let because = Because::DeviceCode(status.identifier);
            let bundle = self
                .issue_session(user, because, input.ip_address, input.user_agent)
                .await?;
            self.storage.delete_verification(verification.id).await?;
            Ok(bundle)
        }

        async fn enforce_device_poll_interval(
            &self,
            state: &DeviceGrantState,
        ) -> Result<(), AuthFlowError> {
            let identifier = device_poll_identifier(&state.device_hash);
            if let Some(last_poll) = self
                .storage
                .find_latest_verification_by_identifier(&identifier)
                .await?
                && crate::expiry::after(last_poll.created_at, state.interval_seconds) > Utc::now()
            {
                return Err(AuthFlowError::InvalidInput("slow_down".into()));
            }
            self.storage
                .create_verification(AuthVerificationCreate {
                    identifier,
                    value_hash: "poll".into(),
                    expires_at: crate::expiry::expires_in(state.interval_seconds),
                })
                .await
                .map(|_| ())
        }
    }

    struct DeviceGrantState {
        device_hash: String,
        client_id: String,
        scope: Option<String>,
        interval_seconds: i64,
    }

    fn generate_user_code() -> Result<String, AuthFlowError> {
        let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
        Ok(token
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(8)
            .collect::<String>()
            .to_ascii_uppercase())
    }

    fn encode_device_value(
        device_hash: &str,
        client_id: &str,
        scope: Option<&str>,
        interval_seconds: i64,
    ) -> String {
        format!(
            "{}\n{}\n{}\n{}",
            device_hash,
            client_id,
            scope.unwrap_or_default(),
            interval_seconds
        )
    }

    fn decode_device_value(value: &str) -> Result<DeviceGrantState, AuthFlowError> {
        let mut parts = value.splitn(4, '\n');
        let device_hash = parts
            .next()
            .filter(|value| !value.is_empty())
            .ok_or(AuthFlowError::InvalidCredentials)?
            .to_owned();
        let client_id = parts
            .next()
            .filter(|value| !value.is_empty())
            .ok_or(AuthFlowError::InvalidCredentials)?
            .to_owned();
        let scope = parts
            .next()
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let interval_seconds = parts
            .next()
            .ok_or(AuthFlowError::InvalidCredentials)?
            .parse()
            .map_err(|_| AuthFlowError::InvalidCredentials)?;
        Ok(DeviceGrantState {
            device_hash,
            client_id,
            scope,
            interval_seconds,
        })
    }

    fn device_identifier(device_hash: &str) -> String {
        format!("device-authorization:{device_hash}")
    }

    fn device_user_identifier(user_code: &str) -> String {
        format!(
            "device-authorization-user:{}",
            user_code.trim().to_ascii_uppercase()
        )
    }

    /// What the identifier of a device code's answer begins with.
    pub(crate) const STATUS_PREFIX: &str = "device-authorization-status:";

    /// What a yes begins with. [`SetUp::DeviceCode`] alone writes one.
    pub(crate) const APPROVED: &str = "approved:";

    /// What every yes of the person `user_id` begins with.
    pub(crate) fn approved_by(user_id: uuid::Uuid) -> String {
        format!("{APPROVED}{user_id}:")
    }

    /// The answer "yes" to a device, as good as the session it was said in.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Yes {
        pub(crate) user_id: uuid::Uuid,
        pub(crate) session: uuid::Uuid,
    }

    impl Yes {
        pub(crate) fn text(self) -> String {
            format!("{}{}", approved_by(self.user_id), self.session)
        }

        pub(crate) fn read(text: &str) -> Option<Self> {
            let (user_id, session) = text.strip_prefix(APPROVED)?.split_once(':')?;
            Some(Self {
                user_id: user_id.parse().ok()?,
                session: session.parse().ok()?,
            })
        }
    }

    fn device_status_identifier(device_hash: &str) -> String {
        format!("{STATUS_PREFIX}{device_hash}")
    }

    fn device_poll_identifier(device_hash: &str) -> String {
        format!("device-authorization-poll:{device_hash}")
    }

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
    mod boundary_tests {
        use proptest::prelude::*;

        proptest! {
            // r[verify auth.boundary.property-tests]
            #[test]
            fn device_authorization_value_round_trips_without_newlines(
                device_hash in "[A-Za-z0-9_-]{1,64}",
                client_id in "[A-Za-z0-9_.:-]{1,64}",
                scope in proptest::option::of("[A-Za-z0-9 _:.-]{1,64}"),
                interval_seconds in 1_i64..3600,
            ) {
                let encoded = super::encode_device_value(
                    &device_hash,
                    &client_id,
                    scope.as_deref(),
                    interval_seconds,
                );
                let decoded = super::decode_device_value(&encoded)
                    .expect("encoded device grant value decodes");

                prop_assert_eq!(decoded.device_hash, device_hash);
                prop_assert_eq!(decoded.client_id, client_id);
                prop_assert_eq!(decoded.scope, scope);
                prop_assert_eq!(decoded.interval_seconds, interval_seconds);
            }

            // r[verify auth.boundary.fixtures]
            #[test]
            fn device_authorization_value_rejects_minimized_malformed_fixtures(
                prefix in "[A-Za-z0-9_-]{0,16}",
            ) {
                for malformed in [
                    "",
                    "hash",
                    "hash\nclient",
                    "hash\nclient\nscope\nnot-a-number",
                    "\nclient\nscope\n1",
                    "hash\n\nscope\n1",
                    prefix.as_str(),
                ] {
                    prop_assert!(super::decode_device_value(malformed).is_err());
                }
            }
        }
    }
}

pub mod passwords {}
pub mod sessions {}
pub mod two_factor {
    use auth_proto::{AuthFlowError, AuthTwoFactorCreate};
    use totp_rs::{Algorithm, Secret, TOTP};

    use crate::storage::{By, SetUp};
    use crate::{
        ArchitectAuth, AuthStorage, BeginTwoFactorEnrollment, ConfirmTwoFactor, DisableTwoFactor,
        StartTwoFactorSetup, TwoFactorEnrollment, VerifyTwoFactor,
        commands::CurrentSession,
        crypto::{decrypt_secret, encrypt_secret, generate_token, hash_token},
    };

    /// How many failed second-factor attempts before refusing, and over
    /// what span.
    ///
    /// Five in fifteen minutes stops guessing at a six-digit code — a
    /// exhaustive search needs 10^6 tries — while letting somebody who
    /// fumbled their phone try again after a coffee. The window is the
    /// important half: without one this is not a rate limit but a
    /// permanent lockout with no self-service way out.
    /// How many backup codes an enrolment mints.
    ///
    /// Ten is the number every other implementation uses, and the
    /// reason is that people print them: enough that losing a few to a
    /// bad photocopy does not matter, few enough to fit on a card.
    const BACKUP_CODE_COUNT: usize = 10;

    const TWO_FACTOR_MAX_ATTEMPTS: i64 = 5;
    const TWO_FACTOR_WINDOW_SECS: i64 = 15 * 60;

    impl<S> ArchitectAuth<S>
    where
        S: AuthStorage,
    {
        // r[impl auth.twofactor.enable-requires-session]
        // r[impl auth.twofactor.secret-encryption]
        // r[impl auth.twofactor.backup-codes-hash]
        // r[impl auth.twofactor.confirm-before-enabled]
        /// Mint a secret and backup codes, and start enrolment with them.
        ///
        /// The return value is the only time any of it is legible: the
        /// secret is stored encrypted and the codes only as hashes.
        /// Enrolment is not finished until [`Self::confirm_two_factor`]
        /// sees a code from the app, so a person who closes the page
        /// here is left exactly as they were.
        ///
        /// # Errors
        ///
        /// If the session is not valid, if the platform RNG fails, or
        /// if storage does.
        pub async fn begin_two_factor_enrollment(
            &self,
            input: BeginTwoFactorEnrollment,
        ) -> Result<TwoFactorEnrollment, AuthFlowError> {
            let secret = Secret::generate_secret().to_encoded().to_string();
            let mut backup_codes = Vec::with_capacity(BACKUP_CODE_COUNT);
            for _ in 0..BACKUP_CODE_COUNT {
                backup_codes.push(backup_code()?);
            }

            // Built only to render the URL. Verification reconstructs
            // its own from the stored secret, and the issuer and label
            // are decoration in an app's list — they take no part in
            // computing a code.
            let totp = TOTP::new(
                Algorithm::SHA1,
                6,
                1,
                30,
                Secret::Encoded(secret.clone())
                    .to_bytes()
                    .map_err(|err| AuthFlowError::InvalidInput(err.to_string()))?,
                Some(input.issuer),
                input.account_label,
            )
            .map_err(|err| AuthFlowError::InvalidInput(err.to_string()))?;
            let otpauth_url = totp.get_url();

            self.start_two_factor_setup(StartTwoFactorSetup {
                session_token: input.session_token,
                secret_ciphertext: secret.clone(),
                backup_codes: backup_codes.clone(),
            })
            .await?;

            Ok(TwoFactorEnrollment {
                secret,
                otpauth_url,
                backup_codes,
            })
        }

        pub async fn start_two_factor_setup(
            &self,
            input: StartTwoFactorSetup,
        ) -> Result<(), AuthFlowError> {
            self.require_confirmed(&input.session_token).await?;
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            let backup_codes_hash = if input.backup_codes.is_empty() {
                None
            } else {
                Some(
                    input
                        .backup_codes
                        .iter()
                        .map(|code| hash_token(&self.config.secret, code))
                        .collect::<Vec<_>>()
                        .join("\n"),
                )
            };
            let factor = AuthTwoFactorCreate {
                user_id: session.user.id,
                secret_ciphertext: encrypt_secret(&self.config.secret, &input.secret_ciphertext)
                    .map_err(|err| AuthFlowError::Internal(err.to_string()))?,
                backup_codes_hash,
                attempt_count: 0,
            };
            self.storage
                .set_up(By::Session(session.session.id), SetUp::SecondFactor(factor))
                .await
        }

        // r[impl auth.twofactor.confirm-before-enabled]
        // r[impl auth.twofactor.proven-address]
        pub async fn confirm_two_factor(
            &self,
            input: ConfirmTwoFactor,
        ) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            // One that is on is asked for at a sign-in and to turn it off.
            // Here there is nothing to confirm.
            // r[impl auth.twofactor.rate-limit]
            if session.user.two_factor_enabled {
                return Err(AuthFlowError::InvalidInput(
                    "two-factor is on already".into(),
                ));
            }
            let factor = self
                .verify_totp_for_user(session.user.id, &input.code)
                .await?;
            self.storage
                .set_up(
                    By::Session(session.session.id),
                    SetUp::SecondFactorOn(factor),
                )
                .await
        }

        // r[impl auth.twofactor.signin-required]
        // r[impl auth.twofactor.backup-codes-single-use]
        // r[impl auth.twofactor.rate-limit]
        // r[impl auth.twofactor.ended-session]
        // r[impl auth.twofactor.confirm-before-enabled]
        pub async fn verify_two_factor(&self, input: VerifyTwoFactor) -> Result<(), AuthFlowError> {
            let token_hash = hash_token(&self.config.secret, &input.session_token);
            let session = self
                .storage
                .find_session_by_token_hash(&token_hash)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            // One that is off and doesn't wait for a code has been ended.
            let stands = session.active || session.awaits_second_factor();
            if !stands || session.expires_at <= chrono::Utc::now() {
                return Err(AuthFlowError::SessionExpired);
            }
            // A factor whose set-up wasn't finished answers for nobody.
            let user = self.storage.find_user_by_id(session.user_id).await?;
            if !user.is_some_and(|user| user.two_factor_enabled) {
                return Err(if session.active {
                    AuthFlowError::InvalidCredentials
                } else {
                    AuthFlowError::SessionExpired
                });
            }
            self.verify_second_factor_for_user(session.user_id, &input.code)
                .await?;
            self.storage.finish_sign_in(&token_hash).await
        }

        // r[impl auth.twofactor.disable-requires-proof]
        // r[impl auth.twofactor.backup-codes-single-use]
        // r[impl auth.twofactor.rate-limit]
        pub async fn disable_two_factor(
            &self,
            input: DisableTwoFactor,
        ) -> Result<(), AuthFlowError> {
            let session = self
                .current_session(CurrentSession {
                    token: input.session_token,
                })
                .await?;
            self.verify_second_factor_for_user(session.user.id, &input.code)
                .await?;
            self.storage
                .set_up(By::Session(session.session.id), SetUp::SecondFactorOff)
                .await
        }

        /// The second factor `code` is of.
        async fn verify_totp_for_user(
            &self,
            user_id: uuid::Uuid,
            code: &str,
        ) -> Result<uuid::Uuid, AuthFlowError> {
            let two_factor = self
                .storage
                .find_two_factor_by_user_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let secret = decrypt_secret(&self.config.secret, &two_factor.secret_ciphertext)
                .map_err(|_| AuthFlowError::InvalidCredentials)?;
            let totp = totp_from_encoded_secret(&secret)?;
            if totp
                .check_current(code)
                .map_err(|err| AuthFlowError::Internal(err.to_string()))?
            {
                Ok(two_factor.id)
            } else {
                Err(AuthFlowError::InvalidCredentials)
            }
        }

        async fn verify_second_factor_for_user(
            &self,
            user_id: uuid::Uuid,
            code: &str,
        ) -> Result<(), AuthFlowError> {
            let attempts = self
                .storage
                .increment_two_factor_attempts(user_id, crate::expiry::ago(TWO_FACTOR_WINDOW_SECS))
                .await?;
            if attempts > TWO_FACTOR_MAX_ATTEMPTS {
                return Err(AuthFlowError::PermissionDenied);
            }
            if self.verify_totp_for_user(user_id, code).await.is_ok() {
                self.storage.reset_two_factor_attempts(user_id).await?;
                return Ok(());
            }
            match self.verify_and_consume_backup_code(user_id, code).await {
                Ok(()) => {
                    self.storage.reset_two_factor_attempts(user_id).await?;
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }

        async fn verify_and_consume_backup_code(
            &self,
            user_id: uuid::Uuid,
            code: &str,
        ) -> Result<(), AuthFlowError> {
            let two_factor = self
                .storage
                .find_two_factor_by_user_id(user_id)
                .await?
                .ok_or(AuthFlowError::InvalidCredentials)?;
            let code_hash = hash_token(&self.config.secret, code);
            let mut codes = two_factor.backup_codes_hash;
            // Another sign-in may take a code in between: then what's left is
            // looked at again, and there are only so many to take.
            while let Some(had) = codes {
                let left = without(&had, &code_hash).ok_or(AuthFlowError::InvalidCredentials)?;
                let taken = self
                    .storage
                    .take_two_factor_backup_code(two_factor.id, &had, left);
                if taken.await? {
                    return Ok(());
                }
                let now = self.storage.find_two_factor_by_user_id(user_id).await?;
                codes = now
                    .filter(|now| now.id == two_factor.id)
                    .and_then(|now| now.backup_codes_hash);
            }
            Err(AuthFlowError::InvalidCredentials)
        }
    }

    /// The backup codes in `had`, a hash a line, without `code`; none: it
    /// isn't among them.
    #[allow(
        clippy::option_option,
        reason = "not there, and none left, are two answers"
    )]
    fn without(had: &str, code: &str) -> Option<Option<String>> {
        let codes = || had.lines().filter(|hash| !hash.is_empty());
        codes().find(|hash| *hash == code)?;
        let left: Vec<&str> = codes().filter(|hash| *hash != code).collect();
        Some((!left.is_empty()).then(|| left.join("\n")))
    }

    /// One backup code: lowercase alphanumerics, no separators.
    ///
    /// No dashes or spaces on purpose. The stored value is
    /// `hash_token(secret, code)` over exactly the string that was
    /// shown, so any prettifying here becomes a way for somebody to
    /// type a code that is right and have it rejected.
    fn backup_code() -> Result<String, AuthFlowError> {
        let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
        let code: String = token
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .take(BACKUP_CODE_LEN)
            .collect();
        if code.chars().count() < BACKUP_CODE_LEN {
            return Err(AuthFlowError::Internal(
                "backup code generation produced too few usable characters".into(),
            ));
        }
        Ok(code)
    }

    /// Ten characters of `[a-z0-9]` — about 51 bits, which is far more
    /// than the five-attempt window can be walked through.
    const BACKUP_CODE_LEN: usize = 10;

    fn totp_from_encoded_secret(secret: &str) -> Result<TOTP, AuthFlowError> {
        TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Encoded(secret.to_owned())
                .to_bytes()
                .map_err(|err| AuthFlowError::InvalidInput(err.to_string()))?,
            None,
            "architect-auth".into(),
        )
        .map_err(|err| AuthFlowError::InvalidInput(err.to_string()))
    }
}
