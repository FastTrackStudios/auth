//! An app's own devices on an account, and the logins behind them
//! (`auth_proto::app_device`), as statements on the database or within a
//! transaction of the caller's.
//!
//! What ends a session or a sign-in ends its devices in the same
//! transaction: nothing has to be found out later from records that may be
//! gone by then.

use auth_proto::app_device::{AuthAppDevice, AuthAppIntroduction, AuthLogin};
use chrono::{DateTime, Utc};
use sea_orm::sea_query::{Expr, IntoCondition, OnConflict};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DbErr, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;

use crate::backend_db::{
    AuthAppDeviceActiveModel, AuthAppDeviceColumn as Device, AuthAppDeviceEntity,
    AuthAppIntroductionActiveModel, AuthAppIntroductionColumn as Introduction,
    AuthAppIntroductionEntity, AuthLoginActiveModel, AuthLoginColumn as Login, AuthLoginEntity,
    AuthSessionActiveModel, AuthSessionColumn as Session, AuthSessionEntity,
};

/// How long a login and what it introduced are remembered: far longer than
/// it may introduce anything. One that is forgotten is old.
const REMEMBERED_SECONDS: i64 = 24 * 60 * 60;

/// The devices `which` are off their account from now on. Nothing is kept
/// of them but the key and when.
pub(super) async fn end<C: ConnectionTrait>(
    db: &C,
    which: impl IntoCondition + Send,
) -> Result<(), DbErr> {
    AuthAppDeviceEntity::update_many()
        .col_expr(Device::EndedAt, Expr::value(Some(Utc::now())))
        .col_expr(Device::Name, Expr::value(""))
        .col_expr(Device::RelayUrl, Expr::value(None::<String>))
        .filter(Device::EndedAt.is_null())
        .filter(which.into_condition())
        .exec(db)
        .await
        .map(|_| ())
}

/// The sessions `which` are ended, and `devices` with them.
pub(super) async fn end_sessions<C: ConnectionTrait>(
    db: &C,
    which: impl IntoCondition + Send,
    devices: impl IntoCondition + Send,
) -> Result<(), DbErr> {
    // The sessions first: whoever puts a device under one holds its row.
    AuthSessionEntity::update_many()
        .col_expr(Session::Active, Expr::value(false))
        .col_expr(Session::UpdatedAt, Expr::value(Utc::now()))
        .filter(which.into_condition())
        .exec(db)
        .await?;
    end(db, devices).await
}

/// The session `from` lives on as `to`: ended, but not by anybody, so its
/// devices and its login's record are `to`'s now.
pub(super) async fn renew_session<C: ConnectionTrait>(
    db: &C,
    from: Uuid,
    to: Uuid,
) -> Result<(), DbErr> {
    let old = held_session(db, from).await?;
    let Some(new) = AuthSessionEntity::find_by_id(to).one(db).await? else {
        return Ok(());
    };
    // Ended by its person meanwhile: nothing of it goes on.
    if let Some(old) = old.filter(|old| old.active) {
        carry_login(db, from, to, None).await?;
        AuthAppDeviceEntity::update_many()
            .col_expr(Device::SessionId, Expr::value(to))
            .col_expr(Device::LoginEndsAt, Expr::value(new.expires_at))
            .filter(Device::SessionId.eq(from))
            .filter(Device::EndedAt.is_null())
            .exec(db)
            .await?;
        let mut old: AuthSessionActiveModel = old.into();
        old.active = Set(false);
        old.updated_at = Set(Utc::now());
        old.update(db).await?;
    }
    Ok(())
}

/// The session, which nobody else changes before the transaction is over.
async fn held_session<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<Option<auth_db::AuthSessionModel>, DbErr> {
    let session = AuthSessionEntity::find_by_id(id).lock_exclusive();
    session.one(db).await
}

pub(super) async fn put_login<C: ConnectionTrait>(db: &C, login: AuthLogin) -> Result<(), DbErr> {
    let before = crate::expiry::expires_in(-REMEMBERED_SECONDS);
    AuthLoginEntity::delete_many()
        .filter(Login::At.lt(before))
        .exec(db)
        .await?;
    AuthAppIntroductionEntity::delete_many()
        .filter(Introduction::At.lt(before))
        .exec(db)
        .await?;
    let row = AuthLoginActiveModel {
        session_id: Set(login.session_id),
        login_id: Set(login.login_id),
        user_id: Set(login.user_id),
        sign_in: Set(login.sign_in),
        at: Set(login.at),
    };
    AuthLoginEntity::insert(row)
        .exec_without_returning(db)
        .await
        .map(|_| ())
}

/// The login of session `from` is `to`'s as well, made when it was. `from`
/// without one leaves `to` without one.
pub(super) async fn carry_login<C: ConnectionTrait>(
    db: &C,
    from: Uuid,
    to: Uuid,
    sign_in: Option<String>,
) -> Result<(), DbErr> {
    let Some(login) = AuthLoginEntity::find_by_id(from).one(db).await? else {
        return Ok(());
    };
    let login = AuthLogin::from(login);
    let carried = AuthLogin {
        session_id: to,
        sign_in: sign_in.or(login.sign_in),
        ..login
    };
    put_login(db, carried).await
}

/// `introduction.key` is its login's one key of the app. `false`: another
/// already is.
pub(super) async fn claim_introduction<C: ConnectionTrait>(
    db: &C,
    introduction: AuthAppIntroduction,
) -> Result<bool, DbErr> {
    let AuthAppIntroduction {
        id,
        app,
        login_id,
        user_id,
        key,
        at,
    } = introduction;
    let row = AuthAppIntroductionActiveModel {
        id: Set(id),
        app: Set(app.clone()),
        login_id: Set(login_id),
        user_id: Set(user_id),
        key: Set(key.clone()),
        at: Set(at),
    };
    let first = OnConflict::columns([Introduction::LoginId, Introduction::App])
        .do_nothing()
        .to_owned();
    AuthAppIntroductionEntity::insert(row)
        .on_conflict(first)
        .exec_without_returning(db)
        .await?;
    let held = AuthAppIntroductionEntity::find()
        .filter(Introduction::App.eq(app))
        .filter(Introduction::LoginId.eq(login_id))
        .one(db)
        .await?;
    Ok(held.is_some_and(|held| held.key == key))
}

/// See [`crate::AuthStorage::put_app_device`].
pub(super) async fn put<C: ConnectionTrait>(
    db: &C,
    device: AuthAppDevice,
    login_at: DateTime<Utc>,
) -> Result<bool, DbErr> {
    let session = held_session(db, device.session_id).await?;
    if !session.is_some_and(|session| session.active) {
        return Ok(false);
    }
    let held = AuthAppDeviceEntity::find()
        .filter(Device::App.eq(&device.app))
        .filter(Device::Key.eq(&device.key))
        .lock_exclusive()
        .all(db)
        .await?;
    let refused = held.into_iter().map(AuthAppDevice::from).any(|held| {
        held.proved_at >= device.proved_at || held.taken_off_since(device.user_id, login_at)
    });
    if refused {
        return Ok(false);
    }
    let elsewhere = Condition::all()
        .add(Device::App.eq(&device.app))
        .add(Device::Key.eq(&device.key))
        .add(Device::UserId.ne(device.user_id));
    end(db, elsewhere).await?;
    let row = AuthAppDeviceActiveModel {
        id: Set(device.id),
        user_id: Set(device.user_id),
        app: Set(device.app),
        key: Set(device.key),
        name: Set(device.name),
        platform: Set(device.platform),
        relay_url: Set(device.relay_url),
        session_id: Set(device.session_id),
        login_ends_at: Set(device.login_ends_at),
        sign_in: Set(device.sign_in),
        proved_at: Set(device.proved_at),
        created_at: Set(device.created_at),
        last_seen_at: Set(device.last_seen_at),
        ended_at: Set(None),
    };
    let instead = OnConflict::columns([Device::App, Device::Key, Device::UserId])
        .update_columns([
            Device::Name,
            Device::Platform,
            Device::RelayUrl,
            Device::SessionId,
            Device::LoginEndsAt,
            Device::SignIn,
            Device::ProvedAt,
            Device::CreatedAt,
            Device::LastSeenAt,
            Device::EndedAt,
        ])
        .to_owned();
    AuthAppDeviceEntity::insert(row)
        .on_conflict(instead)
        .exec_without_returning(db)
        .await
        .map(|_| true)
}

/// See [`crate::AuthStorage::prove_app_device`].
pub(super) async fn prove<C: ConnectionTrait>(
    db: &C,
    app: &str,
    key: &str,
    at: i64,
) -> Result<bool, DbErr> {
    let proved = AuthAppDeviceEntity::update_many()
        .col_expr(Device::ProvedAt, Expr::value(at))
        .col_expr(Device::LastSeenAt, Expr::value(Utc::now()))
        .filter(Device::App.eq(app))
        .filter(Device::Key.eq(key))
        .filter(Device::EndedAt.is_null())
        .filter(Device::ProvedAt.lt(at))
        .exec(db)
        .await?;
    Ok(proved.rows_affected > 0)
}

/// Everything here that is about the account, which is being deleted.
pub(super) async fn delete_of_user<C: ConnectionTrait>(db: &C, user_id: Uuid) -> Result<(), DbErr> {
    AuthAppDeviceEntity::delete_many()
        .filter(Device::UserId.eq(user_id))
        .exec(db)
        .await?;
    AuthLoginEntity::delete_many()
        .filter(Login::UserId.eq(user_id))
        .exec(db)
        .await?;
    AuthAppIntroductionEntity::delete_many()
        .filter(Introduction::UserId.eq(user_id))
        .exec(db)
        .await
        .map(|_| ())
}

/// A key's device rows or an account's, oldest first.
pub(super) async fn rows<C: ConnectionTrait>(
    db: &C,
    which: impl IntoCondition + Send,
) -> Result<Vec<AuthAppDevice>, DbErr> {
    let rows = AuthAppDeviceEntity::find()
        .filter(which.into_condition())
        .order_by_asc(Device::CreatedAt)
        .all(db)
        .await?;
    Ok(rows.into_iter().map(AuthAppDevice::from).collect())
}
