+++
title = "App devices"
description = "Rules for an app's own devices on an account, each known by its key."
weight = 96
+++

# App devices

An app whose devices reach each other directly keeps a list of them on
the account: a name, a platform, a public key, a relay and when each was
last seen. The server introduces the devices; it carries nothing between
them, and each still proves its key to the others.

r[auth.app-devices.introduce]
A device's key MUST be put on an account only with an access token of a login
at most ten minutes old, together with the key's own proof. One login MUST
introduce at most one key per app, also after that key was removed. A key
introduced by another account's login MUST move to that account.

r[auth.app-devices.apps]
The access token MUST be of a first-party client whose configuration names the
app (`device_apps`). A session's own token, or another client's, MUST be
refused. An account MUST have at most 50 devices of an app.

r[auth.app-devices.address]
An account whose address isn't proven, or that has none, MUST be refused with
`permission_denied`: its person confirms the address first.

r[auth.app-devices.login]
A login is a person showing who they are: with a password, a passkey, a
provider, or a code or link sent to them, and with the second factor where
one is on. Its time MUST be recorded when it happens and carried unchanged
into every session it is refreshed into or traded for. A session with no
such record (an administrator acting as somebody, a guest, a device code's,
one made by an older server) MUST count as old.

r[auth.app-devices.proof]
Every call MUST carry an Ed25519 signature by the device's key over text
that names its purpose, this server, the called path, the app, the key, the
time and every argument. The server MUST refuse a time more than two
minutes from its own, and one that is not later than the last it accepted
from that key.

r[auth.app-devices.list]
A device on an account MUST be able to list that account's devices for the
same app with its key's proof alone. A key that is on no account MUST be
refused with `permission_denied`, and learn nothing more.

r[auth.app-devices.remove]
A device on an account MUST be able to remove any of the account's devices
for the same app, itself included. A removed key MUST be refused from then
on, until a login made after the removal introduces it. A login that was
there already, used or not, MUST NOT: whoever removes a device expects it to
stay away until its person signs in there again.

r[auth.app-devices.ended]
A device MUST be off the account for good once the login that introduced it
was ended or revoked, and this MUST be recorded on the device in the same
transaction: it doesn't depend on a session or a revocation record that is
cleaned up later. Ending every session of an account ends all its devices. A
session that is refreshed is not ended; its devices go with it. A login that
only ran out does not end a device. One whose session is missing before it
ran out counts as ended.

r[auth.app-devices.settle]
When the server starts it MUST record the ending of every device whose login
was ended while a server ran that doesn't know of these devices.

r[auth.app-devices.additions]
The tables MUST be recorded apart from the other migrations, so that a
server from before them starts on a database that has them.

## Going back to an older server

An older server runs on beside these tables and leaves them alone. What it
ends is recorded when the newer one starts again, from the session's state
and the sign-in's revocation record. The latter is kept for the lifetime of a
refresh token: after a longer time on an older server, empty
`auth_app_devices` before starting the newer one. Its devices then sign in
again.
