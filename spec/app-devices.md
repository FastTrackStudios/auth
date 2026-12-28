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
A device's key MUST be put on an account only with a token of a login at
most ten minutes old, from this server's own session or a first-party
client's access token, together with the key's own proof. One login MUST
introduce at most one key per app. A key introduced by another account's
login MUST move to that account.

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
on, until a new login introduces it.

r[auth.app-devices.ended]
A device MUST be off the account once the login that introduced it was
ended by its person or revoked. A login that only ran out does not end it.

r[auth.app-devices.additions]
The table MUST be recorded apart from the other migrations, so that a
server from before it starts on a database that has it.
