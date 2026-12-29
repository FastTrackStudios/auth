+++
title = "Security audit"
description = "Rules for production threat modeling and hardening review."
weight = 145
+++

# Security Audit

r[auth.security.threat-model]
The library MUST keep a reviewed threat model covering sessions, cookies,
OAuth state, token storage, passkeys, 2FA, organization permissions, API
keys, admin impersonation, and service-to-service RPC.

r[auth.security.guesses]
Wrong passwords and wrong mailed codes MUST be limited for one account from
one network, for one account from anywhere, and for one network at any
account, and no more MUST be checked when they come at once. The network
MUST be the one the server saw the call come from, never one named in the
request. An account that does not exist MUST be answered like one that does.
Sending a code MUST be limited by the network that asks for it first, and a
limit reached on passwords MUST NOT keep an account from signing in by a code
or resetting its password.

r[auth.security.sign-in-forms]
A page that signs in or makes an account MUST refuse a post the browser says
was sent from another site. A post that says nothing of where it comes from,
as a program's does, MUST be answered as before.

r[auth.security.admin-forms]
The forms of the admin pages MUST refuse such a post in the same way.

r[auth.security.own-forms]
So MUST every other form of this server's pages. What an app or a provider
sends (`/oauth2/...`, `/auth/...` calls and callbacks) isn't a form of a page.

r[auth.security.audit]
The production hardening audit MUST map identified threats to concrete
controls and evidence.

r[auth.security.hardening-checklist]
The audit MUST include a production hardening checklist for secrets,
cookies, rate limits, replay prevention, audit logging, dependency
review, and operational deployment settings.

r[auth.security.findings]
Critical audit findings MUST be treated as release-blocking and must have
linked issues before 1.0 completion.
