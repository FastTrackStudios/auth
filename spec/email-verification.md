+++
title = "Email verification"
description = "Rules for email verification tokens and verified state."
weight = 50
+++

# Email Verification

r[auth.verify.token-random]
Email verification values MUST be generated from cryptographically
secure randomness.

r[auth.verify.token-hash]
Only a hash of the verification value MUST be stored.

r[auth.verify.expiry]
Verification values MUST expire and expired values MUST fail without
marking an email verified.

r[auth.verify.single-use]
Verification values MUST be single-use.

r[auth.verify.identifier]
Verification records MUST include an identifier that scopes the value to
the intended user and purpose.

r[auth.verify.success]
Successful email verification MUST set `AuthUser.email_verified` to
true for the intended user.

r[auth.verify.address]
A mailed link MUST prove only the address it was sent to. Changing the
account's address MUST void the links sent before.

r[auth.verify.by-code]
Whoever is signed in to an account MUST be able to prove its address with a
code sent to it. Nothing in the account changes by that.

r[auth.verify.who]
A mailed link MUST prove an address only for a person signed in to the account
it is about.

r[auth.verify.first-proof]
Whoever comes in by mail to an account whose address isn't proven, and that has
other ways in, MUST be asked whether they set those up. Until they answered,
nobody is signed in, nothing is removed and the address isn't proven. Those they
know (shown by the account's password) stay; else they are removed together, with
every session and app device, the person's computers, the mark of the
organization those share and a second factor that was begun, in one step.
Organizations and who is in them stay. The question is answered once: a second
answer, in another window, MUST change nothing and sign nobody in. Coming in by one of those ways asks nothing and removes nothing. The page of a
password reset says what else is there and takes the same answer.

r[auth.verify.ways-in-take-turns]
Whatever changes how to get into an account (a linked account, a password, a
passkey, an API key, an agent, a second factor, an address, a number, a computer,
a yes to a device's code) MUST look at who asks for it, and write, while it holds
the account; so must whatever ends the account's sessions. A session MUST be made
the same way, with a look that what it is made for still holds: the way its
person came in is still the account's, the session it comes from stands, the
device's code is still approved.

r[auth.verify.ways-in-held]
Nothing MUST be able to write a way into an account, or a session, without
holding the account. A test MUST name whatever else changes such a record, with
the reason that it lets nobody in.

r[auth.verify.resend-throttle]
Verification resend commands SHOULD be rate-limited by identifier to
avoid email abuse.

r[auth.verify.change-email]
Changing a user's email MUST clear verified state unless the new email
is proven through a trusted identity provider or verification flow.

r[auth.verify.plugin-descriptor]
Email verification MUST be represented by an Architect auth plugin
descriptor with a stable id, upstream parity target, dependencies, and
capability names.

r[auth.verify.plugin-routes]
The email verification plugin descriptor MUST reference generated
command metadata for request-email-verification and verify-email
transport/OpenAPI exposure.
