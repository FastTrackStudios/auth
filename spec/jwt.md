+++
title = "JWT"
description = "Rules for JWT issuing, verification, and rotation."
weight = 101
+++

# JWT

r[auth.jwt.sign]
JWT issuing MUST sign tokens `EdDSA` (Ed25519) with the key the issuer's key
ring says signs now, and include its key id (the RFC 7638 thumbprint of its
public JWK) in the header. Nothing is signed with a shared secret.

r[auth.jwt.verify]
JWT verification MUST validate the signature with the key the token's `kid`
names: a listed `EdDSA` key, or, while HS256 is accepted, a configured
shared-secret key.

r[auth.jwt.algorithms]
JWT verification MUST verify with the one algorithm of the key the `kid`
names (`EdDSA` for a ring key, HS256 for a shared-secret key) and refuse every
other: `none`, a shared-secret algorithm under a ring key's `kid` (a public
key used as an HMAC secret), an asymmetric one under a shared-secret `kid`.
HS256 MUST be refused once `accept_hs256` is off.

r[auth.jwt.claims]
JWT claims MUST include stable issuer, audience, subject user id, session id,
issued-at, expiry, and optional extra claims, all at the top level of the
payload. A token signed before the switch nests its extra claims under
`extra`; it MUST still read the same.

r[auth.jwt.vouched-claims]
An OIDC access token MUST carry `email` and `email_verified` when its scope
has `email`, and, when its client is an enabled `first_party` client, `orgs`:
`[{id, slug, role}]`, the organizations and roles `organization/list`
answers that token, as they are when it is minted. A third party's token MUST
NOT carry `orgs`. `issue_jwt` MUST refuse `orgs`, `email`, `email_verified`,
`cnf`, every registered claim and `extra`.

r[auth.jwt.expiry]
Expired JWTs MUST fail verification.

r[auth.jwt.issuer-audience]
JWT verification MUST enforce configured issuer and requested or default
audience.

r[auth.jwt.revoked-session]
Session-backed JWT verification MUST fail when the backing session is
revoked or expired.

r[auth.jwt.rotation]
The key ring MUST rotate on its own: a key signs for a fixed time (30 days);
its successor MUST be listed in the key set a fixed time (a day) before it
signs; a key that stopped signing MUST stay listed, and verify, until every
token it signed has expired (the session lifetime plus an hour), then leave
the set. The ring is kept in the issuer's storage sealed with the server
secret, changed with one conditional write, and an unreadable ring MUST fail
signing rather than be replaced.

r[auth.jwt.first-party-access]
The issuer MUST accept its own OIDC access token in place of a session token
at these calls only: `whoami`, `list_organizations`, `create_organization`,
`list_members`, `invite_member` (`create_invitation`), `create_invite_link`,
`remove_member`, `accept_invitation`, `claim_invitation` and `join_by_link`
(`redeem_invite_link`). Each keeps its own check on the account behind the
token, exactly as for a session: inviting and minting a link need
`invitation:create`, removing needs `member:delete`, the member list needs
membership, accepting needs the invitation's token, claiming needs the
invitation's address and joining needs a usable link. Every other
organization call (renaming, changing a role, leaving, deleting, teams,
roles, cancelling or listing invitations and links, setting the active
organization, linking agents) MUST take a session token. It accepts the
token only when it verifies with
the default audience, names an enabled client registered `first_party`
(`skip_consent` alone MUST NOT be enough: it is a consent convenience),
carries the `openid` scope, is an access token (`token_use: "access"`, which
only the code flow sets) and belongs to a sign-in (grant) the issuer made
and has not revoked. The refresh, issue, sign-out and device calls
MUST take a session token alone. `issue_jwt` MUST refuse the code flow's
claims (`client_id`, `token_use`, `grant`) and MUST NOT mint a token that
outlives its session.

r[auth.jwt.jwks]
The key set MUST publish every listed ring key as a public JWK (`kty` `OKP`,
`crv` `Ed25519`, `x`, `kid`, `alg` `EdDSA`, `use` `sig`) with which one signs,
and MUST NOT expose a private key or a shared signing secret.

r[auth.jwt.device-statement]
A device statement MUST be signed like an access token, with `typ`
`device-statement+jwt`, audience `fts-device` (which no access token has),
`token_use` `device`, the account (`sub`), its `orgs` as `organization/list`
answers it, and the device's Ed25519 key as `cnf.jwk`; it MUST be issued only
to a bearer that `organization/list` accepts (a session token or a
first-party access token), never on a cookie alone.

r[auth.jwt.plugin-descriptor]
The JWT plugin MUST declare its Better Auth lineage, session dependency, and
capabilities for signing, verification, issuer/audience enforcement, stable
claims, session backing, key rotation, and key-set metadata.

r[auth.jwt.plugin-routes]
The JWT plugin routes MUST be generated from the shared auth command catalog
so Rust, Axum, Vox, and OpenAPI expose the same operation ids and session
requirements.
