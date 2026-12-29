//! The organization surface: one `#[auth_macros::service]` trait, both faces.
//!
//! Everything a relying party needs to answer "which orgs is this person
//! in, and what may they do there" — the orgs a session belongs to with
//! the caller's role in each, one org's members as people rather than
//! ids, and the writes that change either. The server mounts this over
//! vox and over HTTP from the same declaration; the clients are
//! generated with it.
//!
//! Every method takes the session `token` as its first argument. Over
//! HTTP that argument may ride `Authorization: Bearer …` instead of the
//! body — the generated router fills it in — so a browser keeps the
//! credential in a header exactly as a vox client keeps it in metadata.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{
    AuthAgentLink, AuthFlowError, AuthInvitation, AuthInviteLink, AuthMember, AuthOrganization,
    AuthUser,
};

/// A linked agent as the owner sees it: the link, and who it names.
///
/// The user is resolved server-side for the same reason
/// [`OrganizationMember`] carries one: a list of agent ids is not a
/// list anybody can act on.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct LinkedAgent {
    pub link: AuthAgentLink,
    pub agent_email: Option<String>,
    pub agent_name: Option<String>,
}

/// An organization together with the caller's membership in it.
///
/// Deliberately one object rather than two lists to join client-side:
/// the pair `(slug, role)` is the whole answer to "may this principal
/// act here", and splitting it invites a caller to read one without the
/// other.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct OrganizationBundle {
    pub organization: AuthOrganization,
    pub membership: AuthMember,
}

/// A membership with the person attached.
///
/// A member list that shows user ids is not a member list. The user is
/// resolved server-side so no caller has to fan out over the ids.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct OrganizationMember {
    pub member: AuthMember,
    pub user: AuthUser,
}

/// A freshly issued invitation and the one-time token that redeems it.
///
/// The token is returned once, here, and never readable again — the
/// invitation row stores a hash. Whoever calls `invite_member` is
/// responsible for delivering it.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct IssuedInvitation {
    pub invitation: AuthInvitation,
    pub token: String,
}

/// A freshly minted invite link and the token that redeems it.
///
/// Like [`IssuedInvitation`], the token is returned once and only its
/// hash is kept: the issuer's join page is `/join?token=<token>`.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct IssuedInviteLink {
    pub link: AuthInviteLink,
    pub token: String,
}

/// A link to mint: the org it admits into, the role it grants, and how
/// long and how often it works (`None`: no limit).
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct NewInviteLink {
    pub organization_id: Uuid,
    pub role: String,
    pub label: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_uses: Option<i32>,
}

/// What a new organization is called. The caller becomes its owner.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct NewOrganization {
    pub name: String,
    /// What relying parties key on: what an operator types, and what a
    /// deployment's own directories are named after. The id is
    /// meaningful only here.
    pub slug: String,
    pub logo: Option<String>,
    pub metadata_json: Option<String>,
}

/// Who to invite, and as what.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct Invite {
    pub organization_id: Uuid,
    pub email: String,
    pub role: String,
    /// `None` means a week from now. An invitation with no expiry is a
    /// standing key, and making the caller name one every time is how it
    /// ends up pasted as a far-future constant. A week survives a holiday.
    pub expires_at: Option<DateTime<Utc>>,
}

// r[impl auth.transport.vox-schema]
//
// `path = "auth"` rather than the default `organization`: everything this
// server serves lives under `/auth`, and a relying party already told
// "the auth surface is /auth" should not have to learn that one group of
// it sits somewhere else. The method names already carry the noun
// (`list-organizations`, `create-organization`), so the extra segment
// bought nothing — and `path` takes a single segment by design, so
// `auth/organization` would have meant nesting the router by hand at the
// mount site to say the same thing.
#[auth_macros::service(path = "auth")]
pub trait OrganizationService {
    /// Every org this session belongs to, with the caller's role in each.
    /// One call, one round trip, and a relying party needs no membership
    /// table of its own.
    #[http(path = "organization/list")]
    async fn list_organizations(
        &self,
        token: String,
    ) -> Result<Vec<OrganizationBundle>, AuthFlowError>;

    /// One org, if the caller is in it. A non-member gets the same answer
    /// as a missing org: membership is not something an outsider should
    /// be able to probe for.
    #[http(path = "organization/get")]
    async fn get_organization(
        &self,
        token: String,
        organization_id: Uuid,
    ) -> Result<OrganizationBundle, AuthFlowError>;

    /// Who is in an org — people, not ids. Any member may read it. The
    /// token may be a session or a first-party app's access token.
    #[http(path = "organization/members")]
    async fn list_members(
        &self,
        token: String,
        organization_id: Uuid,
    ) -> Result<Vec<OrganizationMember>, AuthFlowError>;

    /// Create an org; the caller becomes its owner. The token may be a
    /// session or a first-party app's access token (as at the members,
    /// invitation, invite-link and remove-member calls; every other write
    /// here takes a session).
    #[http(path = "organization/create")]
    async fn create_organization(
        &self,
        token: String,
        organization: NewOrganization,
    ) -> Result<OrganizationBundle, AuthFlowError>;

    /// Make one of the caller's orgs the session's active one.
    #[http(path = "organization/set-active")]
    async fn set_active_organization(
        &self,
        token: String,
        organization_id: Uuid,
    ) -> Result<(), AuthFlowError>;

    /// Issue an invitation. The returned token is shown once. Needs
    /// `invitation:create`; a session or a first-party app's access token.
    #[http(path = "organization/invite-member")]
    async fn invite_member(
        &self,
        token: String,
        invite: Invite,
    ) -> Result<IssuedInvitation, AuthFlowError>;

    /// Redeem an invitation as the signed-in caller, whoever was invited.
    /// A session or a first-party app's access token.
    #[http(path = "organization/accept-invitation")]
    async fn accept_invitation(
        &self,
        token: String,
        invitation_id: Uuid,
        invitation_token: String,
    ) -> Result<(), AuthFlowError>;

    /// Change a member's role.
    ///
    /// Promoting somebody to `owner` is half of handing an organization
    /// over; [`Self::leave_organization`] is the other half. Together
    /// they are a transfer: make them an owner, then stop being one.
    /// There is no single "transfer" verb, because two steps in this
    /// order mean the organization is never ownerless in between — and
    /// a verb that did both would have to invent an answer for the case
    /// where the second half fails.
    #[http(path = "organization/update-member-role")]
    async fn update_member_role(
        &self,
        token: String,
        organization_id: Uuid,
        user_id: Uuid,
        role: String,
    ) -> Result<AuthMember, AuthFlowError>;

    /// Remove somebody else. Needs `member:delete`; a session or a
    /// first-party app's access token.
    #[http(path = "organization/remove-member")]
    async fn remove_member(
        &self,
        token: String,
        organization_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), AuthFlowError>;

    /// Stop being a member yourself.
    ///
    /// Deliberately not the same call as [`Self::remove_member`]:
    /// removing somebody else needs permission over them, and nobody
    /// needs permission to leave a room. The last-owner rule applies to
    /// both, so an organization cannot be left ownerless — the final
    /// owner has to promote a successor before stepping out, which is
    /// exactly what makes the pair above a safe transfer.
    #[http(path = "organization/leave")]
    async fn leave_organization(
        &self,
        token: String,
        organization_id: Uuid,
    ) -> Result<(), AuthFlowError>;

    /// Rename an organization, or change its slug.
    ///
    /// Both optional and absent means "leave it alone", so renaming
    /// does not require restating the slug and risking a typo in the
    /// field nobody meant to touch.
    #[http(path = "organization/update")]
    async fn update_organization(
        &self,
        token: String,
        organization_id: Uuid,
        name: Option<String>,
        slug: Option<String>,
    ) -> Result<AuthOrganization, AuthFlowError>;

    /// What the caller has been invited to, anywhere.
    ///
    /// Scoped by the session's own address, so it needs no organization
    /// and grants no permission: you see invitations sent to you and
    /// nothing else. Without this an invitation exists only in the link
    /// it was mailed in — a lost link is a lost invitation, and no
    /// account page can show that something is waiting.
    #[http(path = "organization/my-invitations")]
    async fn list_my_invitations(
        &self,
        token: String,
    ) -> Result<Vec<AuthInvitation>, AuthFlowError>;

    /// Accept an invitation addressed to you, without its token.
    ///
    /// The counterpart to [`Self::accept_invitation`], which proves
    /// entitlement with the emailed secret. That is the right proof for
    /// a link — the token is all that separates its holder from a
    /// stranger — and the wrong one from an account page, where the
    /// person is signed in and holds no link.
    ///
    /// This proves it by address instead, which is strictly stronger:
    /// the token path never checks who the invitation names, so anyone
    /// with the link can take it. Here only the named person can. A
    /// session or a first-party app's access token.
    #[http(path = "organization/claim-invitation")]
    async fn claim_invitation(
        &self,
        token: String,
        invitation_id: Uuid,
    ) -> Result<(), AuthFlowError>;

    /// Let another account act wherever you can, up to `max_role`.
    ///
    /// For the assistant a person runs under its own account: it
    /// inherits the caller's memberships as they change, so joining an
    /// organization never needs a second invitation for the agent. The
    /// cap is `admin` or `member`; owner is never inheritable.
    /// `VerificationRequired` unless the person confirmed lately, on the
    /// account's own page.
    #[http(path = "organization/agents/link")]
    async fn link_agent(
        &self,
        token: String,
        agent_email: String,
        max_role: String,
    ) -> Result<AuthAgentLink, AuthFlowError>;

    /// Withdraw a link. Only its owner can, and the agent loses every
    /// inherited membership at once.
    #[http(path = "organization/agents/unlink")]
    async fn unlink_agent(&self, token: String, link_id: Uuid) -> Result<(), AuthFlowError>;

    /// The agents the caller has linked, with who they are.
    #[http(path = "organization/agents")]
    async fn list_agents(&self, token: String) -> Result<Vec<LinkedAgent>, AuthFlowError>;

    /// Mint a link that admits whoever follows it, as `link.role`. Needs
    /// `invitation:create` (a link is an invitation with the address
    /// left blank); a session or a first-party app's access token.
    #[http(path = "organization/invite-link")]
    async fn create_invite_link(
        &self,
        token: String,
        link: NewInviteLink,
    ) -> Result<IssuedInviteLink, AuthFlowError>;

    /// Join the org an invite link admits into, as the caller. Following
    /// a link into an org you are already in answers that membership. A
    /// session or a first-party app's access token.
    #[http(path = "organization/join")]
    async fn join_by_link(
        &self,
        token: String,
        link_token: String,
    ) -> Result<AuthMember, AuthFlowError>;
}
