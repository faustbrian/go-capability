# Changelog

## Unreleased

- Add `UserAnonymizeContributor` and `UserAnonymizeMigrationSource`, the
  capability/postgres consumer of identity anonymization. It revokes every
  still-usable grant (unused, issued or reserved) of the anonymized user in
  bounded batches under the kernel's consumer admission, even under a legal
  hold, since revocation erases nothing; replay evidence, consumed history,
  other users and anonymous grants are kept. Its sole signed acknowledgement
  is applied when it revoked a grant and not-applicable otherwise, is
  immutable, and is read back by `ReadUserAnonymizeCapabilityCompletion`.
  The migration adds the checkpoint table and builds the usable-subject index
  concurrently.

- Prepare the original MFA child for the identity/oauth MFA challenge
  (`PrepareOAuthMFAContinuation`). The challenge runs under the original
  anonymous browser flow; its record is the signin command it follows, which
  is also the child's signed correlation. Other anonymous issuance profiles
  stay closed, and preparation grants no authentication, factor completion or
  session authority.

- Add `Issuer.PrepareSSOBreakGlassUntil`, which signs a break-glass recovery
  grant with a caller-shortened whole-second UTC expiry after issuance and at
  most fifteen minutes after it. `PrepareSSOBreakGlass` still signs exactly
  fifteen minutes. Restoration and consumption accept any lifetime within that
  bound and still refuse a longer one. The go-identity kernel must accept the same bound
  before a shortened grant can stage through its break-glass issue profile.

- Issue and consume the signed-in One Tap link grant under its own purpose,
  `identity.oauth.onetap-link-callback`. A link start (schema
  `oauth-onetap-start-link-v1`) scopes the grant to its user and flow, and
  `PrepareOneTapLinkCallbackConsumption` reauthenticates it. Neither the
  sign-in nor the link grant is accepted for the other.

- Admit the anonymous phone SMS-code signin origin to MFA continuation child
  preparation. Its exact operation, native schema and browser stay bound in
  encrypted custody; other primary origins cannot restore or reuse the child.

- Add a narrow current-address email-change consumption preparation bridge,
  preserving original verified-address versions, candidate intent, envelope,
  exclusive expiry and replay identity through the existing one-use owner.

- Retire and confirm exact original One Tap callback grants inside the registered
  native retirement Work, using the existing one-use row owner without proof
  renewal, new storage or terminal cascade acknowledgement.

- Add a separate opt-in concurrent index for retained email-code password-reset
  origins. Existing capability/reset ledgers and one-use behavior are unchanged.

- Authenticate the original hidden capability from sealed email-code reset
  input/generated custody through the existing consumption owner. Preserve
  original replay identity, expiry and joint code/browser custody without
  enabling native execution, reserving a use or replacing ordinary reset.

- Prepare the original hidden email-code password-reset grant for the exact
  selected anonymous OTP request through the existing recipient, encrypted
  custody and recovery owners. Keep ordinary reset separate; native eligibility,
  code/password/session effects and Kernel preparation remain downstream.

- Prepare the native password owner's original short, non-bearer required-change
  child and exact consumption through existing durable issuance, encrypted
  preparation and one-use owners. Preserve all original scope and retry custody;
  no ordinary session, reset/MFA relabel or new capability engine is introduced.

- Accept exact provider-bound SSO domain challenge consumption with the native
  selected provider ID/version pair. Preserve legacy six-caveat domain-only
  proofs and reject partial, foreign, missing or additional bindings.

- Authenticate the original deletion confirmation in the same native capability
  owner, retaining its command, purpose, scope, exclusive expiry and replay
  identity before transactional pending-deletion consumption.

- Read exact expired MagicLink issuance as opaque historical metadata without
  returning a usable grant, renewing expiry or consuming a use.

- Authenticate the original selected-generation SSO domain challenge for the
  exact organization proof command. Preserve its immutable claim, signed scope,
  deadline and replay identity without consuming or renewing it during preparation.

- Reserve administrative MFA recovery issuance for the explicit native preparation
  method. Supersede unused predecessors in the existing one-use ledger when the host
  explicitly selects the forward-only recovery supersession migrations.

- Authenticate the unused original session-bearer issuance authorization for
  its exact self-user issue command, signed capsule digest and original command.
  Preserve retained replay identity and the exclusive one-minute deadline;
  preparation does not reserve, consume or issue a session bearer.

- Sign the original command as the grant origin for keyed SSO break-glass
  issuance. Keep the exact original request binding for retained custody, and
  resolve an interrupted issuance only when the original grant, replay
  identity and command origin are all absent.

- Prepare one magic-link consume grant for the exact anonymous CAPTCHA
  request schema. Preserve the selected original through encrypted custody;
  the native workflow still owns CAPTCHA, eligibility and commitment.

- Issue the original single-use callback grant only for its selected
  authenticated OAuth reauthentication start. Bind its original scope,
  deadline and signed RP context through preparation and persistence.

- Verify and prepare the original callback grant for the exact authenticated
  OAuth reauthentication start. Keep its one-use scope, retained replay key
  and original exclusive expiry. Preparation does not reserve or consume it.

- Verify the original MFA continuation child for exact trusted-device use.
  Keep the original purpose, scope, exclusive expiry and replay identity.

- Offer a separate concurrent index to find retained original phone password
  reset requests by account. Default and existing optional histories remain
  unchanged; the index grants no reset or erasure authority.

- Offer a separate concurrent index to find retained original magic-link
  delivery commands by tenant and subject, including superseded and terminal
  grants. Default and reset-specific migration histories remain unchanged.

- Offer a separate concurrent index to find original email-reset delivery
  commands by account, including retained terminal grants. Default migration
  history, issuance and consumption remain unchanged.

- Prepare a single email-reset grant for the exact anonymous CAPTCHA reset
  request schema. Preserve the original schema and verified recipient in
  encrypted custody; the native workflow still owns CAPTCHA, recipient
  authorization and the transaction. Classic reset and phone are unchanged.

- Prepare native privacy-export download consumption through the existing
  authenticated current-issued reader and root exact-claim authorizer. Retain
  original replay identity and exclusive expiry without mutations or proof
  transfer. A native variant completes only ID/window from that same read when
  all artifact, session and server expectations are independently supplied.
  Current native authority and atomic one-use effects remain separate; no
  schema, query or archive-I/O change is introduced.

- Prepare one original native privacy-export download grant with its trusted
  canonical ID and complete artifact/session claims. Rotate only unused
  predecessors for the exact tenant, subject and export across fresh sessions
  and publication generations in the original coordinator transaction. Retain
  used/terminal recovery evidence and deny superseded grants at existing
  current-issued/one-use boundaries. Forward migrations 006–008 expand the
  existing constraint and add a concurrent partial candidate index; no download
  consumption profile or public download is enabled.

- Prepare original one-use session-transfer proofs for the exact self-user
  source command and authenticate unused durable originals before target use.
  Bind source session/family versions, exact HTTPS target audience/origin and
  cookie policy with a separate signed digest and an exclusive three-minute
  deadline. Generic issuance cannot borrow the transfer purpose. Preparation
  does not stage, reserve, consume or mutate sessions; the existing participant
  retains atomic consumption and recovery. No migration or dependency changes.

- Validate an issued, unused private OAuth session-token proof against its
  original issuing command, exact signed scope, and one-minute deadline.
  Keep the original replay-key version without reserving or consuming it.

- Read exact issued, unused SSO emergency-recovery origins through a dedicated
  authenticated scope check and existing indexed issuance provenance. Preserve
  retained replay metadata and strict original time; generic readers reject the
  recovery purpose. Inspection grants no reservation, consumption or session.

- Prepare one signed SSO emergency-recovery grant for the named recipient,
  exact organization and enforcement revision. Its dedicated purpose is
  unavailable through generic issuers; restoring custody cannot disclose the
  credential again. Preparation does not authorize or deliver recovery access.

- Confirm that an exact original OAuth proxy grant is already terminal
  without locking or mutating it, within its native retirement Work.

- Retire the exact unused OAuth proxy grant in native retirement Apply by
  its original issuance locator, conserving terminal and reservation evidence.

- Prepare one original proxy-forward state grant through the existing issuer
  only for the closed anonymous native proxy-start profile. Bind the canonical
  transaction, start-command correlation, exact signed digest caveat and
  five-minute maximum validity; preserve original signed custody and retained
  replay identity through checkpoints and restoration. Other issuance channels
  cannot borrow the proxy purpose. No dependency, storage, replay owner or
  callback-authority change is introduced.

- Reauthenticate original OAuth proxy-forward state through
  `PrepareOAuthProxyForwardConsumption` for the exact anonymous native callback,
  canonical initiating command and signed binding digest. Preserve original
  one-use proof custody, retained replay identity and the exclusive five-minute
  deadline without signing, SQL, transfer, reservation or consumption. The
  existing Participant remains the durable reservation and recovery owner;
  no issuance, dependency, storage or provider authority is introduced.

- Reauthenticate original One Tap callback grants with
  `PrepareOneTapCallbackConsumption` for the exact anonymous native start and
  command correlation. Preserve signed scope, one-use envelope, retained replay
  identity and exclusive five-minute deadline without signing, transfer,
  reservation or consumption. Authenticated original native binding custody and
  later durable Participant comparison remain required; no new SQL, participant,
  dependency or storage is introduced.

- Prepare one original One Tap callback grant for the exact anonymous native
  start schema and service-account actor. Bind the original flow as subject
  and resource, tenant, correlation, configured audience and five-minute
  maximum validity; preserve signed custody and replay identity through
  encrypted checkpoints. Other commands cannot borrow its callback purpose.
  No callback authority, dependency, migration or storage change is added.

- Recover the exact original SP-generated SAML logout RelayState issuance using
  the existing fenced absence proof. A retained original-command, capability or
  replay identity remains unknown; other issuance profiles retain their rules.
  No storage, migration or dependency change is required.

- Issue and reauthenticate original SP-generated SAML logout RelayState through
  `PrepareSSOSAMLLogoutRelayConsumption` for the exact self-user remote issue
  command. Require a distinct canonical local-command correlation and preserve
  the settle purpose, user, tenant, issue record, signed correlation,
  retained replay identity and exclusive five-minute deadline without signing
  or consuming during preparation. Native logout authentication and atomic
  reservation remain separate; no dependency or storage change is required.

- Recover the exact unsolicited SAML arrival's confirmation issuance using
  fenced absence. Conflicting original, capability or replay evidence remains
  unknown; other issuance profiles keep their existing rules.

- Reauthenticate the exact pending unsolicited SAML confirmation proof.
  Preserve its original signed recipient, record, replay key and deadline;
  browser verification and the atomic one-use mutation remain native concerns.

- Issue and prepare consumption of the original SP-initiated SAML RelayState
  grant only for exact native browser custody. Preserve separate ACS purpose,
  single-use identity, and the original five-minute maximum lifetime.

- Reauthenticate original enterprise OAuth2 callback-state proofs through
  `PrepareSSOOAuth2SigninConsumption` for the exact anonymous OAuth2 start.
  Preserve signed purpose, tenant, flow, transaction, correlation, one-use
  envelope, retained replay identity and strict original expiry without
  reissuing or consuming state. OIDC/social/member-link profiles remain
  separate; native callback admission, RP checks and atomic reservation remain
  composition requirements. No dependency, storage or migration is added.

- Prepare one original enterprise OAuth2 callback-state grant for the exact
  anonymous `identity.sso.signin-start.oauth2-v1` schema. Preserve its original
  flow, actor, tenant, command, correlation, signed bytes, replay metadata and
  expiry through encrypted recovery, without OIDC/social/member-link fallback
  or callback-consumption authority. No dependency or storage change is needed.

- Support the exact member-bound enterprise OIDC explicit-link start schema
  through original callback-state issuance and separate
  `PrepareSSOOIDCExplicitLinkConsumption`. Require the self-user actor and no
  anonymous flow; preserve signed consent, original replay keys and expiry.
  Anonymous sign-in preparation stays anonymous-only. No dependency pin,
  storage, migration or participant change is required; native consent,
  session/policy checks and atomic consumption remain separate.

- Reauthenticate original enterprise OIDC callback-state proofs against the
  exact anonymous SSO start binding and retained replay key. Preserve the
  original envelope, transaction, correlation and expiry without granting
  callback authority or consuming state. Native enterprise callback admission
  and signed RP/browser checks remain separate composition requirements.

- Prepare one original enterprise OIDC callback-state grant for the exact SSO
  start command. Bind the original tenant, pre-auth flow, transaction and
  correlation; checkpoint restoration preserves the first expiry. This does
  not enable callback consumption or issue a session.

- Adopt the identity owner's prepared-link terminal erasure and validation
  migrations in native composition. Replay retains the original exchange and
  claim generations, not temporary provider-response ciphertext.

- Expose defensive original grants from prepared or locally restored issuance
  without repeating remote verification under native transaction locks. Preserve
  signed payloads, envelope identity and proof-transfer lifetime; projection
  supplies no fresh validity, revocation or native authorization decision.

- Reauthenticate original RP callback-state proofs through the existing issuer
  with their exact user/pre-auth subject, transaction and retained replay-key
  version. Preparation is non-consuming and grants no exchange or link authority;
  native current admission and atomic participant consumption remain required.

- Prepare one original OAuth callback-state grant for the exact native RP link
  and anonymous sign-in starts. Bind its actual user or pre-auth flow and RP
  transaction, limit original validity to ten minutes, and preserve encrypted
  checkpoint identity and expiry without a user override or final link grant.

- Prove the native prepared account-link consumer with original OAuth state and
  a separately issued final link grant. Actual issuance/consumption, account,
  audit and lifecycle owners share the existing coordinator; rollback releases
  both inputs and uncertain exchange never permits another attempt. Provider,
  session and risk authority remain explicit other-owner test boundaries.

- Prepare consumption of an already-issued canonical explicit self-account-link
  proof under configured verification and retained replay keys. Preserve the
  exact signed intent, envelope and expiry; the existing native participant
  consumes with the account mutation in the sole identity transaction. This
  adds no storage migration, OAuth exchange or post-exchange issuance authority.

- Reconcile original single-grant organization invitation-send issuance as
  not committed only when the exact capability, replay identity and originating
  command are absent under the existing coordinator recovery fence. Preserve
  inviter/recipient scope and original expiry; retained evidence and other
  issuance profiles remain conservative. No new storage or migration is added.

- Prepare the original MFA child for the explicitly selected native passkey
  assertion profile. Bind its self-user command, signed primary correlation,
  tenant and encrypted restoration without broadening anonymous primary APIs
  or granting authentication, factor completion or session authority.

- Reconcile unknown native anonymous-upgrade issuance as not committed only
  when its exact single-grant preparation profile has no original capability,
  replay identity or originating-command row under the coordinator recovery
  fence. Retained or conflicting evidence remains conservative; original proof
  identity and expiry are unchanged, without a new store or migration.

- Use the patched Go 1.27.4 verification toolchain for GO-2026-6859 in
  `net/http` and the earlier GO-2026-6809 in `crypto/x509`; consumers must
  also use a patched Go build toolchain.

- Prepare exact original anonymous-upgrade proof consumption, binding the guest,
  permanent target, both sessions, source version, merge and remember profile.
  Preserve original envelope, replay identity and signed expiry within the guest
  lifetime. This grants no credential/session authority and adds no migration;
  existing native owners and the sole coordinator retain atomic consumption.

- Admit the exact anonymous phone-password-signin origin for original MFA child
  issuance. Preserve its browser, operation/schema and encrypted restoration
  binding; other primary origins and known-user overrides cannot select it.
  This adds no authentication or session authority and needs no migration.

- Prepare canonical phone-password-reset capability consumption directly from
  the exact sealed joint input or generated command. Preserve original replay
  key, envelope, absolute expiry and password/SMS/TOTP/browser custody without
  converting the phone profile into emailed reset. Existing user-bound issuance
  and coordinator-only one-use storage remain the owners; no migration is needed.

- Admit the exact username-signin origin for original MFA child issuance.
  Preserve its distinct command/schema and encrypted restoration binding;
  password and magic-link preparations cannot be restored as username signin.
  This adds no authentication or session authority and needs no migration.

- Permit the exact username-signup origin to prepare a registration-verification
  grant without relabeling its command. Preserve existing password origins and
  deny mixed schemas or ordinary anonymous subject overrides; the native kernel
  still owns same-transaction identity creation and issuance.

- Prepare original organization-invitation proof consumption with exact signed
  recipient, organization, role and identifier-version scope. Preserve original
  envelope, expiry and retained replay identity without consuming or granting
  membership; native invitation transaction admission remains separately owned.

- Preserve separately consumed registration-verification parent custody for
  explicitly selected TOTP challenges. Protected completion repeats original
  grant and committed-history checks without consuming the parent again.

- Expose exact-target verification-grant retirement only within the original
  kernel-prepared email-removal Apply. Preserve reserved/consumed provenance
  and deny live unclassified legacy grants rather than guessing their target.

- Use supported secret-envelope v2 for original issuance preparation, preserving
  provider/entropy diagnostic containment and existing ciphertext/key formats.
  Public byte-key configuration and sole-transaction custody stay unchanged.

- Make native framing bounds explicit at count, length, index and expiry
  conversions. Preserve original encrypted preparation and replay-HMAC bytes;
  larger custom cryptographic limits do not expand the native token frame.

- Reject original issuance preparation when its final successful authority
  lookup returns after cancellation or the preparation deadline. Return the
  typed context error and destroy every acquired proof instead of retaining
  transferable custody. Later transactional authorization remains separate.

- Adopt the capability-v2 engine in the independently versioned optional
  `go-capability/postgres/identity` module. Its physical directory precedes
  any module-local major version, not the root engine's `/v2`. Require a
  trusted configured cryptographic issuer for original
  issuance and verification without changing `cap1` bytes or coordinator replay
  history. Root-store legacy issuer migration remains separate from this ledger.

- Add opt-in authenticated verification-target retention with forward migration
  005; default issuance remains unchanged. This supplies exact-address removal
  storage without guessing targets in populated history. Revoked unused original
  reservations preserve noncommit recovery and terminal reconciliation without
  reactivation. Complete public removal orchestration remains required.

- Prepare exact native primary-email-change consumption without rewriting signed
  identifier purpose or retained replay custody. Verification-only/signup proofs
  cannot select it; the existing managed-family fence applies to both closed
  confirmation actions, and the sole identity transaction still owns all effects.

- Check selected email resend cooldown against actual committed family issuance
  creation time under the protected native transaction, never signed proof time.
  Missing family history and unavailable authority deny without another store.

- Add explicitly selected management mailbox supersession using the existing
  one-use family/recovery rows. The signed family conserves issuer, audience,
  tenant, recipient, identifier and confirmation action across fresh requests;
  malformed or substituted families deny. Older unused selected grants are
  invalidated only with committed replacement issuance. Install forward migration
  004 after 003; signup and unselected management shapes remain unchanged.

- Prepare original managed-email verification consumption under its distinct
  native schema. Reject signup/change aliases and preserve signed intent,
  envelope, expiry and retained replay-key identity. Preparation grants no
  mutation authority; existing transactional reservation/finalization owns use.

- Admit the closed anonymous password-signin origin for original MFA child
  issuance. Preserve the exact child ID, scope, expiry and encrypted custody;
  wrong schemas, authenticated-subject overrides and other operations deny.
  Protected password provenance and final MFA completion remain native owners.

- Keep prospective signup resends in the original mailbox/browser/policy
  supersession family despite newly prepared account IDs. Each token's full
  creation digest remains signed and independently checked at consumption;
  existing-recipient scope bytes are unchanged. Expire previously issued
  experimental prospective grants before adopting the corrected v2 family.

- Recover exact consumed magic-link parent provenance from an authenticated
  original MFA child without retaining or resubmitting the primary bearer.
  Match original command custody and the complete canonical reconstructed
  payload; preserve request identity and signed times without consumption or
  lifetime renewal. This is historical metadata, not factor/session authority.

- Prepare consumption of the exact original MFA child for closed anonymous
  factor-completion operations. Preserve signed purpose, envelope, expiry and
  retained replay identity; reject foreign profiles and scope/issuer overrides.
  Preparation does not verify a factor, consume a token or authorize a session.

- Add original MFA continuation issuance for the closed anonymous magic-link
  consumption profile. Preserve the challenge ID and exact encrypted retry
  custody; reject retargeting or lifetime expansion. Issuance is not completed
  MFA or session authority and still requires the kernel's protected staging.

- Preserve explicitly selected cryptographic limits when validating issued
  metadata, persisting payloads and restoring encrypted preparation custody.
  A profile admitted by its signer no longer fails an unrelated default
  caveat-count policy; narrower selected verification policies still deny.

- Add issuer-owned prospective signup-by-link custody with frozen creation and
  mailbox-policy binding, original encrypted restoration and distinct resend
  scope. Existing-recipient preparation rejects the prospective marker. Staging
  requires the kernel's native unused-recipient fence; request-time issuance
  creates no account or verification and does not authorize consumption.

- Use the public `signup-if-allowed` intent for magic-link supersession scopes;
  reject the noncontractual signup alias and keep signin scopes unchanged.

- Add bounded, opaque magic-link resend scope projection over the exact original
  browser flow and recipient. Replacement token IDs, times and observed authority
  versions do not change that scope. Projection alone grants no authorization;
  atomic supersession and workflow composition remain required separately.

- Add optional signed magic-link supersession metadata and a native transaction
  fence. New selected issuance invalidates earlier unused links in the same
  exact scope without erasing reserved command/generation recovery. Consumption
  serializes on that scope before row locks and rejects superseded evidence.
  Install migration 003 and acquire the native feature fence before account,
  factor or browser locks; legacy unselected scopes retain their interpretation.

- Authenticate original magic-link supersession status with complete signed
  issuance provenance in one primary read. Inspection denies invalidated links,
  while historical origin and recovery custody remain available. Foreign stored
  scopes and cancelled/unavailable reads expose no status or grant metadata.

- Prepare original magic-link consumption for the exact anonymous login command
  without rewriting its signed recipient or identifier scope. Preserve the
  authenticated envelope, exclusive expiry and retained replay-key version;
  reject foreign, reusable or terminal proof custody. Native login/session
  admission and atomic persistence remain required separately.

- Prepare one verified-email magic-link grant under its original anonymous
  request with a distinct kernel recipient fence and encrypted-custody binding.
  Preserve original bytes across retries/restoration without renewed disclosure;
  reset and signup profiles remain separate. Complete passwordless login and
  supersession/session composition remain workflow-owned.

- Reconcile absent native reset-request issuance under the original coordinator
  recovery fence only when grant, replay and originating-command identities are
  all absent. Conflicting rows remain unknown; ordinary/signup missing-evidence
  recovery retains its existing conservative behavior.

- Accept the original raw-input reset command when preparing consumption, so
  workflows can reserve the unchanged proof before authorized password hashing.
  Generated-command preparation retains the same scope and replay identity.

- Prepare one existing-recipient password-reset grant under the unchanged
  anonymous request, independently of signup selection. Bind that recipient in
  encrypted preparation custody, native issuance and recovery; ordinary/signup
  custody remains unchanged. Requires the reset-recipient kernel contract.
  Current recovery-factor policy and complete password/session effects remain
  owned by the password workflow.

- Prepare password-reset consumption from the exact paired original command,
  using configured proof verification and the trusted retained issuance replay
  key. Preserve original expiry and envelope without signing, transferring or
  consuming custody. Requires the reset-capable identity command contract;
  recovery eligibility and atomic password/session effects remain workflow-owned.

- Add purpose-explicit original issuance lookup and read-only issued-proof
  inspection for reset and other one-use workflows. Preserve original command,
  envelope and retained replay-key version; inspection never reserves, consumes
  or renews a proof. Registration readers retain their closed profile. Workflow
  scope and current account/factor/risk checks remain separately required.

- Validate original registration proofs without reservation or consumption.
  Require issued, unused, primary-unexpired state alongside authenticated
  provenance. Terminal or reserved proofs deny without sensitive projections;
  historical origin lookup remains available and does not imply usable authority.

- Add read-only anonymous registration confirmation consumption preparation.
  Match the current native email action and exact signed identifier while
  preserving the original identifier-verification purpose, envelope, expiry
  and replay version. Recheck configured crypto and reject session-profile
  substitution; durable matching and atomic mutation/use remain kernel-owned.

- Add bounded read-only registration-origin lookup from the authenticated
  opaque proof and exact original issuance. Preserve original replay-key
  versions across rotation and deny missing or mismatched evidence without
  consuming or renewing credentials. Existing APIs and storage remain compatible;
  current identity admission and atomic email confirmation remain separate.

- Add encrypted original-issuance checkpoints with bounded local verification
  and original command/generation/plan binding. Checkpointing transfers proof
  custody once; restoration permits transaction staging, never repeat delivery
  or replacement signing. Retained envelope, verification and replay keys are
  required for recovery. Existing issuance and transfer APIs remain supported.

- Add anonymous password-signup verification issuance for the exact new user
  registered in the same protected transaction. Preserve the original flow,
  command, fingerprint and generation while freezing the prospective token
  subject. Existing user-bound issuance and consumption stay unchanged. Adopt
  the matching kernel contract; old decoders cannot reconcile new signup plans.
  Complete password/email workflow orchestration and release gates stay pending.

- Add privacy-export consumption preparation that reauthenticates the original
  opaque proof and derives retained-key replay metadata without renewal or
  custody transfer. Another valid signed envelope cannot replace that proof.
  Adopt the additive identity privacy contract; legacy storage and identifier
  behavior remain compatible. Complete protected export admission stays pending.

- Add read-only identifier consumption preparation using configured proof
  verification and the retained original replay-key version. Consumers no
  longer derive replay digests; exact envelope matching prevents substitution.
  Durable reservation and atomic consumption remain coordinator-owned.

- Pin the native encrypted delivery adapters for original-issuance composition.
  Native worker processing preserves the original signed credential and erases
  terminal ciphertext; complete identity workflows and release gates remain
  pending.

- Add original subject-bound signed-token preparation with independent keyed
  replay identity and coordinator-only absent-to-issued persistence. A forward
  migration retains origin separately from consuming commands while preserving
  historical rows. Exact command replay does not resign; conflicting inserts
  never update or resurrect state. Prepared proof transfer is reveal-once
  encrypted-delivery admission, not synchronous disclosure or a commit receipt.
  Complete workflows, revocation/cleanup and release verification remain pending.

- Add coordinator-only provisional consumption and terminal finalization with
  exact current-generation binding and exclusive primary expiry checked after
  row-lock acquisition. Rollback restores unused custody; duplicate use and
  terminal-state reactivation conflict. Adopt the committed execution-handle
  dependency without changing installed migration bytes or the legacy store.
  This supersedes the prior unfinished consumption/finalization note below;
  issuance and complete authorized domain composition remain unfinished.

- Preserve the consumed authorization contracts when an application already
  requires the released v1.1.0 API by pinning the additive source above that
  release in Go's minimal version selection order.

- Add an optional identity Coordinator participant with durable exact-input
  reservation, predecessor-generation takeover, primary evidence and terminal
  non-commit release. Its additive independent schema preserves the legacy store
  and module dependency direction. Issuance, consumption/finalization and full
  workflow/release verification remain unfinished.
