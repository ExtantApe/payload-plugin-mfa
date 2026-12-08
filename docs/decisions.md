# Decisions

Dated decisions for this repo, newest last.

- 2026-11-10: created from the standard repo starter kit.
- 2026-11-10: the first site wires it in, and an independent pre-publish security read comes first. It goes public from the first push after that audit, with MIT.
- 2026-11-10: design proposed in docs/adr/0001-design.md, before any code.
- 2026-11-10: ADR 0001 updated for the pre-publish security read (every Must and Should taken; see its last section).
- 2026-11-10: 0.1.0 built to ADR 0001, with 19 tests; four protections checked to fail their tests when removed.
- 2026-11-10: after the reviewer's code read, state moved to its own collection (with a one-time move from the account), the limiter records before counting, and the key comes from the raw app secret. See ADR 0001's last section.
- 2026-11-10: **Name.** The owner chose MFA, `payload-plugin-mfa`. The repo and package are `payload-plugin-mfa`, with 2fa, two-factor and two-step in its keywords; the site's own wording stays "two-step". Public names follow it (`mfa()`, `MfaError`, `MFA_*`, `mfa-state`, `mfa-attempts`, the `payload-mfa` cookie) while nothing is released yet.
- 2026-11-10: after the reviewer's final read, the legacy move is an explicit `moveLegacyState` script, not a startup step (cold starts, two instances at once), and accounts with unmoved state can't sign in; old tries are deleted; clock skew is noted in the README.

## Standing rules, applied 2026-11-10

- The plugin stands alone. It depends on no other plugin; other plugins reach it only through optional adapters.
- Public since 2026-11-10.
- No family tags yet: the keywords carry no family word (`identity` isn't one of them); the category stays `authentication`.

- 2026-11-10: added `statusFor` and `resetFor` for wiring it into the first site, as the site asked, so the site stops reading `mfa-state` directly. Server-only, with no endpoint. The reset goes through the version-checked write, and clears the account's own limiter tries but not per-address ones, which other accounts share. Built on the `status-and-reset` branch. It merges to main after its own security read, so the owner's first publish includes it only once it's been read.

- 2026-11-10 (self-audit): events carry a request copy with nothing secret: no code or remember value in its context, no headers, no body. It keeps the user, the transaction and the rest of the context, which is what an audit trail needs.
- 2026-11-13: moved to the ExtantApe GitHub organization and the `@extantape` npm scope at the same version. EXTANT APE owns its reusable tools and licenses them to the platform. The earlier package name is deprecated with a pointer here, and GitHub redirects the old repository address.
- 2026-11-15: `moveLegacyState` merges the old secret into an existing record that has none, instead of counting the account as moved (found by a security read of a site using the plugin). Only when the record shows no deliberate clear. Markers: `turnedOffAt` (new, written by `turnOff`), `resetAt` and `enrollUntil` (written by `resetFor`), and an enabled date, recovery codes, last step or verified date (what a working factor leaves). A started setup (`pending`) and an email-code block (`emailBlockedUntil`, from a password reset or `afterPasswordSet`) are not clears, since neither revokes the old factor. Otherwise the old field stays and the account is listed in `needsReview`. Recovery codes are never copied into an existing record (review by EXTANT APE, 2026-11-15). A record with its own secret is kept, and a different old secret is reported in `differentSecret`.

- 2026-11-25: **Passkeys in 0.2** (owner's pick "Replaces password and code (Recommended)", 2026-11-25). A passkey signs in by itself; the app and recovery codes are the fallback. Design in `docs/adr/0002-passkeys.md`, built on `@simplewebauthn/server` 14.1.0. Contributed from a Captive Origins branch for EXTANT APE's review. Off unless `passkeys` is set.

- 2026-11-29: **Recovery** (owner, 2026-11-28: "merge the site's later features back into the plugins" and "recovery follows standard practice"). Moved in from a site that had this flow in its own code, as general options. A second person approves where the site's rule says so and is never the account itself. An account someone else looks after is routed by the site's own rules (`needsApproval`, `canApprove`), so the plugin knows nothing about families or roles. Every recovery is recorded and the holder is told. Defaults chosen here, for the owner to confirm, are listed in the pull request. Left with the site for now: a link for the holder to cancel, a waiting period after a recovery, and password resets sent on someone else's behalf. Contributed from a Captive Origins branch for EXTANT APE's review. Off unless `recovery` is set.

- 2026-11-29: **Recovery by the mailbox alone, and password resets** (chosen in review, for the owner to confirm). After a recovery by link alone, password resets are refused for `emailBlockHours`, or until the window to set up again closes if that's later. Asking for the current password in `useRecovery` was the other option. It was set aside because Payload exports no password check (its hash format also changed between versions), so the plugin would have to copy Payload's hashing or run a sign-in that two-step itself refuses. For the other order, a link isn't sent once a password has been set through the mailbox, until the account gives its second step again. Also chosen: `requestRecovery` answers before any lookup and works through `after`; requests are counted per account and address together; approvers need a second step of their own by default; the approver is checked again at use; a decline tells the holder.

- 2026-11-29: **The holder's cancel link, and the recovery defaults confirmed** (owner, 2026-11-29: "Add it to the plugin (Recommended)"), so a holder can stop a recovery they didn't ask for from the email. Built into recovery before its first release, so it ships with it. The owner also confirmed the existing recovery defaults and kept the window to set up again at 24 hours. On approval the owner chose "Two people is enough (Recommended)": the holder and one approver, and the approver can never be the account itself. The link is single-use and stored as a hash, comes in the first notice of each recovery, and only its button cancels. It stops that one recovery and grants nothing else, and a cancel racing a reset is settled by one conditional write. Wrong, used and expired links get one answer, its limit fails closed, and each cancel is recorded and tells the approver who approved it. Contributed from a Captive Origins branch for EXTANT APE's review.

<!-- merge-bot proof b (K989): temporary, never merged -->
<!-- proof b second push -->
