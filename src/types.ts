import type { Payload, PayloadRequest } from 'payload'

/** What the plugin keeps for each account, in its own `two-step-state` collection (one document per account). */
export type MfaState = {
  /** The app secret, sealed (AES-256-GCM). */
  secret?: string | null
  /** A secret waiting for its first code, sealed. */
  pending?: string | null
  enabledAt?: string | null
  /** The last app-code time step accepted: any step at or before it is refused, so a code works once. */
  lastStep?: number | null
  /** Recovery codes, hashed. */
  recovery?: string[] | null
  /** When a code was last accepted on any session (kept for sessions made before `sessions` existed). */
  verifiedAt?: string | null
  /** When a code was last accepted, per Payload session id: one device's code never extends another. */
  sessions?: Record<string, string> | null
  emailCode?: string | null
  emailCodeExpires?: string | null
  /** After a password reset: the mailbox just proved itself, so it can't also be the second step for a while. */
  emailBlockedUntil?: string | null
  /** A staff-given window to sign in and enrol while two-step is required. Ends at the first successful confirm. */
  enrollUntil?: string | null
  /** When a maintainer last reset two-step: any session made before it is refused, even one a racing sign-in wrote back. */
  resetAt?: string | null
  /** When the account turned two-step off itself. Marks a secret-less record as a deliberate clear. */
  turnedOffAt?: string | null
  /** When a password was last set through the mailbox (a reset or an invitation link). */
  passwordSetAt?: string | null
  /** After a recovery by emailed link alone: password resets are refused until then. */
  passwordResetsBlockedUntil?: string | null
  /** Bumped on every write, so two requests racing with the same code can't both win. */
  version?: number | null
}

export type MfaUser = { id: string | number; email?: string | null; collection?: string; hash?: string | null; sessions?: { id: string; createdAt?: string | Date; expiresAt?: string | Date }[] | null; _sid?: string } & Record<string, unknown>

export type MfaEvent = {
  type:
    | 'started'
    | 'confirmed'
    | 'turned-off'
    | 'recovery-renewed'
    | 'recovery-used'
    | 'email-code-sent'
    | 'email-codes-blocked'
    | 'enrollment-window'
    | 'too-many-tries'
    | 'reset'
    | 'passkey-added'
    | 'passkey-removed'
    | 'passkey-renamed'
    | 'passkey-signed-in'
    | 'passkey-refused'
    | 'recovery-requested'
    | 'recovery-approved'
    | 'recovery-declined'
    | 'recovery-refused'
    | 'recovery-completed'
    | 'recovery-canceled'
    | 'password-reset'
    | 'password-reset-refused'
  /** The account's id, or an empty string when a refused passkey sign-in never named one. */
  user: string
  req?: PayloadRequest
  /** Never a code, a secret or an address. */
  detail?: Record<string, string | number | boolean | null>
}

/** What the limiter counts. Keys are built by the plugin, never by a caller. */
export type LimitKind = 'code' | 'emailCode' | 'code-address' | 'emailCode-address' | 'passkey' | 'passkey-address' | 'passkeyOptions' | 'passkeyOptions-address' | 'recovery' | 'recovery-address' | 'recoveryCancel-address' | 'recoveryCancel-link'
/** Resolve true to allow. Anything else, or throwing, refuses. */
export type Limiter = (args: { kind: LimitKind; key: string; req?: PayloadRequest }) => boolean | Promise<boolean>

export type PasskeyOptions = {
  /** The site's domain, as the browser sees it (`example.com`). A passkey only works for this domain and its subdomains. */
  rpID: string
  /** The name the browser shows when asking for a passkey. Default: the `issuer`. */
  rpName?: string
  /** Every origin the sign-in page runs on, exactly (`https://example.com`). A response from any other origin is refused. */
  origins: string[]
  /** Most passkeys one account may have. Default 10. */
  maxPerAccount?: number
  /** How long a challenge lives, in minutes. Default 5. */
  challengeMinutes?: number
}

/** A message the plugin sends about a recovery. `link` is set for the `link` kind only. Never a code or a secret. */
export type RecoveryMessage = {
  payload: Payload
  /**
   * `link`: the single-use link. `requested`: someone asked, and an approver has to agree. `declined`: an approver
   * turned the request down. `completed`: two-step was reset. `password-reset`: the password changed. `canceled`: the
   * holder canceled a recovery this approver had approved (sent to that approver).
   */
  kind: 'link' | 'requested' | 'declined' | 'completed' | 'password-reset' | 'canceled'
  /** The account's own address, or null when it has none. For `canceled`, the approver's address. */
  to: string | null
  account: { id: string | number; email?: string | null }
  /** The approver's id, once there is one. */
  approver?: string | null
  /** For `completed` after a recovery by emailed link alone: password resets are refused until then. */
  resetsBlockedUntil?: string | null
  link?: string
  /** For the first notice of a recovery (`requested`, or `link` when no approver is needed): the holder's link to cancel it. */
  cancel?: string
  /** How long the link works, or how long an approver has, in hours. */
  hours?: number
  req?: PayloadRequest
}

export type RecoveryOptions = {
  /** The address of the page on your site that takes the emailed token, such as `https://example.com/recover/<token>`. */
  link: (token: string) => string
  /**
   * The address of the page on your site where the holder cancels a recovery they didn't ask for, such as
   * `https://example.com/recover/cancel/<token>`. It goes in the first notice of every recovery. The page shows a
   * button that calls `cancelRecovery`; opening the page must change nothing. With `endpoint: true` the plugin serves
   * that page itself at `/api/<users>/mfa/recovery/cancel?token=<token>`.
   */
  cancelLink: (token: string) => string
  /**
   * Whether a second person has to approve this account's recovery. Only exactly `false` skips approval, and the link
   * then goes straight to the account's own address. Anything else, or throwing, means approval is needed. Default:
   * everyone needs approval.
   */
  needsApproval?: (args: { account: MfaUser; req?: PayloadRequest }) => boolean | Promise<boolean>
  /**
   * Whether `approver` may approve or decline the recovery of `account`. Only exactly `true` allows it; anything else,
   * or throwing, refuses. The plugin itself always refuses an approver who is the account. Checked again when the link
   * is used. Default: nobody.
   */
  canApprove?: (args: { approver: MfaUser; account: MfaUser; req?: PayloadRequest }) => boolean | Promise<boolean>
  /** Refuse an approver who has no second step of their own (no authenticator app and no passkey). Default true. */
  approverNeedsTwoStep?: boolean
  /**
   * Runs a request's work after `requestRecovery` has answered, so the answer takes the same time for any address.
   * Default: started without waiting. On a host that stops work once the response is sent, pass its own hook, such as
   * Next's `after`.
   */
  after?: (work: () => Promise<void>) => void
  /** Sends every recovery message. Default: `payload.sendEmail` with plain English text, to the account's own address. */
  send?: (message: RecoveryMessage) => Promise<unknown>
  /** How long an approver has, in hours. Default 72. */
  approveWithinHours?: number
  /** How long the emailed link works, in hours. Default 24. */
  linkHours?: number
  /** How long the account has to set two-step up again after the link is used, in hours. Default 24, at most 336. */
  enrollHours?: number
}

export type PageColors = { background?: string; text?: string; accent?: string; muted?: string }

export type MfaOptions = {
  /** The auth collection. Default `users`. */
  users?: string
  /**
   * A site that kept this state in a group on the account (`twoStep`, say) names it here. Remove it from the auth
   * collection, and run `moveLegacyState(payload)` once as a script. Until an account's old state is moved, it can't sign in.
   */
  legacyUserField?: string
  /** Who must have two-step to sign in. Throwing counts as required. Default: nobody. */
  requiredFor?: (args: { user: MfaUser; req?: PayloadRequest }) => boolean | Promise<boolean>
  /** The name the authenticator app shows. Default `Payload`. */
  issuer?: string
  /** HKDF salt and info for the key that seals app secrets. Keep them once chosen: changing them makes stored secrets unreadable. */
  keyDerivation?: { salt?: string; info?: string }
  /** How long a browser that gave a code signs in with the password alone, and the most a session lives after a code. Default 24. */
  rememberHours?: number
  /** After a password reset, how long email codes are off. Default 24. */
  emailBlockHours?: number
  /** How long an emailed code works, in minutes. Default 10. */
  emailCodeMinutes?: number
  /** The site's limiter. Default: a built-in one with hashed keys. */
  limit?: Limiter
  /** Built-in limiter: tries per window, per account. Defaults: 5 codes and 3 email codes per 15 minutes. */
  limits?: { code?: number; emailCode?: number; passkey?: number; recovery?: number; cancel?: number; windowMinutes?: number }
  /** The client's address, for an extra per-address limit on top of the per-account one. Optional. */
  clientAddress?: (req: PayloadRequest) => string | null
  /** Sends an emailed code. Default: `payload.sendEmail` with plain text. */
  sendEmailCode?: (args: { payload: Payload; to: string; code: string; minutes: number; req?: PayloadRequest }) => Promise<unknown>
  /** Every change and refusal worth recording, for an audit trail. */
  onEvent?: (event: MfaEvent) => void | Promise<void>
  /**
   * Passkeys (WebAuthn). Off unless this is set. A passkey signs a person in by itself, replacing the password and
   * the code. The authenticator app and recovery codes stay as the fallback.
   */
  passkeys?: PasskeyOptions
  /**
   * Recovery for someone who lost their second step. Off unless this is set. A single-use emailed link resets two-step,
   * after a second person approves it where your rule asks for that. Also tells the holder after a password reset.
   */
  recovery?: RecoveryOptions
  /** Add `POST /api/<users>/mfa/login` for sites without server actions. Default false. */
  endpoint?: boolean
  /** Colors the cancel page only. Color Theory's `pageColors(theme)` fits this option. */
  pageTheme?: { light?: PageColors; dark?: PageColors }
}

export type Resolved = Required<Pick<MfaOptions, 'users' | 'issuer' | 'rememberHours' | 'emailBlockHours' | 'emailCodeMinutes' | 'endpoint'>> &
  Pick<MfaOptions, 'requiredFor' | 'limit' | 'clientAddress' | 'sendEmailCode' | 'onEvent' | 'legacyUserField' | 'pageTheme'> & {
    stateSlug: string
    keyDerivation: { salt: string; info: string }
    limits: { code: number; emailCode: number; passkey: number; recovery: number; cancel: number; windowMinutes: number }
    attempts: string
    passkeyStore: string
    challenges: string
    passkeyConfig: (Required<PasskeyOptions>) | null
    recoveries: string
    recovery: (RecoveryOptions & { approveWithinHours: number; linkHours: number; enrollHours: number; approverNeedsTwoStep: boolean }) | null
  }
