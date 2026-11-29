import { createHash, randomBytes } from 'node:crypto'

import type { Payload, PayloadRequest } from 'payload'

import { afterPasswordSet, resetFor } from './api.js'
import { allowed, emailBlocked, emit, isOnState, loadState, loadUser, MfaRefused, optionsOf } from './core.js'
import { hasPasskeys } from './passkeys.js'
import type { MfaEvent, MfaUser, RecoveryMessage, Resolved } from './types.js'

/**
 * Recovery for someone who lost their second step, and the notice after a password reset.
 *
 * 1. **Ask.** `requestRecovery` takes an email address and answers the same whatever it is. For an account with a
 *    second step it opens a recovery. Where the site's `needsApproval` says exactly `false`, the link goes straight to
 *    the account's own address. Everyone else waits for an approver, and the holder is told that someone asked.
 * 2. **Approve.** `approveRecovery` needs a second person: the site's `canApprove` must answer exactly `true`, and the
 *    approver is never the account itself. The link then goes to the account's own address. Only its hash is kept.
 * 3. **Use.** `useRecovery` takes the link's token once. It runs `resetFor` (app, recovery codes and passkeys cleared,
 *    every session ended, a window to set up again), tells the holder, and records who approved it and how.
 *
 * Every move is one conditional write that names the status it expects, so two approvals, or two presses of the link,
 * can't both land. Anything that can't be checked, logged or sent leaves the recovery where it was.
 */

const HOUR = 3_600_000
const TOKEN = /^[A-Za-z0-9_-]{43}$/

type Status = 'open' | 'approved' | 'used' | 'declined' | 'expired'
type Case = {
  id: string | number
  user: string
  liveKey: string
  status: Status
  how?: 'approved' | 'link' | null
  requestedAt?: string | null
  expiresAt?: string | null
  approvedBy?: string | null
  approvedAt?: string | null
  linkHash?: string | null
  linkExpires?: string | null
}
type On = Resolved & { recovery: NonNullable<Resolved['recovery']> }

/** A recovery waiting for an approver, as the approver's page shows it. */
export type RecoverySummary = { id: string; account: string; requestedAt: string | null; expiresAt: string | null }

const on = (payload: Payload): On => {
  const o = optionsOf(payload)
  if (!o.recovery) throw new MfaRefused('recoveryOff', 'Recovery isn’t set up on this site.')
  return o as On
}

const NOT_ALLOWED = 'That recovery can’t be changed from this account.'
const hashOf = (payload: Payload, token: string) => createHash('sha256').update(`${payload.secret}|mfa-recovery|${token}`).digest('hex')
const closed = () => `closed:${randomBytes(12).toString('hex')}`
const iso = (v: unknown) => (v ? new Date(v as string).toISOString() : null)
const time = (v: unknown) => (v ? new Date(v as string).getTime() : NaN)
const withReq = (req?: PayloadRequest) => (req ? { req } : {})

/** What the site's hooks never need: sign-in secrets and open sessions. */
const PRIVATE = ['hash', 'salt', 'sessions', 'resetPasswordToken', 'resetPasswordExpiration', 'loginAttempts', 'lockUntil', '_verificationToken', 'apiKey', 'apiKeyIndex'] as const
const bare = (user: MfaUser): MfaUser => {
  const copy = { ...user } as Record<string, unknown>
  for (const key of PRIVATE) delete copy[key]
  return copy as MfaUser
}

/** An account as the site's hooks see it: no password hash, salt or sessions. */
async function accountOf(payload: Payload, o: Resolved, id: unknown, req?: PayloadRequest): Promise<MfaUser | null> {
  if (typeof id !== 'string' && typeof id !== 'number') return null
  if (id === '') return null
  try {
    const user = (await payload.findByID({ collection: o.users as never, id, depth: 0, overrideAccess: true, disableErrors: true, ...withReq(req) })) as unknown as MfaUser | null
    return user ? bare(user) : null
  } catch {
    return null
  }
}

const cases = {
  async byId(payload: Payload, o: On, id: unknown): Promise<Case | null> {
    if (typeof id !== 'string' && typeof id !== 'number') return null
    try {
      return ((await payload.find({ collection: o.recoveries as never, where: { id: { equals: id } }, limit: 1, depth: 0, pagination: false, overrideAccess: true })).docs[0] as unknown as Case | undefined) ?? null
    } catch {
      return null
    }
  },
  /** One write that lands only on a recovery still matching `where`. Null when it didn't land. */
  async move(payload: Payload, o: On, where: Record<string, unknown>[], data: Record<string, unknown>): Promise<Case | null> {
    try {
      return ((await payload.db.updateOne({ collection: o.recoveries, where: { and: where } as never, data })) as unknown as Case | null) ?? null
    } catch (error) {
      payload.logger.warn({ err: error, msg: 'mfa: a recovery write didn’t land, so nothing changed' })
      return null
    }
  },
}

/** Tells the site's log. Used where a failed write of the log must not undo what already happened. */
async function note(payload: Payload, event: MfaEvent) {
  try {
    await emit(payload, event)
  } catch (error) {
    payload.logger.error({ err: error, msg: `mfa: the ${event.type} event wasn’t recorded` })
  }
}

const WORDS: Record<RecoveryMessage['kind'], (m: Omit<RecoveryMessage, 'payload'>) => { subject: string; text: string }> = {
  link: (m) => ({
    subject: 'Reset two-step sign-in',
    text: `Use this link to reset two-step sign-in on your account. It works once, for ${m.hours} hours.\n\n${m.link}\n\nUsing it signs you out everywhere and removes your authenticator app, recovery codes and passkeys, so you can set them up again.\n\nIf you didn't ask for this, leave the link alone and change your password.`,
  }),
  requested: (m) => ({
    subject: 'Someone asked to reset two-step sign-in',
    text: `Someone asked to reset two-step sign-in on your account. Nothing has changed. Another person has to approve it within ${m.hours} hours, and then a link comes to this address.\n\nIf you didn't ask, tell the site's staff.`,
  }),
  completed: () => ({
    subject: 'Two-step sign-in was reset',
    text: 'Two-step sign-in on your account was reset, and every device was signed out. Sign in and set it up again.\n\nIf this wasn’t you, change your password and tell the site’s staff.',
  }),
  'password-reset': () => ({
    subject: 'Your password was changed',
    text: 'The password on your account was just changed, and your other devices were signed out.\n\nIf this wasn’t you, reset your password again and tell the site’s staff.',
  }),
}

/** Sends one message, or throws. With no `send` of the site's own and no email adapter, nothing can be sent. */
async function deliver(payload: Payload, o: On, message: Omit<RecoveryMessage, 'payload'>): Promise<void> {
  if (o.recovery.send) {
    await o.recovery.send({ payload, ...message })
    return
  }
  // Without an adapter Payload only writes mail to the console, which would put a working link in the server log.
  if (!payload.config.email) throw new Error('mfa: no email adapter is configured, so a recovery message can’t be sent.')
  if (!message.to) throw new Error('mfa: the account has no email address to send a recovery message to.')
  await payload.sendEmail({ to: message.to, ...WORDS[message.kind](message) })
}

/** The account's live recovery, after marking it expired if it ran out. */
async function liveCase(payload: Payload, o: On, userId: string, now: number): Promise<Case | null> {
  const found = (await payload.find({ collection: o.recoveries as never, where: { liveKey: { equals: userId } }, limit: 1, depth: 0, pagination: false, overrideAccess: true })).docs[0] as unknown as Case | undefined
  if (!found) return null
  const ranOut = found.status === 'open' ? !(time(found.expiresAt) > now) : found.status === 'approved' ? !(time(found.linkExpires) > now) : true
  if (!ranOut) return found
  await cases.move(payload, o, [{ id: { equals: found.id } }, { liveKey: { equals: userId } }], { status: found.status === 'open' || found.status === 'approved' ? 'expired' : found.status, linkHash: null, liveKey: closed() })
  return null
}

/**
 * Asks for a recovery by email address. Answers the same (nothing) whether or not the address has an account, has a
 * second step, already has a recovery waiting or has asked too often, so the caller always says "if that account uses
 * two-step, we've sent instructions". Limited per account.
 */
export async function requestRecovery(payload: Payload, args: { email: unknown; req?: PayloadRequest }): Promise<void> {
  const o = on(payload)
  const r = o.recovery
  const email = typeof args.email === 'string' ? args.email.trim().toLowerCase() : ''
  if (!email) return
  try {
    const found = (await payload.find({ pagination: false, collection: o.users as never, where: { email: { equals: email } }, limit: 1, depth: 0, overrideAccess: true, ...withReq(args.req) })).docs[0] as unknown as MfaUser | undefined
    if (!found) return
    const id = String(found.id)
    const { state } = await loadState(payload, found.id, args.req)
    // Nothing to recover: an account with no second step signs in with its password.
    if (!isOnState(state) && !(o.passkeyConfig && (await hasPasskeys(payload, found.id, args.req)))) return
    if (!(await allowed(payload, 'recovery', found.id, args.req))) return
    const now = Date.now()
    if (await liveCase(payload, o, id, now)) return

    let approval = true
    try {
      approval = r.needsApproval ? (await r.needsApproval({ account: bare(found), req: args.req })) !== false : true
    } catch (error) {
      payload.logger.error({ err: error, msg: 'mfa: needsApproval failed, so this recovery needs an approver' })
    }
    const account = { id: found.id, email: found.email ?? null }
    const base = { user: id, liveKey: id, requestedAt: new Date(now).toISOString() }
    const undo = (doc: Case) => cases.move(payload, o, [{ id: { equals: doc.id } }, { liveKey: { equals: id } }], { status: 'expired', linkHash: null, liveKey: closed() })

    if (approval) {
      const doc = (await payload.db.create({ collection: o.recoveries, data: { ...base, status: 'open', expiresAt: new Date(now + r.approveWithinHours * HOUR).toISOString() } })) as unknown as Case
      try {
        // Logged and told first: a recovery nobody was told about isn't left open.
        await emit(payload, { type: 'recovery-requested', user: id, req: args.req, detail: { approval: true } })
        await deliver(payload, o, { kind: 'requested', to: account.email, account, hours: r.approveWithinHours, req: args.req })
      } catch (error) {
        await undo(doc)
        throw error
      }
      return
    }

    // The mailbox alone: not while it has just proved itself for a password reset.
    if (emailBlocked(state, now)) return
    const token = randomBytes(32).toString('base64url')
    const doc = (await payload.db.create({ collection: o.recoveries, data: { ...base, status: 'approved', how: 'link', linkHash: hashOf(payload, token), linkExpires: new Date(now + r.linkHours * HOUR).toISOString() } })) as unknown as Case
    try {
      await emit(payload, { type: 'recovery-requested', user: id, req: args.req, detail: { approval: false } })
      await deliver(payload, o, { kind: 'link', to: account.email, account, link: r.link(token), hours: r.linkHours, req: args.req })
    } catch (error) {
      await undo(doc)
      throw error
    }
  } catch (error) {
    // The same answer whatever went wrong. A duplicate (two requests at once) lands here too.
    payload.logger.error({ err: error, msg: 'mfa: a recovery request didn’t go through; nothing was left open by it' })
  }
}

/**
 * Whether this approver may act on this recovery. One refusal for everything: nobody signed in, an unknown recovery, the
 * account's own holder, and whatever the site's rule refuses, so an outsider learns nothing about other accounts.
 */
async function authorize(payload: Payload, o: On, args: { id: unknown; approver: unknown; req?: PayloadRequest }, step: string): Promise<{ doc: Case; approver: MfaUser; account: MfaUser }> {
  const approver = await accountOf(payload, o, args.approver, args.req)
  const doc = await cases.byId(payload, o, args.id)
  const account = doc ? await accountOf(payload, o, doc.user, args.req) : null
  let ok = false
  if (approver && doc && account && String(approver.id) !== String(account.id)) {
    try {
      ok = o.recovery.canApprove ? (await o.recovery.canApprove({ approver, account, req: args.req })) === true : false
    } catch (error) {
      payload.logger.error({ err: error, msg: 'mfa: canApprove failed, so the approver was refused' })
    }
  }
  if (!ok) {
    await note(payload, { type: 'recovery-refused', user: doc?.user ?? '', req: args.req, detail: { step, by: approver ? String(approver.id) : null } })
    throw new MfaRefused('notAllowed', NOT_ALLOWED)
  }
  return { doc: doc!, approver: approver!, account: account! }
}

/** Open recoveries this approver may act on, oldest first. Empty for anyone the site's rule refuses, and never their own. */
export async function listRecoveries(payload: Payload, args: { approver: unknown; req?: PayloadRequest }): Promise<RecoverySummary[]> {
  const o = on(payload)
  const approver = await accountOf(payload, o, args.approver, args.req)
  if (!approver || !o.recovery.canApprove) return []
  const open = (await payload.find({ collection: o.recoveries as never, where: { and: [{ status: { equals: 'open' } }, { expiresAt: { greater_than: new Date().toISOString() } }] } as never, sort: 'requestedAt', limit: 200, depth: 0, pagination: false, overrideAccess: true })).docs as unknown as Case[]
  const out: RecoverySummary[] = []
  for (const doc of open) {
    if (doc.user === String(approver.id)) continue
    const account = await accountOf(payload, o, doc.user, args.req)
    if (!account) continue
    try {
      if ((await o.recovery.canApprove({ approver, account, req: args.req })) !== true) continue
    } catch {
      continue
    }
    out.push({ id: String(doc.id), account: doc.user, requestedAt: iso(doc.requestedAt), expiresAt: iso(doc.expiresAt) })
  }
  return out
}

/**
 * A second person approves a recovery, and the link goes to the account's own address. `approver` is the signed-in
 * person's id. Refuses (`notAllowed`) unless the site's `canApprove` answers exactly `true` and the approver isn't the
 * account; `gone` when the recovery is no longer open; `notSent` when it couldn't be logged or the link couldn't be
 * sent, in which case the recovery is open again and no link works. `note` is the approver's own record of how they
 * checked who the person is (never a password, a code or an ID number), kept on the recovery.
 */
export async function approveRecovery(payload: Payload, args: { id: unknown; approver: unknown; note?: string; req?: PayloadRequest }): Promise<void> {
  const o = on(payload)
  const r = o.recovery
  const { doc, approver, account } = await authorize(payload, o, args, 'approve')
  const now = Date.now()
  const token = randomBytes(32).toString('base64url')
  const linkHash = hashOf(payload, token)
  const claimed = await cases.move(payload, o, [{ id: { equals: doc.id } }, { status: { equals: 'open' } }, { expiresAt: { greater_than: new Date(now).toISOString() } }], {
    status: 'approved',
    how: 'approved',
    approvedBy: String(approver.id),
    approvedAt: new Date(now).toISOString(),
    note: typeof args.note === 'string' ? args.note.trim().slice(0, 2000) : null,
    linkHash,
    linkExpires: new Date(now + r.linkHours * HOUR).toISOString(),
  })
  if (!claimed) throw new MfaRefused('gone', 'That recovery is no longer waiting for approval.')
  try {
    // Nobody has the link until both of these are done.
    await emit(payload, { type: 'recovery-approved', user: doc.user, req: args.req, detail: { by: String(approver.id) } })
    await deliver(payload, o, { kind: 'link', to: account.email ?? null, account: { id: account.id, email: account.email ?? null }, approver: String(approver.id), link: r.link(token), hours: r.linkHours, req: args.req })
  } catch (error) {
    payload.logger.error({ err: error, msg: 'mfa: an approved recovery couldn’t be logged or sent, so it is open again' })
    // Back to open, only if it is still this approval.
    await cases.move(payload, o, [{ id: { equals: doc.id } }, { status: { equals: 'approved' } }, { linkHash: { equals: linkHash } }], { status: 'open', how: null, approvedBy: null, approvedAt: null, note: null, linkHash: null, linkExpires: null })
    throw new MfaRefused('notSent', 'The link couldn’t be sent, so nothing was approved. Try again.')
  }
}

/** An approver turns a recovery down, open or already approved. Its link stops working at once. Same rule as approving. */
export async function declineRecovery(payload: Payload, args: { id: unknown; approver: unknown; req?: PayloadRequest }): Promise<void> {
  const o = on(payload)
  const { doc, approver } = await authorize(payload, o, args, 'decline')
  const claimed = await cases.move(payload, o, [{ id: { equals: doc.id } }, { status: { in: ['open', 'approved'] } }], { status: 'declined', linkHash: null, liveKey: closed(), declinedBy: String(approver.id), declinedAt: new Date().toISOString() })
  if (!claimed) throw new MfaRefused('gone', 'That recovery has already finished.')
  await note(payload, { type: 'recovery-declined', user: doc.user, req: args.req, detail: { by: String(approver.id) } })
}

/**
 * The emailed link's button. `expired` for anything that isn't a live link (unknown, used, declined, past its time),
 * without saying which. `done` once two-step is reset: the app, recovery codes and passkeys are gone, every session is
 * ended and the account has a window to set up again. `failed` when the reset itself didn't go through; the link then
 * still works. Marks the link used in one conditional write, so two presses can't both reset.
 */
export async function useRecovery(payload: Payload, args: { token: unknown; req?: PayloadRequest }): Promise<'done' | 'expired' | 'failed'> {
  const o = on(payload)
  if (typeof args.token !== 'string' || !TOKEN.test(args.token)) return 'expired'
  const linkHash = hashOf(payload, args.token)
  const started = Date.now()
  const claimed = await cases.move(payload, o, [{ linkHash: { equals: linkHash } }, { status: { equals: 'approved' } }, { linkExpires: { greater_than: new Date(started).toISOString() } }], { status: 'used', usedAt: new Date(started).toISOString(), linkHash: null, liveKey: closed() })
  if (!claimed) return 'expired'
  const by = claimed.approvedBy ?? null
  try {
    await resetFor(payload, claimed.user, { enrollHours: o.recovery.enrollHours, actor: by, req: args.req })
  } catch (error) {
    // `resetFor` can throw after the reset is written (the site's `onEvent` failed). Then it happened, and the link stays used.
    const { state } = await loadState(payload, claimed.user).catch(() => ({ state: null }))
    const happened = state !== null && !isOnState(state) && time(state.resetAt) >= started
    if (!happened) {
      payload.logger.error({ err: error, msg: 'mfa: a recovery link was used but the reset failed; the link works again' })
      const back = await cases.move(payload, o, [{ id: { equals: claimed.id } }, { status: { equals: 'used' } }], { status: 'approved', usedAt: null, linkHash, liveKey: claimed.user })
      await note(payload, { type: 'recovery-refused', user: claimed.user, req: args.req, detail: { step: 'use', by, linkRestored: Boolean(back) } })
      return 'failed'
    }
  }
  const account = await accountOf(payload, o, claimed.user, args.req)
  let notified = false
  try {
    await deliver(payload, o, { kind: 'completed', to: account?.email ?? null, account: { id: claimed.user, email: account?.email ?? null }, approver: by, req: args.req })
    notified = true
  } catch (error) {
    payload.logger.error({ err: error, msg: 'mfa: two-step was reset by a recovery link, but the holder couldn’t be told' })
  }
  await note(payload, { type: 'recovery-completed', user: claimed.user, req: args.req, detail: { how: claimed.how ?? 'approved', by, notified } })
  return 'done'
}

/**
 * After a password reset through the mailbox. Payload's own `resetPassword` gets this from the plugin when `recovery`
 * is set; call it yourself after a reset through your own form. It blocks emailed codes for a while (as
 * `afterPasswordSet` does), ends the account's sessions except `keepSession` (a session id, or `'newest'` for the one
 * made last), tells the holder by email and records a `password-reset` event. The password has already changed by
 * then, so a notice that can't be sent is logged and the event says `notified: false`.
 */
export async function afterPasswordReset(payload: Payload, args: { userId: string | number; keepSession?: string; req?: PayloadRequest }): Promise<{ sessionsEnded: number; notified: boolean }> {
  const o = optionsOf(payload)
  await afterPasswordSet(payload, { userId: args.userId, req: args.req })
  const user = await loadUser(payload, args.userId, args.req)
  if (!user) throw new MfaRefused('notFound', 'That account wasn’t found.')
  const sessions = user.sessions ?? []
  const keep = args.keepSession === 'newest' ? sessions.at(-1)?.id : args.keepSession
  const kept = sessions.filter((s) => keep !== undefined && s.id === keep)
  const sessionsEnded = sessions.length - kept.length
  if (sessionsEnded > 0) await payload.db.updateOne({ collection: o.users, where: { id: { equals: user.id } } as never, data: { sessions: kept }, ...withReq(args.req) })
  let notified = false
  if (o.recovery) {
    try {
      await deliver(payload, o as On, { kind: 'password-reset', to: user.email ?? null, account: { id: user.id, email: user.email ?? null }, req: args.req })
      notified = true
    } catch (error) {
      payload.logger.error({ err: error, msg: 'mfa: a password was reset, but the holder couldn’t be told' })
    }
  }
  await note(payload, { type: 'password-reset', user: String(user.id), req: args.req, detail: { notified } })
  return { sessionsEnded, notified }
}
