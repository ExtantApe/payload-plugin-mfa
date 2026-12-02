import { createHash, randomBytes } from 'node:crypto'

import type { Payload, PayloadRequest } from 'payload'

import { afterPasswordSet, resetFor } from './api.js'
import { allowed, emailBlocked, emit, isOnState, loadState, loadUser, MfaRefused, optionsOf, passwordSetSinceSecondStep, resetsBlocked } from './core.js'
import { hasPasskeys } from './passkeys.js'
import type { MfaEvent, MfaUser, RecoveryMessage, Resolved } from './types.js'

/**
 * Recovery for someone who lost their second step, and the notice after a password reset.
 *
 * 1. **Ask.** `requestRecovery` takes an email address and answers at once, the same whatever it is, then does the
 *    work. For an account with a second step it opens a recovery. Where the site's `needsApproval` says exactly
 *    `false`, the link goes straight to the account's own address. Everyone else waits for an approver, and the holder
 *    is told that someone asked.
 * 2. **Approve.** `approveRecovery` needs a second person: the site's `canApprove` must answer exactly `true`, the
 *    approver is never the account itself, and by default has a second step of their own. The link then goes to the
 *    account's own address. Only its hash is kept.
 * 3. **Use.** `useRecovery` takes the link's token once, after checking the approver again. It runs `resetFor` (app,
 *    recovery codes and passkeys cleared, every session ended, a window to set up again), tells the holder, and
 *    records who approved it and how. After a recovery by link alone, password resets wait.
 * 4. **Cancel.** The first notice of every recovery carries a second single-use link, for the holder. `cancelRecovery`
 *    stops that one recovery and nothing else, tells the approver who approved it, and records it.
 *
 * Every move is one conditional write that names the status it expects, so two approvals, or two presses of the link,
 * can't both land. Anything that can't be checked, logged or sent leaves the recovery where it was.
 *
 * A link goes out while its recovery is `approving`, a status in which no link works. Only after the link was sent and
 * its event recorded does one last conditional write make it `approved`, the one status in which the link works. A
 * cancel that arrives while it is `approving` is noted on the recovery, and that last write then can't land.
 */

const HOUR = 3_600_000
/** How long a recovery may stay `approving` before a new request may replace it. Its link never worked meanwhile. */
const SETTLING = 15 * 60_000
const TOKEN = /^[A-Za-z0-9_-]{43}$/

type Status = 'open' | 'approving' | 'approved' | 'used' | 'declined' | 'expired' | 'canceled'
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
  cancelHash?: string | null
  cancelExpires?: string | null
  usedAt?: string | null
  cancelAskedAt?: string | null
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
const cancelHashOf = (payload: Payload, token: string) => createHash('sha256').update(`${payload.secret}|mfa-recovery-cancel|${token}`).digest('hex')
/** A new cancel link: the token for the holder's mail, and what is stored (its hash and when it stops working). */
const newCancel = (payload: Payload, o: On, now: number, hours: number) => {
  const token = randomBytes(32).toString('base64url')
  // No recovery is opened without a cancel link to put in its first notice.
  const link: unknown = o.recovery.cancelLink(token)
  if (typeof link !== 'string' || !link.trim()) throw new Error('mfa: recovery `cancelLink` must return the address of the cancel page, so no recovery was opened.')
  return { token, link, stored: { cancelHash: cancelHashOf(payload, token), cancelExpires: new Date(now + hours * HOUR).toISOString() } }
}
/**
 * The request as the cancel passes it on to the limiter, the site's messages and its log: the same request, with its
 * address and query left out, so a token that came in the address isn't passed along.
 */
const withoutAddress = (req?: PayloadRequest): PayloadRequest | undefined => {
  if (!req) return undefined
  const hidden: Record<string | symbol, unknown> = { url: '', query: {}, searchParams: new URLSearchParams() }
  return new Proxy(req, {
    get(target, prop) {
      if (Object.prototype.hasOwnProperty.call(hidden, prop)) return prop === 'searchParams' ? new URLSearchParams() : prop === 'query' ? {} : hidden[prop]
      const value = Reflect.get(target, prop, target)
      return typeof value === 'function' ? value.bind(target) : value
    },
    set(target, prop, value) {
      if (Object.prototype.hasOwnProperty.call(hidden, prop)) return true
      return Reflect.set(target, prop, value, target)
    },
  })
}
/** Thrown inside an approval when the recovery ended while its link went out. */
class Gone extends Error {}
const FAILED = Symbol('failed')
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
  /** As `move`, but says `FAILED` when the write threw, since then it may or may not have landed. */
  async tryMove(payload: Payload, o: On, where: Record<string, unknown>[], data: Record<string, unknown>): Promise<Case | null | typeof FAILED> {
    try {
      return ((await payload.db.updateOne({ collection: o.recoveries, where: { and: where } as never, data })) as unknown as Case | null) ?? null
    } catch (error) {
      payload.logger.warn({ err: error, msg: 'mfa: a recovery write failed, and it isn’t known whether it landed' })
      return FAILED
    }
  },
  /** As `byId`, but says `FAILED` when the read threw. */
  async read(payload: Payload, o: On, id: string | number): Promise<Case | null | typeof FAILED> {
    return cases.first(payload, o, { id: { equals: id } })
  },
  /** The first recovery matching `where`, null when none does, and `FAILED` when the read threw. */
  async first(payload: Payload, o: On, where: Record<string, unknown>): Promise<Case | null | typeof FAILED> {
    try {
      return ((await payload.find({ collection: o.recoveries as never, where: where as never, limit: 1, depth: 0, pagination: false, overrideAccess: true })).docs[0] as unknown as Case | undefined) ?? null
    } catch (error) {
      payload.logger.warn({ err: error, msg: 'mfa: a recovery couldn’t be read' })
      return FAILED
    }
  },
}

/** A write's answer: the recovery when it landed, null when it is known not to have landed, `FAILED` when unknown. */
type Moved = Case | null | typeof FAILED
const landed = (m: Moved): m is Case => m !== null && m !== FAILED

/** A recovery whose link went out (or is going out) while it is `approving`, and how to put it back if it never works. */
type Pending = { id: string | number; linkHash: string; undo: Record<string, unknown>; req?: PayloadRequest }
const ASKED = { cancelAskedAt: { greater_than: new Date(0).toISOString() } }
const NOT_ASKED = { or: [{ cancelAskedAt: { exists: false } }, { cancelAskedAt: { equals: null } }] }
const pendingWhere = (p: Pending) => [{ id: { equals: p.id } }, { linkHash: { equals: p.linkHash } }, { status: { equals: 'approving' } }]

/**
 * Ends a recovery that is still `approving`, so its link never works: `canceled` when the holder asked for that (and
 * then recorded), `undone` when put back with `undo`, `ended` when it is no longer this approval for another reason
 * (declined, say), and null when it may still be this approval waiting to go live, or can't be read. `recorded` is
 * whether its approval event was already written. A write that fails is read back before anything is said.
 */
async function stopPending(payload: Payload, o: On, p: Pending, recorded: boolean): Promise<'canceled' | 'undone' | 'ended' | null> {
  const key = closed()
  const finish = async (canceled: Case) => {
    const by = recorded && canceled.how === 'approved' ? (canceled.approvedBy ?? null) : null
    await afterCancel(payload, o, canceled, withoutAddress(p.req), { was: canceled.how === 'link' ? 'link' : by ? 'approved' : 'open', by })
    return 'canceled' as const
  }
  // Twice at most: a cancel can be noted between the two writes.
  for (let round = 0; round < 2; round++) {
    const canceled = await cases.tryMove(payload, o, [...pendingWhere(p), ASKED], { status: 'canceled', canceledAt: new Date().toISOString(), linkHash: null, cancelHash: null, liveKey: key })
    if (landed(canceled)) return finish(canceled)
    const undone = await cases.tryMove(payload, o, [...pendingWhere(p), NOT_ASKED], p.undo)
    if (landed(undone)) return 'undone'
    const latest = await cases.read(payload, o, p.id)
    if (latest === FAILED) return null
    if (!latest) return 'ended'
    if (latest.status === 'canceled' && latest.liveKey === key) return finish(latest)
    if (latest.status === 'approving' && latest.linkHash === p.linkHash) continue
    // Put back by an undo that landed but answered with an error.
    if (latest.status === p.undo.status && !latest.linkHash && (p.undo.status !== 'expired' || latest.liveKey === p.undo.liveKey)) return 'undone'
    // `approved` or `used` is for the caller to judge; anything else has ended, and no link of this approval works.
    return latest.status === 'approved' || latest.status === 'used' ? null : 'ended'
  }
  return null
}

/** Throws `Gone` unless it is still this recovery waiting to go live with no cancel asked, and throws if that can't be read. */
async function stillPending(payload: Payload, o: On, p: Pending): Promise<void> {
  const still = await cases.tryMove(payload, o, [...pendingWhere(p), NOT_ASKED], { cancelAskedAt: null })
  if (still === FAILED) throw new Error('mfa: a recovery couldn’t be checked before its approval was recorded, so nothing was approved')
  if (!still) throw new Gone()
}

/**
 * The last step of sending a link: makes it work, once it went out and its event was recorded. `live` when the link
 * works; `gone` when the recovery ended meanwhile (canceled, say); `notSent` when it is known not to work and is put
 * back; `held` when it is known not to work but may be left `approving` (no link works in it, and a new request may
 * replace it once it settles); `unsure` when nothing could tell. Never `gone`, `notSent` or `held` while the link works.
 */
async function goLive(payload: Payload, o: On, p: Pending): Promise<'live' | 'gone' | 'notSent' | 'held' | 'unsure'> {
  const moved = await cases.tryMove(payload, o, [...pendingWhere(p), NOT_ASKED], { status: 'approved' })
  if (landed(moved)) return 'live'
  if (moved === null) {
    // It is no longer this approval waiting to go live, and only this write makes its link work.
    await stopPending(payload, o, p, true)
    return 'gone'
  }
  // The write threw, so it may have landed. Find out before saying anything.
  const latest = await cases.read(payload, o, p.id)
  if (latest === FAILED) {
    // Can't read it. Undo it wherever it is; only an undo that lands makes `notSent` true.
    const back = await cases.tryMove(payload, o, [{ id: { equals: p.id } }, { linkHash: { equals: p.linkHash } }, { status: { equals: 'approved' } }], p.undo)
    if (landed(back)) return 'notSent'
    const stopped = await stopPending(payload, o, p, true)
    return stopped === 'canceled' || stopped === 'ended' ? 'gone' : stopped === 'undone' ? 'notSent' : 'unsure'
  }
  if (latest?.status === 'approved' && latest.linkHash === p.linkHash) return 'live'
  // Only this approval could have made it `approved`, so a used link was this one.
  if (latest?.status === 'used') return 'live'
  if (latest?.status === 'approving' && latest.linkHash === p.linkHash) {
    const stopped = await stopPending(payload, o, p, true)
    // `approving` until something lands: its link doesn't work.
    return stopped === 'canceled' || stopped === 'ended' ? 'gone' : stopped === 'undone' ? 'notSent' : 'held'
  }
  return 'gone'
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
    text: `Use this link to reset two-step sign-in on your account. It works once, for ${m.hours} hours.\n\n${m.link}\n\nUsing it signs you out everywhere and removes your authenticator app, recovery codes and passkeys, so you can set them up again.\n\nIf you didn't ask for this, leave the link alone and change your password.${m.cancel ? ` You can also cancel this recovery here:\n\n${m.cancel}` : ''}`,
  }),
  requested: (m) => ({
    subject: 'Someone asked to reset two-step sign-in',
    text: `Someone asked to reset two-step sign-in on your account. Nothing has changed. Another person has to approve it within ${m.hours} hours, and then a link comes to this address.\n\nIf you didn't ask, cancel it here:\n\n${m.cancel ?? ''}\n\nThen tell the site's staff.`,
  }),
  declined: () => ({
    subject: 'Your request to reset two-step sign-in was declined',
    text: 'A request to reset two-step sign-in on your account was declined, so nothing has changed. Any link already sent no longer works.\n\nIf you still need help signing in, contact the site’s staff.',
  }),
  completed: (m) => ({
    subject: 'Two-step sign-in was reset',
    text: `Two-step sign-in on your account was reset, and every device was signed out. Sign in and set it up again.${m.resetsBlockedUntil ? `\n\nPassword resets are paused until ${new Date(m.resetsBlockedUntil).toUTCString()}.` : ''}\n\nIf this wasn’t you, change your password and tell the site’s staff.`,
  }),
  canceled: () => ({
    subject: 'A recovery you approved was canceled',
    text: 'The holder of an account whose two-step reset you approved canceled it from their email. The reset link no longer works and nothing on the account changed.\n\nIf they still need help signing in, they will ask again.',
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
  const ranOut =
    found.status === 'open' ? !(time(found.expiresAt) > now)
    : found.status === 'approved' ? !(time(found.linkExpires) > now)
    : found.status === 'approving' ? !(time(found.approvedAt ?? found.requestedAt) + SETTLING > now)
    : true
  if (!ranOut) return found
  await cases.move(payload, o, [{ id: { equals: found.id } }, { liveKey: { equals: userId } }, { status: { equals: found.status } }], { status: ['open', 'approving', 'approved'].includes(found.status) ? 'expired' : found.status, linkHash: null, liveKey: closed() })
  return null
}

/**
 * Asks for a recovery by email address. Answers at once with nothing, before looking anything up, so the answer takes
 * the same time whether or not the address has an account, has a second step, already has a recovery waiting or has
 * asked too often. The caller always says "if that account uses two-step, we've sent instructions". The work then runs
 * through the site's `after` (default: started without waiting). Limited per account and client address together.
 */
export async function requestRecovery(payload: Payload, args: { email: unknown; req?: PayloadRequest }): Promise<void> {
  const o = on(payload)
  const email = typeof args.email === 'string' ? args.email.trim().toLowerCase() : ''
  if (!email) return
  const work = () => openRecovery(payload, o, email, args.req)
  try {
    if (o.recovery.after) o.recovery.after(work)
    else void work()
  } catch (error) {
    payload.logger.error({ err: error, msg: 'mfa: a recovery request couldn’t be started' })
  }
}

/** The work behind `requestRecovery`. Never throws: whatever went wrong is logged, along with anything it couldn’t close. */
async function openRecovery(payload: Payload, o: On, email: string, req?: PayloadRequest): Promise<void> {
  const r = o.recovery
  try {
    const found = (await payload.find({ pagination: false, collection: o.users as never, where: { email: { equals: email } }, limit: 1, depth: 0, overrideAccess: true, ...withReq(req) })).docs[0] as unknown as MfaUser | undefined
    if (!found) return
    const id = String(found.id)
    const { state } = await loadState(payload, found.id, req)
    // Nothing to recover: an account with no second step signs in with its password.
    if (!isOnState(state) && !(o.passkeyConfig && (await hasPasskeys(payload, found.id, req)))) return
    if (!(await allowed(payload, 'recovery', found.id, req))) return
    const now = Date.now()
    if (await liveCase(payload, o, id, now)) return

    let approval = true
    try {
      approval = r.needsApproval ? (await r.needsApproval({ account: bare(found), req })) !== false : true
    } catch (error) {
      payload.logger.error({ err: error, msg: 'mfa: needsApproval failed, so this recovery needs an approver' })
    }
    const account = { id: found.id, email: found.email ?? null }
    const base = { user: id, liveKey: id, requestedAt: new Date(now).toISOString() }
    const undo = async (doc: Case) => {
      const back = await cases.tryMove(payload, o, [{ id: { equals: doc.id } }, { liveKey: { equals: id } }], { status: 'expired', linkHash: null, liveKey: closed() })
      // Waiting for an approver, it has no link yet, and it runs out after `approveWithinHours`.
      if (back === FAILED) payload.logger.error({ msg: 'mfa: a recovery whose holder couldn’t be told may still be waiting for an approver' })
    }

    if (approval) {
      // The holder can cancel for as long as the recovery could still run: the time to approve, then the link's time.
      const cancel = newCancel(payload, o, now, r.approveWithinHours + r.linkHours)
      const doc = (await payload.db.create({ collection: o.recoveries, data: { ...base, status: 'open', expiresAt: new Date(now + r.approveWithinHours * HOUR).toISOString(), ...cancel.stored } })) as unknown as Case
      try {
        // Told first, then logged: a recovery nobody was told about isn't left open, and nothing is logged that didn't happen.
        await deliver(payload, o, { kind: 'requested', to: account.email, account, hours: r.approveWithinHours, cancel: cancel.link, req })
        await emit(payload, { type: 'recovery-requested', user: id, req, detail: { approval: true } })
      } catch (error) {
        await undo(doc)
        throw error
      }
      return
    }

    // The mailbox alone, never while it has just proved itself, and never on a password it set itself: a password set
    // through the mailbox since the account last gave its second step needs an approver.
    if (emailBlocked(state, now) || passwordSetSinceSecondStep(state)) return
    const token = randomBytes(32).toString('base64url')
    const cancel = newCancel(payload, o, now, r.linkHours)
    const linkHash = hashOf(payload, token)
    // Written as `approving`, in which the link doesn't work, until it was sent and recorded.
    const doc = (await payload.db.create({ collection: o.recoveries, data: { ...base, status: 'approving', how: 'link', linkHash, linkExpires: new Date(now + r.linkHours * HOUR).toISOString(), ...cancel.stored } })) as unknown as Case
    const pending: Pending = { id: doc.id, linkHash, undo: { status: 'expired', linkHash: null, liveKey: closed() }, req }
    try {
      await deliver(payload, o, { kind: 'link', to: account.email, account, link: r.link(token), hours: r.linkHours, cancel: cancel.link, req })
      await stillPending(payload, o, pending)
      await emit(payload, { type: 'recovery-requested', user: id, req, detail: { approval: false } })
    } catch (error) {
      await stopPending(payload, o, pending, false)
      throw error
    }
    const result = await goLive(payload, o, pending)
    if (result !== 'live') payload.logger.error({ msg: result === 'unsure' ? 'mfa: a recovery link went out, and it isn’t known whether it works' : 'mfa: a recovery link went out but was never made to work' })
  } catch (error) {
    // A duplicate (two requests at once) lands here too.
    payload.logger.error({ err: error, msg: 'mfa: a recovery request didn’t go through' })
  }
}

/**
 * Whether this approver may act for this account: never the account itself, a second step of their own unless the
 * site turned that off, and an exact `true` from the site's `canApprove`. Anything that throws refuses.
 */
async function mayApprove(payload: Payload, o: On, approver: MfaUser, account: MfaUser, req?: PayloadRequest): Promise<boolean> {
  if (String(approver.id) === String(account.id) || !o.recovery.canApprove) return false
  try {
    if (o.recovery.approverNeedsTwoStep) {
      const { state } = await loadState(payload, approver.id, req)
      if (!isOnState(state) && !(o.passkeyConfig && (await hasPasskeys(payload, approver.id, req)))) return false
    }
    return (await o.recovery.canApprove({ approver, account, req })) === true
  } catch (error) {
    payload.logger.error({ err: error, msg: 'mfa: an approver check failed, so the approver was refused' })
    return false
  }
}

/**
 * Whether a password reset may go ahead for this account now. Refused for a while after a recovery by emailed link
 * alone. Payload's own `resetPassword` is checked by the plugin; call this before a reset through your own form.
 */
export async function passwordResetAllowed(payload: Payload, args: { userId: string | number; req?: PayloadRequest }): Promise<boolean> {
  try {
    const { state } = await loadState(payload, args.userId, args.req)
    return !resetsBlocked(state)
  } catch {
    return false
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
  const ok = Boolean(approver && doc && account) && (await mayApprove(payload, o, approver!, account!, args.req))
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
  let open: Case[]
  try {
    open = (await payload.find({ collection: o.recoveries as never, where: { and: [{ status: { equals: 'open' } }, { expiresAt: { greater_than: new Date().toISOString() } }] } as never, sort: 'requestedAt', limit: 200, depth: 0, pagination: false, overrideAccess: true })).docs as unknown as Case[]
  } catch (error) {
    payload.logger.warn({ err: error, msg: 'mfa: the open recoveries couldn’t be read, so none are listed' })
    return []
  }
  const out: RecoverySummary[] = []
  for (const doc of open) {
    if (doc.user === String(approver.id)) continue
    const account = await accountOf(payload, o, doc.user, args.req)
    if (!account || !(await mayApprove(payload, o, approver, account, args.req))) continue
    out.push({ id: String(doc.id), account: doc.user, requestedAt: iso(doc.requestedAt), expiresAt: iso(doc.expiresAt) })
  }
  return out
}

/**
 * A second person approves a recovery, and the link goes to the account's own address. `approver` is the signed-in
 * person's id. Refuses (`notAllowed`) unless the site's `canApprove` answers exactly `true` and the approver isn't the
 * account; `gone` when the recovery is no longer open, or ended while it was being approved; `notSent` when it couldn't
 * be logged, the link couldn't be sent or the approval couldn't be stored. After `gone` or `notSent` no link of this
 * approval works. `unsure` when nothing could tell whether the approval was stored: its link may work, so decline the
 * recovery if it shouldn't go ahead. The link works only once it was sent, the approval was recorded and that is stored.
 * `note` is the approver's own record of how they checked who the person is (never a password, a code or an ID
 * number), kept on the recovery.
 */
export async function approveRecovery(payload: Payload, args: { id: unknown; approver: unknown; note?: string; req?: PayloadRequest }): Promise<void> {
  const o = on(payload)
  const r = o.recovery
  const { doc, approver, account } = await authorize(payload, o, args, 'approve')
  const now = Date.now()
  const token = randomBytes(32).toString('base64url')
  const linkHash = hashOf(payload, token)
  const pending: Pending = { id: doc.id, linkHash, undo: { status: 'open', how: null, approvedBy: null, approvedAt: null, note: null, linkHash: null, linkExpires: null }, req: args.req }
  const ended = () => new MfaRefused('gone', 'That recovery ended while it was being approved, so it wasn’t approved.')
  // Put back as it was: it can be approved again.
  const notSent = () => new MfaRefused('notSent', 'The link couldn’t be sent, so nothing was approved. Try again.')
  // No link of this approval works, but the recovery may be left being approved, which hides it from the list until a
  // new request replaces it.
  const held = () => new MfaRefused('notSent', 'Nothing was approved, and no link from this approval works. If the recovery is still listed, try again. If not, the person can ask again after 15 minutes.')
  // `approving` until the link was sent and the approval recorded: no link works in it.
  const claim = await cases.tryMove(payload, o, [{ id: { equals: doc.id } }, { status: { equals: 'open' } }, { expiresAt: { greater_than: new Date(now).toISOString() } }], {
    status: 'approving',
    how: 'approved',
    approvedBy: String(approver.id),
    approvedAt: new Date(now).toISOString(),
    note: typeof args.note === 'string' ? args.note.trim().slice(0, 2000) : null,
    linkHash,
    linkExpires: new Date(now + r.linkHours * HOUR).toISOString(),
  })
  if (claim === FAILED) {
    // It may have landed. Only this approval writes this link's hash, so the record says which. Nothing was sent yet.
    const latest = await cases.read(payload, o, doc.id)
    if (latest === FAILED) {
      const stopped = await stopPending(payload, o, pending, false)
      if (stopped === 'undone') throw notSent()
      if (stopped === 'canceled' || stopped === 'ended') throw ended()
      throw held()
    }
    const ours = latest?.status === 'approving' && latest.linkHash === linkHash
    if (!ours) {
      if (latest?.status === 'open') throw notSent()
      throw new MfaRefused('gone', 'That recovery is no longer waiting for approval.')
    }
  } else if (!claim) throw new MfaRefused('gone', 'That recovery is no longer waiting for approval.')
  try {
    await deliver(payload, o, { kind: 'link', to: account.email ?? null, account: { id: account.id, email: account.email ?? null }, approver: String(approver.id), link: r.link(token), hours: r.linkHours, req: args.req })
    // Recorded only while it is still this approval and the holder hasn't canceled.
    await stillPending(payload, o, pending)
    await emit(payload, { type: 'recovery-approved', user: doc.user, req: args.req, detail: { by: String(approver.id) } })
  } catch (error) {
    // The link has never worked here.
    const stopped = await stopPending(payload, o, pending, false)
    if (error instanceof Gone || stopped === 'canceled' || stopped === 'ended') throw ended()
    payload.logger.error({ err: error, msg: stopped === 'undone' ? 'mfa: an approved recovery couldn’t be logged or sent, so it is open again' : 'mfa: an approved recovery couldn’t be logged or sent, and may be left being approved' })
    throw stopped === 'undone' ? notSent() : held()
  }
  const result = await goLive(payload, o, pending)
  if (result === 'live') return
  if (result === 'gone') throw ended()
  payload.logger.error({ msg: result === 'unsure' ? 'mfa: an approval was recorded, and it isn’t known whether its link works' : 'mfa: an approval was recorded, but its link was never made to work' })
  if (result === 'unsure') throw new MfaRefused('unsure', 'It isn’t known whether that approval went through, so its link may work. Decline the recovery if it shouldn’t go ahead.')
  throw result === 'held' ? held() : notSent()
}

/**
 * An approver turns a recovery down, open, being approved or already approved. Its link stops working at once, and the
 * holder is told.
 * Same rule as approving. A notice that can't be sent is logged, and the event says `notified: false`. `gone` when the
 * recovery had already ended, so no link of it works. `unsure` when the database failed and the decline isn't known to
 * have landed: its link may still work, so decline it again.
 */
export async function declineRecovery(payload: Payload, args: { id: unknown; approver: unknown; req?: PayloadRequest }): Promise<void> {
  const o = on(payload)
  const { doc, approver, account } = await authorize(payload, o, args, 'decline')
  const key = closed()
  const live = ['open', 'approving', 'approved']
  const moved = await cases.tryMove(payload, o, [{ id: { equals: doc.id } }, { status: { in: live } }], { status: 'declined', linkHash: null, liveKey: key, declinedBy: String(approver.id), declinedAt: new Date().toISOString() })
  let claimed = landed(moved) ? moved : null
  if (moved === FAILED) {
    // It may have landed. Only this decline writes this key, so the record says which.
    const latest = await cases.read(payload, o, doc.id)
    if (latest === FAILED) throw new MfaRefused('unsure', 'It isn’t known whether the recovery was declined, so its link may still work. Decline it again.')
    if (latest?.status === 'declined' && latest.liveKey === key) claimed = latest
    else if (latest && live.includes(latest.status)) throw new MfaRefused('unsure', 'The recovery couldn’t be declined, so its link may still work. Decline it again.')
  }
  if (!claimed) throw new MfaRefused('gone', 'That recovery has already finished.')
  let notified = false
  try {
    await deliver(payload, o, { kind: 'declined', to: account.email ?? null, account: { id: account.id, email: account.email ?? null }, approver: String(approver.id), req: args.req })
    notified = true
  } catch (error) {
    payload.logger.error({ err: error, msg: 'mfa: a recovery was declined, but the holder couldn’t be told' })
  }
  await note(payload, { type: 'recovery-declined', user: doc.user, req: args.req, detail: { by: String(approver.id), notified } })
}

/** Whether every part of a reset that began at `started` is written: the state, the passkeys and the old sessions. */
async function resetComplete(payload: Payload, o: On, userId: string, started: number): Promise<boolean> {
  try {
    const { state } = await loadState(payload, userId)
    if (isOnState(state) || !(time(state.resetAt) >= started)) return false
    if (o.passkeyConfig && (await hasPasskeys(payload, userId))) return false
    const user = await loadUser(payload, userId)
    if (!user) return false
    return !(user.sessions ?? []).some((s) => !(time(s.createdAt) >= time(state.resetAt)))
  } catch {
    return false
  }
}

/**
 * The emailed link's button. `expired` for anything that isn't a live link (unknown, used, declined, past its time, or
 * an approver who may no longer approve), without saying which. `done` once two-step is reset: the app, recovery codes
 * and passkeys are gone, every session is ended and the account has a window to set up again. `failed` when any part of
 * the reset wasn't written or the lookup read failed. The link may still work, and using it again then finishes the
 * reset, but `failed` also covers a dead link, for instance when the holder's cancel was answered `finished` in the
 * meantime and the recovery stays ended. Marks the link used in
 * one conditional write, so two presses can't both reset. After a recovery by link alone, password resets are refused
 * for `emailBlockHours`, or until the window to set up again closes if that is later.
 */
export async function useRecovery(payload: Payload, args: { token: unknown; req?: PayloadRequest }): Promise<'done' | 'expired' | 'failed'> {
  const o = on(payload)
  if (typeof args.token !== 'string' || !TOKEN.test(args.token)) return 'expired'
  const linkHash = hashOf(payload, args.token)
  const started = Date.now()
  const live = [{ linkHash: { equals: linkHash } }, { status: { equals: 'approved' } }, { linkExpires: { greater_than: new Date(started).toISOString() } }]
  // A read that fails says nothing about the link, so nothing is moved and the link is left as it is.
  const read = await cases.first(payload, o, { and: live })
  if (read === FAILED) return 'failed'
  const found = read ?? undefined
  if (!found) return 'expired'
  if (found.how !== 'link') {
    // The approver is checked again: someone who lost the right to approve since then can't have their link used.
    const approver = await accountOf(payload, o, found.approvedBy, args.req)
    const account = await accountOf(payload, o, found.user, args.req)
    if (!approver || !account || !(await mayApprove(payload, o, approver, account, args.req))) {
      await cases.move(payload, o, [{ id: { equals: found.id } }, { status: { equals: 'approved' } }], { status: 'expired', linkHash: null, liveKey: closed() })
      await note(payload, { type: 'recovery-refused', user: found.user, req: args.req, detail: { step: 'use', by: found.approvedBy ?? null, approverRefused: true } })
      return 'expired'
    }
  }
  const key = closed()
  const notAsked = { or: [{ cancelAskedAt: { exists: false } }, { cancelAskedAt: { equals: null } }] }
  const moved = await cases.tryMove(payload, o, [{ id: { equals: found.id } }, ...live], { status: 'used', usedAt: new Date(started).toISOString(), linkHash: null, liveKey: key })
  let claimed = landed(moved) ? moved : null
  if (moved === FAILED) {
    // It may have landed. Only this press writes this key, so the record says which.
    const latest = await cases.read(payload, o, found.id)
    if (latest !== FAILED && latest?.status === 'used' && latest.liveKey === key) claimed = latest
    else if (latest !== FAILED && !(latest?.status === 'approved' && latest.linkHash === linkHash)) return 'expired'
    else {
      // Still live, or unknown: put the link back if this press took it, so `failed` stays true.
      if (latest === FAILED) await cases.tryMove(payload, o, [{ id: { equals: found.id } }, { status: { equals: 'used' } }, { liveKey: { equals: key } }, notAsked], { status: 'approved', usedAt: null, linkHash, liveKey: found.user })
      await note(payload, { type: 'recovery-refused', user: found.user, req: args.req, detail: { step: 'use', by: found.approvedBy ?? null, linkRestored: latest === FAILED ? null : true } })
      return 'failed'
    }
  }
  if (!claimed) return 'expired'
  const by = claimed.approvedBy ?? null
  const byLink = claimed.how === 'link'
  const blockUntil = byLink ? new Date(Math.max(started + o.emailBlockHours * HOUR, started + o.recovery.enrollHours * HOUR)).toISOString() : undefined
  try {
    await resetFor(payload, claimed.user, { enrollHours: o.recovery.enrollHours, actor: by, req: args.req, ...(blockUntil ? { blockPasswordResetsUntil: blockUntil } : {}) })
  } catch (error) {
    // `resetFor` can throw after every write landed (the site's `onEvent` failed). Then it happened, and the link stays
    // used. Anything less, and the link works again so the reset can be finished.
    if (!(await resetComplete(payload, o, claimed.user, started))) {
      payload.logger.error({ err: error, msg: 'mfa: a recovery link was used but the reset didn’t finish; the link works again' })
      // Only while no holder has been told it already happened: after a cancel answered `finished`, the link stays used
      // and the recovery stays ended, so that answer stays true. The holder can ask again.
      const back = await cases.move(payload, o, [{ id: { equals: claimed.id } }, { status: { equals: 'used' } }, notAsked], { status: 'approved', usedAt: null, linkHash, liveKey: claimed.user })
      await note(payload, { type: 'recovery-refused', user: claimed.user, req: args.req, detail: { step: 'use', by, linkRestored: Boolean(back) } })
      return 'failed'
    }
  }
  const account = await accountOf(payload, o, claimed.user, args.req)
  let notified = false
  try {
    await deliver(payload, o, { kind: 'completed', to: account?.email ?? null, account: { id: claimed.user, email: account?.email ?? null }, approver: by, resetsBlockedUntil: blockUntil ?? null, req: args.req })
    notified = true
  } catch (error) {
    payload.logger.error({ err: error, msg: 'mfa: two-step was reset by a recovery link, but the holder couldn’t be told' })
  }
  await note(payload, { type: 'recovery-completed', user: claimed.user, req: args.req, detail: { how: claimed.how ?? 'approved', by, notified } })
  return 'done'
}

/**
 * The holder's cancel button. Stops the one recovery the token belongs to, while it is still open or approved, and
 * nothing else: no sign-in, no session, no change to the account. One conditional write settles a cancel racing the
 * reset link: `canceled` when the cancel landed, `finished` when the reset link had already been used (from then on that
 * link is never put back, even if the reset fails), and `expired` for anything else (unknown, already used, past its
 * time, or a recovery that ended another way), without saying which. Limited per client address, or per link when the
 * request has no known address; throws `MfaRefused` with `tooMany` when the limiter refuses or can't answer. Call it
 * only from the button, never when the page loads. Tells the approver who approved it, if any, and records it. The
 * request's address and query are left out of what it passes to the site's limiter, messages and log.
 */
export async function cancelRecovery(payload: Payload, args: { token: unknown; req?: PayloadRequest }): Promise<'canceled' | 'finished' | 'expired'> {
  const o = on(payload)
  const req = withoutAddress(args.req)
  // A token of the wrong shape names no link: nothing is looked up or counted.
  if (typeof args.token !== 'string' || !TOKEN.test(args.token)) return 'expired'
  const cancelHash = cancelHashOf(payload, args.token)
  if (!(await allowed(payload, 'recoveryCancel', null, req, { link: cancelHash }))) throw new MfaRefused('tooMany', 'Too many tries. Wait a few minutes and try again.')
  const now = new Date().toISOString()
  const live = { cancelExpires: { greater_than: now } }
  const key = closed()
  let claimed: Case | null = null
  /**
   * After a write that failed, what is true now. Only this cancel writes `key`, and only a cancel clears `cancelHash`
   * or sets `cancelAskedAt`, so the record says whether the recovery is stopped. Throws when that can't be told, or when
   * it is known that nothing was written.
   */
  const settle = async (): Promise<Case | 'canceled' | 'finished' | 'expired'> => {
    const latest = await cases.first(payload, o, { or: [{ cancelHash: { equals: cancelHash } }, { liveKey: { equals: key } }] })
    if (latest === FAILED) throw new MfaRefused('unsure', 'It isn’t known whether the recovery was canceled. Open the link from your email again and press the button once more.')
    if (!latest) return 'expired'
    if (latest.status === 'canceled' && latest.liveKey === key) return latest
    if (!(time(latest.cancelExpires) > Date.now())) return 'expired'
    const asked = Boolean(latest.cancelAskedAt)
    if (latest.status === 'approving' && asked) return 'canceled'
    if (latest.status === 'used' && asked) return 'finished'
    if (['open', 'approved', 'approving', 'used'].includes(latest.status)) throw new Error('mfa: a cancel couldn’t be written, so nothing was canceled')
    return 'expired'
  }
  // Twice at most: a reset that failed can put the link back between the two writes below.
  for (let round = 0; round < 2 && !claimed; round++) {
    const moved = await cases.tryMove(payload, o, [{ cancelHash: { equals: cancelHash } }, live, { status: { in: ['open', 'approved'] } }], { status: 'canceled', canceledAt: now, linkHash: null, cancelHash: null, liveKey: key })
    // Its link is going out and doesn't work yet: noted here, so it never will, and the sender ends and records it.
    const asked = moved === null ? await cases.tryMove(payload, o, [{ cancelHash: { equals: cancelHash } }, live, { status: { equals: 'approving' } }], { cancelAskedAt: now }) : null
    if (landed(asked)) return 'canceled'
    // The reset link was already used. Say `finished` only once that is written down: a reset that then fails leaves
    // the recovery ended (its link isn't put back), so the answer stays true.
    const told = moved === null && asked === null ? await cases.tryMove(payload, o, [{ cancelHash: { equals: cancelHash } }, live, { status: { equals: 'used' } }], { cancelAskedAt: now }) : null
    if (landed(told)) return 'finished'
    if (moved === FAILED || asked === FAILED || told === FAILED) {
      const settled = await settle()
      if (typeof settled === 'string') return settled
      claimed = settled
    } else claimed = moved
  }
  if (!claimed) return 'expired'
  // What it was when the cancel landed: waiting for an approver, approved by one, or a link sent by the mailbox alone.
  const was = claimed.how === 'link' ? 'link' : claimed.how === 'approved' ? 'approved' : 'open'
  await afterCancel(payload, o, claimed, req, { was, by: claimed.approvedBy ?? null })
  return 'canceled'
}

/** After a cancel has happened. Telling the approver and the log can't undo it, so failures there are logged. */
async function afterCancel(payload: Payload, o: On, claimed: Case, req: PayloadRequest | undefined, what: { was: 'link' | 'approved' | 'open'; by: string | null }): Promise<void> {
  let notified = false
  const approverId = what.by
  if (approverId) {
    const approver = await accountOf(payload, o, approverId, req)
    try {
      await deliver(payload, o, { kind: 'canceled', to: approver?.email ?? null, account: { id: claimed.user }, approver: approverId, req })
      notified = true
    } catch (error) {
      payload.logger.error({ err: error, msg: 'mfa: a recovery was canceled, but the approver couldn’t be told' })
    }
  }
  await note(payload, { type: 'recovery-canceled', user: claimed.user, req, detail: { was: what.was, by: approverId, notified } })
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
