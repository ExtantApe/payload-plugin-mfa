import { mongooseAdapter } from '@payloadcms/db-mongodb'
import { MongoMemoryReplSet } from 'mongodb-memory-server'
import { buildConfig, getPayload, type Payload } from 'payload'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'

import { afterPasswordReset, approveRecovery, codeFor, confirm, declineRecovery, isOnFor, listRecoveries, mfa, passwordResetAllowed, requestRecovery, resetFor, signIn, start, statusFor, useRecovery, type MfaEvent, type RecoveryMessage } from '../src/index.js'
import { optionsOf } from '../src/core.js'

/**
 * A made-up site with two locations. Admins approve recoveries at their own location, members recover by emailed link
 * alone, and a looked-after account is approved only by the person the site has on record for it. Everything is in memory.
 */
type U = { id: string; email: string; role: string; site?: string; keeper?: string }
const SECRET = 'a-made-up-app-secret-for-tests-only-0123456789'
const PW = 'correct-horse-battery'
let payload: Payload
let mongo: MongoMemoryReplSet
const mail: { kind: RecoveryMessage['kind']; to: string | null; link?: string; approver?: string | null }[] = []
const events: MfaEvent[] = []
const hookSaw: Record<string, unknown>[] = []
let mailOff = false
let logOff: MfaEvent['type'] | null = null
let n = 0
/** Work `requestRecovery` handed to `after`. Held, not run, while `hold` is set. */
let pending: Promise<void>[] = []
let held: (() => Promise<void>)[] = []
let hold = false
const flush = async () => {
  while (pending.length) await Promise.all(pending.splice(0))
}

const make = async (role = 'member', extra: Partial<U> = {}) =>
  (await payload.create({ collection: 'users', data: { email: `${role}-${++n}@example.com`, password: PW, role, site: 'north', ...extra } as never })) as unknown as U
const enrol = async (u: U) => {
  const { key } = await start(payload, { userId: u.id })
  await confirm(payload, { userId: u.id, code: codeFor(key) })
  return key
}
/** An account with two-step on. */
const locked = async (role = 'staff', extra: Partial<U> = {}) => {
  const u = await make(role, extra)
  const key = await enrol(u)
  return Object.assign(u, { key })
}
const reasonOf = async (p: Promise<unknown>) => {
  try {
    await p
    return 'ok'
  } catch (error) {
    return (error as { reason?: string }).reason ?? (error as Error).message
  }
}
const ask = async (u: { email: string }, address?: string) => {
  const out = await requestRecovery(payload, { email: u.email, ...(address ? { req: { context: { testAddress: address } } as never } : {}) })
  await flush()
  return out
}
const stateOf = async (u: U) => (await payload.find({ collection: 'mfa-state' as never, where: { user: { equals: u.id } }, limit: 1, overrideAccess: true })).docs[0] as unknown as Record<string, any>
const setState = (u: U, data: Record<string, unknown>) => payload.db.updateOne({ collection: 'mfa-state', where: { user: { equals: u.id } } as never, data })
const caseOf = async (u: U) => (await payload.find({ collection: 'mfa-recoveries' as never, where: { user: { equals: u.id } }, sort: '-createdAt', limit: 1, overrideAccess: true })).docs[0] as unknown as Record<string, any> | undefined
const casesOf = async (u: U) => (await payload.count({ collection: 'mfa-recoveries' as never, where: { user: { equals: u.id } }, overrideAccess: true })).totalDocs
const mailFor = (u: U, kind: RecoveryMessage['kind']) => mail.filter((m) => m.to === u.email && m.kind === kind)
const tokenFor = (u: U) => mailFor(u, 'link').at(-1)!.link!.split('/').pop()!
const eventsFor = (u: U, type: MfaEvent['type']) => events.filter((e) => e.user === u.id && e.type === type)
const whoIs = async (token: string) => (await payload.auth({ headers: new Headers({ Authorization: `JWT ${token}` }) })).user as { id: string } | null
const sessionIds = async (u: U) => (((await payload.findByID({ collection: 'users', id: u.id, overrideAccess: true, showHiddenFields: true, depth: 0 })) as unknown as { sessions?: { id: string }[] }).sessions ?? []).map((s) => s.id)
const backdate = (u: U, data: Record<string, unknown>) => payload.db.updateOne({ collection: 'mfa-recoveries', where: { user: { equals: u.id } } as never, data })
/** A staff recovery asked for and approved by another admin at the same location. */
const approved = async (role = 'staff') => {
  const u = await locked(role)
  const admin = await locked('admin')
  await ask(u)
  await approveRecovery(payload, { id: (await caseOf(u))!.id, approver: admin.id })
  return { u, admin, token: tokenFor(u) }
}

beforeAll(async () => {
  mongo = await MongoMemoryReplSet.create({ replSet: { count: 1, storageEngine: 'wiredTiger' } })
  const config = await buildConfig({
    secret: SECRET,
    telemetry: false,
    typescript: { autoGenerate: false },
    db: mongooseAdapter({ url: mongo.getUri('recovery'), ensureIndexes: true }),
    collections: [{ slug: 'users', auth: true, access: { read: () => true, update: () => true }, fields: [{ name: 'role', type: 'text' }, { name: 'site', type: 'text' }, { name: 'keeper', type: 'text' }] }],
    plugins: [
      mfa({
        requiredFor: ({ user }) => ['staff', 'admin'].includes((user as unknown as U).role),
        issuer: 'Test site',
        clientAddress: (req) => ((req.context as { testAddress?: string } | undefined)?.testAddress ?? null),
        onEvent: (e) => {
          if (logOff === e.type) throw new Error('the log is down')
          events.push({ ...e, req: undefined })
        },
        recovery: {
          link: (token) => `https://example.com/recover/${token}`,
          after: (work) => {
            if (hold) held.push(work)
            else pending.push(work())
          },
          needsApproval: ({ account }) => {
            hookSaw.push(account)
            const role = (account as unknown as U).role
            if (role === 'unsure') throw new Error('rule failed')
            if (role === 'loose') return 0 as never
            return role !== 'member'
          },
          canApprove: ({ approver, account }) => {
            hookSaw.push(approver, account)
            const a = approver as unknown as U
            const t = account as unknown as U
            if (a.role === 'thrower') throw new Error('rule failed')
            if (a.role === 'truthy') return 1 as never
            if (t.role === 'looked-after') return a.id === t.keeper
            return a.role === 'admin' && a.site === t.site
          },
          send: async (m) => {
            if (mailOff) throw new Error('email is off')
            mail.push({ kind: m.kind, to: m.to, link: m.link, approver: m.approver })
          },
        },
      }),
    ],
  })
  payload = await getPayload({ config })
}, 120_000)

afterAll(async () => {
  await payload?.destroy?.()
  await mongo?.stop()
})

beforeEach(() => {
  mailOff = false
  logOff = null
  hold = false
})

describe('setup', () => {
  const base = { secret: SECRET, collections: [{ slug: 'users', auth: true, fields: [] }] }
  const build = (recovery: unknown, extra: object = {}) => () => mfa({ recovery: recovery as never })({ ...base, ...extra } as never)
  it('adds its collection only when recovery is set, and refuses to start without a link or with odd hours', () => {
    const slugs = (out: unknown) => (out as { collections: { slug: string }[] }).collections.map((c) => c.slug)
    expect(slugs(mfa()(base as never))).not.toContain('mfa-recoveries')
    expect(slugs(build({ link: () => 'https://example.com' })())).toContain('mfa-recoveries')
    expect(build({})).toThrow(/link/)
    expect(build({ link: 'https://example.com' })).toThrow(/link/)
    expect(build({ link: () => '', canApprove: true })).toThrow(/canApprove/)
    for (const key of ['approveWithinHours', 'linkHours', 'enrollHours']) for (const bad of [0, -1, 337, Number.NaN, '5']) expect(build({ link: () => '', [key]: bad }), `${key}=${String(bad)}`).toThrow(new RegExp(key))
    expect(() => mfa({ limits: { recovery: 0 } })(base as never)).toThrow(/recovery/)
    expect(build({ link: () => '', after: 'later' })).toThrow(/after/)
    expect(build({ link: () => '', approverNeedsTwoStep: 'yes' })).toThrow(/approverNeedsTwoStep/)
    expect(build({ link: () => '' }, { collections: [...base.collections, { slug: 'mfa-recoveries', fields: [] }] })).toThrow(/already exists/)
  })
})

describe('asking for a recovery', () => {
  it('answers the same for an unknown address, an account without two-step and one with it, and only the last opens anything', async () => {
    const plain = await make('staff')
    const u = await locked()
    const before = mail.length
    const total = async () => (await payload.count({ collection: 'mfa-recoveries' as never, overrideAccess: true })).totalDocs
    const cases = await total()
    expect(await requestRecovery(payload, { email: 'nobody-here@example.com' })).toBeUndefined()
    expect(await requestRecovery(payload, { email: '' })).toBeUndefined()
    expect(await requestRecovery(payload, { email: { $ne: '' } })).toBeUndefined()
    expect(await ask(plain)).toBeUndefined()
    await flush()
    expect(mail.length).toBe(before)
    expect(await total()).toBe(cases)
    expect(await requestRecovery(payload, { email: `  ${u.email.toUpperCase()} ` })).toBeUndefined()
    await flush()
    expect(await casesOf(u)).toBe(1)
    expect((await caseOf(u))!.status).toBe('open')
  })

  it('tells the holder that someone asked, sends no link, and changes nothing yet', async () => {
    const u = await locked()
    await ask(u)
    expect(mailFor(u, 'requested')).toHaveLength(1)
    expect(mailFor(u, 'link')).toHaveLength(0)
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect(eventsFor(u, 'recovery-requested')[0]!.detail).toEqual({ approval: true })
  })

  it('keeps one recovery per account at a time, and takes three requests per account per window', async () => {
    const u = await locked()
    const admin = await locked('admin')
    await ask(u)
    await ask(u) // already waiting: nothing new
    expect(await casesOf(u)).toBe(1)
    expect(mailFor(u, 'requested')).toHaveLength(1)
    await declineRecovery(payload, { id: (await caseOf(u))!.id, approver: admin.id })
    await ask(u) // the third try in the window opens a new one
    expect(await casesOf(u)).toBe(2)
    await declineRecovery(payload, { id: (await caseOf(u))!.id, approver: admin.id })
    expect(await ask(u)).toBeUndefined() // the fourth is over the limit, and says nothing different
    expect(await casesOf(u)).toBe(2)
  })

  it('opens nothing and logs nothing when the holder can’t be told, and opens nothing when the request can’t be logged', async () => {
    const u = await locked()
    mailOff = true
    expect(await ask(u)).toBeUndefined()
    expect((await caseOf(u))!.status).toBe('expired')
    expect(eventsFor(u, 'recovery-requested')).toHaveLength(0)
    expect(await listRecoveries(payload, { approver: (await locked('admin')).id })).not.toContainEqual(expect.objectContaining({ account: u.id }))
    mailOff = false
    logOff = 'recovery-requested'
    const v = await locked()
    expect(await ask(v)).toBeUndefined()
    expect((await caseOf(v))!.status).toBe('expired')
    // A member's link went out before the log failed, and it doesn't work.
    const w = await locked('member')
    await ask(w)
    expect((await caseOf(w))!).toMatchObject({ status: 'expired', linkHash: null })
    expect(await useRecovery(payload, { token: tokenFor(w) })).toBe('expired')
    expect(await isOnFor(payload, w.id)).toBe(true)
  })

  it('answers before it looks anything up, so a known and an unknown address take the same time', async () => {
    const u = await locked()
    const before = mail.length
    hold = true
    expect(await requestRecovery(payload, { email: u.email })).toBeUndefined()
    expect(await requestRecovery(payload, { email: 'nobody-here@example.com' })).toBeUndefined()
    // Both answered with nothing done yet, and each left the same one piece of work.
    expect(held).toHaveLength(2)
    expect(await casesOf(u)).toBe(0)
    expect(mail.length).toBe(before)
    hold = false
    await Promise.all(held.splice(0).map((work) => work()))
    expect(await casesOf(u)).toBe(1)
    expect(mailFor(u, 'requested')).toHaveLength(1)
    // With no `after` of the site's own, the work starts without being waited for.
    const v = await locked()
    const r = optionsOf(payload).recovery!
    const after = r.after
    r.after = undefined
    try {
      await requestRecovery(payload, { email: v.email })
      expect(await casesOf(v)).toBe(0)
      for (let i = 0; i < 100 && mailFor(v, 'requested').length === 0; i++) await new Promise((done) => setTimeout(done, 20))
    } finally {
      r.after = after
    }
    expect(await casesOf(v)).toBe(1)
  })

  it('counts requests per account and address together, so another address can’t use up the holder’s', async () => {
    const u = await locked()
    const admin = await locked('admin')
    const end = async () => declineRecovery(payload, { id: (await caseOf(u))!.id, approver: admin.id })
    await ask(u, '198.51.100.9')
    await end()
    await ask(u, '198.51.100.9')
    await end()
    await ask(u, '198.51.100.9')
    await end()
    await ask(u, '198.51.100.9') // the fourth from that address is over the limit
    expect(await casesOf(u)).toBe(3)
    await ask(u, '203.0.113.20') // the holder's own address still gets through
    expect(await casesOf(u)).toBe(4)
    expect((await caseOf(u))!.status).toBe('open')
  })
})

describe('approval by a second person', () => {
  it('runs end to end: asked, approved by another admin, link used, two-step reset, every session ended, holder told, all of it logged', async () => {
    const u = await locked()
    const admin = await locked('admin')
    const session = await signIn(payload, { email: u.email, password: PW, code: codeFor(u.key, Date.now() + 30_000) })
    expect((await whoIs(session.token!))?.id).toBe(u.id)
    await ask(u)
    const open = await listRecoveries(payload, { approver: admin.id })
    const mine = open.find((c) => c.account === u.id)!
    expect(mine).toEqual({ id: expect.any(String), account: u.id, requestedAt: expect.any(String), expiresAt: expect.any(String) })
    await approveRecovery(payload, { id: mine.id, approver: admin.id, note: '  Video call, matched the staff directory photo.  ' })
    const sent = mailFor(u, 'link')
    expect(sent).toHaveLength(1)
    expect(sent[0]!.approver).toBe(admin.id)
    expect(await isOnFor(payload, u.id)).toBe(true) // approval alone resets nothing
    expect(await listRecoveries(payload, { approver: admin.id })).not.toContainEqual(expect.objectContaining({ account: u.id }))

    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('done')
    expect(await statusFor(payload, u.id)).toEqual({ on: false, since: null, recoveryLeft: 0 })
    expect(await whoIs(session.token!)).toBeNull()
    expect(await sessionIds(u)).toEqual([])
    // A required account gets its window to set up again.
    expect(await reasonOf(signIn(payload, { email: u.email, password: PW }))).toBe('ok')
    expect(mailFor(u, 'completed')).toHaveLength(1)

    const record = (await caseOf(u))!
    expect(record).toMatchObject({ user: u.id, status: 'used', how: 'approved', approvedBy: admin.id, note: 'Video call, matched the staff directory photo.', linkHash: null })
    expect(record.requestedAt && record.approvedAt && record.usedAt).toBeTruthy()
    expect(eventsFor(u, 'recovery-approved')[0]!.detail).toEqual({ by: admin.id })
    expect(eventsFor(u, 'reset')[0]!.detail).toMatchObject({ by: admin.id })
    expect(eventsFor(u, 'recovery-completed')[0]!.detail).toEqual({ how: 'approved', by: admin.id, notified: true })
  })

  it('refuses the same way: nobody signed in, the person themselves, the wrong role, another location, an unknown recovery', async () => {
    const u = await locked('admin') // an admin who lost their own second step
    const member = await make('member')
    const elsewhere = await locked('admin', { site: 'south' })
    await ask(u)
    const id = (await caseOf(u))!.id
    const before = mail.length
    for (const approver of [undefined, null, '', 'not-an-id', '000000000000000000000000', { id: u.id }, u.id, member.id, elsewhere.id]) {
      expect(await reasonOf(approveRecovery(payload, { id, approver })), `approve as ${JSON.stringify(approver)}`).toBe('notAllowed')
      expect(await reasonOf(declineRecovery(payload, { id, approver })), `decline as ${JSON.stringify(approver)}`).toBe('notAllowed')
    }
    const ok = await locked('admin')
    for (const bad of [undefined, null, 'not-an-id', '000000000000000000000000', { $ne: null }]) expect(await reasonOf(approveRecovery(payload, { id: bad, approver: ok.id }))).toBe('notAllowed')
    expect((await caseOf(u))!.status).toBe('open')
    expect(mail.length).toBe(before)
    // The person's own try is on the record, named.
    expect(eventsFor(u, 'recovery-refused').map((e) => e.detail)).toContainEqual({ step: 'approve', by: u.id })
    expect(eventsFor(u, 'recovery-refused').map((e) => e.detail)).toContainEqual({ step: 'approve', by: null })
    // And the right person still can.
    expect(await reasonOf(approveRecovery(payload, { id, approver: ok.id }))).toBe('ok')
  })

  it('takes only an exact true from the site’s rule, and refuses when the rule throws', async () => {
    const u = await locked()
    await ask(u)
    const id = (await caseOf(u))!.id
    expect(await reasonOf(approveRecovery(payload, { id, approver: (await locked('truthy')).id }))).toBe('notAllowed')
    expect(await reasonOf(approveRecovery(payload, { id, approver: (await locked('thrower')).id }))).toBe('notAllowed')
    expect(await listRecoveries(payload, { approver: (await locked('truthy')).id })).toEqual([])
    expect(await listRecoveries(payload, { approver: (await locked('thrower')).id })).toEqual([])
    expect((await caseOf(u))!.status).toBe('open')
    expect(mailFor(u, 'link')).toHaveLength(0)
  })

  it('refuses everyone when the site gives no rule', async () => {
    const u = await locked()
    const admin = await locked('admin')
    await ask(u)
    const r = optionsOf(payload).recovery!
    const rule = r.canApprove
    r.canApprove = undefined
    try {
      expect(await reasonOf(approveRecovery(payload, { id: (await caseOf(u))!.id, approver: admin.id }))).toBe('notAllowed')
      expect(await listRecoveries(payload, { approver: admin.id })).toEqual([])
    } finally {
      r.canApprove = rule
    }
  })

  it('lists only what the approver may act on: never their own, another location’s, or anything for someone signed out', async () => {
    const u = await locked('admin')
    const south = await locked('staff', { site: 'south' })
    await ask(u)
    await ask(south)
    const peer = await locked('admin')
    const accounts = async (approver: unknown) => (await listRecoveries(payload, { approver })).map((c) => c.account)
    expect(await accounts(peer.id)).toContain(u.id)
    expect(await accounts(peer.id)).not.toContain(south.id)
    expect(await accounts(u.id)).not.toContain(u.id)
    expect(await accounts((await locked('admin', { site: 'south' })).id)).toContain(south.id)
    expect(await accounts((await make('member')).id)).toEqual([])
    expect(await accounts(undefined)).toEqual([])
    expect(await accounts('000000000000000000000000')).toEqual([])
  })

  it('gives the site’s rules the accounts without a password hash, salt or sessions', async () => {
    const { u } = await approved()
    await signIn(payload, { email: u.email, password: PW, code: codeFor(u.key, Date.now() + 30_000) })
    await listRecoveries(payload, { approver: (await locked('admin')).id })
    expect(hookSaw.length).toBeGreaterThan(0)
    for (const seen of hookSaw) for (const key of ['hash', 'salt', 'sessions', 'password', 'resetPasswordToken']) expect(seen).not.toHaveProperty(key)
  })

  it('lets one of two approvals at once through, and sends one link', async () => {
    const u = await locked()
    const [a, b] = [await locked('admin'), await locked('admin')]
    await ask(u)
    const id = (await caseOf(u))!.id
    const results = await Promise.all([reasonOf(approveRecovery(payload, { id, approver: a.id })), reasonOf(approveRecovery(payload, { id, approver: b.id }))])
    expect(results.sort()).toEqual(['gone', 'ok'])
    expect(mailFor(u, 'link')).toHaveLength(1)
  })

  it('won’t approve once the time to approve has passed, and a new request then opens a fresh one', async () => {
    const u = await locked()
    const admin = await locked('admin')
    await ask(u)
    await backdate(u, { expiresAt: new Date(Date.now() - 1000).toISOString() })
    expect(await reasonOf(approveRecovery(payload, { id: (await caseOf(u))!.id, approver: admin.id }))).toBe('gone')
    expect(await listRecoveries(payload, { approver: admin.id })).not.toContainEqual(expect.objectContaining({ account: u.id }))
    expect(mailFor(u, 'link')).toHaveLength(0)
    await ask(u)
    expect(await casesOf(u)).toBe(2)
    expect((await caseOf(u))!.status).toBe('open')
  })

  it('approves nothing when the link can’t be sent, or the approval can’t be logged, and leaves the recovery open', async () => {
    const u = await locked()
    const admin = await locked('admin')
    await ask(u)
    const id = (await caseOf(u))!.id
    mailOff = true
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('notSent')
    mailOff = false
    expect((await caseOf(u))!).toMatchObject({ status: 'open', linkHash: null, approvedBy: null, linkExpires: null })
    expect(eventsFor(u, 'recovery-approved')).toHaveLength(0)
    logOff = 'recovery-approved'
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('notSent')
    logOff = null
    expect((await caseOf(u))!).toMatchObject({ status: 'open', linkHash: null })
    // The link went out before the log failed, and it doesn't work.
    expect(mailFor(u, 'link')).toHaveLength(1)
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('expired')
    expect(await isOnFor(payload, u.id)).toBe(true)
    // With the site's own sender gone and no email adapter, nothing can be sent either.
    const r = optionsOf(payload).recovery!
    const send = r.send
    r.send = undefined
    try {
      expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('notSent')
    } finally {
      r.send = send
    }
    expect((await caseOf(u))!.status).toBe('open')
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('ok')
    expect(mailFor(u, 'link')).toHaveLength(2)
    expect(eventsFor(u, 'recovery-approved')).toHaveLength(1)
  })

  it('declines an open or an approved recovery, and the link stops working', async () => {
    const { u, admin, token } = await approved()
    const id = (await caseOf(u))!.id
    await declineRecovery(payload, { id, approver: admin.id })
    expect((await caseOf(u))!).toMatchObject({ status: 'declined', declinedBy: admin.id, linkHash: null })
    expect(await useRecovery(payload, { token })).toBe('expired')
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect(await reasonOf(approveRecovery(payload, { id, approver: (await locked('admin')).id }))).toBe('gone')
    expect(await reasonOf(declineRecovery(payload, { id, approver: admin.id }))).toBe('gone')
    expect(eventsFor(u, 'recovery-declined')[0]!.detail).toEqual({ by: admin.id, notified: true })
    expect(mailFor(u, 'declined')).toHaveLength(1)
    // Declined even when the holder can't be told, and the record says so.
    const v = await locked()
    await ask(v)
    mailOff = true
    await declineRecovery(payload, { id: (await caseOf(v))!.id, approver: admin.id })
    expect((await caseOf(v))!.status).toBe('declined')
    expect(eventsFor(v, 'recovery-declined')[0]!.detail).toEqual({ by: admin.id, notified: false })
  })

  it('refuses an approver who has no second step of their own, unless the site turns that off', async () => {
    const u = await locked()
    const bare = await make('admin')
    await ask(u)
    const id = (await caseOf(u))!.id
    expect(await reasonOf(approveRecovery(payload, { id, approver: bare.id }))).toBe('notAllowed')
    expect(await listRecoveries(payload, { approver: bare.id })).toEqual([])
    const r = optionsOf(payload).recovery!
    r.approverNeedsTwoStep = false
    try {
      expect(await reasonOf(approveRecovery(payload, { id, approver: bare.id }))).toBe('ok')
    } finally {
      r.approverNeedsTwoStep = true
    }
  })

  it('checks the approver again when the link is used', async () => {
    const { u, admin, token } = await approved()
    await payload.db.updateOne({ collection: 'users', where: { id: { equals: admin.id } } as never, data: { site: 'south' } })
    expect(await useRecovery(payload, { token })).toBe('expired')
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect((await caseOf(u))!).toMatchObject({ status: 'expired', linkHash: null })
    expect(eventsFor(u, 'recovery-refused').at(-1)!.detail).toMatchObject({ step: 'use', by: admin.id, approverRefused: true })
    // An approver who has since lost their own second step is refused the same way.
    const next = await approved()
    await resetFor(payload, next.admin.id)
    expect(await useRecovery(payload, { token: next.token })).toBe('expired')
    expect(await isOnFor(payload, next.u.id)).toBe(true)
  })
})

describe('an account someone else looks after', () => {
  it('is approved only by the person the site names for it, and an admin can’t stand in', async () => {
    const keeper = await locked('member')
    const other = await make('member')
    const admin = await locked('admin')
    const young = await locked('looked-after', { keeper: keeper.id })
    await ask(young)
    const id = (await caseOf(young))!.id
    expect(mailFor(young, 'link')).toHaveLength(0)
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('notAllowed')
    expect(await reasonOf(approveRecovery(payload, { id, approver: other.id }))).toBe('notAllowed')
    expect(await reasonOf(approveRecovery(payload, { id, approver: young.id }))).toBe('notAllowed')
    expect((await listRecoveries(payload, { approver: keeper.id })).map((c) => c.account)).toEqual([young.id])
    expect(await reasonOf(approveRecovery(payload, { id, approver: keeper.id }))).toBe('ok')
    expect(mailFor(young, 'link')[0]!.approver).toBe(keeper.id)
    expect(await useRecovery(payload, { token: tokenFor(young) })).toBe('done')
    expect(await isOnFor(payload, young.id)).toBe(false)
  })
})

describe('the emailed link', () => {
  it('works once', async () => {
    const { u, token } = await approved()
    expect(await useRecovery(payload, { token })).toBe('done')
    expect(await useRecovery(payload, { token })).toBe('expired')
    // Set up again, and the spent link can't undo it.
    await enrol(u)
    expect(await useRecovery(payload, { token })).toBe('expired')
    expect(await isOnFor(payload, u.id)).toBe(true)
  })

  it('lets one of two presses at once through', async () => {
    const { u, token } = await approved()
    const results = await Promise.all([useRecovery(payload, { token }), useRecovery(payload, { token })])
    expect(results.sort()).toEqual(['done', 'expired'])
    expect(eventsFor(u, 'reset')).toHaveLength(1)
    expect(mailFor(u, 'completed')).toHaveLength(1)
  })

  it('stops working when its time has passed', async () => {
    const { u, token } = await approved()
    await backdate(u, { linkExpires: new Date(Date.now() - 1000).toISOString() })
    expect(await useRecovery(payload, { token })).toBe('expired')
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect(mailFor(u, 'completed')).toHaveLength(0)
  })

  it('answers expired for anything that isn’t a live link, and keeps only the link’s hash', async () => {
    const { u, token } = await approved()
    for (const bad of [undefined, null, '', 'short', `${token}x`, token.slice(1), 'A'.repeat(43), { $ne: null }, [token]]) expect(await useRecovery(payload, { token: bad })).toBe('expired')
    expect(await isOnFor(payload, u.id)).toBe(true)
    const stored = JSON.stringify(await caseOf(u))
    expect(stored).not.toContain(token)
    expect(JSON.stringify(events)).not.toContain(token)
    expect(JSON.stringify(events)).not.toContain(u.email)
  })

  it('still works after a reset that failed, and stays used when only the site’s log failed after the reset', async () => {
    const { u, token } = await approved()
    const r = optionsOf(payload).recovery!
    const hours = r.enrollHours
    r.enrollHours = 9999 // makes the reset itself refuse
    try {
      expect(await useRecovery(payload, { token })).toBe('failed')
    } finally {
      r.enrollHours = hours
    }
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect((await caseOf(u))!.status).toBe('approved')
    expect(eventsFor(u, 'recovery-refused').at(-1)!.detail).toMatchObject({ step: 'use', linkRestored: true })
    logOff = 'reset' // the reset is written, then the site's log throws
    expect(await useRecovery(payload, { token })).toBe('done')
    logOff = null
    expect(await isOnFor(payload, u.id)).toBe(false)
    expect((await caseOf(u))!.status).toBe('used')
    expect(await useRecovery(payload, { token })).toBe('expired')
  })

  it('says failed and keeps the link working when part of the reset wasn’t written, and finishes on the next press', async () => {
    const { u, token } = await approved()
    const session = await signIn(payload, { email: u.email, password: PW, code: codeFor(u.key, Date.now() + 30_000) })
    const db = payload.db
    const real = db.updateOne.bind(db)
    db.updateOne = (async (args: { collection: string; data: Record<string, unknown> }) => {
      if (args.collection === 'users' && 'sessions' in args.data) throw new Error('the database is down')
      return real(args as never)
    }) as typeof db.updateOne
    try {
      expect(await useRecovery(payload, { token })).toBe('failed')
    } finally {
      db.updateOne = real
    }
    expect((await caseOf(u))!.status).toBe('approved')
    expect(eventsFor(u, 'recovery-completed')).toHaveLength(0)
    expect(await useRecovery(payload, { token })).toBe('done')
    expect(await whoIs(session.token!)).toBeNull()
    expect(await sessionIds(u)).toEqual([])
  })

  it('resets even when the holder can’t be told afterwards, and the record says so', async () => {
    const { u, token } = await approved()
    mailOff = true
    expect(await useRecovery(payload, { token })).toBe('done')
    expect(await isOnFor(payload, u.id)).toBe(false)
    expect(eventsFor(u, 'recovery-completed')[0]!.detail).toMatchObject({ notified: false })
  })
})

describe('recovery by the mailbox alone', () => {
  it('sends the link straight to the account when the site’s rule says exactly false', async () => {
    const u = await locked('member')
    await ask(u)
    expect(mailFor(u, 'requested')).toHaveLength(0)
    expect(mailFor(u, 'link')).toHaveLength(1)
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('done')
    expect(await isOnFor(payload, u.id)).toBe(false)
    expect((await caseOf(u))!).toMatchObject({ status: 'used', how: 'link' })
    expect((await caseOf(u))!.approvedBy ?? null).toBeNull()
    expect(eventsFor(u, 'recovery-completed')[0]!.detail).toEqual({ how: 'link', by: null, notified: true })
    expect(mailFor(u, 'completed')).toHaveLength(1)
  })

  it('needs an approver when the rule throws or answers anything but false', async () => {
    for (const role of ['unsure', 'loose']) {
      const u = await locked(role)
      await ask(u)
      expect(mailFor(u, 'link'), role).toHaveLength(0)
      expect((await caseOf(u))!.status, role).toBe('open')
    }
    const u = await locked('member')
    const r = optionsOf(payload).recovery!
    const rule = r.needsApproval
    r.needsApproval = undefined // no rule at all: everyone needs an approver
    try {
      await ask(u)
    } finally {
      r.needsApproval = rule
    }
    expect(mailFor(u, 'link')).toHaveLength(0)
    expect((await caseOf(u))!.status).toBe('open')
  })

  it('sends nothing right after a password reset, when the mailbox has just been used', async () => {
    const u = await locked('member')
    await afterPasswordReset(payload, { userId: u.id })
    await ask(u)
    expect(mailFor(u, 'link')).toHaveLength(0)
    expect(await casesOf(u)).toBe(0)
  })

  it('refuses a password reset after a recovery by link alone, for a while', async () => {
    const u = await locked('member')
    await ask(u)
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('done')
    expect(await passwordResetAllowed(payload, { userId: u.id })).toBe(false)
    const token = (await payload.forgotPassword({ collection: 'users', data: { email: u.email }, disableEmail: true })) as string
    await expect(payload.resetPassword({ collection: 'users', data: { token, password: 'a-brand-new-password-1' }, overrideAccess: true })).rejects.toThrow(/invalid or has expired/)
    expect(await reasonOf(signIn(payload, { email: u.email, password: 'a-brand-new-password-1' }))).not.toBe('ok')
    expect(eventsFor(u, 'password-reset-refused')).toHaveLength(1)
    const until = new Date((await stateOf(u)).passwordResetsBlockedUntil).getTime()
    expect(until).toBeGreaterThan(Date.now() + 23 * 3_600_000)
    expect(mailFor(u, 'completed').at(-1)).toBeDefined()
    // Once the time has passed, a reset goes through.
    await setState(u, { passwordResetsBlockedUntil: new Date(Date.now() - 1000).toISOString() })
    expect(await passwordResetAllowed(payload, { userId: u.id })).toBe(true)
    await payload.resetPassword({ collection: 'users', data: { token, password: 'a-brand-new-password-1' }, overrideAccess: true })
  })

  it('leaves password resets alone after a recovery a second person approved', async () => {
    const { u, token } = await approved()
    expect(await useRecovery(payload, { token })).toBe('done')
    expect(await passwordResetAllowed(payload, { userId: u.id })).toBe(true)
  })

  it('needs an approver once a password was set through the mailbox, until the account gives its second step again', async () => {
    const u = await locked('member')
    await afterPasswordReset(payload, { userId: u.id })
    await setState(u, { emailBlockedUntil: new Date(Date.now() - 1000).toISOString() }) // well after the reset
    await ask(u)
    expect(mailFor(u, 'link')).toHaveLength(0)
    expect(await casesOf(u)).toBe(0)
    await new Promise((done) => setTimeout(done, 5))
    await signIn(payload, { email: u.email, password: PW, code: codeFor(u.key, Date.now() + 30_000) })
    await ask(u)
    expect(mailFor(u, 'link')).toHaveLength(1)
  })

  it('leaves no working link when the email can’t be sent', async () => {
    const u = await locked('member')
    mailOff = true
    expect(await ask(u)).toBeUndefined()
    expect((await caseOf(u))!).toMatchObject({ status: 'expired', linkHash: null })
  })
})

describe('after a password reset', () => {
  it('ends the other sessions, keeps the one the reset made, tells the holder and records it', async () => {
    const u = await make('member')
    const one = await signIn(payload, { email: u.email, password: PW })
    const two = await signIn(payload, { email: u.email, password: PW })
    expect((await whoIs(one.token!))?.id).toBe(u.id)
    const token = (await payload.forgotPassword({ collection: 'users', data: { email: u.email }, disableEmail: true })) as string
    const result = await payload.resetPassword({ collection: 'users', data: { token, password: 'a-brand-new-password-1' }, overrideAccess: true })
    expect(await whoIs(one.token!)).toBeNull()
    expect(await whoIs(two.token!)).toBeNull()
    expect((await whoIs(result.token!))?.id).toBe(u.id)
    expect(await sessionIds(u)).toHaveLength(1)
    expect(mailFor(u, 'password-reset')).toHaveLength(1)
    expect(eventsFor(u, 'password-reset')[0]!.detail).toEqual({ notified: true })
    expect(eventsFor(u, 'email-codes-blocked')).toHaveLength(1)
    // Payload's link works once, and an unknown address gets no error and no mail.
    await expect(payload.resetPassword({ collection: 'users', data: { token, password: 'another-password-2' }, overrideAccess: true })).rejects.toThrow()
    const before = mail.length
    await expect(payload.forgotPassword({ collection: 'users', data: { email: 'nobody-here@example.com' }, disableEmail: true })).resolves.toBeNull()
    expect(mail.length).toBe(before)
  })

  it('refuses a reset link past its time', async () => {
    const u = await make('member')
    const token = (await payload.forgotPassword({ collection: 'users', data: { email: u.email }, disableEmail: true })) as string
    await payload.db.updateOne({ collection: 'users', where: { id: { equals: u.id } } as never, data: { resetPasswordExpiration: new Date(Date.now() - 1000).toISOString() } })
    await expect(payload.resetPassword({ collection: 'users', data: { token, password: 'a-brand-new-password-1' }, overrideAccess: true })).rejects.toThrow()
    expect(await reasonOf(signIn(payload, { email: u.email, password: PW }))).toBe('ok')
    expect(mailFor(u, 'password-reset')).toHaveLength(0)
  })

  it('for a site’s own reset form: ends every session, or all but the one named, and still finishes when the notice fails', async () => {
    const u = await make('member')
    for (let i = 0; i < 3; i++) await signIn(payload, { email: u.email, password: PW })
    const ids = await sessionIds(u)
    expect(await afterPasswordReset(payload, { userId: u.id, keepSession: ids[1]! })).toEqual({ sessionsEnded: 2, notified: true })
    expect(await sessionIds(u)).toEqual([ids[1]])
    expect(await afterPasswordReset(payload, { userId: u.id, keepSession: 'not-a-session' })).toEqual({ sessionsEnded: 1, notified: true })
    expect(await sessionIds(u)).toEqual([])
    const kept = await signIn(payload, { email: u.email, password: PW })
    mailOff = true
    expect(await afterPasswordReset(payload, { userId: u.id })).toEqual({ sessionsEnded: 1, notified: false })
    expect(await whoIs(kept.token!)).toBeNull()
    expect(eventsFor(u, 'password-reset').at(-1)!.detail).toEqual({ notified: false })
    expect(await reasonOf(afterPasswordReset(payload, { userId: '000000000000000000000000' }))).toBe('notFound')
  })
})

describe('closed to the API', () => {
  it('leaves the recovery collection out of GraphQL', () => {
    expect(payload.collections['mfa-recoveries' as never]!.config.graphQL).toBe(false)
  })

  it('keeps the recovery collection closed to every read and write, signed in or not', async () => {
    const { u, admin } = await approved()
    const id = (await caseOf(u))!.id
    for (const user of [undefined, { ...admin, collection: 'users' }, { ...u, collection: 'users' }]) {
      const as = { overrideAccess: false, ...(user ? { user: user as never } : {}) }
      await expect(payload.find({ collection: 'mfa-recoveries' as never, ...as })).rejects.toThrow()
      await expect(payload.create({ collection: 'mfa-recoveries' as never, data: { user: u.id, liveKey: 'x', status: 'approved' } as never, ...as })).rejects.toThrow()
      await expect(payload.update({ collection: 'mfa-recoveries' as never, id, data: { status: 'open' } as never, ...as })).rejects.toThrow()
      await expect(payload.delete({ collection: 'mfa-recoveries' as never, id, ...as })).rejects.toThrow()
    }
  })
})
