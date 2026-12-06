import { mongooseAdapter } from '@payloadcms/db-mongodb'
import { MongoMemoryReplSet } from 'mongodb-memory-server'
import { buildConfig, createLocalReq, getPayload, type Endpoint, type Payload, type PayloadRequest } from 'payload'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'

import { afterPasswordReset, approveRecovery, cancelRecovery, codeFor, confirm, declineRecovery, isOnFor, listRecoveries, mfa, passwordResetAllowed, requestRecovery, resetFor, signIn, start, statusFor, useRecovery, type MfaEvent, type RecoveryMessage } from '../src/index.js'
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
const mail: { kind: RecoveryMessage['kind']; to: string | null; link?: string; cancel?: string; approver?: string | null; account?: string }[] = []
const events: MfaEvent[] = []
const hookSaw: Record<string, unknown>[] = []
let mailOff = false
let logOff: MfaEvent['type'] | null = null
/** Runs inside the site's `send`, before it returns, once. */
let duringSend: ((m: RecoveryMessage) => Promise<void>) | null = null
/** Runs inside the site's log, before it returns, once, for an event of the type named. */
let duringEvent: { type: MfaEvent['type']; run: () => Promise<void> } | null = null
/**
 * Made-up database failures on the recovery collection. `update` names a write to fail: `throw` fails it before it is
 * made, `land` makes it and then answers with an error. While `find` is true, reads by id, or by either of two
 * conditions, fail.
 */
type Fault = { update?: (a: { data: Record<string, unknown> }) => 'throw' | 'land' | undefined; find?: boolean; findWhen?: (a: any) => boolean }
let fault: Fault | null = null
/** What the cancel passed on to the site's log and messages, from the request. */
const cancelSaw: { url?: string; query?: unknown; search?: string; context?: unknown }[] = []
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
        endpoint: true,
        clientAddress: (req) => ((req.context as { testAddress?: string } | undefined)?.testAddress ?? null),
        onEvent: async (e) => {
          if (logOff === e.type) throw new Error('the log is down')
          if (duringEvent?.type === e.type) {
            const run = duringEvent.run
            duringEvent = null
            await run()
          }
          if (e.type === 'recovery-canceled' && e.req) cancelSaw.push({ url: e.req.url, query: e.req.query, search: e.req.searchParams?.toString(), context: e.req.context })
          events.push({ ...e, req: undefined })
        },
        recovery: {
          link: (token) => `https://example.com/recover/${token}`,
          cancelLink: (token) => `https://example.com/recover/cancel/${token}`,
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
            if (duringSend) {
              const run = duringSend
              duringSend = null
              await run(m)
            }
            if (m.kind === 'canceled' && m.req) cancelSaw.push({ url: m.req.url, query: m.req.query, search: m.req.searchParams?.toString(), context: m.req.context })
            mail.push({ kind: m.kind, to: m.to, link: m.link, cancel: m.cancel, approver: m.approver, account: String(m.account.id) })
          },
        },
      }),
    ],
  })
  payload = await getPayload({ config })
  const db = payload.db as unknown as { updateOne: (a: any) => Promise<unknown> }
  const realUpdate = db.updateOne.bind(db)
  db.updateOne = async (a: any) => {
    const f = a.collection === 'mfa-recoveries' ? fault?.update?.(a) : undefined
    if (f === 'throw') throw new Error('the database is down')
    const out = await realUpdate(a)
    if (f === 'land') throw new Error('the database answered with an error')
    return out
  }
  const realFind = payload.find.bind(payload)
  ;(payload as unknown as { find: (a: any) => Promise<unknown> }).find = async (a: any) => {
    if (a.collection === 'mfa-recoveries' && fault?.findWhen?.(a)) throw new Error('the database is down')
    if (fault?.find && a.collection === 'mfa-recoveries' && (a.where?.id || a.where?.or)) throw new Error('the database is down')
    return realFind(a)
  }
}, 120_000)

afterAll(async () => {
  await payload?.destroy?.()
  await mongo?.stop()
})

beforeEach(() => {
  duringSend = null
  duringEvent = null
  fault = null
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
    expect(slugs(build({ link: () => 'https://example.com', cancelLink: () => 'https://example.com' })())).toContain('mfa-recoveries')
    expect(build({})).toThrow(/link/)
    expect(build({ link: () => '' })).toThrow(/cancelLink/)
    expect(build({ link: () => '', cancelLink: 'https://example.com' })).toThrow(/cancelLink/)
    expect(build({ link: 'https://example.com' })).toThrow(/link/)
    expect(build({ link: () => '', cancelLink: () => '', canApprove: true })).toThrow(/canApprove/)
    for (const key of ['approveWithinHours', 'linkHours', 'enrollHours']) for (const bad of [0, -1, 337, Number.NaN, '5']) expect(build({ link: () => '', cancelLink: () => '', [key]: bad }), `${key}=${String(bad)}`).toThrow(new RegExp(key))
    expect(() => mfa({ limits: { recovery: 0 } })(base as never)).toThrow(/recovery/)
    expect(build({ link: () => '', cancelLink: () => '', after: 'later' })).toThrow(/after/)
    expect(build({ link: () => '', cancelLink: () => '', approverNeedsTwoStep: 'yes' })).toThrow(/approverNeedsTwoStep/)
    expect(build({ link: () => '', cancelLink: () => '' }, { collections: [...base.collections, { slug: 'mfa-recoveries', fields: [] }] })).toThrow(/already exists/)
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

describe('a link works only once it was sent, recorded and stored', () => {
  const tokenOf = (m: { link?: string }) => m.link!.split('/').pop()!
  const cancelTokenFor = (u: U) => mail.filter((m) => m.to === u.email && m.cancel).at(-1)!.cancel!.split('/').pop()!
  const cancelAs = async (token: string) => {
    const req = (await createLocalReq({}, payload)) as PayloadRequest
    ;(req as { context: Record<string, unknown> }).context = { testAddress: `198.51.100.${++n % 250}-${n}` }
    return cancelRecovery(payload, { token, req })
  }
  /** The status a recovery write expects, from its conditions. */
  const expects = (a: any): string | undefined => (a.where?.and as any[] | undefined)?.find((c) => c?.status?.equals)?.status.equals
  const isGoLive = (a: { data: Record<string, unknown> }) => a.data.status === 'approved'
  const isCheck = (a: { data: Record<string, unknown> }) => 'cancelAskedAt' in a.data && a.data.cancelAskedAt === null
  const isUndo = (a: { data: Record<string, unknown> }) => a.data.status === 'open' || a.data.status === 'expired'
  /** Fails the last write as `how`, and every read by id from then on, along with any other write `also` names. */
  const lastWriteThenReads = (how: 'throw' | 'land', also: (a: any) => boolean = () => false): Fault => {
    const f: Fault = {
      update: (a) => {
        if (isGoLive(a)) {
          f.find = true
          return how
        }
        return f.find && also(a) ? 'throw' : undefined
      },
    }
    return f
  }
  const asked = async () => {
    const u = await locked()
    const admin = await locked('admin')
    await ask(u)
    return { u, admin, id: (await caseOf(u))!.id }
  }

  it('doesn’t work while the approval’s link is being sent or recorded, and works once it is', async () => {
    const { u, admin, id } = await asked()
    duringSend = async (m) => {
      expect(await useRecovery(payload, { token: tokenOf(m) })).toBe('expired')
    }
    duringEvent = {
      type: 'recovery-approved',
      run: async () => {
        expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('expired')
      },
    }
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('ok')
    expect(duringSend).toBeNull()
    expect(duringEvent).toBeNull()
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect((await caseOf(u))!.status).toBe('approved')
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('done')
    expect(eventsFor(u, 'recovery-approved')).toHaveLength(1)
    expect(eventsFor(u, 'recovery-completed')[0]!.detail).toMatchObject({ by: admin.id })
  })

  it('leaves no working link whenever the approver is told it wasn’t approved, whichever write or read fails', async () => {
    const failures: { fails: string; fault: Fault; status: string }[] = [
      { fails: 'the check before recording', fault: { update: (a) => (isCheck(a) ? 'throw' : undefined) }, status: 'open' },
      { fails: 'the check before recording, after landing', fault: { update: (a) => (isCheck(a) ? 'land' : undefined) }, status: 'open' },
      { fails: 'the check and its undo', fault: { update: (a) => (isCheck(a) || isUndo(a) ? 'throw' : undefined) }, status: 'approving' },
      { fails: 'the last write', fault: { update: (a) => (isGoLive(a) ? 'throw' : undefined) }, status: 'open' },
      { fails: 'the last write and its undo', fault: { update: (a) => (isGoLive(a) || isUndo(a) ? 'throw' : undefined) }, status: 'approving' },
      { fails: 'the last write and the read after it', fault: lastWriteThenReads('throw'), status: 'open' },
      { fails: 'the last write after landing, and the read after it', fault: lastWriteThenReads('land'), status: 'open' },
    ]
    for (const f of failures) {
      const { u, admin, id } = await asked()
      fault = f.fault
      const reason = await reasonOf(approveRecovery(payload, { id, approver: admin.id }))
      fault = null
      expect({ fails: f.fails, reason }).toEqual({ fails: f.fails, reason: 'notSent' })
      expect({ fails: f.fails, status: (await caseOf(u))!.status }).toEqual({ fails: f.fails, status: f.status })
      expect(mailFor(u, 'link')).toHaveLength(1)
      expect({ fails: f.fails, used: await useRecovery(payload, { token: tokenFor(u) }) }).toEqual({ fails: f.fails, used: 'expired' })
      expect(await isOnFor(payload, u.id)).toBe(true)
      // Put back as it was, it can be approved again, and only the new link works.
      if (f.status === 'open') {
        const old = tokenFor(u)
        expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('ok')
        expect(await useRecovery(payload, { token: old })).toBe('expired')
        expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('done')
      }
    }
    // The link can't be sent and nothing can be undone: no link went out, and nothing works.
    const { u, admin, id } = await asked()
    mailOff = true
    fault = { update: (a) => (isUndo(a) ? 'throw' : undefined) }
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('notSent')
    expect(mailFor(u, 'link')).toHaveLength(0)
    expect((await caseOf(u))!.status).toBe('approving')
  })

  it('approves when the last write lands but answers with an error', async () => {
    const { u, admin, id } = await asked()
    fault = { update: (a) => (isGoLive(a) ? 'land' : undefined) }
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('ok')
    fault = null
    expect(eventsFor(u, 'recovery-approved')).toHaveLength(1)
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('done')
  })

  it('says unsure only when nothing can tell whether the link works, and a decline then stops it', async () => {
    for (const landed of [true, false]) {
      const { u, admin, id } = await asked()
      fault = lastWriteThenReads(landed ? 'land' : 'throw', (a) => expects(a) === 'approved' || isUndo(a))
      expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('unsure')
      fault = null
      expect((await caseOf(u))!.status).toBe(landed ? 'approved' : 'approving')
      await declineRecovery(payload, { id, approver: admin.id })
      expect((await caseOf(u))!).toMatchObject({ status: 'declined', linkHash: null })
      expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('expired')
      expect(await isOnFor(payload, u.id)).toBe(true)
    }
  })

  it('lets the account ask again once a recovery left being approved has settled', async () => {
    const { u, admin, id } = await asked()
    fault = { update: (a) => (isCheck(a) || isUndo(a) ? 'throw' : undefined) }
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('notSent')
    fault = null
    expect((await caseOf(u))!.status).toBe('approving')
    await ask(u)
    expect(await casesOf(u)).toBe(1)
    await backdate(u, { approvedAt: new Date(Date.now() - 16 * 60_000).toISOString() })
    await ask(u)
    expect(await casesOf(u)).toBe(2)
    expect((await caseOf(u))!.status).toBe('open')
  })

  it('records a holder’s cancel after the approval it stopped, and the approval’s link never works', async () => {
    // Before the approval is recorded: the approval is refused and never recorded.
    const first = await asked()
    duringSend = async () => {
      expect(await cancelAs(cancelTokenFor(first.u))).toBe('canceled')
    }
    expect(await reasonOf(approveRecovery(payload, { id: first.id, approver: first.admin.id }))).toBe('gone')
    expect(eventsFor(first.u, 'recovery-approved')).toHaveLength(0)
    expect(eventsFor(first.u, 'recovery-canceled').map((e) => e.detail)).toEqual([{ was: 'open', by: null, notified: false }])
    expect(await useRecovery(payload, { token: tokenFor(first.u) })).toBe('expired')
    // After it is recorded: refused, the cancel recorded after it, and the approver told.
    const { u, admin, id } = await asked()
    duringEvent = {
      type: 'recovery-approved',
      run: async () => {
        expect(await cancelAs(cancelTokenFor(u))).toBe('canceled')
      },
    }
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('gone')
    expect((await caseOf(u))!).toMatchObject({ status: 'canceled', linkHash: null, cancelHash: null })
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('expired')
    const order = events.filter((e) => e.user === u.id && (e.type === 'recovery-approved' || e.type === 'recovery-canceled')).map((e) => e.type)
    expect(order).toEqual(['recovery-approved', 'recovery-canceled'])
    expect(eventsFor(u, 'recovery-canceled')[0]!.detail).toEqual({ was: 'approved', by: admin.id, notified: true })
    expect(mailFor(admin, 'canceled')).toHaveLength(1)
    expect(await cancelAs(cancelTokenFor(u))).toBe('expired')
    expect(await isOnFor(payload, u.id)).toBe(true)
  })

  it('makes a link sent by the mailbox alone work only once it was sent and recorded', async () => {
    const u = await locked('member')
    duringSend = async (m) => {
      expect(await useRecovery(payload, { token: tokenOf(m) })).toBe('expired')
    }
    duringEvent = {
      type: 'recovery-requested',
      run: async () => {
        expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('expired')
      },
    }
    await ask(u)
    expect(duringSend).toBeNull()
    expect(duringEvent).toBeNull()
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('done')
    // When the last write fails, the link never works and the account can ask again.
    const v = await locked('member')
    fault = { update: (a) => (isGoLive(a) ? 'throw' : undefined) }
    await ask(v)
    fault = null
    expect((await caseOf(v))!.status).toBe('expired')
    expect(await useRecovery(payload, { token: tokenFor(v) })).toBe('expired')
    await ask(v)
    expect(await casesOf(v)).toBe(2)
    // A cancel while it is being sent stops it for good.
    const w = await locked('member')
    duringSend = async (m) => {
      expect(await cancelAs(m.cancel!.split('/').pop()!)).toBe('canceled')
    }
    await ask(w)
    expect((await caseOf(w))!).toMatchObject({ status: 'canceled', linkHash: null })
    expect(await useRecovery(payload, { token: tokenFor(w) })).toBe('expired')
    expect(eventsFor(w, 'recovery-canceled').map((e) => e.detail)).toEqual([{ was: 'link', by: null, notified: false }])
    expect(await isOnFor(payload, w.id)).toBe(true)
  })
})

describe('a read that fails', () => {
  const isLinkRead = (a: any) => JSON.stringify(a.where).includes('linkHash')
  it('answers failed from useRecovery, and moves nothing, so the link still works after', async () => {
    const { u, token } = await approved()
    const before = await caseOf(u)
    fault = { findWhen: isLinkRead }
    expect(await useRecovery(payload, { token })).toBe('failed')
    fault = null
    const after = await caseOf(u)
    expect(after!.status).toBe(before!.status)
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect(eventsFor(u, 'recovery-completed')).toHaveLength(0)
    expect(await useRecovery(payload, { token })).toBe('done')
  })

  it('lists nothing from listRecoveries', async () => {
    const u = await locked()
    const admin = await locked('admin')
    await ask(u)
    expect((await listRecoveries(payload, { approver: admin.id })).length).toBeGreaterThan(0)
    fault = { findWhen: () => true }
    expect(await listRecoveries(payload, { approver: admin.id })).toEqual([])
    fault = null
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

describe('the holder’s cancel link', () => {
  /** The cancel token from the first notice of the account's latest recovery. */
  const cancelTokenFor = (u: U) => mail.filter((m) => m.to === u.email && m.cancel).at(-1)!.cancel!.split('/').pop()!
  let spots = 0
  /** Each call comes from its own made-up address, so the per-address limit stays out of the way unless a test wants it. */
  const reqFrom = async (address = `192.0.2.${++spots % 250}-${spots}`) => {
    const req = (await createLocalReq({}, payload)) as PayloadRequest
    ;(req as { context: Record<string, unknown> }).context = { testAddress: address }
    return req
  }
  const cancel = async (token: unknown, address?: string) => cancelRecovery(payload, { token, req: await reqFrom(address) })
  const endpoint = (method: 'get' | 'post') => (payload.collections.users!.config.endpoints as Endpoint[]).find((e) => e.path === '/mfa/recovery/cancel' && e.method === method)!
  const open = async (token: string) => {
    const req = await reqFrom()
    ;(req as { searchParams: URLSearchParams }).searchParams = new URLSearchParams({ token })
    ;(req as { url: string }).url = `http://localhost:3000/api/users/mfa/recovery/cancel?token=${encodeURIComponent(token)}`
    return endpoint('get').handler(req)
  }
  const press = async (token: string) => {
    const req = await reqFrom()
    ;(req as { headers: Headers }).headers = new Headers({ 'content-type': 'application/x-www-form-urlencoded' })
    ;(req as unknown as { text: () => Promise<string> }).text = async () => new URLSearchParams({ token }).toString()
    return endpoint('post').handler(req)
  }

  it('comes in the first notice of a recovery, whether it waits for an approver or goes straight to the mailbox', async () => {
    const staff = await locked()
    await ask(staff)
    expect(mailFor(staff, 'requested')[0]!.cancel).toMatch(/^https:\/\/example\.com\/recover\/cancel\/[A-Za-z0-9_-]{43}$/)
    const member = await locked('member')
    await ask(member)
    const first = mailFor(member, 'link')[0]!
    expect(first.cancel).toMatch(/^https:\/\/example\.com\/recover\/cancel\/[A-Za-z0-9_-]{43}$/)
    expect(first.cancel!.split('/').pop()).not.toBe(first.link!.split('/').pop())
  })

  it('keeps only the token’s hash, and never puts the token in an event', async () => {
    const u = await locked()
    await ask(u)
    const token = cancelTokenFor(u)
    const record = (await caseOf(u))!
    expect(record.cancelHash).toMatch(/^[a-f0-9]{64}$/)
    expect(JSON.stringify(record)).not.toContain(token)
    expect(await cancel(token)).toBe('canceled')
    expect(JSON.stringify(await caseOf(u))).not.toContain(token)
    expect(JSON.stringify(events)).not.toContain(token)
  })

  it('changes nothing when the page is opened; only the button cancels', async () => {
    const u = await locked()
    await ask(u)
    const token = cancelTokenFor(u)
    const before = (await caseOf(u))!
    const shown = await open(token)
    expect(shown.status).toBe(200)
    const html = await shown.text()
    // The button posts to the bare path: the token goes in the body only.
    expect(html).toContain('<form method="post" action="/api/users/mfa/recovery/cancel">')
    expect(html).toContain(`value="${token}"`)
    expect(html.match(new RegExp(token, 'g'))).toHaveLength(1)
    expect(shown.headers.get('cache-control')).toBe('no-store')
    expect(shown.headers.get('referrer-policy')).toBe('no-referrer')
    expect(shown.headers.get('x-content-type-options')).toBe('nosniff')
    // Opened again and again, as a mail scanner would: still open, still cancelable.
    await open(token)
    await open(token)
    expect((await caseOf(u))!).toEqual(before)
    expect(eventsFor(u, 'recovery-canceled')).toHaveLength(0)
    // A token that isn't the right shape is never written into the page.
    expect(await (await open('<script>x</script>')).text()).not.toContain('<script>x')
    const pressed = await press(token)
    expect(await pressed.text()).toContain('Reset canceled')
    expect((await caseOf(u))!.status).toBe('canceled')
  })

  it('stops that one recovery and grants nothing else: no session, no cookie, no change to the account', async () => {
    const { u, admin, token } = await approved()
    const session = await signIn(payload, { email: u.email, password: PW, code: codeFor(u.key, Date.now() + 30_000) })
    const other = await locked()
    await ask(other)
    const stateBefore = await stateOf(u)
    const sessionsBefore = await sessionIds(u)
    const pressed = await press(cancelTokenFor(u))
    expect(pressed.status).toBe(200)
    expect(pressed.headers.get('set-cookie')).toBeNull()
    expect((await caseOf(u))!).toMatchObject({ status: 'canceled', linkHash: null })
    // The reset link it stopped no longer works, and two-step is still on.
    expect(await useRecovery(payload, { token })).toBe('expired')
    expect(await isOnFor(payload, u.id)).toBe(true)
    expect(await stateOf(u)).toEqual(stateBefore)
    expect(await sessionIds(u)).toEqual(sessionsBefore)
    expect((await whoIs(session.token!))?.id).toBe(u.id)
    // Another account's recovery is untouched.
    expect((await caseOf(other))!.status).toBe('open')
    expect(admin.id).toBeTruthy()
    // The account can ask again later.
    await ask(u)
    expect((await caseOf(u))!.status).toBe('open')
  })

  it('settles a cancel racing the reset link with one conditional write, and says which happened', async () => {
    // The reset first: the cancel says so, and changes nothing.
    const first = await approved()
    expect(await useRecovery(payload, { token: first.token })).toBe('done')
    expect(await cancel(cancelTokenFor(first.u))).toBe('finished')
    expect((await caseOf(first.u))!.status).toBe('used')
    expect(eventsFor(first.u, 'recovery-canceled')).toHaveLength(0)
    // The cancel first: the link no longer works.
    const second = await approved()
    expect(await cancel(cancelTokenFor(second.u))).toBe('canceled')
    expect(await useRecovery(payload, { token: second.token })).toBe('expired')
    expect(await isOnFor(payload, second.u.id)).toBe(true)
    // Both at once, several times: exactly one wins, and the answers agree with what happened.
    for (let i = 0; i < 4; i++) {
      const { u, token } = await approved()
      const [used, canceled] = await Promise.all([useRecovery(payload, { token }), cancel(cancelTokenFor(u))])
      const on = await isOnFor(payload, u.id)
      if (used === 'done') expect([canceled, on]).toEqual(['finished', false])
      else expect([used, canceled, on]).toEqual(['expired', 'canceled', true])
    }
  })

  it('answers a wrong, a used and an expired link the same way', async () => {
    const u = await locked()
    await ask(u)
    const token = cancelTokenFor(u)
    expect(await cancel(token)).toBe('canceled')
    const used = await cancel(token)
    const v = await locked()
    await ask(v)
    await backdate(v, { cancelExpires: new Date(Date.now() - 1000).toISOString() })
    const expired = await cancel(cancelTokenFor(v))
    const wrong = await cancel('B'.repeat(43))
    for (const bad of [undefined, null, '', 'short', { $ne: null }, [token]]) expect(await cancel(bad)).toBe('expired')
    expect([used, expired, wrong]).toEqual(['expired', 'expired', 'expired'])
    expect((await caseOf(v))!.status).toBe('open')
    // The page reads the same for each.
    const pages = await Promise.all([press(token), press(cancelTokenFor(v)), press('B'.repeat(43))].map(async (p) => (await p).text()))
    expect(new Set(pages).size).toBe(1)
    // A declined recovery's link is just as dead.
    const w = await locked()
    await ask(w)
    await declineRecovery(payload, { id: (await caseOf(w))!.id, approver: (await locked('admin')).id })
    expect(await cancel(cancelTokenFor(w))).toBe('expired')
  })

  it('is limited per address, and refuses when the limiter can’t answer', async () => {
    const u = await locked()
    await ask(u)
    const token = cancelTokenFor(u)
    for (let i = 0; i < 10; i++) expect(await cancel('C'.repeat(43), '198.51.100.77')).toBe('expired')
    expect(await reasonOf(cancel(token, '198.51.100.77'))).toBe('tooMany')
    expect((await (await (async () => {
      const req = await reqFrom('198.51.100.77')
      ;(req as { headers: Headers }).headers = new Headers({ 'content-type': 'application/x-www-form-urlencoded' })
      ;(req as unknown as { text: () => Promise<string> }).text = async () => `token=${token}`
      return endpoint('post').handler(req)
    })()).status)).toBe(429)
    expect((await caseOf(u))!.status).toBe('open')
    // A site's own limiter that throws, or answers anything but true, refuses too.
    const o = optionsOf(payload)
    for (const limit of [() => { throw new Error('limiter down') }, () => 1 as never, async () => undefined as never]) {
      o.limit = limit
      try {
        expect(await reasonOf(cancel(token))).toBe('tooMany')
      } finally {
        o.limit = undefined
      }
    }
    expect((await caseOf(u))!.status).toBe('open')
    expect(await cancel(token)).toBe('canceled')
  })

  it('is recorded, and the approver who approved it is told', async () => {
    const { u, admin } = await approved()
    expect(await cancel(cancelTokenFor(u))).toBe('canceled')
    const record = (await caseOf(u))!
    expect(record).toMatchObject({ status: 'canceled', approvedBy: admin.id, cancelHash: null })
    expect(record.canceledAt).toBeTruthy()
    expect(mail.filter((m) => m.kind === 'canceled' && m.account === u.id)).toEqual([expect.objectContaining({ to: admin.email, approver: admin.id })])
    expect(eventsFor(u, 'recovery-canceled')[0]!.detail).toEqual({ was: 'approved', by: admin.id, notified: true })
    // Still waiting for an approver: recorded, and nobody to tell yet.
    const v = await locked()
    await ask(v)
    expect(await cancel(cancelTokenFor(v))).toBe('canceled')
    expect(eventsFor(v, 'recovery-canceled')[0]!.detail).toEqual({ was: 'open', by: null, notified: false })
    expect(await listRecoveries(payload, { approver: admin.id })).not.toContainEqual(expect.objectContaining({ account: v.id }))
    // The cancel stands when the approver can't be told or the log is down.
    const w = await approved()
    mailOff = true
    logOff = 'recovery-canceled'
    expect(await cancel(cancelTokenFor(w.u))).toBe('canceled')
    expect((await caseOf(w.u))!.status).toBe('canceled')
    expect(await useRecovery(payload, { token: w.token })).toBe('expired')
  })

  it('counts a cancel with no known address against its own link only, never another holder’s', async () => {
    const u = await locked()
    await ask(u)
    const token = cancelTokenFor(u)
    const unknown = async (t: unknown) => cancelRecovery(payload, { token: t, req: (await createLocalReq({}, payload)) as PayloadRequest })
    // Many tries with no known address, each naming some other link: none of them touch this holder's tries.
    for (let i = 0; i < 15; i++) expect(await unknown(`${'D'.repeat(40)}${String(i).padStart(3, '0')}`)).toBe('expired')
    // One link tried again and again with no known address runs out on its own.
    for (let i = 0; i < 10; i++) expect(await unknown('E'.repeat(43))).toBe('expired')
    expect(await reasonOf(unknown('E'.repeat(43)))).toBe('tooMany')
    // A malformed token names no link, so it's answered without counting anything.
    expect(await unknown('short')).toBe('expired')
    expect((await caseOf(u))!.status).toBe('open')
    expect(await unknown(token)).toBe('canceled')
    // With no address and no request at all, a site's own limiter still decides, by link.
    const seen: string[] = []
    const o = optionsOf(payload)
    o.limit = ({ kind, key }) => {
      seen.push(`${kind}:${key.split(':')[0]}`)
      return false
    }
    try {
      expect(await reasonOf(cancelRecovery(payload, { token: 'F'.repeat(43) }))).toBe('tooMany')
    } finally {
      o.limit = undefined
    }
    expect(seen).toEqual(['recoveryCancel-link:link'])
  })

  it('opens no recovery when the site’s cancel link comes back empty or isn’t text', async () => {
    const r = optionsOf(payload).recovery!
    const real = r.cancelLink
    for (const bad of [() => '', () => '   ', () => undefined as never, () => 42 as never, () => { throw new Error('no page') }]) {
      r.cancelLink = bad
      try {
        for (const role of ['staff', 'member']) {
          const u = await locked(role)
          await ask(u)
          expect(await casesOf(u), `${role} ${String(bad)}`).toBe(0)
          expect(mail.filter((m) => m.to === u.email)).toEqual([])
          expect(events.filter((e) => e.user === u.id && e.type === 'recovery-requested')).toEqual([])
        }
      } finally {
        r.cancelLink = real
      }
    }
  })

  it('passes the request on without its address or query', async () => {
    const { u } = await approved()
    const token = cancelTokenFor(u)
    const req = await reqFrom('203.0.113.9')
    Object.assign(req, {
      url: `http://localhost:3000/api/users/mfa/recovery/cancel?token=${token}`,
      query: { token },
      searchParams: new URLSearchParams({ token }),
      headers: new Headers({ 'content-type': 'application/x-www-form-urlencoded' }),
      text: async () => new URLSearchParams({ token }).toString(),
    })
    cancelSaw.length = 0
    expect(await (await endpoint('post').handler(req)).text()).toContain('Reset canceled')
    // Both the log and the approver's message got the request, with the rest of it intact.
    expect(cancelSaw).toHaveLength(2)
    for (const saw of cancelSaw) expect(saw).toEqual({ url: '', query: {}, search: '', context: { testAddress: '203.0.113.9' } })
    expect(JSON.stringify(cancelSaw)).not.toContain(token)
    // The caller's own request is left as it was.
    expect(req.url).toContain(token)
  })

  it('records what it was, and an approval never lands after it', async () => {
    // A link sent by the mailbox alone is recorded as that.
    const member = await locked('member')
    await ask(member)
    expect(await cancel(cancelTokenFor(member))).toBe('canceled')
    expect(eventsFor(member, 'recovery-canceled')[0]!.detail).toEqual({ was: 'link', by: null, notified: false })
    // The holder cancels while the approver's link is going out: the approval is refused and never logged.
    const u = await locked()
    const admin = await locked('admin')
    await ask(u)
    const token = cancelTokenFor(u)
    duringSend = async (m) => {
      expect(m.kind).toBe('link')
      expect(await cancel(token)).toBe('canceled')
    }
    expect(await reasonOf(approveRecovery(payload, { id: (await caseOf(u))!.id, approver: admin.id }))).toBe('gone')
    expect(eventsFor(u, 'recovery-approved')).toHaveLength(0)
    expect((await caseOf(u))!).toMatchObject({ status: 'canceled', linkHash: null })
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('expired')
  })

  it('keeps a finished answer true when the reset then fails: the link isn’t put back', async () => {
    const { u, token } = await approved()
    const cancelToken = cancelTokenFor(u)
    const r = optionsOf(payload).recovery!
    const hours = r.enrollHours
    r.enrollHours = 9999 // makes the reset itself refuse
    const db = payload.db
    const real = db.updateOne.bind(db)
    let answer: string | null = null
    // The holder presses cancel after the link was marked used and before the failed reset would put it back.
    db.updateOne = (async (args: { collection: string; data: Record<string, unknown> }) => {
      if (answer === null && args.collection === 'mfa-recoveries' && args.data.status === 'approved' && args.data.usedAt === null) answer = await cancel(cancelToken)
      return real(args as never)
    }) as typeof db.updateOne
    try {
      expect(await useRecovery(payload, { token })).toBe('failed')
    } finally {
      db.updateOne = real
      r.enrollHours = hours
    }
    expect(answer).toBe('finished')
    expect((await caseOf(u))!.status).toBe('used')
    expect((await caseOf(u))!.cancelAskedAt).toBeTruthy()
    expect(await useRecovery(payload, { token })).toBe('expired')
    expect(await cancel(cancelToken)).toBe('finished')
    expect(eventsFor(u, 'recovery-refused').at(-1)!.detail).toMatchObject({ step: 'use', linkRestored: false })
    // The holder can ask again.
    await ask(u)
    expect((await caseOf(u))!.status).toBe('open')
  })

  it('refuses any API query on the token’s hash', async () => {
    const u = await locked()
    await ask(u)
    const { cancelHash } = (await caseOf(u))!
    const admin = await locked('admin')
    for (const user of [undefined, { ...admin, collection: 'users' }, { ...u, collection: 'users' }]) {
      const as = { overrideAccess: false, ...(user ? { user: user as never } : {}) }
      await expect(payload.find({ collection: 'mfa-recoveries' as never, where: { cancelHash: { equals: cancelHash } }, ...as })).rejects.toThrow()
      await expect(payload.count({ collection: 'mfa-recoveries' as never, where: { cancelHash: { exists: true } }, ...as })).rejects.toThrow()
    }
  })
})

describe('a stopped, finished or canceled answer only when the link is dead', () => {
  const where = (a: any) => JSON.stringify(a.where)
  const isDecline = (a: any) => a.data.status === 'declined'
  const isCancelClaim = (a: any) => a.data.status === 'canceled' && where(a).includes('cancelHash')
  const isSenderCancel = (a: any) => a.data.status === 'canceled' && !where(a).includes('cancelHash')
  const isNoted = (status: string) => (a: any) => Boolean(a.data.cancelAskedAt) && where(a).includes(`"equals":"${status}"`)
  const isClaim = (a: any) => a.data.status === 'approving'
  const isUndo = (a: any) => a.data.status === 'open'
  const isUse = (a: any) => a.data.status === 'used'
  /** Fails the writes `match` names as `how`, and once one has, every read by id and any write `also` names. */
  const thenReads = (match: (a: any) => boolean, how: 'throw' | 'land', also: (a: any) => boolean = () => false): Fault => {
    const f: Fault = {
      update: (a) => {
        if (match(a)) {
          f.find = true
          return how
        }
        return f.find && also(a) ? 'throw' : undefined
      },
    }
    return f
  }
  const messageOf = async (p: Promise<unknown>) => {
    try {
      await p
      return 'ok'
    } catch (error) {
      return (error as Error).message
    }
  }
  const cancelTokenFor = (u: U) => mail.filter((m) => m.to === u.email && m.cancel).at(-1)!.cancel!.split('/').pop()!
  const reqFrom = async () => {
    const req = (await createLocalReq({}, payload)) as PayloadRequest
    ;(req as { context: Record<string, unknown> }).context = { testAddress: `203.0.113.${++n % 250}-${n}` }
    return req
  }
  const cancel = async (u: U) => cancelRecovery(payload, { token: cancelTokenFor(u), req: await reqFrom() })
  const press = async (u: U) => {
    const req = await reqFrom()
    ;(req as { headers: Headers }).headers = new Headers({ 'content-type': 'application/x-www-form-urlencoded' })
    ;(req as unknown as { text: () => Promise<string> }).text = async () => new URLSearchParams({ token: cancelTokenFor(u) }).toString()
    const post = (payload.collections.users!.config.endpoints as Endpoint[]).find((e) => e.path === '/mfa/recovery/cancel' && e.method === 'post')!
    return post.handler(req)
  }
  const asked = async () => {
    const u = await locked()
    const admin = await locked('admin')
    await ask(u)
    return { u, admin, id: (await caseOf(u))!.id }
  }

  it('declines when its write lands with an error, and says unsure while the link may still work', async () => {
    // Lands with an error: declined, the holder told, the link dead.
    const landed = await approved()
    fault = { update: (a) => (isDecline(a) ? 'land' : undefined) }
    expect(await reasonOf(declineRecovery(payload, { id: (await caseOf(landed.u))!.id, approver: landed.admin.id }))).toBe('ok')
    fault = null
    expect(mailFor(landed.u, 'declined')).toHaveLength(1)
    expect(eventsFor(landed.u, 'recovery-declined')).toHaveLength(1)
    expect(await useRecovery(payload, { token: landed.token })).toBe('expired')
    // Fails, with the read after it working or not: unsure, and declining again stops the link.
    for (const f of [{ how: 'throw', reads: true }, { how: 'throw', reads: false }, { how: 'land', reads: false }] as const) {
      const { u, admin, token } = await approved()
      const id = (await caseOf(u))!.id
      fault = f.reads ? { update: (a) => (isDecline(a) ? f.how : undefined) } : thenReads(isDecline, f.how)
      expect({ f, reason: await reasonOf(declineRecovery(payload, { id, approver: admin.id })) }).toEqual({ f, reason: 'unsure' })
      fault = null
      expect((await caseOf(u))!.status).toBe(f.how === 'land' ? 'declined' : 'approved')
      // Declined again: done, or already finished when the first one landed. Either way the link is dead.
      expect(await reasonOf(declineRecovery(payload, { id, approver: admin.id }))).toBe(f.how === 'land' ? 'gone' : 'ok')
      expect(await useRecovery(payload, { token })).toBe('expired')
      expect(await isOnFor(payload, u.id)).toBe(true)
    }
  })

  it('cancels when the cancel lands with an error, and never says expired while the link works', async () => {
    // Lands with an error: canceled, recorded and the approver told.
    const first = await approved()
    fault = { update: (a) => (isCancelClaim(a) ? 'land' : undefined) }
    expect(await cancel(first.u)).toBe('canceled')
    fault = null
    expect(eventsFor(first.u, 'recovery-canceled').map((e) => e.detail)).toEqual([{ was: 'approved', by: first.admin.id, notified: true }])
    expect(mailFor(first.admin, 'canceled')).toHaveLength(1)
    expect(await useRecovery(payload, { token: first.token })).toBe('expired')
    // Known not to have landed: an error, and pressing again cancels.
    const second = await approved()
    fault = { update: (a) => (isCancelClaim(a) ? 'throw' : undefined) }
    expect(await messageOf(cancel(second.u))).toMatch(/nothing was canceled/)
    fault = null
    expect((await caseOf(second.u))!.status).toBe('approved')
    expect(await cancel(second.u)).toBe('canceled')
    expect(await useRecovery(payload, { token: second.token })).toBe('expired')
    // Not known either way: unsure, the page says so, and pressing again settles it.
    for (const how of ['throw', 'land'] as const) {
      const { u, token } = await approved()
      fault = thenReads(isCancelClaim, how)
      expect(await reasonOf(cancel(u))).toBe('unsure')
      fault = null
      expect((await caseOf(u))!.status).toBe(how === 'land' ? 'canceled' : 'approved')
      expect(await cancel(u)).toBe(how === 'land' ? 'expired' : 'canceled')
      expect(await useRecovery(payload, { token })).toBe('expired')
    }
    const { u } = await approved()
    fault = thenReads(isCancelClaim, 'throw')
    const page = await press(u)
    fault = null
    expect(page.status).toBe(500)
    expect(await page.text()).toContain('it isn’t known whether the reset was canceled')
  })

  it('stops a link being sent when the cancel’s note lands with an error, and lets it go ahead when the note fails', async () => {
    const first = await asked()
    duringSend = async () => {
      fault = { update: (a) => (isNoted('approving')(a) ? 'land' : undefined) }
      expect(await cancel(first.u)).toBe('canceled')
      fault = null
    }
    expect(await reasonOf(approveRecovery(payload, { id: first.id, approver: first.admin.id }))).toBe('gone')
    expect((await caseOf(first.u))!).toMatchObject({ status: 'canceled', linkHash: null })
    expect(await useRecovery(payload, { token: tokenFor(first.u) })).toBe('expired')
    const second = await asked()
    duringSend = async () => {
      fault = { update: (a) => (isNoted('approving')(a) ? 'throw' : undefined) }
      expect(await messageOf(cancel(second.u))).toMatch(/nothing was canceled/)
      fault = null
    }
    expect(await reasonOf(approveRecovery(payload, { id: second.id, approver: second.admin.id }))).toBe('ok')
    expect(await useRecovery(payload, { token: tokenFor(second.u) })).toBe('done')
  })

  it('says finished when the note after a used link lands with an error', async () => {
    const { u, token } = await approved()
    expect(await useRecovery(payload, { token })).toBe('done')
    fault = { update: (a) => (isNoted('used')(a) ? 'land' : undefined) }
    expect(await cancel(u)).toBe('finished')
    fault = null
    expect((await caseOf(u))!.cancelAskedAt).toBeTruthy()
  })

  it('records the holder’s cancel when the sender’s write ending it lands with an error', async () => {
    const { u, admin, id } = await asked()
    duringSend = async () => {
      expect(await cancel(u)).toBe('canceled')
      fault = { update: (a) => (isSenderCancel(a) ? 'land' : undefined) }
    }
    expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('gone')
    fault = null
    expect((await caseOf(u))!).toMatchObject({ status: 'canceled', linkHash: null })
    expect(eventsFor(u, 'recovery-canceled').map((e) => e.detail)).toEqual([{ was: 'open', by: null, notified: false }])
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('expired')
  })

  it('approves when its first write lands with an error, and otherwise says what the approver can really do', async () => {
    // Lands with an error: approved, and the link works.
    const first = await asked()
    fault = { update: (a) => (isClaim(a) ? 'land' : undefined) }
    expect(await reasonOf(approveRecovery(payload, { id: first.id, approver: first.admin.id }))).toBe('ok')
    fault = null
    expect(await useRecovery(payload, { token: tokenFor(first.u) })).toBe('done')
    // Known not to have landed, or landed and put back: open, and approving again works.
    for (const f of [{ update: (a: any) => (isClaim(a) ? 'throw' : undefined) } as Fault, thenReads(isClaim, 'land')]) {
      const { u, admin, id } = await asked()
      fault = f
      expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('notSent')
      fault = null
      expect((await caseOf(u))!.status).toBe('open')
      expect(mailFor(u, 'link')).toHaveLength(0)
      expect(await reasonOf(approveRecovery(payload, { id, approver: admin.id }))).toBe('ok')
      expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('done')
    }
    // Landed and can't be put back: no link works, and the answer says to ask again after it settles.
    const last = await asked()
    fault = thenReads(isClaim, 'land', isUndo)
    const message = await messageOf(approveRecovery(payload, { id: last.id, approver: last.admin.id }))
    fault = null
    expect(message).toContain('15 minutes')
    expect((await caseOf(last.u))!.status).toBe('approving')
    expect(mailFor(last.u, 'link')).toHaveLength(0)
    expect(await isOnFor(payload, last.u.id)).toBe(true)
  })

  it('tells the approver to ask again after it settles when a link went out and can’t be undone', async () => {
    const { u, admin, id } = await asked()
    fault = { update: (a) => (('cancelAskedAt' in a.data && a.data.cancelAskedAt === null) || isUndo(a) ? 'throw' : undefined) }
    const message = await messageOf(approveRecovery(payload, { id, approver: admin.id }))
    fault = null
    expect(message).toContain('15 minutes')
    expect(message).not.toMatch(/^The link couldn’t be sent/)
    expect((await caseOf(u))!.status).toBe('approving')
    expect(await useRecovery(payload, { token: tokenFor(u) })).toBe('expired')
  })

  it('resets when the link’s use lands with an error, and says failed, never expired, while the link may still work', async () => {
    const first = await approved()
    fault = { update: (a) => (isUse(a) ? 'land' : undefined) }
    expect(await useRecovery(payload, { token: first.token })).toBe('done')
    fault = null
    expect(await isOnFor(payload, first.u.id)).toBe(false)
    for (const f of [{ how: 'throw', reads: true }, { how: 'throw', reads: false }, { how: 'land', reads: false }] as const) {
      const { u, token } = await approved()
      fault = f.reads ? { update: (a) => (isUse(a) ? f.how : undefined) } : thenReads(isUse, f.how)
      expect({ f, used: await useRecovery(payload, { token }) }).toEqual({ f, used: 'failed' })
      fault = null
      expect(await isOnFor(payload, u.id)).toBe(true)
      expect((await caseOf(u))!.status).toBe('approved')
      expect(eventsFor(u, 'recovery-refused').at(-1)!.detail).toMatchObject({ linkRestored: f.reads ? true : null })
      expect(await useRecovery(payload, { token })).toBe('done')
      expect(await isOnFor(payload, u.id)).toBe(false)
    }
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
