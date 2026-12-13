import type { Config, Endpoint, PayloadRequest } from 'payload'
import { describe, expect, it, vi } from 'vitest'

import { mfa, MfaRefused, type MfaOptions } from '../src/index.js'
import { cancelRecovery } from '../src/recovery.js'

vi.mock('../src/recovery.js', async (importOriginal) => ({
  ...await importOriginal<typeof import('../src/recovery.js')>(),
  cancelRecovery: vi.fn(),
}))

const path = '/api/users/mfa/recovery/cancel'
const token = 'a'.repeat(43)
const theme = {
  light: { background: '#fafafa', text: '#123', accent: '#AbC', muted: '#abcdef' },
  dark: { background: '#111', text: '#eee', accent: '#abc123', muted: '#fedcba' },
}
const light = '--bg:#fafafa;--ink:#123;--accent:#AbC'
const dark = '--bg:#111;--ink:#eee;--accent:#abc123'

function endpoint(method: 'get' | 'post', pageTheme?: MfaOptions['pageTheme']) {
  const config = mfa({
    endpoint: true,
    recovery: { link: (token) => token, cancelLink: (token) => token },
    pageTheme,
  })({
    secret: 'a-made-up-app-secret-for-tests-only-0123456789',
    collections: [{ slug: 'users', auth: true, fields: [] }],
  } as unknown as Config) as Config
  return (config.collections![0]!.endpoints as Endpoint[]).find((e: Endpoint) => e.path === '/mfa/recovery/cancel' && e.method === method)!
}

async function open(pageTheme?: MfaOptions['pageTheme']) {
  const searchParams = new URLSearchParams({ token })
  const req = { searchParams, url: `http://localhost:3000${path}?${searchParams}` } as PayloadRequest
  return endpoint('get', pageTheme).handler(req)
}

async function press() {
  const req = {
    headers: new Headers({ 'content-type': 'application/x-www-form-urlencoded' }),
    text: async () => new URLSearchParams({ token }).toString(),
  } as unknown as PayloadRequest
  return endpoint('post', theme).handler(req)
}

function expectPalette(html: string, light: string, dark: string, scheme = true) {
  expect(html).toContain(`:root{${scheme ? 'color-scheme:light dark;' : ''}${light}}`)
  expect(html).toContain(`@media (prefers-color-scheme: dark){:root{${dark}}}`)
}

describe('cancel page theme', () => {
  it('keeps the default confirmation HTML byte for byte', async () => {
    expect(await (await open()).text()).toBe(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>Cancel the two-step reset?</title><style>body{font:1.0625rem/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1.25rem;color:#1a1a1a;background:#fff}h1{font-size:1.375rem}button{font:inherit;padding:.625rem 1.25rem;border-radius:.375rem;border:1px solid #8a1c1c;background:#8a1c1c;color:#fff;cursor:pointer}button:focus-visible{outline:3px solid #1a5fb4;outline-offset:2px}</style></head><body><main><h1>Cancel the two-step reset?</h1><p>Someone asked to reset two-step sign-in on your account. If it wasn’t you, cancel it. Canceling stops only this request and changes nothing else.</p><form method="post" action="/api/users/mfa/recovery/cancel"><input type="hidden" name="token" value="${token}"><button type="submit">Cancel the reset</button></form></main></body></html>`,
    )
  })

  it('uses the given light and dark colors and ignores muted', async () => {
    const html = await (await open(theme)).text()
    expectPalette(html, light, dark)
    expect(html).toContain('color:var(--ink);background:var(--bg)')
    expect(html).toContain('border:1px solid var(--accent);background:var(--accent);color:var(--bg)')
    expect(html).toContain('outline:3px solid var(--ink)')
    expect(html).not.toContain('#abcdef')
    expect(html).not.toContain('#fedcba')
  })

  it.each([
    ['a closing style tag', '</style><script>'],
    ['a color name', 'red'],
    ['an RGB function', 'rgb(1,2,3)'],
    ['a CSS injection', '#abc;}body{display:none'],
    ['a non-string', 123],
    ['a long string', '#' + 'a'.repeat(100_000)],
  ] as const)('falls back for %s', async (_label, invalid) => {
    const value = invalid as unknown as string
    const colors = { background: value, text: value, accent: value }
    const html = await (await open({ light: colors, dark: colors })).text()
    const defaults = '--bg:#fff;--ink:#1a1a1a;--accent:#8a1c1c'
    expectPalette(html, defaults, defaults, false)
    expect(html).not.toContain(String(invalid))
  })

  it('uses the light accent in both modes when it is the only color given', async () => {
    const html = await (await open({ light: { accent: '#456' } })).text()
    const colors = '--bg:#fff;--ink:#1a1a1a;--accent:#456'
    expectPalette(html, colors, colors, false)
  })

  it('sends a palette with an invalid color to its fallback whole: the light palette for dark, the defaults for light', async () => {
    const html = await (await open({ light: theme.light, dark: { background: 'red', text: '#fff' } })).text()
    expectPalette(html, light, light, false)
    const bad = await (await open({ light: { background: '#000', text: 'red', accent: '#456' } })).text()
    const defaults = '--bg:#fff;--ink:#1a1a1a;--accent:#8a1c1c'
    expectPalette(bad, defaults, defaults, false)
  })

  it('ignores a theme that is not an object, and only claims dark support when a dark palette is given', async () => {
    const plain = await (await open(undefined)).text()
    for (const odd of [true, 1, 'x', ['#fff'], () => 1]) expect(await (await open(odd as never)).text()).toBe(plain)
    const lightOnly = await (await open({ light: theme.light })).text()
    expect(lightOnly).not.toContain('color-scheme:light dark')
    expect(await (await open(theme)).text()).toContain('color-scheme:light dark')
    for (const dark of [{}, [], { background: 'red' }]) expect(await (await open({ light: theme.light, dark } as never)).text()).not.toContain('color-scheme:light dark')
  })

  it.each([
    ['canceled', 200, 'Reset canceled'],
    ['finished', 200, 'The reset link was already used'],
    [new MfaRefused('tooMany', 'Too many tries'), 429, 'Too many tries'],
    [new Error('cancel failed'), 500, 'Something went wrong'],
  ] as const)('themes the POST result for %s', async (result, status, heading) => {
    const cancel = vi.mocked(cancelRecovery)
    if (typeof result === 'string') cancel.mockResolvedValueOnce(result)
    else cancel.mockRejectedValueOnce(result)
    const response = await press()
    expect(response.status).toBe(status)
    const html = await response.text()
    expect(html).toContain(`<h1>${heading}</h1>`)
    expectPalette(html, light, dark)
  })
})
