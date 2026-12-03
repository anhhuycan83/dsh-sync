import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'

const require = createRequire(import.meta.url)
const plugin = require('../src/index.js')
const { credentialSettingsPatch } = require('../client/index.js').__internals
const REF = 'DSH_SYNC_GIT_TOKEN'
const SECRET = 'integration-test-credential-not-real'
const LEGACY = 'integration-test-legacy-not-real'

function setupHarness({ host, credentials, config = {}, mutateAvailable = true }) {
  const routes = []
  const disposers = []
  const logs = []
  const ctx = {
    logger: Object.fromEntries(['info', 'warn', 'error'].map(k => [k, (...xs) => logs.push(xs.join(' '))])),
    settings: {
      describe: () => [{ ns: 'dsh-sync', value: { sync: { ...host } }, user: { sync: { ...host } } }],
      update: async (_ns, { sync }) => Object.assign(host, sync),
      mutate: async (_ns, mutations) => { for (const mutation of mutations) { assert.equal(mutation.op, 'unset'); assert.equal(mutation.path[0], 'sync'); delete host[mutation.path[1]] } },
    },
    connection: { requestRejection: () => undefined },
    effect(factory) { const d = factory(); if (typeof d === 'function') disposers.push(d); return d },
    inject(names, callback) { assert.deepEqual(names, ['credentials']); if (credentials) { const d = callback({ credentials }); if (typeof d === 'function') disposers.push(d) } },
    on: () => () => {},
    get: () => undefined,
    sessions: {},
    state: { dshHome: 'dshHome' },
    webServer: { register(route) { routes.push(route); return () => {} } },
  }
  if (!mutateAvailable) delete ctx.settings.mutate
  plugin.apply(ctx, { sync: { autoSync: false, syncOnStartup: false, snapshotAuto: false, ...config } })
  const handler = routes.find(route => route.path === '/dsh-sync/api')?.handler
  assert.equal(typeof handler, 'function')
  return {
    logs,
    close() { for (const dispose of disposers.reverse()) dispose() },
    async request(method, path, body) {
      const req = Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body))])
      Object.assign(req, { method, url: `/dsh-sync/api/${path}`, headers: {} })
      let status, raw = ''
      const res = { writeHead(code) { status = code }, end(chunk) { raw += chunk ?? '' } }
      await handler(req, res)
      return { status, body: raw ? JSON.parse(raw) : null, raw }
    },
  }
}

function credentialStore() {
  const values = new Map()
  const calls = []
  return {
    values, calls,
    async set(ref, value) { calls.push(['set', ref]); values.set(ref, value) },
    async unset(ref) { calls.push(['unset', ref]); values.delete(ref) },
    async resolve(ref) { calls.push(['resolve', ref]); return values.has(ref) ? { value: values.get(ref), source: 'test' } : undefined },
  }
}

async function isolated(fn) {
  const home = await mkdtemp(join(tmpdir(), 'dsh-sync-token-integration-'))
  const previous = process.env.DSH_HOME
  process.env.DSH_HOME = home
  try { await fn(home) } finally {
    if (previous === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previous
    await rm(home, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 })
  }
}

test('credential endpoint, secure persistence, legacy cleanup and restart', async () => isolated(async home => {
  const settingsFile = join(home, 'dsh-sync', 'settings.json')
  await mkdir(join(home, 'dsh-sync'), { recursive: true })
  await writeFile(settingsFile, JSON.stringify({ version: 1, sync: { token: LEGACY, autoSync: false, syncOnStartup: false } }))
  const host = { token: LEGACY, autoSync: false, syncOnStartup: false }
  const credentials = credentialStore()
  let h = setupHarness({ host, credentials })
  try {
    const saved = await h.request('PUT', 'settings', credentialSettingsPatch(true, REF, SECRET))
    assert.equal(credentials.values.get(REF), SECRET)
    assert.equal(saved.status, 200, JSON.stringify(saved.body))
    assert.equal(saved.body.persist.fileOk, true)
    assert.equal(saved.body.persist.hostOk, true)
    assert.equal(saved.body.settings.securityMode, true)
    assert.equal(saved.body.settings.tokenRef, REF)
    assert.equal(saved.body.hasToken, true)
    assert.ok(!saved.raw.includes(SECRET) && !saved.raw.includes(LEGACY))
    assert.ok(!Object.hasOwn(host, 'token'), 'host settings must physically remove legacy token')
    const disk = await readFile(settingsFile, 'utf8')
    assert.ok(!disk.includes(SECRET) && !disk.includes(LEGACY), 'self-managed settings must not contain secrets')
    assert.equal(JSON.parse(disk).sync.securityMode, true)
    assert.ok(credentials.calls.some(call => call[0] === 'resolve' && call[1] === REF))
    const status = await h.request('GET', 'status')
    assert.equal(status.status, 200)
    assert.equal(status.body.securityMode, true)
    assert.equal(status.body.hasToken, true)
    assert.equal(status.body.hasLegacyToken, false)
    assert.ok(!status.raw.includes(SECRET) && !status.raw.includes(LEGACY))
    h.close()
    h = setupHarness({ host, credentials })
    const restarted = await h.request('GET', 'status')
    assert.equal(restarted.status, 200)
    assert.equal(restarted.body.securityMode, true)
    assert.equal(restarted.body.tokenRef, REF)
    assert.equal(restarted.body.hasToken, true)
    assert.equal(restarted.body.hasLegacyToken, false)
    assert.ok(!restarted.raw.includes(SECRET) && !restarted.raw.includes(LEGACY))
    const rejected = await h.request('PUT', 'settings', { token: SECRET })
    assert.equal(rejected.status, 400)
    assert.equal(rejected.body.code, 'INVALID_TOKEN_SETTINGS')
    assert.ok(!rejected.raw.includes(SECRET))
    const removed = await h.request('DELETE', 'token-credential')
    assert.equal(removed.status, 200)
    assert.equal(credentials.values.has(REF), false)
    assert.equal((await h.request('GET', 'status')).body.hasToken, false)
    assert.ok(!h.logs.join('\n').includes(SECRET))
  } finally { h.close() }
}))

test('missing host unset reports incomplete legacy cleanup without claiming success', async () => isolated(async home => {
  const settingsFile = join(home, 'dsh-sync', 'settings.json')
  await mkdir(join(home, 'dsh-sync'), { recursive: true })
  await writeFile(settingsFile, JSON.stringify({ version: 1, sync: { token: LEGACY } }))
  const host = { token: LEGACY, autoSync: false, syncOnStartup: false }
  const credentials = credentialStore()
  const h = setupHarness({ host, credentials, mutateAvailable: false })
  try {
    const saved = await h.request('PUT', 'settings', credentialSettingsPatch(true, REF, SECRET))
    assert.equal(saved.status, 200)
    assert.equal(saved.body.persist.fileOk, true)
    assert.equal(saved.body.persist.hostOk, false, 'host cannot remove the plaintext without mutate')
    assert.equal(host.token, LEGACY, 'test host must actually retain the legacy value')
    assert.ok(!(await readFile(settingsFile, 'utf8')).includes(LEGACY))
    assert.ok(!saved.raw.includes(SECRET) && !saved.raw.includes(LEGACY))
    const status = await h.request('GET', 'status')
    assert.equal(status.body.persist.hostOk, false)
    assert.equal(status.body.hasLegacyToken, true, 'status must not claim the lingering host token was removed')
    assert.ok(!status.raw.includes(SECRET) && !status.raw.includes(LEGACY))
  } finally { h.close() }
}))

test('UI patches explicitly clear legacy plaintext and submit managed tokens atomically', () => {
  assert.deepEqual(credentialSettingsPatch(true, '', ''), { securityMode: true, tokenRef: REF, token: null })
  assert.deepEqual(credentialSettingsPatch(true, REF, SECRET), { securityMode: true, tokenRef: REF, token: null, managedToken: SECRET })
  assert.deepEqual(credentialSettingsPatch(true, 'ENV_TOKEN', ''), { securityMode: true, tokenRef: 'ENV_TOKEN', token: null })
  assert.deepEqual(credentialSettingsPatch(false, '', ''), { securityMode: false, tokenRef: null })
  assert.deepEqual(credentialSettingsPatch(false, '', LEGACY), { securityMode: false, tokenRef: null, token: LEGACY })
})

test('rejected public or unverified repository does not rotate active credential', async () => isolated(async home => {
  const oldToken = 'prior-managed-credential-not-real'
  const host = { securityMode: true, tokenRef: REF, repoUrl: 'https://github.com/owner/private', autoSync: false, syncOnStartup: false }
  const credentials = credentialStore()
  credentials.values.set(REF, oldToken)
  const h = setupHarness({ host, credentials })
  const previousFetch = globalThis.fetch
  const requestedTokens = []
  globalThis.fetch = async (url, opts = {}) => {
    assert.equal(String(url), 'https://api.github.com/repos/owner/public')
    requestedTokens.push(opts.headers.Authorization)
    return { ok: true, status: 200, text: async () => JSON.stringify({ private: false }) }
  }
  try {
    const payload = { ...credentialSettingsPatch(true, REF, SECRET), repoUrl: 'https://github.com/owner/public' }
    const rejected = await h.request('PUT', 'settings', payload)
    assert.equal(rejected.status, 400)
    assert.equal(rejected.body.isPublic, true)
    assert.deepEqual(requestedTokens, ['Bearer ' + SECRET], 'privacy gate must check the proposed credential')
    assert.equal(credentials.values.get(REF), oldToken)
    assert.ok(!credentials.calls.some(call => call[0] === 'set'))
    assert.equal(host.repoUrl, 'https://github.com/owner/private')
    assert.ok(!rejected.raw.includes(SECRET) && !rejected.raw.includes(oldToken))

    const unknown = { ...payload, repoUrl: 'https://self.example/owner/repo' }
    const needsConfirmation = await h.request('PUT', 'settings', unknown)
    assert.equal(needsConfirmation.status, 400)
    assert.equal(needsConfirmation.body.code, 'UNVERIFIED_REPO')
    assert.equal(credentials.values.get(REF), oldToken)
    assert.ok(!credentials.calls.some(call => call[0] === 'set'))
    assert.equal(host.repoUrl, 'https://github.com/owner/private')
    assert.ok(!needsConfirmation.raw.includes(SECRET) && !needsConfirmation.raw.includes(oldToken))

    const confirmed = await h.request('PUT', 'settings', { ...unknown, allowUnverifiedRepo: true })
    assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body))
    assert.equal(credentials.values.get(REF), SECRET)
    assert.equal(host.repoUrl, unknown.repoUrl)
    assert.ok(!confirmed.raw.includes(SECRET) && !confirmed.raw.includes(oldToken))
    assert.ok(!(await readFile(join(home, 'dsh-sync', 'settings.json'), 'utf8')).includes(SECRET))
    assert.ok(!h.logs.join('\n').includes(SECRET) && !h.logs.join('\n').includes(oldToken))
  } finally { globalThis.fetch = previousFetch; h.close() }
}))

test('privacy-provider failures never echo the proposed credential', async () => isolated(async () => {
  const oldToken = 'prior-managed-credential-not-real'
  const host = { securityMode: true, tokenRef: REF, repoUrl: 'https://github.com/owner/repo', autoSync: false, syncOnStartup: false }
  const credentials = credentialStore()
  credentials.values.set(REF, oldToken)
  const h = setupHarness({ host, credentials })
  const previousFetch = globalThis.fetch
  try {
    globalThis.fetch = async () => ({ ok: false, status: 401, text: async () => JSON.stringify({ message: `bad token ${SECRET}` }) })
    const rejected = await h.request('PUT', 'settings', { ...credentialSettingsPatch(true, REF, SECRET), repoUrl: host.repoUrl })
    assert.equal(rejected.status, 400)
    assert.ok(!rejected.raw.includes(SECRET))
    assert.equal(credentials.values.get(REF), oldToken)
    globalThis.fetch = async () => { throw new Error(`request contained ${SECRET}`) }
    const failed = await h.request('PUT', 'settings', { ...credentialSettingsPatch(true, REF, SECRET), repoUrl: host.repoUrl })
    assert.equal(failed.status, 400)
    assert.ok(!failed.raw.includes(SECRET))
    assert.equal(credentials.values.get(REF), oldToken)
    assert.ok(!h.logs.join('\n').includes(SECRET))
  } finally { globalThis.fetch = previousFetch; h.close() }
}))

test('export guard uses the credential already resolved for that operation', async () => isolated(async home => {
  const destination = join(home, 'destination')
  const first = 'opaque-rotation-test-secret'
  const host = { securityMode: true, tokenRef: REF, autoSync: false, syncOnStartup: false, gitEnabled: false,
    localEnabled: true, localDir: destination, syncSkills: false, syncSessions: false, syncSettings: true, syncPlugins: false }
  let resolutions = 0
  const credentials = { async resolve() { resolutions++; return { value: resolutions === 1 ? first : 'different-rotated-value', source: 'test' } } }
  await writeFile(join(home, 'settings.yaml'), `opaque: ${first}\n`)
  const h = setupHarness({ host, credentials })
  try {
    const response = await h.request('POST', 'sync', {})
    assert.equal(response.status, 200)
    assert.match(response.body.backup.error, /Export blocked/)
    assert.equal(resolutions, 1, 'credential must be resolved once for the operation')
    await assert.rejects(readdir(destination), error => error.code === 'ENOENT')
    assert.ok(!response.raw.includes(first))
  } finally { h.close() }
}))

test('missing credential service and malformed references fail safely', async () => isolated(async () => {
  const host = { autoSync: false, syncOnStartup: false }
  const h = setupHarness({ host })
  try {
    const bypass = await h.request('PUT', 'token-credential', { ref: REF, value: SECRET })
    assert.equal(bypass.status, 404, 'credential writes must not bypass settings privacy validation')
    assert.ok(!bypass.raw.includes(SECRET))
    assert.equal((await h.request('DELETE', 'token-credential')).status, 503)
    assert.equal((await h.request('PUT', 'settings', { tokenRef: 'bad/ref' })).status, 400)
    assert.equal((await h.request('PUT', 'settings', { securityMode: 'yes' })).status, 400)
    const unavailableSave = await h.request('PUT', 'settings', credentialSettingsPatch(true, REF, SECRET))
    assert.equal(unavailableSave.status, 503)
    assert.equal(host.securityMode, undefined)
    assert.ok(!unavailableSave.raw.includes(SECRET))
    for (const payload of [
      { securityMode: false, managedToken: SECRET },
      { securityMode: true, tokenRef: 'ENV_TOKEN', managedToken: SECRET },
      { securityMode: true, tokenRef: REF, managedToken: '' },
      { securityMode: true, tokenRef: REF, managedToken: null },
    ]) {
      const rejected = await h.request('PUT', 'settings', payload)
      assert.equal(rejected.status, 400)
      assert.ok(!rejected.raw.includes(SECRET))
    }
    const secure = await h.request('PUT', 'settings', { securityMode: true, tokenRef: REF, token: null })
    assert.equal(secure.status, 200)
    assert.equal((await h.request('GET', 'status')).body.hasToken, false)
  } finally { h.close() }
}))

test('credential service errors are reported without leaking secret values', async () => isolated(async () => {
  const credentials = {
    async set() { throw new Error(SECRET) },
    async unset() { throw new Error(SECRET) },
    async resolve() { return undefined },
  }
  const h = setupHarness({ host: { securityMode: true, tokenRef: REF, autoSync: false, syncOnStartup: false }, credentials })
  try {
    const removed = await h.request('DELETE', 'token-credential')
    assert.equal(removed.status, 500)
    assert.ok(!removed.raw.includes(SECRET))
    const failedSave = await h.request('PUT', 'settings', credentialSettingsPatch(true, REF, SECRET))
    assert.equal(failedSave.status, 500)
    assert.ok(!failedSave.raw.includes(SECRET))
    assert.ok(!h.logs.join('\n').includes(SECRET))
  } finally { h.close() }
}))
