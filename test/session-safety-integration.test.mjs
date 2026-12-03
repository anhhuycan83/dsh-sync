import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { execFile } from 'node:child_process'
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

const { __internals: I } = createRequire(import.meta.url)('../src/index.js')
const logger = { warn() {}, info() {} }
const git = (args, cwd) => new Promise((resolve, reject) => {
  execFile('git', args, { cwd, env: { ...process.env, GIT_ALLOW_PROTOCOL: 'file', GIT_TERMINAL_PROMPT: '0' } },
    (error, stdout, stderr) => error ? reject(new Error(`git ${args[0]} failed: ${stderr || error.message}`)) : resolve(String(stdout)))
})
const put = async (path, data) => { await mkdir(dirname(path), { recursive: true }); await writeFile(path, data) }
const log = (message) => `${JSON.stringify({ role: 'user', content: message })}\n`
const existing = 'project/old/session.v4.jsonl'
const active = 'project/active/session.v4.jsonl'
const incoming = 'project/new/session.v4.jsonl'
const shadow = path => `sessions/${path}`

// Every machine has its own live sessions, shadow clone and state. The only
// transport is the isolated local-path bare repository (Git file protocol).
async function fixture(t, seed = {}) {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-session-integration-'))
  t.after(() => rm(tmp, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 }))
  const bare = join(tmp, 'remote.git')
  const remote = bare
  const seedDir = join(tmp, 'seed')
  await git(['init', '--bare', '-b', 'main', bare])
  await mkdir(seedDir)
  await git(['init', '-b', 'main'], seedDir)
  await put(join(seedDir, 'README.md'), 'synthetic local test repository\n')
  for (const [path, content] of Object.entries(seed)) await put(join(seedDir, shadow(path)), content)
  await git(['add', '-A'], seedDir)
  await git(['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', 'seed'], seedDir)
  await git(['push', remote, 'main'], seedDir)
  const eff = { repoUrl: remote, branch: 'main', token: '', syncSessions: true, sessionsStrategy: 'union', syncSkills: false, syncSettings: false, syncPlugins: false }
  async function machine(name) {
    const roots = { sessions: join(tmp, name, 'live', 'sessions') }
    const repoDir = join(tmp, name, 'shadow')
    const state = { instanceId: name }
    await mkdir(roots.sessions, { recursive: true })
    await I.ensureShadowRepo('git', eff, repoDir)
    return { name, roots, repoDir, state, eff }
  }
  const readRemote = path => git(['--git-dir', bare, 'show', `main:${shadow(path)}`])
  const head = async () => (await git(['--git-dir', bare, 'rev-parse', 'main'])).trim()
  return { machine, readRemote, head }
}
const livePath = (m, path) => join(m.roots.sessions, path)
const context = m => ({ repoDir: m.repoDir, state: m.state, roots: m.roots, logger })
const reconcile = m => I.reconcileRemote('git', m.eff, context(m))
const pull = m => I.runPull('git', m.eff, context(m))
// Match runSync: carry all unresolved paths forward, not just fresh conflicts.
const push = (m, opts = {}) => I.runPush('git', m.eff, {
  ...context(m), instanceId: m.name, partialSafe: true,
  preserve: Object.keys(m.state.pendingBoth || {}),
  exportGuardOptions: { knownSecrets: [] }, ...opts,
})
async function sync(m) {
  const rec = await reconcile(m)
  const pushed = await push(m)
  const pulled = await pull(m)
  return { rec, pushed, pulled }
}

// A stale replica must retain its active local copy while preserving the newer
// remote bytes, including on a second cycle after the reconcile baseline moves.
test('stale local session never replaces a newer remote session across sync cycles', async t => {
  const base = log('common baseline'), newer = log('machine A advanced'), safe = log('machine B new session')
  const f = await fixture(t, { [existing]: base })
  const a = await f.machine('machine-a'), b = await f.machine('machine-b')
  await sync(a); await sync(b)
  assert.equal(await readFile(livePath(b, existing), 'utf8'), base)
  await put(livePath(a, existing), newer)
  assert.equal((await sync(a)).pushed.pushed, true)
  await put(livePath(b, incoming), safe)
  const first = await sync(b)
  assert.ok(first.rec.bothModified.some(item => item.shadowPath === shadow(existing)))
  assert.equal(first.pushed.pushed, true, 'unrelated local work still pushes')
  assert.equal(await f.readRemote(existing), newer)
  assert.equal(await f.readRemote(incoming), safe)
  assert.equal(await readFile(livePath(b, existing), 'utf8'), base)
  assert.ok(b.state.pendingBoth[shadow(existing)], 'conflict remains protected after baseline advances')
  await sync(b)
  assert.equal(await f.readRemote(existing), newer, 'next sync still preserves remote')
  assert.equal(await readFile(livePath(b, existing), 'utf8'), base)
})

test('new remote session is created while existing active session remains untouched', async t => {
  const original = log('shared'), activeLocal = log('local active session'), remoteActive = log('peer active session'), remoteNew = log('new peer session')
  const f = await fixture(t, { [active]: original })
  const a = await f.machine('machine-a'), b = await f.machine('machine-b')
  await sync(a); await sync(b)
  await put(livePath(b, active), activeLocal)
  await put(livePath(a, active), remoteActive)
  await put(livePath(a, incoming), remoteNew)
  await sync(a)
  const { rec, pulled } = await sync(b)
  assert.ok(rec.applied.includes(shadow(incoming)), 'new file is created during reconcile')
  assert.ok(rec.bothModified.some(item => item.shadowPath === shadow(active)))
  assert.equal(pulled.pulled, true)
  assert.equal(await readFile(livePath(b, active), 'utf8'), activeLocal)
  assert.equal(await readFile(livePath(b, incoming), 'utf8'), remoteNew)
  assert.equal(await f.readRemote(active), remoteActive)
})

test('pull itself creates newly received sessions and never overwrites active ones', async t => {
  const base = log('initial active session'), local = log('still locally active'), remote = log('peer update'), newContent = log('peer new session')
  const f = await fixture(t, { [active]: base })
  const a = await f.machine('machine-a'), b = await f.machine('machine-b')
  await sync(a); await sync(b)
  await put(livePath(b, active), local)
  await put(livePath(a, active), remote)
  await put(livePath(a, incoming), newContent)
  await sync(a)
  const result = await pull(b)
  assert.equal(result.pulled, true)
  assert.equal(result.applied, 1)
  assert.ok(result.skipped >= 1)
  assert.equal(await readFile(livePath(b, active), 'utf8'), local)
  assert.equal(await readFile(livePath(b, incoming), 'utf8'), newContent)
  assert.ok(b.state.pendingBoth[shadow(active)])
  await sync(b)
  assert.equal(await f.readRemote(active), remote)
})

test('remote advance after reconcile aborts push without changing either machine', async t => {
  const f = await fixture(t, { [existing]: log('baseline') })
  const a = await f.machine('machine-a'), b = await f.machine('machine-b')
  await sync(a); await sync(b)
  await put(livePath(b, incoming), log('unsent local work'))
  await reconcile(b)
  await put(livePath(a, existing), log('intervening remote change'))
  await sync(a)
  const before = await f.head()
  await assert.rejects(push(b), /Remote changed after reconciliation; retry sync/)
  assert.equal(await f.head(), before, 'aborted push does not advance main')
  assert.equal(await f.readRemote(existing), log('intervening remote change'))
  assert.equal(await readFile(livePath(b, incoming), 'utf8'), log('unsent local work'))
  const retry = await sync(b)
  assert.equal(retry.pushed.pushed, true)
  assert.equal(await f.readRemote(existing), log('intervening remote change'))
  assert.equal(await f.readRemote(incoming), log('unsent local work'))
})

test('partial-safe push holds modified secret session and publishes another safe session', async t => {
  const clean = log('safe baseline'), secret = 'synthetic-session-credential-opaque-42', unsafe = log(secret), safe = log('safe unrelated session')
  const f = await fixture(t, { [existing]: clean })
  const a = await f.machine('machine-a'), b = await f.machine('machine-b')
  await sync(a); await sync(b)
  await put(livePath(a, existing), unsafe)
  await put(livePath(a, incoming), safe)
  await reconcile(a)
  const result = await push(a, { exportGuardOptions: { knownSecrets: [secret] } })
  assert.equal(result.pushed, true)
  assert.equal(result.partial, true)
  assert.equal(result.heldCount, 1)
  await pull(a)
  assert.equal(await readFile(livePath(a, existing), 'utf8'), unsafe, 'secret remains only in local live file')
  assert.equal(await f.readRemote(existing), clean, 'existing remote blob is retained, not deleted')
  assert.equal(await f.readRemote(incoming), safe)
  await sync(b)
  assert.equal(await readFile(livePath(b, existing), 'utf8'), clean)
  assert.equal(await readFile(livePath(b, incoming), 'utf8'), safe)
  const history = await git(['log', '--all', '-p'], b.repoDir)
  assert.ok(!history.includes(secret), 'secret is absent from transferred history')
})
