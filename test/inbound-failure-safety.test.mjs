import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { execFile } from 'node:child_process'
import fs from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

const { __internals: I } = createRequire(import.meta.url)('../src/index.js')
const logger = { warn() {}, info() {} }
const git = (args, cwd) => new Promise((resolve, reject) => {
  execFile('git', args, {
    cwd,
    env: { ...process.env, GIT_ALLOW_PROTOCOL: 'file', GIT_TERMINAL_PROMPT: '0' },
  }, (error, stdout, stderr) => error
    ? reject(new Error(`git ${args[0]} failed: ${stderr || error.message}`))
    : resolve(String(stdout)))
})
const commit = (cwd, message) => git(['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-m', message], cwd)
const put = async (file, content) => {
  await fs.mkdir(dirname(file), { recursive: true })
  await fs.writeFile(file, content)
}

// All Git transport is confined to a local synthetic bare repository. The
// initial successful reconcile establishes a real commit baseline; the peer
// then adds exactly one remote-only file for the failure/retry exercise.
async function fixture(t, { shadowPath, livePath, content, sessions }) {
  const tmp = await fs.mkdtemp(join(tmpdir(), 'dsh-inbound-failure-'))
  t.after(() => fs.rm(tmp, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 }))
  const bare = join(tmp, 'remote.git')
  const seed = join(tmp, 'seed')
  const repoDir = join(tmp, 'shadow')
  const roots = { sessions: join(tmp, 'live', 'sessions'), dshSkills: join(tmp, 'live', 'skills') }
  const target = join(sessions ? roots.sessions : roots.dshSkills, livePath)
  const eff = {
    repoUrl: bare, branch: 'main', token: '',
    syncSessions: sessions, sessionsStrategy: 'union',
    syncSkills: !sessions, skillsStrategy: 'union', syncSettings: false, syncPlugins: false,
  }
  const state = { instanceId: 'failure-test' }
  const reconcile = () => I.reconcileRemote('git', eff, { repoDir, state, roots, logger })
  await git(['init', '--bare', '-b', 'main', bare])
  await fs.mkdir(seed)
  await git(['init', '-b', 'main'], seed)
  await put(join(seed, 'README.md'), 'synthetic local test repository\n')
  await git(['add', '-A'], seed)
  await commit(seed, 'baseline')
  await git(['push', bare, 'main'], seed)
  await I.ensureShadowRepo('git', eff, repoDir)
  assert.equal((await reconcile()).reconciled, true)
  const baseline = state.lastSyncedCommit
  assert.match(baseline, /^[0-9a-f]{40,64}$/)
  assert.equal((await git(['rev-parse', 'HEAD'], repoDir)).trim(), baseline)
  await put(join(seed, shadowPath), content)
  await git(['add', '-A'], seed)
  await commit(seed, 'remote addition')
  await git(['push', bare, 'main'], seed)
  const remoteHead = (await git(['--git-dir', bare, 'rev-parse', 'main'])).trim()
  assert.notEqual(remoteHead, baseline)
  return { repoDir, state, reconcile, target, baseline, remoteHead, shadowPath, content }
}

async function assertRetry(f, inject, expectedError) {
  let calls = 0
  const restore = inject(() => { calls++ })
  try {
    await assert.rejects(f.reconcile(), expectedError)
  } finally {
    restore()
  }
  assert.equal(calls, 1, 'the intended filesystem operation was actually faulted')
  assert.equal(f.state.lastSyncedCommit, f.baseline, 'failed apply must not advance state baseline')
  assert.equal((await git(['rev-parse', 'HEAD'], f.repoDir)).trim(), f.baseline, 'failed apply must not advance shadow HEAD')
  await assert.rejects(fs.access(f.target), { code: 'ENOENT' })
  const retry = await f.reconcile()
  assert.equal(retry.reconciled, true)
  assert.ok(retry.applied.includes(f.shadowPath), 'retry reports remote addition applied')
  assert.equal(await fs.readFile(f.target, 'utf8'), f.content)
  assert.equal(f.state.lastSyncedCommit, f.remoteHead)
  assert.equal((await git(['rev-parse', 'HEAD'], f.repoDir)).trim(), f.remoteHead)
}

test('reconcileRemote retries a session after link fails with EIO', async t => {
  const f = await fixture(t, {
    sessions: true, shadowPath: 'sessions/project/new/session.v4.jsonl',
    livePath: 'project/new/session.v4.jsonl', content: '{"role":"user","content":"synthetic"}\n',
  })
  await assertRetry(f, hit => {
    const original = fs.link
    fs.link = async (source, destination) => {
      if (resolve(destination) !== resolve(f.target)) return original(source, destination)
      hit()
      throw Object.assign(new Error('injected EIO'), { code: 'EIO' })
    }
    return () => { fs.link = original }
  }, /Session could not be applied safely/)
  assert.deepEqual(await fs.readdir(dirname(f.target)), ['session.v4.jsonl'], 'failed publish leaves no temporary file')
})

test('reconcileRemote retries a non-session after mkdir fails with EACCES', async t => {
  const f = await fixture(t, {
    sessions: false, shadowPath: 'skills/dsh/new/SKILL.md',
    livePath: 'new/SKILL.md', content: '# Synthetic remote skill\n',
  })
  await assertRetry(f, hit => {
    const original = fs.mkdir
    fs.mkdir = async (path, options) => {
      if (resolve(path) !== resolve(dirname(f.target))) return original(path, options)
      hit()
      throw Object.assign(new Error('injected EACCES'), { code: 'EACCES' })
    }
    return () => { fs.mkdir = original }
  }, { code: 'EACCES' })
})
