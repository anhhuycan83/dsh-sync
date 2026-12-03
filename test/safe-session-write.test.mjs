import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import fs from 'node:fs/promises'
import path from 'node:path'
import { tmpdir } from 'node:os'

const require = createRequire(import.meta.url)
const { safeSessionWrite } = require('../src/safe-session-write.js')
const { syncSpec } = require('../src/index.js').__internals

async function fixture(t, strategy = 'union') {
  const root = await fs.mkdtemp(path.join(tmpdir(), 'dsh-session-guard-'))
  t.after(() => fs.rm(root, { recursive: true, force: true }))
  const sessions = path.join(root, 'live', 'unusual-sessions-name')
  const spec = syncSpec({ syncSessions: true, syncSkills: true, sessionsStrategy: strategy }, { sessions, dshSkills: path.join(root, 'skills') }, 'machine')
  const prefix = strategy === 'backup' ? 'backup/machine/sessions' : 'sessions'
  return { root, sessions, spec, prefix }
}

test('creates a complete binary session file from the syncSpec mapping', async t => {
  const { sessions, spec, prefix } = await fixture(t, 'backup')
  const blob = Buffer.from([0, 255, 1, 2, 13, 10])
  assert.deepEqual(await safeSessionWrite(spec, `${prefix}/workspace/session/session.v4.jsonl.zstd`, blob), { status: 'applied' })
  assert.deepEqual(await fs.readFile(path.join(sessions, 'workspace/session/session.v4.jsonl.zstd')), blob)
  assert.deepEqual(await fs.readdir(path.join(sessions, 'workspace/session')), ['session.v4.jsonl.zstd'])
})

test('preserves existing content regardless of strategy or remote deletion', async t => {
  for (const strategy of ['backup', 'union', 'remote', 'local']) {
    const { sessions, spec, prefix } = await fixture(t, strategy)
    await fs.mkdir(sessions, { recursive: true })
    const file = path.join(sessions, 'a')
    await fs.writeFile(file, 'local active file')
    assert.deepEqual(await safeSessionWrite(spec, `${prefix}/a`, 'remote'), { status: 'skipped', reason: 'exists' })
    assert.deepEqual(await safeSessionWrite(spec, `${prefix}/a`, null), { status: 'skipped', reason: 'deletion' })
    assert.equal(await fs.readFile(file, 'utf8'), 'local active file')
  }
})

test('racing exclusive user creation wins before the atomic publish', async t => {
  const { sessions, spec, prefix } = await fixture(t)
  await fs.mkdir(sessions, { recursive: true })
  const target = path.join(sessions, 'race')
  const original = fs.link
  fs.link = async (temp, dest) => {
    assert.equal(dest, target)
    assert.equal(await fs.readFile(temp, 'utf8'), 'remote complete')
    await fs.writeFile(target, 'user write', { flag: 'wx' })
    return original(temp, dest)
  }
  try {
    assert.deepEqual(await safeSessionWrite(spec, `${prefix}/race`, 'remote complete'), { status: 'skipped', reason: 'exists' })
    assert.equal(await fs.readFile(target, 'utf8'), 'user write')
    assert.deepEqual(await fs.readdir(sessions), ['race'])
  } finally { fs.link = original }
})

test('concurrent remote creates publish one complete version without replacement', async t => {
  const { sessions, spec, prefix } = await fixture(t)
  const a = Buffer.alloc(1024 * 128, 1), b = Buffer.alloc(1024 * 128, 2)
  const results = await Promise.all([safeSessionWrite(spec, `${prefix}/race`, a), safeSessionWrite(spec, `${prefix}/race`, b)])
  assert.deepEqual(results.map(x => x.status).sort(), ['applied', 'skipped'])
  const content = await fs.readFile(path.join(sessions, 'race'))
  assert.ok(content.equals(a) || content.equals(b))
})

test('does not affect non-session groups; rejects invalid paths and excluded cache', async t => {
  const { sessions, spec, prefix } = await fixture(t)
  assert.equal(await safeSessionWrite(spec, 'skills/dsh/file', 'content'), null)
  for (const p of [`${prefix}/../outside`, `${prefix}/./x`, `${prefix}//x`, `${prefix}\\x`, '/sessions/x', 'C:/sessions/x', `${prefix}/x:ads`, `${prefix}/x\0a`]) {
    assert.deepEqual(await safeSessionWrite(spec, p, 'content'), { status: 'skipped', reason: 'invalid' })
  }
  assert.deepEqual(await safeSessionWrite(spec, `${prefix}/session_projcache.json`, 'content'), { status: 'skipped', reason: 'excluded' })
  assert.deepEqual(await safeSessionWrite(spec, prefix, 'content'), { status: 'skipped', reason: 'invalid' })
  await assert.rejects(fs.access(sessions), { code: 'ENOENT' })
})

test('directory, symlink, and I/O failures fail closed without revealing errors', async t => {
  const { root, sessions, spec, prefix } = await fixture(t)
  await fs.mkdir(path.join(sessions, 'existing-dir'), { recursive: true })
  assert.deepEqual(await safeSessionWrite(spec, `${prefix}/existing-dir`, 'remote'), { status: 'skipped', reason: 'exists' })
  const original = fs.link
  fs.link = async () => { throw new Error(`secret ${root}`) }
  try {
    const result = await safeSessionWrite(spec, `${prefix}/fail`, 'remote')
    assert.deepEqual(result, { status: 'skipped', reason: 'io' })
    assert.ok(!JSON.stringify(result).includes(root))
    assert.deepEqual(await fs.readdir(sessions), ['existing-dir'])
  } finally { fs.link = original }
})

test('does not create directories through an existing junction', async t => {
  const { root, sessions, spec, prefix } = await fixture(t)
  const outside = path.join(root, 'outside')
  await fs.mkdir(sessions, { recursive: true }); await fs.mkdir(outside)
  try { await fs.symlink(outside, path.join(sessions, 'link'), process.platform === 'win32' ? 'junction' : 'dir') }
  catch (error) { if (error.code === 'EPERM' || error.code === 'EACCES') return; throw error }
  const result = await safeSessionWrite(spec, `${prefix}/link/created/session.jsonl`, 'safe')
  assert.equal(result.status, 'skipped')
  await assert.rejects(fs.stat(path.join(outside, 'created')), { code: 'ENOENT' })
})

test('does not remove a pre-existing temporary file if exclusive open fails', async t => {
  const { sessions, spec, prefix } = await fixture(t)
  await fs.mkdir(sessions, { recursive: true })
  const original = fs.open
  let collision
  fs.open = async (p, ...args) => {
    collision = p
    await fs.writeFile(p, 'user temp', { flag: 'wx' })
    return original(p, ...args)
  }
  try {
    assert.deepEqual(await safeSessionWrite(spec, `${prefix}/file`, 'remote'), { status: 'skipped', reason: 'io' })
    assert.equal(await fs.readFile(collision, 'utf8'), 'user temp')
  } finally { fs.open = original }
})
