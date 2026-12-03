import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { execFileSync } from 'node:child_process'
import { mkdtemp, mkdir, writeFile, readFile, rm, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import zlib from 'node:zlib'

const require = createRequire(import.meta.url)
const { safeHold } = require('../src/safe-sync-hold.js')
const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
async function fixture(run) {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-safe-hold-'))
  const repo = join(dir, 'shadow'), live = join(dir, 'live')
  try {
    await mkdir(repo); await mkdir(live)
    git(repo, 'init', '-q')
    git(repo, 'config', 'user.name', 'Test')
    git(repo, 'config', 'user.email', 'test@example.test')
    await writeFile(join(repo, 'old.txt'), 'baseline bytes\n')
    await writeFile(join(repo, 'safe.txt'), 'original\n')
    git(repo, 'add', '--all'); git(repo, 'commit', '-qm', 'baseline')
    await run({ dir, repo, live, base: git(repo, 'rev-parse', 'HEAD') })
  } finally { await rm(dir, { recursive: true, force: true }) }
}
const invoke = (repoDir, base, paths, options) => safeHold({ binary: 'git', repoDir, base, paths, options })
const errorCode = code => error => error.code === 'DSH_SYNC_EXPORT_BLOCKED' && error.findings.some(f => f.code === code) && !JSON.stringify(error).includes('Zq7Lm2Rt9Wb4Yc6Np1Kd')
async function put(root, rel, bytes) { await mkdir(dirname(join(root, rel)), { recursive: true }); await writeFile(join(root, rel), bytes) }

test('holds existing secret exactly, removes new secret, retains safe change and leaves live data and index untouched', () => fixture(async ({ repo, live, base }) => {
  await put(repo, 'old.txt', 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd\n')
  await put(repo, 'new.txt', 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd\n')
  await put(repo, 'safe.txt', 'safe change\n')
  await put(live, 'old.txt', 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd\n')
  const result = await invoke(repo, base, ['old.txt', 'new.txt', 'safe.txt'])
  assert.deepEqual(result, { heldPaths: ['old.txt', 'new.txt'] })
  assert.equal(await readFile(join(repo, 'old.txt'), 'utf8'), 'baseline bytes\n')
  await assert.rejects(readFile(join(repo, 'new.txt')), { code: 'ENOENT' })
  assert.equal(await readFile(join(repo, 'safe.txt'), 'utf8'), 'safe change\n')
  assert.equal(await readFile(join(live, 'old.txt'), 'utf8'), 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd\n')
  assert.equal(git(repo, 'diff', '--cached', '--name-only'), '')
  git(repo, 'add', '--all')
  assert.equal(git(repo, 'diff', '--cached', '--name-only'), 'safe.txt')
}))

test('rejects invalid input, invalid bytes, limits and read errors with sanitized findings', () => fixture(async ({ repo, base }) => {
  for (const rel of ['../outside', '/outside', 'C:/outside', '.git/config', 'a\\b']) await assert.rejects(invoke(repo, base, [rel]), errorCode('invalid-path'))
  await assert.rejects(invoke(repo, base, ['missing']), errorCode('read-error'))
  await put(repo, 'invalid.txt', Buffer.from([0xff]))
  await assert.rejects(invoke(repo, base, ['invalid.txt']), errorCode('invalid-utf8'))
  await put(repo, 'invalid.txt', Buffer.from([0]))
  await assert.rejects(invoke(repo, base, ['invalid.txt']), errorCode('binary-not-inspected'))
  await put(repo, 'invalid.txt', 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd')
  await assert.rejects(invoke(repo, base, ['invalid.txt'], { maxFileBytes: 5 }), errorCode('size-limit'))
  await assert.rejects(invoke(repo, base, ['safe.txt', 'old.txt'], { maxFiles: 1 }), errorCode('file-count-limit'))
  await assert.rejects(invoke(repo, base, ['safe.txt'], { maxTotalBytes: 3 }), errorCode('size-limit'))
  await assert.rejects(invoke(repo, '0'.repeat(40), ['safe.txt']), errorCode('read-error'))
  await assert.rejects(invoke(repo, base, ['safe.txt'], { knownSecrets: 'Zq7Lm2Rt9Wb4Yc6Np1Kd' }), errorCode('invalid-input'))
  // A sensitive filename cannot hide undecodable bytes.
  await put(repo, '.env', Buffer.from([0xff]))
  await assert.rejects(invoke(repo, base, ['.env']), errorCode('invalid-utf8'))
}))

test('holds literal metacharacter-free sensitive basename and aborts sensitive parents', () => fixture(async ({ repo, base }) => {
  await put(repo, '.env', 'safe text')
  assert.deepEqual(await invoke(repo, base, ['.env']), { heldPaths: ['.env'] })
  await put(repo, 'Zq7Lm2Rt9Wb4Yc6Np1Kd/note.txt', 'safe')
  await assert.rejects(invoke(repo, base, ['Zq7Lm2Rt9Wb4Yc6Np1Kd/note.txt'], { knownSecrets: ['Zq7Lm2Rt9Wb4Yc6Np1Kd'] }), errorCode('sensitive-parent'))
}))

test('rejects symlink parents without modifying their targets', () => fixture(async ({ dir, repo, base }) => {
  const outside = join(dir, 'outside')
  await mkdir(outside); await put(outside, 'note.txt', 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd')
  try { await symlink(outside, join(repo, 'link'), process.platform === 'win32' ? 'junction' : 'dir') } catch (e) { if (['EPERM', 'EACCES'].includes(e.code)) return; throw e }
  await assert.rejects(invoke(repo, base, ['link/note.txt']), errorCode('symlink-not-inspected'))
  assert.equal(await readFile(join(outside, 'note.txt'), 'utf8'), 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd')
}))

test('does not treat baseline symlink as absence', () => fixture(async ({ dir, repo }) => {
  try { await symlink(join(dir, 'target'), join(repo, 'linked'), 'file') } catch (e) { if (['EPERM', 'EACCES'].includes(e.code)) return; throw e }
  git(repo, 'add', 'linked'); git(repo, 'commit', '-qm', 'symlink')
  const base = git(repo, 'rev-parse', 'HEAD')
  await rm(join(repo, 'linked')); await put(repo, 'linked', 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd')
  await assert.rejects(invoke(repo, base, ['linked']), errorCode('unsupported-file-type'))
}))

test('compressed findings do not consume whole aggregate budget', { skip: typeof zlib.zstdCompressSync !== 'function' }, () => fixture(async ({ repo, base }) => {
  await put(repo, 'new.zst', zlib.zstdCompressSync(Buffer.from('password: Zq7Lm2Rt9Wb4Yc6Np1Kd\n' + 'x'.repeat(1000))))
  await put(repo, 'safe.txt', zlib.zstdCompressSync(Buffer.from('y'.repeat(1000))))
  const result = await invoke(repo, base, ['new.zst', 'safe.txt'], { maxTotalBytes: 1100, maxExpandedBytes: 1100 })
  assert.deepEqual(result.heldPaths, ['new.zst'])
}))
