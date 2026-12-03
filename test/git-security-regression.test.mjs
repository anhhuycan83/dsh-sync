import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { execFile } from 'node:child_process'
import { mkdtemp, mkdir, readFile, rm, writeFile, chmod } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import zlib from 'node:zlib'

const { __internals: I } = createRequire(import.meta.url)('../src/index.js')
const git = (args, cwd) => new Promise((resolve, reject) => {
  execFile('git', args, { cwd }, (error, stdout, stderr) => error ? reject(new Error(`git ${args[0]}: ${stderr || error.message}`)) : resolve(String(stdout)))
})
const commit = (message, cwd) => git(['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', 'commit', '-m', message], cwd)

async function localRepo(run) {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-sync-git-security-'))
  const remote = join(tmp, 'remote.git')
  const repoDir = join(tmp, 'repo')
  try {
    await git(['init', '--bare', '-b', 'main', remote])
    await git(['clone', remote, repoDir])
    await writeFile(join(repoDir, 'seed.txt'), 'safe seed\n')
    await git(['add', '-A'], repoDir)
    await commit('seed', repoDir)
    await git(['push', 'origin', 'HEAD:main'], repoDir)
    await run({ tmp, remote, repoDir })
  } finally {
    await rm(tmp, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 })
  }
}

test('local commit hooks do not inherit Git authentication environment', async () => localRepo(async ({ tmp, remote, repoDir }) => {
  const skills = join(tmp, 'skills')
  await mkdir(skills, { recursive: true })
  await writeFile(join(skills, 'SKILL.md'), '# Safe skill\n')
  const hook = join(repoDir, '.git', 'hooks', 'pre-commit')
  // Write only presence flags: never print or persist the synthetic credential.
  await writeFile(hook, '#!/bin/sh\nprintf "%s %s\\n" "${DSH_SYNC_TOKEN+present}" "${GIT_ASKPASS+present}" > .git/auth-env-observed\n')
  await chmod(hook, 0o755)
  const token = 'synthetic-git-hook-credential-42'
  const result = await I.runPush('git', {
    repoUrl: remote, branch: 'main', token,
    syncSkills: true, syncSessions: false, syncSettings: false, syncPlugins: false,
  }, {
    repoDir, instanceId: 'hook-test', state: {}, logger: { warn() {} },
    roots: { dshSkills: skills }, exportGuardOptions: { knownSecrets: [token] },
  })
  assert.equal(result.pushed, true, 'exercise a real commit and local push')
  assert.equal(await readFile(join(repoDir, '.git', 'auth-env-observed'), 'utf8'), ' \n', 'local hooks must not inherit auth variables')
}))

test('a secret inserted by a commit hook is blocked and the shadow is restored', async () => localRepo(async ({ tmp, remote, repoDir }) => {
  const skills = join(tmp, 'skills')
  await mkdir(skills, { recursive: true })
  await writeFile(join(skills, 'SKILL.md'), 'safe content\n')
  const token = 'synthetic-commit-hook-secret-42'
  const hook = join(repoDir, '.git', 'hooks', 'commit-msg')
  await writeFile(hook, `#!/bin/sh\nprintf '%s\\n' '${token}' >> "$1"\n`)
  await chmod(hook, 0o755)
  const before = (await git(['--git-dir', remote, 'rev-parse', 'main'])).trim()
  await assert.rejects(I.runPush('git', { repoUrl: remote, branch: 'main', token, syncSkills: true }, {
    repoDir, instanceId: 'hook-commit', state: {}, logger: { warn() {} }, roots: { dshSkills: skills }, exportGuardOptions: { knownSecrets: [token] },
  }), error => error.code === 'DSH_SYNC_EXPORT_BLOCKED')
  assert.equal((await git(['--git-dir', remote, 'rev-parse', 'main'])).trim(), before)
  assert.equal((await git(['rev-parse', 'HEAD'], repoDir)).trim(), before)
  assert.equal((await git(['status', '--porcelain'], repoDir)).trim(), '')
}))

test('an empty remote never receives a previously rejected commit on retry', async () => {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-sync-empty-'))
  const remote = join(tmp, 'remote.git'), repoDir = join(tmp, 'repo'), skills = join(tmp, 'skills')
  try {
    await git(['init', '--bare', '-b', 'main', remote])
    await git(['init', '-b', 'main', repoDir])
    await mkdir(skills, { recursive: true })
    await writeFile(join(skills, 'SKILL.md'), 'safe content\n')
    const token = 'synthetic-empty-remote-hook-secret'
    const hook = join(repoDir, '.git', 'hooks', 'commit-msg')
    await writeFile(hook, `#!/bin/sh\nprintf '%s\\n' '${token}' >> "$1"\n`)
    await chmod(hook, 0o755)
    const eff = { repoUrl: remote, branch: 'main', token, syncSkills: true }
    const opts = { repoDir, instanceId: 'empty', state: {}, logger: { warn() {} }, roots: { dshSkills: skills }, exportGuardOptions: { knownSecrets: [token] } }
    await assert.rejects(I.runPush('git', eff, opts), error => error.code === 'DSH_SYNC_EXPORT_BLOCKED')
    assert.equal((await git(['ls-remote', '--heads', remote])).trim(), '')
    await rm(hook)
    assert.equal((await I.runPush('git', eff, opts)).pushed, true)
    const history = await git(['--git-dir', remote, 'log', '--format=%B', 'main'])
    assert.ok(!history.includes(token), 'rejected history must never reach the remote')
  } finally { await rm(tmp, { recursive: true, force: true }) }
})

test('compressed session export scans content and blocks hidden secrets', { skip: typeof zlib.zstdCompressSync !== 'function' }, async () => localRepo(async ({ tmp, remote, repoDir }) => {
  const sessions = join(tmp, 'sessions', 'project', 'session')
  await mkdir(sessions, { recursive: true })
  const target = join(sessions, 'session.v4.jsonl.zstd')
  const secret = 'synthetic-session-token-opaque-42'
  await writeFile(target, zlib.zstdCompressSync(Buffer.from('{"role":"user","content":"safe session"}\n')))
  const eff = { repoUrl: remote, branch: 'main', token: secret, syncSessions: true, sessionsStrategy: 'union' }
  const opts = { repoDir, instanceId: 'zstd', state: {}, logger: { warn() {} }, roots: { sessions: join(tmp, 'sessions') }, exportGuardOptions: { knownSecrets: [secret] } }
  assert.equal((await I.runPush('git', eff, opts)).pushed, true)
  const before = (await git(['--git-dir', remote, 'rev-parse', 'main'])).trim()
  const secretName = join(sessions, secret + '.txt')
  await writeFile(secretName, 'safe')
  await assert.rejects(I.runPush('git', eff, opts), error => error.code === 'DSH_SYNC_EXPORT_BLOCKED')
  assert.equal((await git(['--git-dir', remote, 'rev-parse', 'main'])).trim(), before)
  await rm(secretName)
  await writeFile(target, zlib.zstdCompressSync(Buffer.from('a'.repeat(80))))
  await writeFile(join(sessions, 'another.zstd'), zlib.zstdCompressSync(Buffer.from('b'.repeat(80))))
  await assert.rejects(I.runPush('git', eff, { ...opts, exportGuardOptions: { knownSecrets: [secret], maxFileBytes: 128, maxTotalBytes: 150 } }), error => error.code === 'DSH_SYNC_EXPORT_BLOCKED')
  assert.equal((await git(['--git-dir', remote, 'rev-parse', 'main'])).trim(), before)
  await rm(join(sessions, 'another.zstd'))
  await writeFile(target, zlib.zstdCompressSync(Buffer.from(`{"role":"user","content":"${secret}"}\n`)))
  await assert.rejects(I.runPush('git', eff, opts), error => error.code === 'DSH_SYNC_EXPORT_BLOCKED')
  assert.equal((await git(['--git-dir', remote, 'rev-parse', 'main'])).trim(), before)
  assert.equal((await git(['status', '--porcelain'], repoDir)).trim(), '')
}))

test('partial push bootstraps an empty remote without unsafe files', async () => {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-sync-partial-empty-'))
  const remote = join(tmp, 'remote.git'), repoDir = join(tmp, 'repo'), skills = join(tmp, 'skills')
  try {
    await git(['init', '--bare', '-b', 'main', remote]); await git(['init', '-b', 'main', repoDir]); await mkdir(skills)
    await writeFile(join(skills, 'safe.txt'), 'safe file\n'); await writeFile(join(skills, 'secret.txt'), 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd\n')
    const eff = { repoUrl: remote, branch: 'main', token: '', syncSkills: true }
    const opts = { repoDir, instanceId: 'empty-partial', state: {}, logger: { warn() {} }, roots: { dshSkills: skills }, exportGuardOptions: {}, partialSafe: true }
    const result = await I.runPush('git', eff, opts)
    assert.equal(result.pushed, true); assert.equal(result.partial, true); assert.equal(result.heldCount, 1)
    assert.equal(await git(['--git-dir', remote, 'show', 'main:skills/dsh/safe.txt']), 'safe file\n')
    await assert.rejects(git(['--git-dir', remote, 'show', 'main:skills/dsh/secret.txt']))
    assert.equal(await readFile(join(skills, 'secret.txt'), 'utf8'), 'password: Zq7Lm2Rt9Wb4Yc6Np1Kd\n')
  } finally { await rm(tmp, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 }) }
})

test('partial push preserves local secrets and existing remote session baseline', { skip: typeof zlib.zstdCompressSync !== 'function' }, async () => localRepo(async ({ tmp, remote, repoDir }) => {
  const sessions = join(tmp, 'sessions', 'project', 'one'), skills = join(tmp, 'skills')
  await mkdir(sessions, { recursive: true }); await mkdir(skills, { recursive: true })
  const target = join(sessions, 'session.v4.jsonl.zstd'), secret = 'synthetic-hold-opaque-token-42'
  const clean = zlib.zstdCompressSync(Buffer.from('{"safe":"before"}\n'))
  await writeFile(target, clean); await writeFile(join(skills, 'SKILL.md'), 'safe first\n')
  const eff = { repoUrl: remote, branch: 'main', token: secret, syncSessions: true, sessionsStrategy: 'union', syncSkills: true }
  const state = {}, opts = { repoDir, instanceId: 'partial', state, logger: { warn() {} }, roots: { sessions: join(tmp, 'sessions'), dshSkills: skills }, exportGuardOptions: { knownSecrets: [secret] }, partialSafe: true }
  assert.equal((await I.runPush('git', eff, opts)).pushed, true)
  const unsafe = zlib.zstdCompressSync(Buffer.from(`{"content":"${secret}"}\n`))
  await writeFile(target, unsafe); await writeFile(join(skills, 'SKILL.md'), 'safe second\n')
  const result = await I.runPush('git', eff, opts)
  assert.equal(result.pushed, true); assert.equal(result.partial, true); assert.equal(result.heldCount, 1)
  assert.deepEqual(await readFile(target), unsafe)
  const remoteSession = await new Promise((resolve, reject) => execFile('git', ['--git-dir', remote, 'show', 'main:sessions/project/one/session.v4.jsonl.zstd'], { encoding: null }, (e, out) => e ? reject(e) : resolve(out)))
  assert.deepEqual(remoteSession, clean)
  assert.equal(await git(['--git-dir', remote, 'show', 'main:skills/dsh/SKILL.md']), 'safe second\n')
}))

test('conflict finalization rejects a credential in new commit metadata', async () => localRepo(async ({ remote, repoDir }) => {
  const branch = 'sync/test/1'
  await git(['checkout', '-b', branch], repoDir)
  await git(['push', 'origin', `HEAD:${branch}`], repoDir)
  const before = (await git(['--git-dir', remote, 'rev-parse', `refs/heads/${branch}`])).trim()
  const token = 'synthetic-conflict-message-credential-42'
  await writeFile(join(repoDir, 'safe.txt'), 'safe contents\n')
  await git(['add', '-A'], repoDir)
  const staged = await I.finalizeConflictBranch('git', { repoUrl: remote, branch: 'main', token }, {
    repoDir, branch, state: {}, exportGuardOptions: { knownSecrets: [token] },
  })
  assert.equal(staged.merged, false)
  assert.match(staged.reason, /未提交/)
  assert.equal((await git(['--git-dir', remote, 'rev-parse', `refs/heads/${branch}`])).trim(), before)
  await commit(`resolution ${token}`, repoDir)
  await assert.rejects(I.finalizeConflictBranch('git', { repoUrl: remote, branch: 'main', token }, {
    repoDir, branch, state: {}, exportGuardOptions: { knownSecrets: [token] },
  }), error => error.code === 'DSH_SYNC_EXPORT_BLOCKED', 'credential in commit message must block push')
  const after = (await git(['--git-dir', remote, 'rev-parse', `refs/heads/${branch}`])).trim()
  assert.equal(after, before, 'remote branch must not advance')
}))
