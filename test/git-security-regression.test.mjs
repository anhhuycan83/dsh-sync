import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { execFile } from 'node:child_process'
import { mkdtemp, mkdir, readFile, rm, writeFile, chmod } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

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
