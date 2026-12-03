/**
 * Partial-safe export on the PR provider path, plus temp-branch hygiene.
 *
 * The 0.4.13 tests cover the push-only (GitHub/self-hosted) path; this file drives
 * runPush through `parseRepoUrl` → provider → branch → PR → merge while the export
 * guard holds one file back, which is the flow the real GitCode/Gitee sync uses.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { execFile } from 'node:child_process'
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const { __internals: I } = createRequire(import.meta.url)('../src/index.js')

const git = (args, cwd) => new Promise((resolve, reject) => {
  execFile('git', args, { cwd }, (error, stdout, stderr) => error
    ? reject(new Error(`git ${args[0]}: ${stderr || error.message}`))
    : resolve(String(stdout)))
})
const commit = (message, cwd) => git(['-c', 'user.name=test', '-c', 'user.email=test@example.invalid', 'commit', '-m', message], cwd)
const heads = async (cwd) => (await git(['for-each-ref', '--format=%(refname:short)', 'refs/heads'], cwd))
  .split('\n').map(s => s.trim()).filter(Boolean)
const remoteHeads = async remote => (await git(['--git-dir', remote, 'for-each-ref', '--format=%(refname:short)', 'refs/heads'], '.'))
  .split('\n').map(s => s.trim()).filter(Boolean)

// A bare repo whose path contains a known host: git still transfers over the local
// filesystem while parseRepoUrl() selects the PR provider, exactly like the shadow
// repository layout on a developer machine.
async function prRepo(run) {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-sync-partial-pr-'))
  const remote = join(tmp, 'gitcode.com', 'o', 'r.git')
  const repoDir = join(tmp, 'repo')
  try {
    await mkdir(join(tmp, 'gitcode.com', 'o'), { recursive: true })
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

const rootsFor = tmp => ({
  dshSkills: join(tmp, 'live', 'skills'),
  agentsSkills: join(tmp, 'nope-agents'),
  agentsLock: join(tmp, 'nope-lock.json'),
  homeAgentsSkills: join(tmp, 'nope-home-agents'),
  sessions: join(tmp, 'nope-sessions'),
  settingsFile: join(tmp, 'nope-settings.yaml'),
  profiles: join(tmp, 'nope-profiles'),
})

// Real-looking opaque value: documented stand-ins are ignored by the guard now.
const LEAK = 'Zq7Lm2Rt9Wb4Yc6Np1Kd'

test('partial push opens and merges a PR, holding the unsafe file back', async () => {
  const origFetch = globalThis.fetch
  const calls = []
  const mk = (obj, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify(obj), json: async () => obj })
  try {
    await prRepo(async ({ tmp, remote, repoDir }) => {
      const skills = join(tmp, 'live', 'skills')
      await mkdir(join(skills, 'safe'), { recursive: true })
      await mkdir(join(skills, 'leaky'), { recursive: true })
      await writeFile(join(skills, 'safe', 'SKILL.md'), '# safe skill\n')
      await writeFile(join(skills, 'leaky', 'SKILL.md'), `password: ${LEAK}\n`)

      globalThis.fetch = async (url, init = {}) => {
        const u = String(url)
        const method = (init.method || 'GET').toUpperCase()
        calls.push(`${method} ${u}`)
        if (/\/pulls$/.test(u) && method === 'POST') return mk({ number: 7, mergeable: true }, 201)
        if (/\/pulls\/7$/.test(u) && method === 'GET') return mk({ number: 7, mergeable: true })
        if (/\/pulls\/7\/merge$/.test(u) && method === 'PUT') {
          // Act as the server: the merge a real GitCode/Gitee does is a fast-forward
          // of main onto the pushed sync branch. A bare local repo cannot do it itself.
          const pushed = (await git(['--git-dir', remote, 'for-each-ref', '--format=%(refname:short)', 'refs/heads'], '.'))
            .split('\n').map(s => s.trim()).filter(b => b.startsWith('sync/'))
          if (pushed.length === 1) await git(['--git-dir', remote, 'update-ref', 'refs/heads/main', `refs/heads/${pushed[0]}`], '.')
          return mk({ merged: true })
        }
        return mk({ message: 'unmocked ' + u }, 404)
      }

      const state = { instanceId: 'prhost-abc12345' }
      const eff = {
        repoUrl: remote, branch: 'main', gitBinary: 'git', token: 'tok',
        syncSkills: true, syncSessions: false, syncSettings: false, syncPlugins: false,
        skillsStrategy: 'union', sessionsStrategy: 'union', settingsStrategy: 'backup', pluginsStrategy: 'backup',
      }
      const result = await I.runPush('git', eff, {
        repoDir, instanceId: state.instanceId, state, logger: { warn() {}, info() {} },
        roots: rootsFor(tmp), exportGuardOptions: {}, partialSafe: true,
      })

      assert.equal(result.pushed, true)
      assert.equal(result.merged, true, 'PR was created and merged')
      assert.equal(result.partial, true)
      assert.equal(result.heldCount, 1)
      assert.ok(calls.some(c => /POST .*\/pulls$/.test(c)), 'PR create called')
      assert.ok(calls.some(c => /PUT .*\/pulls\/7\/merge$/.test(c)), 'PR merge called')

      // Safe file travelled; the held one never left the machine.
      assert.equal(await git(['--git-dir', remote, 'show', 'main:skills/dsh/safe/SKILL.md'], '.'), '# safe skill\n')
      await assert.rejects(git(['--git-dir', remote, 'show', 'main:skills/dsh/leaky/SKILL.md'], '.'))
      assert.equal(await readFile(join(skills, 'leaky', 'SKILL.md'), 'utf8'), `password: ${LEAK}\n`)

      // Branch hygiene: the PR branch is gone on both sides after the merge.
      assert.deepEqual((await heads(repoDir)).filter(b => b.startsWith('sync/')), [], 'no local temp branch left')
      assert.deepEqual((await remoteHeads(remote)).filter(b => b.startsWith('sync/')), [], 'no remote temp branch left')
      assert.ok((await heads(repoDir)).includes('main'))
    })
  } finally {
    globalThis.fetch = origFetch
  }
})

test('conflict PR leaves no local temp branch either', async () => {
  const origFetch = globalThis.fetch
  const mk = (obj, status = 200) => ({ ok: status < 400, status, text: async () => JSON.stringify(obj), json: async () => obj })
  try {
    await prRepo(async ({ tmp, remote, repoDir }) => {
      const skills = join(tmp, 'live', 'skills')
      await mkdir(join(skills, 'safe'), { recursive: true })
      await writeFile(join(skills, 'safe', 'SKILL.md'), '# safe skill\n')
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url)
        const method = (init.method || 'GET').toUpperCase()
        if (/\/pulls$/.test(u) && method === 'POST') return mk({ number: 9 }, 201)
        if (/\/pulls\/9$/.test(u) && method === 'GET') return mk({ number: 9, mergeable: false })
        return mk({ message: 'unmocked ' + u }, 404)
      }
      const eff = {
        repoUrl: remote, branch: 'main', gitBinary: 'git', token: 'tok',
        syncSkills: true, syncSessions: false, syncSettings: false, syncPlugins: false,
        skillsStrategy: 'union', sessionsStrategy: 'union', settingsStrategy: 'backup', pluginsStrategy: 'backup',
      }
      const result = await I.runPush('git', eff, {
        repoDir, instanceId: 'prhost-conflict', state: {}, logger: { warn() {}, info() {} },
        roots: rootsFor(tmp), exportGuardOptions: {}, partialSafe: true,
      })
      assert.equal(result.pushed, true)
      assert.equal(result.prConflict, true)
      assert.equal(result.conflict, true)
      assert.deepEqual((await heads(repoDir)).filter(b => b.startsWith('sync/')), [], 'local temp branch dropped on conflict')
    })
  } finally {
    globalThis.fetch = origFetch
  }
})

test('push-only providers and no-op runs never leave a temp branch', async () => {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-sync-partial-direct-'))
  const remote = join(tmp, 'remote.git')
  const repoDir = join(tmp, 'repo')
  try {
    await git(['init', '--bare', '-b', 'main', remote])
    await git(['clone', remote, repoDir])
    await writeFile(join(repoDir, 'seed.txt'), 'safe seed\n')
    await git(['add', '-A'], repoDir)
    await commit('seed', repoDir)
    await git(['push', 'origin', 'HEAD:main'], repoDir)

    const skills = join(tmp, 'live', 'skills')
    await mkdir(join(skills, 'safe'), { recursive: true })
    await writeFile(join(skills, 'safe', 'SKILL.md'), '# safe skill\n')
    const eff = {
      repoUrl: remote, branch: 'main', gitBinary: 'git', token: '',
      syncSkills: true, syncSessions: false, syncSettings: false, syncPlugins: false,
      skillsStrategy: 'union', sessionsStrategy: 'union', settingsStrategy: 'backup', pluginsStrategy: 'backup',
    }
    const opts = { repoDir, instanceId: 'direct-host', state: {}, logger: { warn() {}, info() {} }, roots: rootsFor(tmp), exportGuardOptions: {}, partialSafe: true }

    const first = await I.runPush('git', eff, opts)
    assert.equal(first.pushed, true)
    assert.deepEqual((await heads(repoDir)).filter(b => b.startsWith('sync/')), [], 'no branch after a push-only run')

    const second = await I.runPush('git', eff, opts)
    assert.equal(second.pushed, false)
    assert.equal(second.nothingToCommit, true)
    assert.deepEqual((await heads(repoDir)).filter(b => b.startsWith('sync/')), [], 'no branch after a no-op run')
    assert.ok((await heads(repoDir)).includes('main'), 'main ref still present')
  } finally {
    await rm(tmp, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 })
  }
})
