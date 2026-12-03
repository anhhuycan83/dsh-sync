/**
 * Shared user-global rules file (~/.dsh/AGENTS.md).
 *
 * The file is configuration, not machine data: it must travel between machines on a
 * shared path, and a machine that has no AGENTS.md must never delete the published one.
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

const RULES = '# Rules\n\nAfter every pnpm install: run the repair tool, then restart DSH.\n'

function rootsFor(base) {
  return {
    dshSkills: join(base, 'skills'),
    agentsSkills: join(base, 'nope-agents'),
    agentsLock: join(base, 'nope-lock.json'),
    homeAgentsSkills: join(base, 'nope-home-agents'),
    sessions: join(base, 'nope-sessions'),
    settingsFile: join(base, 'nope-settings.yaml'),
    agentsFile: join(base, 'AGENTS.md'),
    profiles: join(base, 'nope-profiles'),
  }
}

test('syncSpec publishes AGENTS.md at a shared path, gated by syncSettings', () => {
  const roots = rootsFor('/tmp/fake-home')
  const on = I.syncSpec({ syncSettings: true }, roots, 'inst')
  const group = on.find(g => g.name === 'agents')
  assert.ok(group, 'agents group present when settings sync is on')
  assert.equal(group.strategy, 'union')
  assert.equal(group.sources.length, 1)
  assert.equal(group.sources[0].to, 'agents/AGENTS.md')
  assert.equal(group.sources[0].file, true)
  assert.equal(group.sources[0].keepWhenMissing, true, 'missing local rules must not delete the remote copy')
  // Shared path, never a per-instance backup prefix, so a new machine can receive it.
  assert.ok(!group.sources[0].to.startsWith('backup/'))

  const off = I.syncSpec({ syncSettings: false }, roots, 'inst')
  assert.equal(off.find(g => g.name === 'agents'), undefined)

  // A roots object without the agents file (older callers/tests) simply omits the group.
  const trimmed = rootsFor('/tmp/fake-home')
  delete trimmed.agentsFile
  assert.equal(I.syncSpec({ syncSettings: true }, trimmed, 'inst').find(g => g.name === 'agents'), undefined)
})

test('resolveLivePath maps the shared rules file back to the live home file', () => {
  const roots = rootsFor('/tmp/fake-home')
  const spec = I.syncSpec({ syncSettings: true }, roots, 'inst')
  assert.equal(I.resolveLivePath(spec, 'agents/AGENTS.md'), roots.agentsFile)
  assert.equal(I.resolveLivePath(spec, 'agents/other.md'), undefined, 'unknown path is not resolved')
})

test('mirror keeps the published copy when this machine has no AGENTS.md', async () => {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-agents-mirror-'))
  const shadow = join(tmp, 'shadow')
  try {
    await mkdir(join(shadow, 'agents'), { recursive: true })
    await writeFile(join(shadow, 'agents', 'AGENTS.md'), '# published elsewhere\n')
    const roots = rootsFor(join(tmp, 'home'))   // AGENTS.md does not exist here
    const spec = I.syncSpec({ syncSettings: true }, roots, 'inst')
    await I.mirrorLiveToShadow(spec, shadow)
    assert.equal(await readFile(join(shadow, 'agents', 'AGENTS.md'), 'utf8'), '# published elsewhere\n', 'kept, not deleted')

    // Once the local file exists it is mirrored over the shared copy.
    await mkdir(join(tmp, 'home'), { recursive: true })
    await writeFile(roots.agentsFile, RULES)
    await I.mirrorLiveToShadow(spec, shadow)
    assert.equal(await readFile(join(shadow, 'agents', 'AGENTS.md'), 'utf8'), RULES)
  } finally {
    await rm(tmp, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 })
  }
})

test('pushing on one machine publishes the rules file for another machine to pull', async () => {
  const tmp = await mkdtemp(join(tmpdir(), 'dsh-agents-roundtrip-'))
  const remote = join(tmp, 'remote.git')
  const repoA = join(tmp, 'repoA')
  const repoB = join(tmp, 'repoB')
  try {
    // Seed main so both clones share a baseline commit.
    await git(['init', '--bare', '-b', 'main', remote])
    await git(['clone', remote, repoA])
    await writeFile(join(repoA, 'seed.txt'), 'seed\n')
    await git(['add', '-A'], repoA)
    await commit('seed', repoA)
    await git(['push', 'origin', 'HEAD:main'], repoA)
    const seed = (await git(['rev-parse', 'HEAD'], repoA)).trim()

    // Machine A: has the rules file, syncs settings.
    const homeA = join(tmp, 'homeA')
    await mkdir(homeA, { recursive: true })
    await writeFile(join(homeA, 'AGENTS.md'), RULES)
    const effA = { repoUrl: remote, branch: 'main', gitBinary: 'git', token: '', syncSettings: true, syncSkills: false, syncSessions: false, syncPlugins: false }
    const pushResult = await I.runPush('git', effA, {
      repoDir: repoA, instanceId: 'machine-a', state: {}, logger: { warn() {}, info() {} },
      roots: rootsFor(homeA), exportGuardOptions: {},
    })
    assert.equal(pushResult.pushed, true)
    assert.equal(await git(['--git-dir', remote, 'show', 'main:agents/AGENTS.md'], '.'), RULES, 'published on the shared path')

    // Machine B: fresh clone, no local rules file yet.
    await git(['clone', remote, repoB])
    const homeB = join(tmp, 'homeB')
    await mkdir(homeB, { recursive: true })
    const effB = { repoUrl: remote, branch: 'main', gitBinary: 'git', token: '', syncSettings: true, syncSkills: false, syncSessions: false, syncPlugins: false }
    const stateB = { instanceId: 'machine-b', lastSyncedCommit: seed }
    const pullResult = await I.runPull('git', effB, {
      repoDir: repoB, state: stateB, logger: { warn() {}, info() {} }, roots: rootsFor(homeB),
    })
    assert.equal(await readFile(join(homeB, 'AGENTS.md'), 'utf8'), RULES, 'second machine received the rules file')
    assert.ok(!JSON.stringify(pullResult).includes('AGENTS.md'), 'result does not leak absolute paths')
  } finally {
    await rm(tmp, { recursive: true, force: true, maxRetries: 8, retryDelay: 50 })
  }
})
