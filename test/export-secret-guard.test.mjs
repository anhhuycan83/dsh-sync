import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, mkdir, writeFile, symlink, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const { inspectExportText, assertSafeExportText, assertSafeExportTree, ExportSecretGuardError } = require('../src/export-secret-guard.js')

async function withTree(run) {
  const root = await mkdtemp(join(tmpdir(), 'dsh-export-guard-test-'))
  try { await run(root) } finally { await rm(root, { recursive: true, force: true }) }
}
async function write(root, rel, data) {
  const filename = join(root, rel)
  await mkdir(join(filename, '..'), { recursive: true })
  await writeFile(filename, data)
}

for (const [label, text] of [
  ['YAML token', 'sync:\n  token: fictional-value-123\n'],
  ['JSON token', '{"sync":{"token":"fictional-value-123"}}'],
  ['JSON escaped key', '{"to\\u006ben":"fictional-value-123"}'],
  ['JSON escaped URL', '{"repo":"https:\\/\\/fictional-user:fictional-pass@example.test/repo"}'],
  ['flow YAML sequence', 'config: [password: fake-value]\n'],
  ['JSON camel case', '{"apiKey":"fictional-api-value"}'],
  ['YAML password', 'database:\n  password: p@ssword-value\n'],
  ['quoted JSON password', '{"database": {"password": "fake"}}'],
  ['inline YAML', 'config: {api_key: fake-value}\n'],
  ['YAML alias', 'password: *my_anchor\n'],
  ['authorization', 'Authorization: Bearer fake-value-is-not-a-secret\n'],
  ['URL credentials', 'repo: https://fictional-user:fictional-pass@example.test/repo\n'],
  ['URL token username', 'url: https://fictional-token@example.test/repo\n'],
  ['private key', '-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----'],
  ['known GitHub pattern', 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'],
]) {
  test(`detects ${label} without returning content`, () => {
    const result = inspectExportText(text)
    assert.equal(result.ok, false)
    assert.ok(result.findings.length)
    assert.doesNotMatch(JSON.stringify(result), /fictional|p@ssword|fake-value/)
  })
}

test('staged text assertion blocks known secrets without echoing them', () => {
  assert.throws(() => assertSafeExportText('opaque value', { knownSecrets: ['opaque value'] }), error => {
    assert.ok(error instanceof ExportSecretGuardError)
    assert.doesNotMatch(error.message + JSON.stringify(error.findings), /opaque value/)
    return true
  })
})

test('permits explicitly empty fields, but not arbitrary placeholders', () => {
  assert.equal(inspectExportText('sync:\n  token: ""\n  password: null\n  apiKey: []\n').ok, true)
  assert.equal(inspectExportText('password: redacted\n').ok, false)
})

test('detects configured exact secret regardless of key including JSON and URL escaping', () => {
  const secret = 'invented&value/space'
  for (const text of [`irrelevant: ${secret}`, `url: https://example.test/?key=${encodeURIComponent(secret)}`]) {
    const result = inspectExportText(text, { knownSecrets: [secret] })
    assert.equal(result.ok, false)
    assert.ok(result.findings.some(x => x.code === 'known-secret'))
    assert.doesNotMatch(JSON.stringify(result), /invented/)
  }
  assert.equal(inspectExportText('hello', { knownSecrets: ['', '   '] }).ok, true)
})

test('nested old snapshot blocks export even when current files are clean', () => withTree(async root => {
  await write(root, 'plugins/web/cordis.patch.yml', 'sync:\n  token: ""\n')
  await write(root, 'backup/instance/snapshots/old/plugins/web/cordis.patch.yml', 'sync:\n  token: fake-previous-token\n')
  await assert.rejects(assertSafeExportTree(root), error => {
    assert.ok(error instanceof ExportSecretGuardError)
    assert.ok(error.findings.some(x => x.code === 'secret-field'))
    assert.doesNotMatch(JSON.stringify(error), /fake-previous-token/)
    return true
  })
}))

test('all-clear export contains JSON and YAML files', () => withTree(async root => {
  await write(root, 'plugins/web/package.json', '{"name":"fake-plugin","version":"1.0"}')
  await write(root, 'plugins/web/cordis.patch.yml', '- id: plugin\n  config:\n    token: ""\n')
  assert.deepEqual(await assertSafeExportTree(root), { ok: true, filesScanned: 2 })
}))

test('fails closed on missing paths, limits, binary and invalid UTF-8', async () => {
  await withTree(async root => {
    await assert.rejects(assertSafeExportTree(join(root, 'missing')), e => e.findings.some(x => x.code === 'read-error'))
    await write(root, 'f.txt', '0123456789')
    await assert.rejects(assertSafeExportTree(root, { maxFileBytes: 3 }), e => e.findings.some(x => x.code === 'size-limit'))
    await write(root, 'f.txt', Buffer.from([0, 1, 2]))
    await assert.rejects(assertSafeExportTree(root), e => e.findings.some(x => x.code === 'binary-not-inspected'))
    await write(root, 'f.txt', Buffer.from([0xff, 0xfe]))
    await assert.rejects(assertSafeExportTree(root), e => e.findings.some(x => x.code === 'invalid-utf8'))
  })
})

test('fails closed on sensitive filenames, even if empty', () => withTree(async root => {
  await write(root, '.env', '')
  await assert.rejects(assertSafeExportTree(root), e => e.findings.some(x => x.code === 'sensitive-filename'))
}))

test('rejects configured secrets in names without revealing the name', () => withTree(async root => {
  const secret = 'synthetic-name-secret'
  await write(root, `nested/${secret}/safe.txt`, 'safe')
  await assert.rejects(assertSafeExportTree(root, { knownSecrets: [secret] }), error => {
    assert.ok(error.findings.some(x => x.code === 'known-secret'))
    assert.ok(!JSON.stringify(error).includes(secret))
    return true
  })
}))

test('rejects symlinks without following outside staging tree', () => withTree(async root => {
  try { await symlink(join(root, 'missing-target'), join(root, 'link'), 'file') } catch (e) {
    if (e.code === 'EPERM' || e.code === 'EACCES') return
    throw e
  }
  await assert.rejects(assertSafeExportTree(root), e => e.findings.some(x => x.code === 'symlink-not-inspected'))
}))

test('invalid guard configuration cannot silently disable the guard', async () => {
  assert.throws(() => inspectExportText('test', { knownSecrets: 'bad' }), TypeError)
  await assert.rejects(assertSafeExportTree('.', { maxFiles: 0 }), TypeError)
})
