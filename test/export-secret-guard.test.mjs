import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, mkdir, writeFile, symlink, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const { inspectExportText, assertSafeExportText, assertSafeExportTree, ExportSecretGuardError } = require('../src/export-secret-guard.js')

// Fixture values are opaque, high-entropy and free of placeholder words on purpose:
// the guard ignores documented stand-ins (see PLACEHOLDER_MARKER), so a fixture that
// reads like "fake-value" would be skipped and the assertions below would prove nothing.
const TOKEN_A = 'Zq7Lm2Rt9Wb4Yc6Np1Kd'
const TOKEN_B = 'Kd8Yc5Np2Wb7Rt4Lm9Zq'
const TOKEN_C = 'Rt4Lm9Zq7Kd2Yc5Np8Wb'
const TOKEN_D = 'Np8Wb3Yc6Kd1Lm4Rt7Zq'
const TOKEN_E = 'Wb3Yc6Kd1Lm4Rt7Zq9Np'
const TOKEN_F = 'Yc6Kd1Lm4Rt7Zq9Np2Wb'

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
  ['YAML token', `sync:\n  token: ${TOKEN_A}\n`],
  ['JSON token', `{"sync":{"token":"${TOKEN_A}"}}`],
  ['JSON escaped key', `{"to\\u006ben":"${TOKEN_A}"}`],
  ['JSON escaped URL', `{"repo":"https:\\/\\/${TOKEN_A}:${TOKEN_B}@github.com/repo"}`],
  ['flow YAML sequence', `config: [password: ${TOKEN_B}]\n`],
  ['JSON camel case', `{"apiKey":"${TOKEN_C}"}`],
  ['YAML password', `database:\n  password: ${TOKEN_D}\n`],
  ['quoted JSON password', `{"database": {"password": "${TOKEN_E}"}}`],
  ['inline YAML', `config: {api_key: ${TOKEN_F}}\n`],
  ['authorization', `Authorization: Bearer ${TOKEN_A}\n`],
  ['URL credentials', `repo: https://${TOKEN_A}:${TOKEN_B}@github.com/repo\n`],
  ['URL token username', `url: https://${TOKEN_C}@github.com/repo\n`],
  ['private key', `-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----`],
  ['known GitHub pattern', 'ghp_Zq7Lm2Rt9Wb4Yc6Np1Kd8Yc5Np2Wb7Rt4Lm'],
]) {
  test(`detects ${label} without returning content`, () => {
    const result = inspectExportText(text)
    assert.equal(result.ok, false)
    assert.ok(result.findings.length)
    assert.doesNotMatch(JSON.stringify(result), /Zq7Lm2|Kd8Yc5|Rt4Lm9|Np8Wb3|Wb3Yc6|Yc6Kd1|MIIEvQB/)
  })
}

// Documented stand-ins and YAML aliases are prose, not credentials (policy: placeholders
// are ignored). Keeping these assertions here pins the intended false-positive behaviour.
for (const [label, text] of [
  ['YAML alias', 'password: *my_anchor\n'],
  ['documented github example', 'example: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n'],
  ['PLACEHOLDER bearer', 'Authorization: Bearer PLACEHOLDER\n'],
  ['example URL credentials', 'repo: https://user:pass@example.com/repo\n'],
  ['code expression', 'const token = eff.securityMode === true\n'],
  ['fixture PEM', `test('x', () => {\n  const key = '-----BEGIN PRIVATE KEY-----\\nfake\\n-----END PRIVATE KEY-----'\n})\n`],
  ['scoped package name', "      '@deepseek-ai/dsh-authorization': 0.2.1-rc.5\n"],
]) {
  test(`ignores ${label}`, () => {
    assert.equal(inspectExportText(text).ok, true)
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
  // A stand-in word is not a credential, but a real-looking opaque value is.
  assert.equal(inspectExportText('password: redacted\n').ok, true)
  assert.equal(inspectExportText(`password: ${TOKEN_A}\n`).ok, false)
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
  await write(root, 'backup/instance/snapshots/old/plugins/web/cordis.patch.yml', `sync:\n  token: ${TOKEN_C}\n`)
  await assert.rejects(assertSafeExportTree(root), error => {
    assert.ok(error instanceof ExportSecretGuardError)
    assert.ok(error.findings.some(x => x.code === 'secret-field'))
    assert.doesNotMatch(JSON.stringify(error), new RegExp(TOKEN_C))
    return true
  })
}))

test('all-clear export contains JSON and YAML files', () => withTree(async root => {
  await write(root, 'plugins/web/package.json', '{"name":"dsh-plugin-demo","version":"1.0"}')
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
