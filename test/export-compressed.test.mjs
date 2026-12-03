import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import zlib from 'node:zlib'

const require = createRequire(import.meta.url)
const { assertSafeExportBytes, assertSafeExportTree, ExportSecretGuardError } = require('../src/export-secret-guard.js')
const available = typeof zlib.zstdCompressSync === 'function' && typeof zlib.zstdDecompressSync === 'function'
const frame = value => zlib.zstdCompressSync(Buffer.from(value))
const hasCode = code => error => error instanceof ExportSecretGuardError && error.findings.some(f => f.code === code)

async function tree(run) {
  const root = await mkdtemp(join(tmpdir(), 'dsh-compressed-guard-'))
  try { await run(root) } finally { await rm(root, { recursive: true, force: true }) }
}

test('scans clean zstd and detects known secrets in every concatenated frame', { skip: !available }, async () => {
  // Opaque, placeholder-free fixtures: the guard ignores documented stand-ins.
  const secret = 'Zq7Lm2Rt9Wb4Yc6Np1Kd'
  const other = 'Kd8Yc5Np2Wb7Rt4Lm9Zq'
  assert.equal(assertSafeExportBytes(Buffer.concat([frame('safe\n'), frame('also safe\n')])).ok, true)
  for (const bytes of [frame(`text ${secret}`), Buffer.concat([frame('safe\n'), frame(`text ${secret}`)]), Buffer.concat([frame('text Zq7Lm2Rt9'), frame('Wb4Yc6Np1Kd')])]) {
    assert.throws(() => assertSafeExportBytes(bytes, { knownSecrets: [secret] }), error => {
      assert.ok(hasCode('known-secret')(error))
      assert.doesNotMatch(error.message + JSON.stringify(error.findings), /Zq7Lm2Rt9/)
      return true
    })
  }
  // JSONL may escape a credential even when no raw bytes match.
  const escaped = '{"role":"user","content":"Zq7Lm2Rt9\\u0057b4Yc6Np1Kd"}\n{"role":"assistant","content":"safe"}\n'
  assert.throws(() => assertSafeExportBytes(frame(escaped), { knownSecrets: [secret] }), hasCode('known-secret'))
  const escapedKey = `{"safe":1}\n{"to\\u006ben":"${other}"}\n`
  assert.throws(() => assertSafeExportBytes(frame(escapedKey)), hasCode('secret-field'))
  const escapedSecretKey = `{"safe":1}\n{"Zq7Lm2Rt9\\u0057b4Yc6Np1Kd":"x"}\n`
  assert.throws(() => assertSafeExportBytes(frame(escapedSecretKey), { knownSecrets: [secret] }), hasCode('known-secret'))
  const nested = JSON.stringify({ role: 'tool', content: JSON.stringify({ password: other }) }) + '\n' + JSON.stringify({ ok: true }) + '\n'
  assert.throws(() => assertSafeExportBytes(frame(nested)), hasCode('secret-field'))
  await tree(async root => {
    await writeFile(join(root, 'session.v4.jsonl.zstd'), frame(`password: ${other}\n`))
    await assert.rejects(assertSafeExportTree(root), hasCode('secret-field'))
  })
})

test('bounds expanded output across frames and aggregate tree', { skip: !available }, async () => {
  assert.throws(() => assertSafeExportBytes(frame('x'.repeat(10000)), { maxFileBytes: 128 }), hasCode('size-limit'))
  assert.throws(() => assertSafeExportBytes(Buffer.concat([frame('x'.repeat(70)), frame('x'.repeat(70))]), { maxFileBytes: 128 }), hasCode('size-limit'))
  await tree(async root => {
    await writeFile(join(root, 'a.zstd'), frame('a'.repeat(80)))
    await writeFile(join(root, 'b.zstd'), frame('b'.repeat(80)))
    await assert.rejects(assertSafeExportTree(root, { maxFileBytes: 128, maxTotalBytes: 150 }), hasCode('size-limit'))
  })
})

test('counts byte-order marks and handles empty frames at the exact limit', { skip: !available }, async () => {
  const bytes = Buffer.concat([frame('x'.repeat(64)), frame('')])
  assert.equal(assertSafeExportBytes(bytes, { maxFileBytes: 64 }).ok, true)
  assert.throws(() => assertSafeExportBytes(Buffer.concat([bytes, frame('y')]), { maxFileBytes: 64 }), hasCode('size-limit'))
  assert.throws(() => assertSafeExportBytes(Buffer.concat(Array(16385).fill(frame('')))), hasCode('size-limit'))
  await tree(async root => {
    await writeFile(join(root, 'a.zstd'), frame(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('x'.repeat(50))])))
    await writeFile(join(root, 'b.txt'), 'y'.repeat(50))
    await assert.rejects(assertSafeExportTree(root, { maxFileBytes: 100, maxTotalBytes: 102 }), hasCode('size-limit'))
  })
})

test('rejects corrupt, truncated, trailing, skipped, binary and invalid UTF-8 payloads', { skip: !available }, () => {
  const good = frame('safe')
  const skippable = Buffer.from([0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 120, 121, 122])
  for (const bytes of [good.subarray(0, good.length - 1), Buffer.concat([good, Buffer.from('junk')]), Buffer.concat([good, skippable])]) {
    assert.throws(() => assertSafeExportBytes(bytes), hasCode('invalid-zstd'))
  }
  assert.throws(() => assertSafeExportBytes(frame(Buffer.from([0, 1, 2]))), hasCode('binary-not-inspected'))
  assert.throws(() => assertSafeExportBytes(frame(Buffer.from([0xff, 0xfe]))), hasCode('invalid-utf8'))
  assert.throws(() => assertSafeExportBytes(Buffer.from([0, 1, 2])), hasCode('binary-not-inspected'))
})
