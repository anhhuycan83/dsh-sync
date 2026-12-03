import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
const { resolveToken, validateTokenPatch, validTokenRef } = require('../src/token.js')

test('legacy compatibility and secure mode never use plaintext', async () => {
  assert.equal(await resolveToken({ token: 'legacy' }, null, {}), 'legacy')
  assert.equal(await resolveToken({ token: 'legacy', securityMode: true }, null, {}), '')
  assert.equal(await resolveToken({ token: 'legacy', tokenRef: 'MISSING' }, null, {}), '')
})

test('credential provider takes precedence and is resolved afresh on each operation', async () => {
  let value = 'first'; let calls = 0
  const provider = { resolve: async ref => { assert.equal(ref, 'MY_TOKEN'); calls++; return value ? { value, source: 'file' } : undefined } }
  const settings = { token: 'legacy', tokenRef: 'MY_TOKEN', securityMode: true }
  assert.equal(await resolveToken(settings, provider, { MY_TOKEN: 'ambient' }), 'first')
  value = 'rotated'
  assert.equal(await resolveToken(settings, provider), 'rotated')
  value = ''
  assert.equal(await resolveToken(settings, provider, { MY_TOKEN: 'ambient' }), '')
  assert.equal(calls, 3)
})

test('env fallback and default secure reference', async () => {
  assert.equal(await resolveToken({ tokenRef: 'ABC' }, null, { ABC: 'env-value' }), 'env-value')
  assert.equal(await resolveToken({ securityMode: true }, null, { DSH_SYNC_GIT_TOKEN: 'env-value' }), 'env-value')
  await assert.rejects(resolveToken({ tokenRef: 'bad/ref' }, null, {}), /Invalid tokenRef/)
  assert.equal(validTokenRef('_FOO_1'), true)
  assert.equal(validTokenRef('1BAD'), false)
})

test('secure writes reject plaintext, including simultaneous mode enable', () => {
  assert.match(validateTokenPatch({ securityMode: true, token: 'secret' }, {}), /Plaintext/)
  assert.match(validateTokenPatch({ token: 'secret' }, { securityMode: true }), /Plaintext/)
  assert.equal(validateTokenPatch({ token: null }, { securityMode: true }), null)
  assert.equal(validateTokenPatch({ token: 'secret' }, { securityMode: false }), null)
  assert.match(validateTokenPatch({ tokenRef: 'bad/ref' }, {}), /Invalid/)
})
