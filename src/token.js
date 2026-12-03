'use strict'

// Credential references use the same POSIX identifier grammar as DSH.
const REF = /^[A-Za-z_][A-Za-z0-9_]*$/
function validTokenRef(value) { return typeof value === 'string' && REF.test(value) }

/** Resolve on every operation; an explicit ref never falls back to plaintext. */
async function resolveToken(settings, credentials, env = process.env) {
  const ref = settings.tokenRef || (settings.securityMode === true ? 'DSH_SYNC_GIT_TOKEN' : '')
  if (ref) {
    if (!validTokenRef(ref)) throw new Error('Invalid tokenRef: expected an environment variable identifier')
    if (credentials && typeof credentials.resolve === 'function') {
      // The DSH provider layers its managed store and environment. Do not mask
      // provider failures or fall back to an older plaintext token.
      const resolved = await credentials.resolve(ref)
      return typeof resolved?.value === 'string' && resolved.value ? resolved.value : ''
    }
    return typeof env[ref] === 'string' ? env[ref] : ''
  }
  if (settings.securityMode === true) return ''
  return typeof settings.token === 'string' ? settings.token : ''
}

/** Validate before any settings or credential store mutation. */
function validateTokenPatch(body, current) {
  const secure = body.securityMode === undefined ? current.securityMode === true : body.securityMode === true
  if (body.securityMode !== undefined && typeof body.securityMode !== 'boolean') return 'securityMode must be boolean'
  if (body.tokenRef !== undefined && body.tokenRef !== null && body.tokenRef !== '' && !validTokenRef(body.tokenRef)) return 'Invalid tokenRef: expected an environment variable identifier'
  if (secure && typeof body.token === 'string' && body.token !== '') return 'Plaintext token cannot be saved while security mode is enabled; use tokenRef'
  return null
}

module.exports = { validTokenRef, resolveToken, validateTokenPatch }
