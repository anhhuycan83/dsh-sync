'use strict'

/**
 * Read-only export preflight. Call assertSafeExportTree on the exact staged
 * bytes immediately before EVERY Git/WebDAV/local export, including snapshots.
 * Detection is conservative and incomplete: unknown secrets are not provably
 * detectable. Supply the current sync token and all known secrets separately.
 * This module NEVER redacts, edits, deletes, or logs content.
 *
 * API:
 *   inspectExportText(text, { knownSecrets? }) -> { ok, findings }
 *   assertSafeExportTree(root, { knownSecrets?, maxFileBytes? })
 *      -> { ok: true, filesScanned } or throws ExportSecretGuardError.
 *   assertSafeExportText(text, { knownSecrets? })
 *      -> { ok: true } or throws ExportSecretGuardError.
 *
 * Findings contain paths/lines and category codes ONLY, never matched values or
 * arbitrary field names. Errors are intentionally sanitized, including I/O.
 * Binary files, links, special files, invalid UTF-8 and inspection limits are
 * rejected rather than silently skipped. Operate on an immutable staging tree;
 * this preflight alone cannot prevent changes after it has completed (TOCTOU).
 */

const fs = require('node:fs/promises')
const path = require('node:path')
const { TextDecoder } = require('node:util')

const DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
const DEFAULT_MAX_FILES = 100000
const DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024
const SECRET_KEY = /^(?:(?:.*[-_.\s])?(?:access[-_.\s]?token|refresh[-_.\s]?token|auth[-_.\s]?token|api[-_.\s]?key|secret[-_.\s]?key|client[-_.\s]?secret|private[-_.\s]?key|password|passwd|passphrase|token|secret|authorization|credential|credentials))$/i
// Object keys including camelCase, quoted JSON keys and YAML/plain assignments.
const ASSIGNMENT = /(?<![A-Za-z0-9_.-])(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([A-Za-z_][A-Za-z0-9_.-]*))[ \t]*[:=][ \t]*/g
const KNOWN_TOKEN = /\b(?:github_pat_[A-Za-z0-9_]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|sk-[A-Za-z0-9_-]{12,}|AKIA[A-Z0-9]{16})\b/g
const AUTH_VALUE = /\b(?:bearer|basic)\s+[A-Za-z0-9+/_=.-]{8,}/gi
const URL_WITH_USERINFO = /\b[a-z][a-z0-9+.-]*:\/\/[^\s\/'"<>@]*@/gi
const PEM_PRIVATE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g
const SECRET_FILENAME = /^(?:\.env(?:\..*)?|\.npmrc|\.pypirc|\.netrc|\.credentials\.ya?ml|id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|p12|pfx|key))$/i

class ExportSecretGuardError extends Error {
  constructor(findings) {
    super('Export blocked by secret guard; inspect sanitized findings before retrying')
    this.name = 'ExportSecretGuardError'
    this.code = 'DSH_SYNC_EXPORT_BLOCKED'
    this.findings = findings
  }
}

function normalizeOptions(options) {
  if (options === undefined) options = {}
  if (!options || typeof options !== 'object' || Array.isArray(options)) throw new TypeError('Invalid guard options')
  const knownSecrets = options.knownSecrets === undefined ? [] : options.knownSecrets
  if (!Array.isArray(knownSecrets) || knownSecrets.some(s => typeof s !== 'string')) throw new TypeError('knownSecrets must be an array of strings')
  // Empty/whitespace tokens are unconfigured, not content to scan for.
  const secrets = [...new Set(knownSecrets.filter(s => s.trim() !== ''))]
  const limit = (key, fallback) => {
    const value = options[key] === undefined ? fallback : options[key]
    if (!Number.isSafeInteger(value) || value <= 0) throw new TypeError(`Invalid ${key}`)
    return value
  }
  return { secrets, maxFileBytes: limit('maxFileBytes', DEFAULT_MAX_FILE_BYTES), maxFiles: limit('maxFiles', DEFAULT_MAX_FILES), maxTotalBytes: limit('maxTotalBytes', DEFAULT_MAX_TOTAL_BYTES) }
}

function lineAt(text, index) {
  let line = 1
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++
  return line
}

function isEmptyValue(value) {
  // Only clearly empty values are ignored. Do not allow generic redaction
  // placeholders: a live password can literally be 'redacted' or 'example'.
  return /^(?:["']{2}|null|~|\[[ \t]*\]|\{[ \t]*\})[ \t]*(?:[,}\]#\r\n]|$)/i.test(value) || /^(?:#.*)?(?:\r?\n|$)/.test(value)
}

function inspectText(text, secrets) {
  const findings = []
  const add = (code, index) => {
    const line = lineAt(text, index)
    if (!findings.some(f => f.code === code && f.line === line)) findings.push({ code, line })
  }
  for (const secret of secrets) {
    let index = text.indexOf(secret)
    // For URL escaping and JSON escaping of a configured secret.
    const variants = new Set([secret, encodeURIComponent(secret), JSON.stringify(secret).slice(1, -1)])
    for (const variant of variants) {
      if (!variant) continue
      index = text.indexOf(variant)
      if (index !== -1) add('known-secret', index)
    }
  }
  // Decode JSON string escapes for field names and values (e.g. to\\u006ben).
  // This pass is intentionally supplementary: JSON parse errors fall through
  // to the conservative YAML/text scan, not an assertion that YAML is valid.
  try {
    const parsed = JSON.parse(text)
    const pending = [parsed]
    while (pending.length) {
      const value = pending.pop()
      if (!value || typeof value !== 'object') continue
      for (const [key, child] of Object.entries(value)) {
        const normalized = key.replace(/([a-z0-9])([A-Z])/g, '$1-$2')
        if (SECRET_KEY.test(normalized) && child !== '' && child !== null && !(Array.isArray(child) && child.length === 0) && !(child && typeof child === 'object' && Object.keys(child).length === 0)) add('secret-field', 0)
        if (typeof child === 'string') {
          if (secrets.some(secret => child.includes(secret))) add('known-secret', 0)
          if (URL_WITH_USERINFO.test(child)) add('url-credentials', 0)
          URL_WITH_USERINFO.lastIndex = 0
        } else if (child && typeof child === 'object') pending.push(child)
      }
    }
  } catch {}
  ASSIGNMENT.lastIndex = 0
  let match
  while ((match = ASSIGNMENT.exec(text))) {
    const key = match[1] || match[2] || match[3]
    const normalized = key.replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    if (SECRET_KEY.test(normalized) && !isEmptyValue(text.slice(ASSIGNMENT.lastIndex))) add('secret-field', match.index)
  }
  for (const [pattern, code] of [[KNOWN_TOKEN, 'token-pattern'], [AUTH_VALUE, 'authorization'], [URL_WITH_USERINFO, 'url-credentials'], [PEM_PRIVATE, 'private-key']]) {
    pattern.lastIndex = 0
    while ((match = pattern.exec(text))) add(code, match.index)
  }
  return { ok: findings.length === 0, findings }
}

function inspectExportText(text, options) {
  if (typeof text !== 'string') throw new TypeError('text must be a string')
  const { secrets } = normalizeOptions(options)
  return inspectText(text, secrets)
}

/** Scan the complete staged tree, recursively including old snapshots. */
function assertSafeExportText(text, options) {
  if (typeof text !== 'string') throw new TypeError('text must be a string')
  const { secrets } = normalizeOptions(options)
  const result = inspectText(text, secrets)
  if (!result.ok) throw new ExportSecretGuardError(result.findings)
  return { ok: true }
}

async function assertSafeExportTree(root, options) {
  const { secrets, maxFileBytes, maxFiles, maxTotalBytes } = normalizeOptions(options)
  if (typeof root !== 'string' || !root) throw new TypeError('root must be a non-empty path')
  const findings = []
  let filesScanned = 0
  let bytesScanned = 0
  // Paths are intentionally not included in diagnostics: filenames can contain
  // secrets. The index is enough to signal category without leaking content.
  const fail = code => { findings.push({ code }) }
  const decoder = new TextDecoder('utf-8', { fatal: true })
  async function visit(current) {
    let info
    try { info = await fs.lstat(current) } catch { fail('read-error'); return }
    if (info.isSymbolicLink()) { fail('symlink-not-inspected'); return }
    if (info.isDirectory()) {
      let entries
      try { entries = await fs.readdir(current) } catch { fail('read-error'); return }
      entries.sort()
      for (const entry of entries) {
        if (findings.length >= 100) { fail('findings-limit'); return }
        await visit(path.join(current, entry))
      }
      return
    }
    if (!info.isFile()) { fail('unsupported-file-type'); return }
    if (++filesScanned > maxFiles) { fail('file-count-limit'); return }
    if (info.size > maxFileBytes || info.size + bytesScanned > maxTotalBytes) { fail('size-limit'); return }
    if (SECRET_FILENAME.test(path.basename(current))) { fail('sensitive-filename'); return }
    let data
    try { data = await fs.readFile(current) } catch { fail('read-error'); return }
    if (data.length > maxFileBytes || data.length + bytesScanned > maxTotalBytes) { fail('size-limit'); return }
    bytesScanned += data.length
    if (data.includes(0)) { fail('binary-not-inspected'); return }
    let text
    try { text = decoder.decode(data) } catch { fail('invalid-utf8'); return }
    const result = inspectText(text, secrets)
    findings.push(...result.findings)
  }
  await visit(root)
  if (findings.length) throw new ExportSecretGuardError(findings)
  return { ok: true, filesScanned }
}

function assertSafeExportPath(filePath) {
  const name = String(filePath).split(/[\\/]/).pop()
  if (SECRET_FILENAME.test(name)) throw new ExportSecretGuardError([{ code: 'sensitive-filename' }])
}

module.exports = { inspectExportText, assertSafeExportText, assertSafeExportTree, assertSafeExportPath, ExportSecretGuardError }
