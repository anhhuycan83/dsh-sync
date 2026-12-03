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
 * Zstd is decompressed with strict size, frame and window limits before scanning.
 * Other binary files, links, special files, invalid UTF-8 and inspection limits
 * are rejected rather than silently skipped. Operate on an immutable staging tree;
 * this preflight alone cannot prevent changes after it has completed (TOCTOU).
 */

const fs = require('node:fs/promises')
const path = require('node:path')
const { TextDecoder } = require('node:util')
const zlib = require('node:zlib')

const DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
const DEFAULT_MAX_EXPANDED_BYTES = 64 * 1024 * 1024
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
  return { secrets, maxFileBytes: limit('maxFileBytes', DEFAULT_MAX_FILE_BYTES), maxExpandedBytes: limit('maxExpandedBytes', options.maxFileBytes === undefined ? DEFAULT_MAX_EXPANDED_BYTES : options.maxFileBytes), maxFiles: limit('maxFiles', DEFAULT_MAX_FILES), maxTotalBytes: limit('maxTotalBytes', DEFAULT_MAX_TOTAL_BYTES) }
}

// A decoder can allocate its advertised history window independently of its
// output length. Cap both; frames requiring a larger window fail closed.
const ZSTD_MAGIC = 0xfd2fb528
const ZSTD_WINDOW_LOG_MAX = 24
const ZSTD_MAX_FRAMES = 16384

/** Decode raw export bytes; only zstd frames are allowed as compressed input. */
function decodeExportBytes(data, maxOutputBytes) {
  let decoded = data
  if (data.length >= 4 && data.readUInt32LE(0) === ZSTD_MAGIC) {
    if (typeof zlib.zstdDecompressSync !== 'function' || !Number.isInteger(zlib.constants.ZSTD_d_windowLogMax)) {
      throw new ExportSecretGuardError([{ code: 'zstd-unavailable' }])
    }
    const chunks = []
    let offset = 0
    let total = 0
    let frames = 0
    while (offset < data.length) {
      if (++frames > ZSTD_MAX_FRAMES) throw new ExportSecretGuardError([{ code: 'size-limit' }])
      // Do not accept skippable frames or arbitrary trailers: they can contain
      // uninspected bytes. Check every frame, not just the first magic number.
      if (data.length - offset < 4 || data.readUInt32LE(offset) !== ZSTD_MAGIC) {
        throw new ExportSecretGuardError([{ code: 'invalid-zstd' }])
      }
      let result
      try {
        result = zlib.zstdDecompressSync(data.subarray(offset), {
          info: true,
          // Node rejects zero; decompress at most one byte to detect overflow.
          maxOutputLength: Math.max(1, maxOutputBytes - total),
          params: { [zlib.constants.ZSTD_d_windowLogMax]: ZSTD_WINDOW_LOG_MAX },
        })
      } catch (error) {
        throw new ExportSecretGuardError([{ code: error && error.code === 'ERR_BUFFER_TOO_LARGE' ? 'size-limit' : 'invalid-zstd' }])
      }
      const consumed = result && result.engine && result.engine.bytesWritten
      if (!result || !Buffer.isBuffer(result.buffer) || !Number.isSafeInteger(consumed) || consumed <= 0 || consumed > data.length - offset) {
        throw new ExportSecretGuardError([{ code: 'invalid-zstd' }])
      }
      total += result.buffer.length
      if (total > maxOutputBytes) throw new ExportSecretGuardError([{ code: 'size-limit' }])
      chunks.push(result.buffer)
      offset += consumed
    }
    decoded = Buffer.concat(chunks, total)
  }
  if (decoded.includes(0)) throw new ExportSecretGuardError([{ code: 'binary-not-inspected' }])
  try { return { text: new TextDecoder('utf-8', { fatal: true }).decode(decoded), expandedBytes: decoded.length } }
  catch { throw new ExportSecretGuardError([{ code: 'invalid-utf8' }]) }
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

function inspectTextPatterns(text, secrets) {
  const codes = []
  if (secrets.some(secret => text.includes(secret))) codes.push('known-secret')
  for (const [pattern, code] of [[KNOWN_TOKEN, 'token-pattern'], [AUTH_VALUE, 'authorization'], [URL_WITH_USERINFO, 'url-credentials'], [PEM_PRIVATE, 'private-key']]) {
    pattern.lastIndex = 0
    if (pattern.test(text)) codes.push(code)
    pattern.lastIndex = 0
  }
  return codes
}

function inspectText(text, secrets) {
  const findings = []
  const unique = new Set()
  const add = (code, index) => {
    if (findings.length >= 100) return
    const line = lineAt(text, index), key = code + ':' + line
    if (!unique.has(key)) { unique.add(key); findings.push({ code, line }) }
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
  // Decode JSON string escapes, including independent JSONL records used by
  // sessions. Every decoded string still receives all content-pattern checks.
  const inspectJson = (parsed, offset) => {
    const pending = [parsed]
    while (pending.length) {
      const value = pending.pop()
      if (typeof value === 'string') {
        const nested = inspectTextPatterns(value, secrets)
        for (const code of nested) add(code, offset)
        continue
      }
      if (!value || typeof value !== 'object') continue
      for (const [key, child] of Object.entries(value)) {
        for (const code of inspectTextPatterns(key, secrets)) add(code, offset)
        const normalized = key.replace(/([a-z0-9])([A-Z])/g, '$1-$2')
        if (SECRET_KEY.test(normalized) && child !== '' && child !== null && !(Array.isArray(child) && child.length === 0) && !(child && typeof child === 'object' && Object.keys(child).length === 0)) add('secret-field', offset)
        if (child && typeof child === 'object' || typeof child === 'string') pending.push(child)
      }
    }
  }
  try { inspectJson(JSON.parse(text), 0) }
  catch {
    let offset = 0
    while (offset < text.length && findings.length < 100) {
      let end = text.indexOf('\n', offset)
      if (end < 0) end = text.length
      const line = text.slice(offset, end)
      const first = line.trimStart()[0]
      if (first === '{' || first === '[' || first === '"') { try { inspectJson(JSON.parse(line), offset) } catch {} }
      offset = end + 1
    }
  }
  ASSIGNMENT.lastIndex = 0
  let match
  while (findings.length < 100 && (match = ASSIGNMENT.exec(text))) {
    const key = match[1] || match[2] || match[3]
    const normalized = key.replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    if (SECRET_KEY.test(normalized) && !isEmptyValue(text.slice(ASSIGNMENT.lastIndex))) add('secret-field', match.index)
  }
  for (const [pattern, code] of [[KNOWN_TOKEN, 'token-pattern'], [AUTH_VALUE, 'authorization'], [URL_WITH_USERINFO, 'url-credentials'], [PEM_PRIVATE, 'private-key']]) {
    pattern.lastIndex = 0
    while (findings.length < 100 && (match = pattern.exec(text))) add(code, match.index)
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

/** Scan bytes from a staged file or Git object, without exposing their content. */
function assertSafeExportBytes(data, options) {
  if (!Buffer.isBuffer(data)) throw new TypeError('data must be a Buffer')
  if (data.length === 0 && options && options.maxTotalBytes === 0) { normalizeOptions({ ...options, maxTotalBytes: 1 }); return { ok: true, bytesScanned: 0 } }
  const { secrets, maxFileBytes, maxExpandedBytes, maxTotalBytes } = normalizeOptions(options)
  if (data.length > maxFileBytes || data.length > maxTotalBytes) throw new ExportSecretGuardError([{ code: 'size-limit' }])
  const { text, expandedBytes } = decodeExportBytes(data, Math.min(maxExpandedBytes, maxTotalBytes))
  const result = inspectText(text, secrets)
  if (!result.ok) throw new ExportSecretGuardError(result.findings)
  return { ok: true, bytesScanned: Math.max(data.length, expandedBytes) }
}

async function assertSafeExportTree(root, options) {
  const { secrets, maxFileBytes, maxExpandedBytes, maxFiles, maxTotalBytes } = normalizeOptions(options)
  if (typeof root !== 'string' || !root) throw new TypeError('root must be a non-empty path')
  const findings = []
  let filesScanned = 0
  let bytesScanned = 0
  // Paths are intentionally not included in diagnostics: filenames can contain
  // secrets. The index is enough to signal category without leaking content.
  const fail = code => { findings.push({ code }) }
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
        try { assertSafeExportPath(entry, options) }
        catch (error) { if (error instanceof ExportSecretGuardError) findings.push(...error.findings); else fail('read-error'); continue }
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
    let decoded
    try { decoded = decodeExportBytes(data, Math.min(maxExpandedBytes, maxTotalBytes - (bytesScanned - data.length))) }
    catch (error) {
      if (error instanceof ExportSecretGuardError) findings.push(...error.findings)
      else fail('read-error')
      return
    }
    // Count expanded content instead of compressed bytes for the aggregate
    // bound, while retaining the original on-disk size checks above.
    bytesScanned += Math.max(0, decoded.expandedBytes - data.length)
    const result = inspectText(decoded.text, secrets)
    findings.push(...result.findings)
  }
  await visit(root)
  if (findings.length) throw new ExportSecretGuardError(findings)
  return { ok: true, filesScanned }
}

function assertSafeExportPath(filePath, options) {
  const components = String(filePath).split(/[\\/]/)
  const { secrets } = normalizeOptions(options)
  for (const part of components) {
    if (SECRET_FILENAME.test(part)) throw new ExportSecretGuardError([{ code: 'sensitive-filename' }])
    for (const secret of secrets) {
      for (const value of new Set([secret, encodeURIComponent(secret), JSON.stringify(secret).slice(1, -1)])) {
        if (value && part.includes(value)) throw new ExportSecretGuardError([{ code: 'known-secret' }])
      }
    }
  }
}

module.exports = { inspectExportText, assertSafeExportText, assertSafeExportBytes, assertSafeExportTree, assertSafeExportPath, ExportSecretGuardError }
