'use strict'

/**
 * Prepare a disposable Git shadow worktree for a partial push, before git add.
 * Never call this on live user data. The caller must discard the shadow on ANY
 * error, and must still run its normal staged/history export guards before push.
 * The shadow must be private and immutable to other writers during this call.
 *
 * The existing byte guard does not report expanded byte counts for findings.
 * Consequently the aggregate maxTotalBytes budget here is the conservative sum
 * of input (on-disk, including compressed) bytes, not expanded bytes. Each file
 * is independently inspected with the full maxTotalBytes and maxExpandedBytes;
 * maxFiles and maxFileBytes also apply. This bounds individual decompression but
 * deliberately does not enforce an aggregate expanded-byte budget.
 *
 * Success returns only { heldPaths }, for internal caller use. Errors and guard
 * findings never contain filenames, Git stderr, content, or secrets. No index
 * operations are performed; baseline restoration streams blob bytes unchanged.
 */
const fs = require('node:fs/promises')
const { constants } = require('node:fs')
const path = require('node:path')
const { spawn } = require('node:child_process')
const { assertSafeExportBytes, assertSafeExportPath, ExportSecretGuardError } = require('./export-secret-guard.js')

const DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
const DEFAULT_MAX_FILES = 100000
const DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024
const SECRET_CODES = new Set(['known-secret', 'token-pattern', 'authorization', 'url-credentials', 'private-key', 'secret-field', 'sensitive-filename'])
const fail = code => { throw new ExportSecretGuardError([{ code }]) }

function optionsLimits(options) {
  if (options === undefined) options = {}
  if (!options || typeof options !== 'object' || Array.isArray(options)) fail('invalid-input')
  const limit = (key, fallback) => {
    const value = options[key] === undefined ? fallback : options[key]
    if (!Number.isSafeInteger(value) || value <= 0) fail('invalid-input')
    return value
  }
  // Validate every guard option even for an empty candidate list.
  try { assertSafeExportBytes(Buffer.alloc(0), options) } catch { fail('invalid-input') }
  return { options, maxFiles: limit('maxFiles', DEFAULT_MAX_FILES), maxFileBytes: limit('maxFileBytes', DEFAULT_MAX_FILE_BYTES), maxTotalBytes: limit('maxTotalBytes', DEFAULT_MAX_TOTAL_BYTES) }
}

function validatePath(rel) {
  // Git paths use '/', regardless of platform. Reject drive prefixes, alternate
  // streams, backslashes, traversal, .git internals, and ambiguous Windows names.
  if (typeof rel !== 'string' || !rel || rel.includes('\0') || rel.includes('\\') || path.posix.isAbsolute(rel)) fail('invalid-path')
  const parts = rel.split('/')
  if (parts.some(p => !p || p === '.' || p === '..' || /[<>:"|?*\x00-\x1f]/.test(p) || /[. ]$/.test(p) || /^\.git$/i.test(p) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p))) fail('invalid-path')
  return parts
}

function guardPath(part, options) {
  try { assertSafeExportPath(part, options); return false }
  catch (e) {
    if (e instanceof ExportSecretGuardError && e.findings.length && e.findings.every(f => SECRET_CODES.has(f.code))) return true
    fail('invalid-input')
  }
}

async function checkedFile(root, parts) {
  let current = root
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i])
    let info
    try { info = await fs.lstat(current) } catch { fail('read-error') }
    if (info.isSymbolicLink()) fail('symlink-not-inspected')
    if (i < parts.length - 1 ? !info.isDirectory() : !info.isFile()) fail('unsupported-file-type')
  }
  return current
}

// Read in bounded chunks rather than an unbounded readFile. The guard requires a
// complete buffer, so at most one input file is resident at a time.
async function readCandidate(filename, maxBytes) {
  let handle
  try {
    handle = await fs.open(filename, constants.O_RDONLY | (constants.O_NOFOLLOW || 0))
    const stat = await handle.stat()
    if (!stat.isFile()) fail('unsupported-file-type')
    if (stat.size > maxBytes) fail('size-limit')
    const chunks = []
    let total = 0
    while (true) {
      const chunk = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes - total + 1))
      const { bytesRead } = await handle.read(chunk, 0, chunk.length, null)
      if (!bytesRead) break
      total += bytesRead
      if (total > maxBytes) fail('size-limit')
      chunks.push(chunk.subarray(0, bytesRead))
    }
    return Buffer.concat(chunks, total)
  } catch (error) {
    if (error instanceof ExportSecretGuardError) throw error
    fail('read-error')
  } finally { if (handle) await handle.close().catch(() => {}) }
}

function runGit(binary, repoDir, args, maxOutput = 16384) {
  return new Promise((resolve, reject) => {
    let child
    try { child = spawn(binary, args, { cwd: repoDir, windowsHide: true, env: { ...process.env, MSYS_NO_PATHCONV: '1', MSYS2_ARG_CONV_EXCL: '*' }, stdio: ['ignore', 'pipe', 'ignore'] }) }
    catch { reject(new ExportSecretGuardError([{ code: 'read-error' }])); return }
    const chunks = []
    let length = 0, failed = false
    child.stdout.on('data', chunk => {
      length += chunk.length
      if (length > maxOutput) { failed = true; child.kill() } else chunks.push(chunk)
    })
    child.on('error', () => { failed = true })
    child.on('close', code => failed || code !== 0 ? reject(new ExportSecretGuardError([{ code: 'read-error' }])) : resolve(Buffer.concat(chunks, length)))
  })
}

async function baselineEntry(binary, repoDir, base, rel) {
  // --full-tree plus literal pathspec ensures metacharacters are never patterns.
  // -r exposes a subtree rather than treating a baseline directory as absence.
  const raw = await runGit(binary, repoDir, ['--literal-pathspecs', 'ls-tree', '-r', '-z', '--full-tree', base, '--', rel], Buffer.byteLength(rel) + 512)
  if (!raw.length) {
    // A baseline ancestor may be a symlink/blob; ls-tree for a descendant would
    // otherwise be indistinguishable from an actually absent path.
    const parts = rel.split('/')
    for (let i = 1; i < parts.length; i++) {
      const prefix = parts.slice(0, i).join('/')
      const entry = await runGit(binary, repoDir, ['--literal-pathspecs', 'ls-tree', '-z', '--full-tree', base, '--', prefix], Buffer.byteLength(prefix) + 512)
      if (entry.length) {
        const expected = Buffer.from(prefix)
        const tab = entry.indexOf(9)
        const head = tab < 0 ? '' : entry.subarray(0, tab).toString('ascii')
        if (tab < 0 || entry[entry.length - 1] !== 0 || !entry.subarray(tab + 1, -1).equals(expected) || !/^040000 tree [0-9a-f]{40,64}$/.test(head)) fail('unsupported-file-type')
      }
    }
    return null
  }
  const tab = raw.indexOf(9)
  if (tab < 0 || raw[raw.length - 1] !== 0 || !raw.subarray(tab + 1, -1).equals(Buffer.from(rel))) fail('unsupported-file-type')
  const match = /^(100644|100755) blob ([0-9a-f]{40,64})$/.exec(raw.subarray(0, tab).toString('ascii'))
  if (!match) fail('unsupported-file-type')
  return { oid: match[2], mode: match[1] }
}

async function restoreBlob(binary, repoDir, oid, mode, filename) {
  // Exclusive temporary sibling, then rename; no Git checkout filters or index.
  const temp = path.join(path.dirname(filename), `.dsh-hold-${require('node:crypto').randomBytes(16).toString('hex')}`)
  let handle
  try {
    handle = await fs.open(temp, 'wx', mode === '100755' ? 0o755 : 0o644)
    const child = spawn(binary, ['cat-file', 'blob', oid], { cwd: repoDir, windowsHide: true, env: { ...process.env, MSYS_NO_PATHCONV: '1', MSYS2_ARG_CONV_EXCL: '*' }, stdio: ['ignore', 'pipe', 'ignore'] })
    const outcome = new Promise(resolve => {
      child.on('error', () => resolve(false))
      child.on('close', code => resolve(code === 0))
    })
    try {
      for await (const chunk of child.stdout) {
        let offset = 0
        while (offset < chunk.length) {
          const { bytesWritten } = await handle.write(chunk, offset, chunk.length - offset)
          if (!bytesWritten) throw new Error('write')
          offset += bytesWritten
        }
      }
      if (!await outcome) throw new Error('git')
    } catch (error) { child.kill(); await outcome; throw error }
    await handle.chmod(mode === '100755' ? 0o755 : 0o644)
    await handle.close(); handle = null
    await fs.rename(temp, filename)
  } catch { fail('read-error') }
  finally { if (handle) await handle.close().catch(() => {}); await fs.unlink(temp).catch(() => {}) }
}

async function safeHold({ binary, repoDir, base, paths, options } = {}) {
  try {
    const limits = optionsLimits(options)
    if (typeof binary !== 'string' || !binary || typeof repoDir !== 'string' || !repoDir || !(base === null || typeof base === 'string' && /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(base)) || !Array.isArray(paths)) fail('invalid-input')
    if (paths.length > limits.maxFiles) fail('file-count-limit')
    const rootInfo = await fs.lstat(repoDir).catch(() => fail('read-error'))
    if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) fail('unsupported-file-type')
    // Validate base even if no path needs a hold; absence is never inferred from
    // an invalid ref or an unborn repository.
    if (base !== null) await runGit(binary, repoDir, ['cat-file', '-e', `${base}^{commit}`])
    const heldPaths = []
    const seen = new Set()
    let total = 0
    for (const rel of paths) {
      const parts = validatePath(rel)
      if (seen.has(rel)) fail('invalid-path')
      seen.add(rel)
      for (const part of parts.slice(0, -1)) if (guardPath(part, limits.options)) fail('sensitive-parent')
      const leafFinding = guardPath(parts[parts.length - 1], limits.options)
      const filename = await checkedFile(repoDir, parts)
      const bytes = await readCandidate(filename, Math.min(limits.maxFileBytes, limits.maxTotalBytes - total))
      total += bytes.length
      let byteFinding = false
      try { assertSafeExportBytes(bytes, limits.options) }
      catch (error) {
        if (!(error instanceof ExportSecretGuardError) || !error.findings.length || !error.findings.every(f => SECRET_CODES.has(f.code))) {
          if (error instanceof ExportSecretGuardError && error.findings.length) fail(error.findings[0].code)
          fail('read-error')
        }
        byteFinding = true
      }
      if (leafFinding || byteFinding) {
        const entry = base === null ? null : await baselineEntry(binary, repoDir, base, rel)
        if (entry) await restoreBlob(binary, repoDir, entry.oid, entry.mode, filename)
        else await fs.unlink(filename).catch(() => fail('read-error'))
        heldPaths.push(rel)
      }
    }
    return { heldPaths }
  } catch (error) {
    if (error instanceof ExportSecretGuardError) throw error
    fail('read-error')
  }
}

module.exports = { safeHold }
