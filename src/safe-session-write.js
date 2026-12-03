'use strict'

const fs = require('node:fs/promises')
const path = require('node:path')
const { randomUUID } = require('node:crypto')

/**
 * A session-only inbound write guard. The caller must pass the actual syncSpec
 * used to resolve the live path (logicalSpec for the remote backup browser).
 * Other groups are deliberately untouched: null means "not a session path".
 * Missing/malformed session source information fails closed.
 *
 * Writes are staged beside the destination and published with link(), whose
 * create-if-absent operation does not replace an existing name. Unlike opening
 * the live file with 'wx' then writing it, readers never see partial content.
 * This depends on same-directory hard links; unsupported filesystems fail closed.
 * The temporary pathname alone is removed; the destination is never unlinked.
 *
 * The caller must also prevent session deletions and any other write paths,
 * including recursive mirrors and external agents, from bypassing this guard.
 * This does not protect against a hostile actor replacing ancestor directories
 * concurrently; Node has no portable dirfd/openat interface to enforce that.
 */
function sessionSource(spec, shadowPath) {
  if (!Array.isArray(spec) || typeof shadowPath !== 'string' || !shadowPath || shadowPath.includes('\0')) return undefined
  // Git paths use '/'. Reject backslashes, drive/absolute paths and traversal
  // rather than allowing platform-specific aliasing of a shadow path.
  if (shadowPath.includes('\\') || path.posix.isAbsolute(shadowPath) || path.win32.isAbsolute(shadowPath) || /^[A-Za-z]:/.test(shadowPath)) return undefined
  const parts = shadowPath.split('/')
  if (parts.some(p => !p || p === '.' || p === '..' || p.includes(':'))) return undefined
  for (const group of spec) {
    if (!group || group.name !== 'sessions' || !Array.isArray(group.sources)) continue
    for (const src of group.sources) {
      if (!src || typeof src.to !== 'string') continue
      const to = src.to.replace(/\\/g, '/')
      if (shadowPath === to || shadowPath.startsWith(to + '/')) return src
    }
  }
  return undefined
}

/**
 * Return null for non-session paths; otherwise { status: 'applied'|'skipped',
 * reason? }. Reasons are fixed strings and never include OS errors or paths.
 * `content === null` represents a remote deletion, always skipped.
 * Callers must not treat null as permission to write without independently
 * resolving/classifying the path; in particular malformed paths are invalid.
 */
async function safeSessionWrite(spec, shadowPath, content) {
  if (!Array.isArray(spec) || typeof shadowPath !== 'string' || !shadowPath || shadowPath.includes('\0') ||
      shadowPath.includes('\\') || path.posix.isAbsolute(shadowPath) || path.win32.isAbsolute(shadowPath) ||
      /^[A-Za-z]:/.test(shadowPath) || shadowPath.split('/').some(p => !p || p === '.' || p === '..' || p.includes(':'))) {
    return { status: 'skipped', reason: 'invalid' }
  }
  const src = sessionSource(spec, shadowPath)
  if (!src) return null
  const to = src.to.replace(/\\/g, '/')
  const suffix = shadowPath.slice(to.length + 1)
  if (typeof src.from !== 'string' || !path.isAbsolute(src.from) || src.file || shadowPath === to || !suffix ||
      !(content === null || Buffer.isBuffer(content) || typeof content === 'string' || content instanceof Uint8Array)) {
    return { status: 'skipped', reason: 'invalid' }
  }
  if (content === null) return { status: 'skipped', reason: 'deletion' }
  const livePath = path.resolve(src.from, ...suffix.split('/'))
  const rel = path.relative(path.resolve(src.from), livePath)
  if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) return { status: 'skipped', reason: 'invalid' }
  if (src.excludeNames && suffix.split('/').some(part => src.excludeNames.has(part))) return { status: 'skipped', reason: 'excluded' }

  const dir = path.dirname(livePath)
  let temp
  let ownsTemp = false
  try {
    // Check each parent before creating a child; recursive mkdir could traverse
    // a junction and create directories outside the session tree before checks.
    const root = path.resolve(src.from)
    const segments = path.relative(root, dir).split(path.sep).filter(Boolean)
    let current = root
    let rootStat
    try { rootStat = await fs.lstat(root) } catch (error) {
      if (error.code !== 'ENOENT') throw error
      await fs.mkdir(root, { recursive: true }); rootStat = await fs.lstat(root)
    }
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) return { status: 'skipped', reason: 'invalid' }
    for (const segment of segments) {
      current = path.join(current, segment)
      let stat
      try { stat = await fs.lstat(current) } catch (error) {
        if (error.code !== 'ENOENT') throw error
        try { await fs.mkdir(current) } catch (createError) { if (createError.code !== 'EEXIST') throw createError }
        stat = await fs.lstat(current)
      }
      if (stat.isSymbolicLink() || !stat.isDirectory()) return { status: 'skipped', reason: 'invalid' }
    }
    // Only clean up after exclusive creation succeeds. Never unlink a name
    // that happened to exist already, including on an EEXIST collision.
    temp = path.join(dir, `.dsh-sync-${randomUUID()}.tmp`)
    const handle = await fs.open(temp, 'wx', 0o600)
    ownsTemp = true
    try { await handle.writeFile(content) } finally { await handle.close() }
    try {
      await fs.link(temp, livePath)
    } catch (err) {
      return { status: 'skipped', reason: err && err.code === 'EEXIST' ? 'exists' : 'io' }
    }
    return { status: 'applied' }
  } catch {
    return { status: 'skipped', reason: 'io' }
  } finally {
    if (ownsTemp) await fs.unlink(temp).catch(() => {})
  }
}

module.exports = { safeSessionWrite }
