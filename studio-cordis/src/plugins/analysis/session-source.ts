import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

export function isSessionSourceFile(name: string): boolean {
  return name === 'manifest.json' || name === 'dict.json' || name.endsWith('.pktb')
}

export function sessionSourceFingerprint(dir: string): string {
  const entries = fs.readdirSync(dir, { withFileTypes: true })
  const names = entries
    .filter((e) => !e.isDirectory() && isSessionSourceFile(e.name))
    .map((e) => e.name)
    .sort()
  const h = crypto.createHash('sha256')
  for (const name of names) {
    try {
      const st = fs.statSync(path.join(dir, name))
      h.update(`${name}|${st.size}|${st.mtimeMs}\n`)
    } catch {
      // ignore vanishing file
    }
  }
  return h.digest('hex')
}

export function parseSampleIdStrict(raw: string): bigint {
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`invalid sample_id: expected unsigned decimal integer, got ${JSON.stringify(raw)}`)
  }
  const val = BigInt(trimmed)
  if (val > 0xffffffffffffffffn) {
    throw new Error(`sample_id exceeds uint64 range: ${trimmed}`)
  }
  return val
}
