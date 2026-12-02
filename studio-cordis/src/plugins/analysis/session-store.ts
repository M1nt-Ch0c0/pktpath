// Pure TypeScript SessionStore & SessionProvider implementation (erasableSyntaxOnly).
// Ported from studio/pkg/server/sessions.go and studio/pkg/server/analysis_cache.go.
// - Persists opened external session directories in <appDir>/opened_sessions.json.
// - Persists analyzer results in <session_dir>/.pktpath_analysis_cache.json with
//   automatic fallback to <appDir>/analysis_cache/<sha256>.json for read-only dirs.
// - Never caches failed/isolated analyzer outputs (notes containing isolation marker).
// - Strict uint64 decimal-string parsing for sample_id.

import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import type { FlowTcpSeriesResult, TlsCorrelationResult } from './tcp-flow-series.ts'
import { OpenSessionRuntime } from './open-session-runtime.ts'
import { DEFAULT_SAMPLE_PAGE_SIZE, MAX_SAMPLE_PAGE_SIZE } from './open-session-protocol.ts'
import { parseSampleIdStrict, sessionSourceFingerprint } from './session-source.ts'
export { parseSampleIdStrict, sessionSourceFingerprint, isSessionSourceFile } from './session-source.ts'
import type {
  AnalysisHostLike,
  AnalyzerOutput,
  ExporterOutput,
  HostPaths,
  OpenedSessionMeta,
  SessionExportData,
  SessionProvider,
  SessionSummary,
  WorkerExporterSpec,
} from './types.ts'
import { isRegularFile } from './wire/wire.ts'

export const ANALYSIS_CACHE_FILE_NAME = '.pktpath_analysis_cache.json'
export const ANALYSIS_CACHE_SCHEMA_VER = 1
export const OPENED_SESSIONS_FILE_NAME = 'opened_sessions.json'
export const OPENED_SESSIONS_SCHEMA_VER = 1

export type AnalysisStorageKind = 'session_disk' | 'app_cache'

interface PersistedAnalysisCache {
  schema_version: number
  session_fingerprint: string
  analyzer_fingerprint: string
  saved_at: string
  storage?: AnalysisStorageKind
  plugin_insights: AnalyzerOutput['insights']
  plugin_kpis: AnalyzerOutput['kpis']
  plugin_notes?: string[]
}

interface PersistedOpenedSessions {
  schema_version: number
  updated_at: string
  dirs: string[]
}

interface AnalysisCacheEntry {
  sessionFP: string
  analyzerFP: string
  storage: AnalysisStorageKind
  out: AnalyzerOutput
}

export function isValidSessionDir(dir: string): boolean {
  try {
    const st = fs.statSync(dir)
    if (!st.isDirectory()) return false
    const manifestPath = path.join(dir, 'manifest.json')
    if (isRegularFile(manifestPath)) return true
    const entries = fs.readdirSync(dir)
    return entries.some((name) => name.endsWith('.pktb') && isRegularFile(path.join(dir, name)))
  } catch {
    return false
  }
}

export function writeFileAtomic(target: string, data: string | Buffer): void {
  const parent = path.dirname(target)
  fs.mkdirSync(parent, { recursive: true })
  const rand = crypto.randomBytes(6).toString('hex')
  const tmpPath = path.join(parent, `.pktpath-tmp-${process.pid}-${rand}`)
  let fd: number | undefined
  try {
    fd = fs.openSync(tmpPath, 'wx', 0o644)
    fs.writeFileSync(fd, data)
    fs.fsyncSync(fd)
    fs.closeSync(fd)
    fd = undefined
    fs.renameSync(tmpPath, target)
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd)
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(tmpPath)
    } catch {
      // ignore
    }
    throw err
  }
}

function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return '[' + value.map((v) => canonicalStringify(v)).join(',') + ']'
  const keys = Object.keys(value as Record<string, unknown>).sort()
  return (
    '{' +
    keys.map((k) => JSON.stringify(k) + ':' + canonicalStringify((value as Record<string, unknown>)[k])).join(',') +
    '}'
  )
}

function hasIsolatedAnalyzerError(out: AnalyzerOutput): boolean {
  return out.notes.some(
    (n) => n.includes('分析失败（已隔离）') || n.includes('timed out') || n.includes('isolated error'),
  )
}


function clampSamplePageLimit(limit: number | undefined): number {
  const raw = limit === undefined ? DEFAULT_SAMPLE_PAGE_SIZE : Math.trunc(limit)
  if (!Number.isFinite(raw) || raw < 1) return DEFAULT_SAMPLE_PAGE_SIZE
  return Math.min(raw, MAX_SAMPLE_PAGE_SIZE)
}

export class SessionStore implements SessionProvider {
  private readonly paths: HostPaths
  private host?: AnalysisHostLike
  private readonly openedDirs = new Map<string, string>() // id -> absPath
  private readonly runtimes = new Map<string, OpenSessionRuntime>() // absPath -> worker
  private readonly analysisCache = new Map<string, AnalysisCacheEntry>() // absPath -> analysis
  private readonly analyzerInflight = new Map<string, Promise<void>>()
  private readonly analysisMeta = new Map<string, {
    state: 'memory_hit' | 'disk_hit' | 'computed'
    storage: AnalysisStorageKind | 'memory_only'
    out: AnalyzerOutput
  }>()

  constructor(paths: HostPaths, host?: AnalysisHostLike) {
    this.paths = paths
    this.host = host
    this.loadOpenedSessionsFromDisk()
  }

  bindHost(host: AnalysisHostLike): void {
    this.host = host
  }

  private openedSessionsPath(): string {
    return path.join(this.paths.appDir, OPENED_SESSIONS_FILE_NAME)
  }

  private appCacheDir(): string {
    return path.join(this.paths.appDir, 'analysis_cache')
  }

  private appFallbackCachePath(sessionDir: string): string {
    const key = crypto.createHash('sha256').update(path.resolve(sessionDir)).digest('hex').slice(0, 32)
    return path.join(this.appCacheDir(), `${key}.json`)
  }

  private sessionIdForExternalDir(absDir: string): string {
    const base = path.basename(absDir).replace(/[^a-zA-Z0-9._-]/g, '_') || 'session'
    const digest = crypto.createHash('sha256').update(absDir).digest('hex').slice(0, 8)
    return `ext-${base}-${digest}`
  }

  private loadOpenedSessionsFromDisk(): void {
    const file = this.openedSessionsPath()
    if (!isRegularFile(file)) return
    try {
      const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<PersistedOpenedSessions>
      if (!Array.isArray(raw.dirs)) return
      for (const d of raw.dirs) {
        if (typeof d !== 'string' || d.trim() === '') continue
        const abs = path.resolve(d)
        if (!isValidSessionDir(abs)) continue
        const id = this.sessionIdForExternalDir(abs)
        this.openedDirs.set(id, abs)
      }
    } catch {
      // ignore corrupted opened_sessions.json
    }
  }

  private saveOpenedSessionsToDisk(): void {
    const payload: PersistedOpenedSessions = {
      schema_version: OPENED_SESSIONS_SCHEMA_VER,
      updated_at: new Date().toISOString(),
      dirs: [...this.openedDirs.values()].sort(),
    }
    try {
      writeFileAtomic(this.openedSessionsPath(), JSON.stringify(payload, null, 2))
    } catch {
      // non-fatal
    }
  }

  private formatLocalTimestamp(ms: number): string {
    const d = new Date(ms)
    const pad = (n: number): string => String(n).padStart(2, '0')
    return (
      `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
      `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
    )
  }

  private readSessionSummary(id: string, dir: string, source: 'managed' | 'opened'): SessionSummary {
    const summary: SessionSummary = {
      id,
      name: path.basename(dir),
      path: dir,
      source,
      external: source === 'opened',
      created_at: '',
      created_unix_ms: 0,
      scope: '',
      dev: '',
      mode: '',
      sample_count: 0,
    }
    const manifestPath = path.join(dir, 'manifest.json')
    let fallbackMs = 0
    try {
      const st = fs.statSync(isRegularFile(manifestPath) ? manifestPath : dir)
      fallbackMs = Math.trunc(st.mtimeMs)
      summary['created_unix_ms'] = fallbackMs
      summary.created_at = this.formatLocalTimestamp(fallbackMs)
      summary['mtime_ms'] = st.mtimeMs
    } catch {
      // ignore
    }
    if (isRegularFile(manifestPath)) {
      try {
        const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as Record<string, unknown>
        if (typeof m['created_at'] === 'string' && m['created_at'].trim() !== '') {
          summary.created_at = m['created_at']
        }
        if (typeof m['scope'] === 'string') summary['scope'] = m['scope']
        if (typeof m['mode'] === 'string') summary['mode'] = m['mode']
        if (typeof m['dev'] === 'string' && m['dev'].trim() !== '') {
          summary['dev'] = m['dev']
        } else if (typeof m['device'] === 'string' && m['device'].trim() !== '') {
          summary['dev'] = m['device']
        }
        if (typeof m['device'] === 'string') summary['device'] = m['device']
        if (typeof m['kernel_release'] === 'string' && m['kernel_release'].trim() !== '') {
          summary['kernel_release'] = m['kernel_release']
        }
        if (typeof m['session_uuid'] === 'string') summary['session_uuid'] = m['session_uuid']
        const admissions = m['admissions']
        if (typeof admissions === 'object' && admissions !== null) {
          const adm = admissions as Record<string, unknown>
          const created = typeof adm['created'] === 'number' ? Math.trunc(adm['created']) : 0
          const selected = typeof adm['selected'] === 'number' ? Math.trunc(adm['selected']) : 0
          if (created > 0) summary.sample_count = created
          else if (selected > 0) summary.sample_count = selected
        }
        // Match Go sessions.go:375-382: prefer calibration realtime_ns when in sane epoch range (2020..2035)
        const cals = m['calibrations']
        if (Array.isArray(cals) && cals.length > 0 && typeof cals[0] === 'object' && cals[0] !== null) {
          const rawRt = (cals[0] as Record<string, unknown>)['realtime_ns']
          let rtNs: bigint | null = null
          if (typeof rawRt === 'number' && Number.isFinite(rawRt)) rtNs = BigInt(Math.trunc(rawRt))
          else if (typeof rawRt === 'string' && /^\d+$/.test(rawRt.trim())) rtNs = BigInt(rawRt.trim())
          if (rtNs !== null && rtNs > 1577836800_000000000n && rtNs < 2051222400_000000000n) {
            const ms = Number(rtNs / 1_000_000n)
            summary['created_unix_ms'] = ms
            summary.created_at = this.formatLocalTimestamp(ms)
          }
        }
      } catch {
        // ignore invalid manifest preview
      }
    }
    const rt = this.runtimes.get(dir)
    if (rt && typeof rt.sampleCount === 'number') {
      summary.sample_count = rt.sampleCount
    }
    return summary
  }

  resolveSessionDir(sessionId: string): string {
    const id = sessionId.trim()
    if (!id) throw new Error('session id is required')
    const ext = this.openedDirs.get(id)
    if (ext && isValidSessionDir(ext)) return ext

    // Check managed sessionsRoot (prevent path traversal)
    if (!id.includes('/') && !id.includes('\\') && id !== '.' && id !== '..') {
      const candidate = path.resolve(this.paths.sessionsRoot, id)
      const rootResolved = path.resolve(this.paths.sessionsRoot)
      if (candidate.startsWith(rootResolved + path.sep) && isValidSessionDir(candidate)) {
        return candidate
      }
    }
    // Allow passing an existing valid session directory path directly (matches Go resolveDir)
    if (path.isAbsolute(id) && isValidSessionDir(id)) {
      this.registerSessionDir(id)
      return path.resolve(id)
    }
    throw new Error(`session not found: ${sessionId}`)
  }

  registerSessionDir(dirPath: string): string {
    const abs = path.resolve(dirPath)
    const rootResolved = path.resolve(this.paths.sessionsRoot)
    const rel = path.relative(rootResolved, abs)
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel) && !rel.includes(path.sep)) {
      return rel
    }
    const id = this.sessionIdForExternalDir(abs)
    this.openedDirs.set(id, abs)
    this.saveOpenedSessionsToDisk()
    return id
  }

  async listSessions(): Promise<SessionSummary[]> {
    const items: SessionSummary[] = []
    const seenPaths = new Set<string>()

    // 1. Managed sessions under sessionsRoot
    try {
      if (fs.existsSync(this.paths.sessionsRoot) && fs.statSync(this.paths.sessionsRoot).isDirectory()) {
        const entries = fs.readdirSync(this.paths.sessionsRoot, { withFileTypes: true })
        for (const e of entries) {
          if (!e.isDirectory() || e.name.startsWith('.')) continue
          const full = path.resolve(this.paths.sessionsRoot, e.name)
          if (!isValidSessionDir(full)) continue
          seenPaths.add(full)
          items.push(this.readSessionSummary(e.name, full, 'managed'))
        }
      }
    } catch {
      // ignore missing sessionsRoot
    }

    // 2. External opened sessions
    for (const [id, dir] of this.openedDirs.entries()) {
      if (seenPaths.has(dir)) continue
      if (!isValidSessionDir(dir)) continue
      seenPaths.add(dir)
      items.push(this.readSessionSummary(id, dir, 'opened'))
    }

    items.sort((a, b) => {
      const ca = typeof a['created_unix_ms'] === 'number' ? (a['created_unix_ms'] as number) : 0
      const cb = typeof b['created_unix_ms'] === 'number' ? (b['created_unix_ms'] as number) : 0
      if (ca !== cb) return cb - ca
      return a.id > b.id ? -1 : a.id < b.id ? 1 : 0
    })
    return items
  }

  async openSession(dirPath: string): Promise<OpenedSessionMeta> {
    const raw = dirPath.trim()
    if (!raw) throw new Error('path is required')
    let abs = path.resolve(raw)
    if (!fs.existsSync(abs)) {
      throw new Error(`path does not exist: ${abs}`)
    }
    if (!fs.statSync(abs).isDirectory()) {
      abs = path.dirname(abs)
    }
    if (!isValidSessionDir(abs)) {
      throw new Error(`not a PktPath session folder (manifest.json or .pktb missing): ${abs}`)
    }
    const id = this.registerSessionDir(abs)
    const rt = this.ensureRuntime(abs)
    const progress = rt.progress()
    this.kickAnalyzers(id, abs, rt)
    return {
      id,
      session_id: id,
      name: path.basename(abs),
      path: abs,
      session_path: abs,
      status: progress.status,
      message: progress.message,
      insights_status: progress.insights_status,
      elapsed_ms: progress.elapsed_ms,
    }
  }

  private ensureRuntime(dir: string): OpenSessionRuntime {
    const fp = sessionSourceFingerprint(dir)
    const existing = this.runtimes.get(dir)
    if (existing) {
      if (existing.sessionFP && existing.sessionFP !== fp) {
        existing.terminate()
        this.runtimes.delete(dir)
        this.analysisCache.delete(dir)
      } else {
        return existing
      }
    }
    const rt = new OpenSessionRuntime(dir)
    this.runtimes.set(dir, rt)
    rt.start()
    return rt
  }

  private kickAnalyzers(sessionId: string, dir: string, rt: OpenSessionRuntime): void {
    void this.waitAndAnalyze(sessionId, dir, rt, false).catch(() => undefined)
  }

  private async waitAndAnalyze(
    sessionId: string,
    dir: string,
    rt: OpenSessionRuntime,
    force: boolean,
  ): Promise<void> {
    await rt.waitReady()
    await this.ensureAnalyzers(sessionId, dir, rt, force)
  }

  async getOpenProgress(sessionId: string): Promise<Record<string, unknown>> {
    const dir = this.resolveSessionDir(sessionId)
    const rt = this.ensureRuntime(dir)
    this.kickAnalyzers(sessionId, dir, rt)
    const progress = rt.progress()
    return {
      ok: progress.status !== 'failed',
      session_id: sessionId,
      session_dir: dir,
      ...progress,
    }
  }

  private computeAnalyzerFingerprint(): string {
    if (!this.host || typeof this.host.snapshot !== 'function') return 'no-host'
    const snap = this.host.snapshot()
    const analyzerPluginIds = new Set<string>()
    for (const a of snap.analyzers) {
      if (typeof a['plugin_id'] === 'string') analyzerPluginIds.add(a['plugin_id'])
    }
    const activeAnalyzers = snap.plugins
      .filter((p) => p.enabled && p.status === 'active' && analyzerPluginIds.has(p.id))
      .map((p) => ({
        id: p.id,
        version: p.version,
        config: p.config,
        source_path: p.source_path ?? '',
      }))
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    return crypto.createHash('sha256').update(canonicalStringify(activeAnalyzers)).digest('hex')
  }

  private readPersistedAnalysisCache(
    dir: string,
    sessionFP: string,
    analyzerFP: string,
  ): { out: AnalyzerOutput; storage: AnalysisStorageKind } | undefined {
    const candidates: Array<{ file: string; storage: AnalysisStorageKind }> = [
      { file: path.join(dir, ANALYSIS_CACHE_FILE_NAME), storage: 'session_disk' },
      { file: this.appFallbackCachePath(dir), storage: 'app_cache' },
    ]
    for (const c of candidates) {
      if (!isRegularFile(c.file)) continue
      try {
        const parsed = JSON.parse(fs.readFileSync(c.file, 'utf8')) as Partial<PersistedAnalysisCache>
        if (
          parsed.schema_version === ANALYSIS_CACHE_SCHEMA_VER &&
          parsed.session_fingerprint === sessionFP &&
          parsed.analyzer_fingerprint === analyzerFP &&
          Array.isArray(parsed.plugin_insights) &&
          Array.isArray(parsed.plugin_kpis)
        ) {
          return {
            out: {
              insights: parsed.plugin_insights,
              kpis: parsed.plugin_kpis,
              notes: Array.isArray(parsed.plugin_notes) ? parsed.plugin_notes : [],
            },
            storage: c.storage,
          }
        }
      } catch {
        // ignore corrupted cache
      }
    }
    return undefined
  }

  private persistAnalysisCache(
    dir: string,
    sessionFP: string,
    analyzerFP: string,
    out: AnalyzerOutput,
  ): AnalysisStorageKind {
    const basePayload: PersistedAnalysisCache = {
      schema_version: ANALYSIS_CACHE_SCHEMA_VER,
      session_fingerprint: sessionFP,
      analyzer_fingerprint: analyzerFP,
      saved_at: new Date().toISOString(),
      plugin_insights: out.insights,
      plugin_kpis: out.kpis,
      ...(out.notes.length > 0 ? { plugin_notes: out.notes } : {}),
    }
    const primaryPath = path.join(dir, ANALYSIS_CACHE_FILE_NAME)
    try {
      writeFileAtomic(primaryPath, JSON.stringify({ ...basePayload, storage: 'session_disk' }, null, 2))
      return 'session_disk'
    } catch {
      const fallbackPath = this.appFallbackCachePath(dir)
      try {
        writeFileAtomic(fallbackPath, JSON.stringify({ ...basePayload, storage: 'app_cache' }, null, 2))
      } catch {
        // non-fatal if even app cache is unwritable
      }
      return 'app_cache'
    }
  }

  async getOverview(sessionId: string, opts?: {
    forceReanalyze?: boolean
    wait?: boolean
    offset?: number
    limit?: number
  }): Promise<Record<string, unknown>> {
    const dir = this.resolveSessionDir(sessionId)
    const rt = this.ensureRuntime(dir)
    const wait = opts?.wait !== false
    const force = Boolean(opts?.forceReanalyze)

    if (!wait && rt.progress().status === 'opening') {
      this.kickAnalyzers(sessionId, dir, rt)
      return {
        ok: true,
        session_id: sessionId,
        session_dir: dir,
        ...rt.progress(),
      }
    }

    try {
      await rt.waitReady()
    } catch (err) {
      const progress = rt.progress()
      if (!wait) {
        return {
          ok: false,
          session_id: sessionId,
          session_dir: dir,
          ...progress,
        }
      }
      throw err
    }

    if (wait) {
      await this.ensureAnalyzers(sessionId, dir, rt, force)
    } else {
      this.kickAnalyzers(sessionId, dir, rt)
    }

    const pageLimit = clampSamplePageLimit(opts?.limit)
    const offset = Math.max(0, Math.trunc(opts?.offset ?? 0))
    const page = await rt.getPage(offset, pageLimit)

    const insightsReady = rt.insightsStatus === 'ready'
    const meta = this.analysisMeta.get(dir)
    const analysisOut = insightsReady && meta ? meta.out : { insights: [], kpis: [], notes: [] }
    const analyzerFP = this.computeAnalyzerFingerprint()
    const input = rt.pluginInput ?? {}
    const progress = rt.progress()

    return {
      ...input,
      samples: page.samples,
      samples_total: page.total,
      samples_offset: page.offset,
      samples_limit: page.limit,
      session_id: sessionId,
      session_dir: dir,
      plugin_insights: analysisOut.insights,
      plugin_kpis: analysisOut.kpis,
      plugin_notes: analysisOut.notes,
      analysis_cache: {
        state: insightsReady && meta ? meta.state : 'computed',
        storage: insightsReady && meta ? meta.storage : 'memory_only',
        session_fingerprint: rt.sessionFP,
        analyzer_fingerprint: analyzerFP,
      },
      status: 'ready' as const,
      insights_status: progress.insights_status,
      ...(insightsReady ? {} : { message: '说明还在整理' }),
    }
  }

  private async ensureAnalyzers(
    sessionId: string,
    dir: string,
    rt: OpenSessionRuntime,
    force: boolean,
  ): Promise<void> {
    const inflight = this.analyzerInflight.get(dir)
    if (inflight && !force) {
      await inflight
      return
    }
    const run = this.runAnalyzersUnlocked(sessionId, dir, rt, force)
    this.analyzerInflight.set(dir, run)
    try {
      await run
    } finally {
      if (this.analyzerInflight.get(dir) === run) this.analyzerInflight.delete(dir)
    }
  }

  private async runAnalyzersUnlocked(
    sessionId: string,
    dir: string,
    rt: OpenSessionRuntime,
    force: boolean,
  ): Promise<void> {
    const sessionFP = rt.sessionFP
    if (!sessionFP || !rt.pluginInput) return
    const analyzerFP = this.computeAnalyzerFingerprint()
    if (!force) {
      const mem = this.analysisCache.get(dir)
      if (mem && mem.sessionFP === sessionFP && mem.analyzerFP === analyzerFP) {
        this.analysisMeta.set(dir, { state: 'memory_hit', storage: mem.storage, out: mem.out })
        rt.insightsStatus = 'ready'
        return
      }
      const disk = this.readPersistedAnalysisCache(dir, sessionFP, analyzerFP)
      if (disk) {
        this.analysisCache.set(dir, {
          sessionFP,
          analyzerFP,
          storage: disk.storage,
          out: disk.out,
        })
        this.analysisMeta.set(dir, { state: 'disk_hit', storage: disk.storage, out: disk.out })
        rt.insightsStatus = 'ready'
        return
      }
    }

    const analyzers =
      this.host && typeof this.host.listRunnableAnalyzers === 'function'
        ? this.host.listRunnableAnalyzers()
        : []
    const analysisOut =
      analyzers.length > 0
        ? await rt.runAnalyzers({ sessionId, analyzers })
        : { insights: [], kpis: [], notes: [] }
    if (!hasIsolatedAnalyzerError(analysisOut)) {
      const storage = this.persistAnalysisCache(dir, sessionFP, analyzerFP, analysisOut)
      this.analysisCache.set(dir, { sessionFP, analyzerFP, storage, out: analysisOut })
      this.analysisMeta.set(dir, { state: 'computed', storage, out: analysisOut })
    } else {
      this.analysisMeta.set(dir, { state: 'computed', storage: 'memory_only', out: analysisOut })
    }
    rt.insightsStatus = 'ready'
  }

  async getSample(sessionId: string, sampleId: string): Promise<Record<string, unknown>> {
    const dir = this.resolveSessionDir(sessionId)
    parseSampleIdStrict(sampleId)
    const rt = this.ensureRuntime(dir)
    return rt.getSample(sampleId)
  }

  async getFlowTcpSeries(
    sessionId: string,
    opts?: { flow_key?: string; sample_id?: string },
  ): Promise<FlowTcpSeriesResult> {
    const dir = this.resolveSessionDir(sessionId)
    const rt = this.ensureRuntime(dir)
    return rt.getTcp(opts) as Promise<FlowTcpSeriesResult>
  }

  async getTlsCorrelations(
    sessionId: string,
    opts?: { flow_key?: string; sample_id?: string; window_ms?: number },
  ): Promise<TlsCorrelationResult> {
    const dir = this.resolveSessionDir(sessionId)
    const rt = this.ensureRuntime(dir)
    return rt.getTls(opts) as Promise<TlsCorrelationResult>
  }

  getSessionDir(sessionId: string): string {
    return this.resolveSessionDir(sessionId)
  }

  async runSessionExport(req: {
    session_id: string
    exporter: WorkerExporterSpec
    out_path: string
    params: Record<string, unknown>
    timeout_ms?: number
  }): Promise<ExporterOutput> {
    const dir = this.resolveSessionDir(req.session_id)
    const rt = this.ensureRuntime(dir)
    await rt.waitReady()
    await this.ensureAnalyzers(req.session_id, dir, rt, false)
    const insightsReady = rt.insightsStatus === 'ready'
    const meta = this.analysisMeta.get(dir)
    const analysisOut = insightsReady && meta ? meta.out : { insights: [], kpis: [], notes: [] }
    return rt.runExport({
      sessionId: req.session_id,
      exporter: req.exporter,
      outPath: req.out_path,
      params: req.params,
      timeoutMs: req.timeout_ms,
      pluginInsights: analysisOut.insights,
      pluginKpis: analysisOut.kpis,
      pluginNotes: analysisOut.notes,
    })
  }

  async getSessionForExport(sessionId: string): Promise<SessionExportData> {
    const dir = this.resolveSessionDir(sessionId)
    const rt = this.ensureRuntime(dir)
    await rt.waitReady()
    await this.ensureAnalyzers(sessionId, dir, rt, false)
    const posted = await rt.getPostedExportMeta()
    const insightsReady = rt.insightsStatus === 'ready'
    const meta = this.analysisMeta.get(dir)
    const analysisOut = insightsReady && meta ? meta.out : { insights: [], kpis: [], notes: [] }
    const overview: Record<string, unknown> = {
      ...posted,
      session_id: sessionId,
      session_dir: dir,
      plugin_insights: analysisOut.insights,
      plugin_kpis: analysisOut.kpis,
      plugin_notes: analysisOut.notes,
      status: 'ready',
      insights_status: rt.progress().insights_status,
    }
    return {
      session_id: sessionId,
      session_dir: dir,
      overview,
    }
  }

  async getPcapngBuffer(
    sessionId: string,
    redact = false,
    key = '',
  ): Promise<{ buffer: Buffer; exportedPackets?: number }> {
    const dir = this.resolveSessionDir(sessionId)
    const rt = this.ensureRuntime(dir)
    return rt.getPcapng(redact, key)
  }

  close(): void {
    for (const rt of this.runtimes.values()) rt.terminate()
    this.runtimes.clear()
    this.analyzerInflight.clear()
  }

  invalidateAnalysisCache(sessionId?: string): void {
    if (!sessionId) {
      this.analysisCache.clear()
      this.analysisMeta.clear()
      return
    }
    try {
      const dir = this.resolveSessionDir(sessionId)
      this.analysisCache.delete(dir)
      this.analysisMeta.delete(dir)
    } catch {
      this.analysisCache.clear()
      this.analysisMeta.clear()
    }
  }
}
