import { Worker } from 'node:worker_threads'
import type { OpenPathTimings } from './open-path-timings.ts'
import { recordLoadBaseTimings } from './open-path-timings.ts'
import {
  DEFAULT_SAMPLE_PAGE_SIZE,
  openProgressMessage,
  type InsightsStatus,
  type OpenPhase,
  type OpenStatus,
} from './open-session-protocol.ts'
import type { AnalyzerOutput, ExporterOutput, WorkerAnalyzerSpec, WorkerExporterSpec } from './types.ts'

export interface SamplePage {
  samples: Array<Record<string, unknown>>
  offset: number
  limit: number
  total: number
}

export interface OpenProgressView {
  status: OpenStatus
  phase: OpenPhase
  message: string
  insights_status: InsightsStatus
  started_at_ms: number
  elapsed_ms: number
  error?: string
}

type Pending = {
  resolve: (value: Record<string, unknown>) => void
  reject: (err: Error) => void
}


function workerExecArgv(): string[] {
  // The host process may have inherited V8/security flags that Worker rejects
  // (ERR_WORKER_INVALID_EXEC_ARGV). Only forward flags needed to load TypeScript.
  const out: string[] = []
  const args = process.execArgv
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!
    if (
      a === '--experimental-strip-types' ||
      a === '--experimental-transform-types' ||
      a === '--no-warnings' ||
      a.startsWith('--disable-warning=') ||
      a === '--import' ||
      a.startsWith('--import=')
    ) {
      out.push(a)
      if (a === '--import' && i + 1 < args.length) {
        i += 1
        out.push(args[i]!)
      }
    }
  }
  return out
}

export class OpenSessionRuntime {
  readonly dir: string
  private worker: Worker | undefined
  private phase: OpenPhase = 'queued'
  private status: OpenStatus = 'opening'
  private error: string | undefined
  private readonly startedAt = Date.now()
  private rpcSeq = 1
  private readonly pending = new Map<number, Pending>()
  private readyPromise: Promise<void>
  private resolveReady!: () => void
  private rejectReady!: (err: Error) => void
  private _sessionFP: string | undefined
  private _pluginInput: Record<string, unknown> | undefined
  private _firstPage: SamplePage | undefined
  private _timings: Omit<OpenPathTimings, 'json_stringify_ms'> | undefined
  insightsStatus: InsightsStatus = 'pending'

  constructor(dir: string) {
    this.dir = dir
    this.readyPromise = new Promise<void>((resolve, reject) => {
      this.resolveReady = resolve
      this.rejectReady = reject
    })
  }

  start(): void {
    if (this.worker) return
    const worker = new Worker(new URL('./open-session-worker.ts', import.meta.url), {
      execArgv: workerExecArgv(),
    })
    worker.unref()
    worker.on('message', (msg: Record<string, unknown>) => this.onMessage(msg))
    worker.on('error', (err) => this.fail(err instanceof Error ? err.message : String(err)))
    worker.on('exit', (code) => {
      if (this.status === 'opening') this.fail(`open worker exited (${code})`)
    })
    this.worker = worker
    this.phase = 'queued'
    worker.postMessage({ type: 'start', dir: this.dir })
  }

  progress(): OpenProgressView {
    const elapsed_ms = Date.now() - this.startedAt
    return {
      status: this.status,
      phase: this.phase,
      message: openProgressMessage({ status: this.status, phase: this.phase, elapsedMs: elapsed_ms, error: this.error }),
      insights_status: this.insightsStatus,
      started_at_ms: this.startedAt,
      elapsed_ms,
      ...(this.error ? { error: this.error } : {}),
    }
  }

  get sessionFP(): string | undefined {
    return this._sessionFP
  }

  get pluginInput(): Record<string, unknown> | undefined {
    return this._pluginInput
  }

  get firstPage(): SamplePage | undefined {
    return this._firstPage
  }

  get sampleCount(): number | undefined {
    return this._firstPage?.total
  }

  get timings(): Omit<OpenPathTimings, 'json_stringify_ms'> | undefined {
    return this._timings
  }

  async waitReady(): Promise<void> {
    await this.readyPromise
  }

  async getPage(offset: number, limit: number): Promise<SamplePage> {
    await this.waitReady()
    if (offset === 0 && this._firstPage && limit === (this._firstPage.limit || DEFAULT_SAMPLE_PAGE_SIZE)) {
      return this._firstPage
    }
    const res = await this.rpc('page', { offset, limit })
    return res['page'] as SamplePage
  }

  async getSample(sampleId: string): Promise<Record<string, unknown>> {
    await this.waitReady()
    const res = await this.rpc('sample', { sample_id: sampleId })
    return res['sample'] as Record<string, unknown>
  }

  async getTcp(opts?: { flow_key?: string; sample_id?: string }): Promise<Record<string, unknown>> {
    await this.waitReady()
    const res = await this.rpc('tcp', { flow_key: opts?.flow_key, sample_id: opts?.sample_id })
    return res['result'] as Record<string, unknown>
  }

  async getTls(opts?: {
    flow_key?: string
    sample_id?: string
    window_ms?: number
  }): Promise<Record<string, unknown>> {
    await this.waitReady()
    const res = await this.rpc('tls', {
      flow_key: opts?.flow_key,
      sample_id: opts?.sample_id,
      window_ms: opts?.window_ms,
    })
    return res['result'] as Record<string, unknown>
  }

  async runAnalyzers(opts: {
    sessionId: string
    analyzers: WorkerAnalyzerSpec[]
    timeoutMs?: number
  }): Promise<AnalyzerOutput> {
    await this.waitReady()
    const res = await this.rpc('analyze', {
      session_id: opts.sessionId,
      analyzers: opts.analyzers,
      timeout_ms: opts.timeoutMs,
    })
    return res['analysis'] as AnalyzerOutput
  }

  async getPostedExportMeta(): Promise<Record<string, unknown>> {
    await this.waitReady()
    const res = await this.rpc('posted-export-meta', {})
    return res['overview'] as Record<string, unknown>
  }

  async runExport(opts: {
    sessionId: string
    exporter: WorkerExporterSpec
    outPath: string
    params: Record<string, unknown>
    timeoutMs?: number
    pluginInsights?: unknown[]
    pluginKpis?: unknown[]
    pluginNotes?: unknown[]
  }): Promise<ExporterOutput> {
    await this.waitReady()
    const res = await this.rpc('export', {
      session_id: opts.sessionId,
      exporter: opts.exporter,
      out_path: opts.outPath,
      params: opts.params,
      timeout_ms: opts.timeoutMs,
      plugin_insights: opts.pluginInsights ?? [],
      plugin_kpis: opts.pluginKpis ?? [],
      plugin_notes: opts.pluginNotes ?? [],
    })
    return {
      ok: res['ok'] !== false,
      out_path: typeof res['out_path'] === 'string' ? res['out_path'] : opts.outPath,
      is_directory: typeof res['is_directory'] === 'boolean' ? res['is_directory'] : undefined,
      summary: typeof res['summary'] === 'string' ? res['summary'] : '',
      details: res['details'] && typeof res['details'] === 'object' ? (res['details'] as Record<string, unknown>) : undefined,
      error: typeof res['error'] === 'string' ? res['error'] : undefined,
    }
  }

  async getPcapng(redact: boolean, key: string): Promise<{ buffer: Buffer; exportedPackets: number }> {
    await this.waitReady()
    const res = await this.rpc('pcapng', { redact, key })
    const ab = res['pcapng']
    if (!(ab instanceof ArrayBuffer)) throw new Error('pcapng buffer missing from worker')
    return { buffer: Buffer.from(ab), exportedPackets: Number(res['exportedPackets'] ?? 0) }
  }

  terminate(): void {
    for (const p of this.pending.values()) p.reject(new Error('open worker terminated'))
    this.pending.clear()
    if (this.status === 'opening') this.fail('open worker terminated')
    try {
      this.worker?.terminate()
    } catch {
      // ignore
    }
    this.worker = undefined
  }

  private rpc(type: string, extra: Record<string, unknown>): Promise<Record<string, unknown>> {
    const worker = this.worker
    if (!worker) return Promise.reject(new Error('open worker is not running'))
    const id = this.rpcSeq++
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject })
      worker.postMessage({ type, id, ...extra })
    })
  }

  private onMessage(msg: Record<string, unknown>): void {
    const type = typeof msg['type'] === 'string' ? msg['type'] : ''
    if (type === 'progress') {
      if (this.status === 'opening' && typeof msg['phase'] === 'string') {
        this.phase = msg['phase'] as OpenPhase
      }
      return
    }
    if (type === 'ready') {
      this._sessionFP = typeof msg['sessionFP'] === 'string' ? msg['sessionFP'] : undefined
      this._pluginInput = (msg['pluginInput'] as Record<string, unknown> | undefined) ?? undefined
      this._firstPage = msg['firstPage'] as SamplePage | undefined
      const t = msg['timings'] as Omit<OpenPathTimings, 'json_stringify_ms'> | undefined
      if (t) {
        this._timings = t
        recordLoadBaseTimings(t)
      }
      this.phase = 'ready'
      this.status = 'ready'
      this.resolveReady()
      return
    }
    if (type === 'error') {
      this.fail(typeof msg['error'] === 'string' ? msg['error'] : '没打开成')
      return
    }
    if (type === 'rpc-ok' || type === 'rpc-err') {
      const id = typeof msg['id'] === 'number' ? msg['id'] : Number(msg['id'])
      const p = this.pending.get(id)
      if (!p) return
      this.pending.delete(id)
      if (type === 'rpc-err') p.reject(new Error(typeof msg['error'] === 'string' ? msg['error'] : 'worker rpc failed'))
      else p.resolve(msg)
    }
  }

  private fail(error: string): void {
    if (this.status === 'failed') return
    this.status = 'failed'
    this.phase = 'failed'
    this.error = error
    const err = new Error(error)
    this.rejectReady(err)
    // Replace ready promise so later waitReady also rejects
    this.readyPromise = Promise.reject(err)
    this.readyPromise.catch(() => undefined)
    for (const p of this.pending.values()) p.reject(err)
    this.pending.clear()
  }
}
