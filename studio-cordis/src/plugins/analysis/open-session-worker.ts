// Reconstructs a session inside a worker thread. The Session object never
// leaves this thread; only list pages, progress, sample/tcp/tls views,
// already-computed insights, export path/summary, and pcapng buffers are posted back.

import path from 'node:path'
import { isMainThread, parentPort } from 'node:worker_threads'
import { fileURLToPath } from 'node:url'
import { loadSession } from './wire/wire.ts'
import { reconstruct, buildOverview, buildSampleDetail } from './reconstruct/index.ts'
import type { ReconstructTimings, Session } from './reconstruct/index.ts'
import { buildSessionHealth } from './manifest-health.ts'
import {
  buildFlowTcpSeries,
  correlateTlsEvents,
  summarizeTlsSidecar,
} from './tcp-flow-series.ts'
import { buildPcapngBuffer } from './export/pcapng.ts'
import { parseSampleIdStrict, sessionSourceFingerprint } from './session-source.ts'
import { recordLoadBaseTimings } from './open-path-timings.ts'
import { DEFAULT_SAMPLE_PAGE_SIZE } from './open-session-protocol.ts'
import { runAnalyzersLocal } from './run-analyzers-local.ts'
import { runExportLocal } from './run-export-local.ts'
import type { ExporterInput, WorkerAnalyzerSpec, WorkerExporterSpec } from './types.ts'

function isDirectMainEntrypoint(): boolean {
  const argv1 = process.argv[1]
  if (!argv1) return false
  return path.resolve(argv1) === path.resolve(fileURLToPath(import.meta.url))
}

// Real worker threads must have a parent port. Starting this file directly
// on the main thread is also rejected. A plain import (for example
// `npm run check`) must not throw and must not bind message handlers.
if (!parentPort) {
  if (!isMainThread || isDirectMainEntrypoint()) {
    throw new Error('open-session-worker must run as a worker thread')
  }
}

let session: Session | undefined
let dir = ''
let sessionFP = ''
let overview: ReturnType<typeof buildOverview> | undefined
let probeHealth: ReturnType<typeof buildSessionHealth> | undefined
let tlsSidecar: ReturnType<typeof summarizeTlsSidecar> | undefined
let timings: {
  load_session_ms: number
  sample_ids_ms: number
  sample_graphs_ms: number
  reconstruct_ms: number
  build_overview_ms: number
} | undefined

function jsonSafe<T>(value: T): T {
  return JSON.parse(
    JSON.stringify(value, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)),
  ) as T
}

const AGG_ID_CAP = 10
const SOJOURN_RANK_CAP = 32

function sampleAggregates(): Record<string, unknown> {
  if (!overview) throw new Error('session not ready')
  const multiIds: string[] = []
  let multiCount = 0
  let maxSojourn = 0
  const dropIds: string[] = []
  const requeueIds: string[] = []
  const ranked: Array<{ sample_id: string; max_sojourn_us: number }> = []
  for (const row of overview.samples) {
    const rec = row as unknown as Record<string, unknown>
    const id = rec['sample_id'] !== undefined ? String(rec['sample_id']) : ''
    const soj = typeof rec['max_sojourn_us'] === 'number' ? rec['max_sojourn_us'] : 0
    const bc = typeof rec['branch_count'] === 'number' ? rec['branch_count'] : 0
    if (soj > maxSojourn) maxSojourn = soj
    if (id && soj > 0) ranked.push({ sample_id: id, max_sojourn_us: soj })
    if (bc > 1) {
      multiCount += 1
      if (id && multiIds.length < AGG_ID_CAP) multiIds.push(id)
    }
    if (rec['endpoint'] === 'DROP' && id && dropIds.length < AGG_ID_CAP) dropIds.push(id)
    if (rec['requeued'] === true && id && requeueIds.length < AGG_ID_CAP) requeueIds.push(id)
  }
  ranked.sort((a, b) => b.max_sojourn_us - a.max_sojourn_us)
  return {
    total: overview.samples.length,
    multi_branch_count: multiCount,
    multi_branch_sample_ids: multiIds,
    max_sojourn_us: maxSojourn,
    sojourn_ranked: ranked.slice(0, SOJOURN_RANK_CAP),
    drop_sample_ids: dropIds,
    requeue_sample_ids: requeueIds,
  }
}

function postedPluginInput(): Record<string, unknown> {
  if (!overview || !probeHealth) throw new Error('session not ready')
  return jsonSafe({
    manifest: overview.manifest,
    dict: overview.dict,
    stats: overview.stats,
    sample_aggregates: sampleAggregates(),
    probe_health: probeHealth,
    external_bpf_plugins: probeHealth.external_bpf_plugins,
    drop_reasons_summary: probeHealth.drop_reasons_summary,
    ...(tlsSidecar ? { tls_sidecar: tlsSidecar } : {}),
  })
}

function analyzerOverview(): Record<string, unknown> {
  if (!overview) throw new Error('session not ready')
  return {
    ...postedPluginInput(),
    samples: jsonSafe(overview.samples),
  }
}

function exportOverview(): Record<string, unknown> {
  if (!overview) throw new Error('session not ready')
  const total = overview.samples.length
  return {
    ...postedPluginInput(),
    samples: jsonSafe(overview.samples),
    samples_total: total,
    samples_offset: 0,
    samples_limit: total,
  }
}

function pageSlice(offset: number, limit: number): { samples: unknown[]; offset: number; limit: number; total: number } {
  if (!overview) throw new Error('session not ready')
  const total = overview.samples.length
  const off = Math.max(0, Math.trunc(offset) || 0)
  const lim = Math.max(1, Math.trunc(limit) || DEFAULT_SAMPLE_PAGE_SIZE)
  return {
    samples: jsonSafe(overview.samples.slice(off, off + lim)),
    offset: off,
    limit: lim,
    total,
  }
}

async function runStart(sessionDir: string): Promise<void> {
  dir = sessionDir
  parentPort!.postMessage({ type: 'progress', phase: 'load_session' })
  sessionFP = sessionSourceFingerprint(dir)
  const tLoad0 = performance.now()
  const loaded = loadSession(dir)
  const load_session_ms = performance.now() - tLoad0

  parentPort!.postMessage({ type: 'progress', phase: 'reconstruct' })
  const recTimings: ReconstructTimings = { sample_ids_ms: 0, sample_graphs_ms: 0 }
  const tRec0 = performance.now()
  session = reconstruct(loaded, recTimings)
  const reconstruct_ms = performance.now() - tRec0

  parentPort!.postMessage({ type: 'progress', phase: 'build_overview' })
  const tOv0 = performance.now()
  overview = buildOverview(session)
  const build_overview_ms = performance.now() - tOv0

  probeHealth = buildSessionHealth(session, overview)
  tlsSidecar = summarizeTlsSidecar(session, dir)
  timings = {
    load_session_ms,
    sample_ids_ms: recTimings.sample_ids_ms,
    sample_graphs_ms: recTimings.sample_graphs_ms,
    reconstruct_ms,
    build_overview_ms,
  }
  recordLoadBaseTimings(timings)

  const first = pageSlice(0, DEFAULT_SAMPLE_PAGE_SIZE)
  parentPort!.postMessage({
    type: 'ready',
    sessionFP,
    timings,
    firstPage: first,
    pluginInput: postedPluginInput(),
  })
}

parentPort?.on('message', (msg: Record<string, unknown>) => {
  const type = typeof msg['type'] === 'string' ? msg['type'] : ''
  const id = msg['id']
  const reply = (payload: Record<string, unknown>, transfer?: ArrayBuffer[]): void => {
    if (transfer && transfer.length) parentPort!.postMessage({ type: 'rpc-ok', id, ...payload }, transfer)
    else parentPort!.postMessage({ type: 'rpc-ok', id, ...payload })
  }
  const fail = (err: unknown): void => {
    const error = err instanceof Error ? err.message : String(err)
    parentPort!.postMessage({ type: 'rpc-err', id, error })
  }

  try {
    if (type === 'start') {
      const sessionDir = typeof msg['dir'] === 'string' ? msg['dir'] : ''
      runStart(sessionDir).catch((err) => {
        parentPort!.postMessage({
          type: 'error',
          error: err instanceof Error ? err.message : String(err),
        })
      })
      return
    }
    if (!session || !overview) {
      fail(new Error('session not ready'))
      return
    }
    if (type === 'page') {
      const offset = typeof msg['offset'] === 'number' ? msg['offset'] : 0
      const limit = typeof msg['limit'] === 'number' ? msg['limit'] : DEFAULT_SAMPLE_PAGE_SIZE
      reply({ page: pageSlice(offset, limit) })
      return
    }
    if (type === 'sample') {
      const raw = typeof msg['sample_id'] === 'string' ? msg['sample_id'] : ''
      const sid = parseSampleIdStrict(raw)
      const detail = buildSampleDetail(session, sid)
      const tcpSeries = buildFlowTcpSeries(session, { sample_id: sid })
      const tlsCorr = correlateTlsEvents(session, dir, { sample_id: sid })
      reply({
        sample: jsonSafe({
          ...(detail as unknown as Record<string, unknown>),
          tcp_series: tcpSeries,
          ...(tlsCorr.available ? { tls_correlation: tlsCorr } : {}),
        }),
      })
      return
    }
    if (type === 'tcp') {
      const flow_key = typeof msg['flow_key'] === 'string' ? msg['flow_key'] : undefined
      const sampleRaw = typeof msg['sample_id'] === 'string' ? msg['sample_id'] : undefined
      const sample_id = sampleRaw ? parseSampleIdStrict(sampleRaw) : undefined
      reply({ result: jsonSafe(buildFlowTcpSeries(session, { flow_key, sample_id })) })
      return
    }
    if (type === 'tls') {
      const flow_key = typeof msg['flow_key'] === 'string' ? msg['flow_key'] : undefined
      const sampleRaw = typeof msg['sample_id'] === 'string' ? msg['sample_id'] : undefined
      const sample_id = sampleRaw ? parseSampleIdStrict(sampleRaw) : undefined
      const window_ms = typeof msg['window_ms'] === 'number' ? msg['window_ms'] : undefined
      reply({ result: jsonSafe(correlateTlsEvents(session, dir, { flow_key, sample_id, window_ms })) })
      return
    }
    if (type === 'analyze') {
      const sessionId = typeof msg['session_id'] === 'string' ? msg['session_id'] : ''
      const timeoutMs = typeof msg['timeout_ms'] === 'number' ? msg['timeout_ms'] : undefined
      const analyzers = Array.isArray(msg['analyzers']) ? (msg['analyzers'] as WorkerAnalyzerSpec[]) : []
      runAnalyzersLocal(sessionId, dir, analyzerOverview(), analyzers, timeoutMs)
        .then((out) => reply({ analysis: jsonSafe(out) }))
        .catch(fail)
      return
    }
    if (type === 'posted-export-meta') {
      reply({
        overview: jsonSafe({
          ...postedPluginInput(),
          samples_total: overview.samples.length,
        }),
      })
      return
    }
    if (type === 'export') {
      const sessionId = typeof msg['session_id'] === 'string' ? msg['session_id'] : ''
      const outPath = typeof msg['out_path'] === 'string' ? msg['out_path'] : ''
      const timeoutMs = typeof msg['timeout_ms'] === 'number' ? msg['timeout_ms'] : undefined
      const params = msg['params'] && typeof msg['params'] === 'object' ? (msg['params'] as Record<string, unknown>) : {}
      const exporter = (msg['exporter'] && typeof msg['exporter'] === 'object' ? msg['exporter'] : {}) as WorkerExporterSpec
      const overviewForExport: Record<string, unknown> = {
        ...exportOverview(),
        session_id: sessionId,
        session_dir: dir,
        plugin_insights: Array.isArray(msg['plugin_insights']) ? msg['plugin_insights'] : [],
        plugin_kpis: Array.isArray(msg['plugin_kpis']) ? msg['plugin_kpis'] : [],
        plugin_notes: Array.isArray(msg['plugin_notes']) ? msg['plugin_notes'] : [],
        status: 'ready',
        insights_status: 'ready',
      }
      const input: ExporterInput = {
        action: 'export',
        plugin_id: exporter.plugin_id,
        exporter_id: exporter.exporter_id,
        config: exporter.config ?? {},
        session_id: sessionId,
        session_dir: dir,
        overview: overviewForExport,
        out_path: outPath,
        params,
      }
      runExportLocal(input, exporter, timeoutMs)
        .then((out) =>
          reply({
            ok: out.ok,
            out_path: out.out_path,
            summary: out.summary,
            error: out.error,
            details: out.details,
            is_directory: out.is_directory,
          }),
        )
        .catch(fail)
      return
    }
    if (type === 'pcapng') {
      const redact = msg['redact'] === true
      const key = typeof msg['key'] === 'string' ? msg['key'] : ''
      const { buffer, exportedPackets } = buildPcapngBuffer(session, redact, key)
      const ab = buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength)
      reply({ pcapng: ab, exportedPackets }, [ab])
      return
    }
    fail(new Error(`unknown worker rpc: ${type}`))
  } catch (err) {
    fail(err)
  }
})
