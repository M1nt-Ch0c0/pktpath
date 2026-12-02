// Runs analyzers in the current thread (the open-session worker) against a
// full overview that never leaves this thread.

import { importExternalModule, normalizeAnalyzerOutput } from '../../kernel/external-loader.ts'
import { runAnomalyRadar } from './analyzer-anomaly-radar.ts'
import { runDagReconstruct } from './analyzer-dag-reconstruct.ts'
import type { AnalyzerInput, AnalyzerOutput, WorkerAnalyzerSpec } from './types.ts'

export const DEFAULT_ANALYZER_TIMEOUT_MS = 15_000

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${ms}ms`))
    }, ms)
    promise.then(
      (v) => {
        clearTimeout(timer)
        resolve(v)
      },
      (err: unknown) => {
        clearTimeout(timer)
        reject(err)
      },
    )
  })
}

async function runOne(
  spec: WorkerAnalyzerSpec,
  base: Omit<AnalyzerInput, 'plugin_id' | 'analyzer_id' | 'config'>,
  timeoutMs: number,
): Promise<AnalyzerOutput> {
  const input: AnalyzerInput = {
    ...base,
    plugin_id: spec.plugin_id,
    analyzer_id: spec.analyzer_id,
    config: spec.config ?? {},
  }
  if (spec.plugin_id === 'builtin.analyzer.dag-reconstruct') {
    return runDagReconstruct(input, input.config)
  }
  if (spec.plugin_id === 'builtin.analyzer.anomaly-radar') {
    return runAnomalyRadar(input, input.config)
  }
  const modulePath = typeof spec.module_path === 'string' ? spec.module_path : ''
  if (!modulePath) {
    throw new Error(`analyzer ${spec.plugin_id}/${spec.analyzer_id} has no module_path`)
  }
  const mod = await importExternalModule(modulePath, Date.now())
  if (typeof mod.analyze !== 'function') {
    throw new Error(`external plugin ${spec.plugin_id} exports no analyze()`)
  }
  const raw = await withTimeout(
    Promise.resolve(mod.analyze(input)),
    timeoutMs,
    `analyzer ${spec.plugin_id}/${spec.analyzer_id}`,
  )
  return normalizeAnalyzerOutput(raw, spec.plugin_id, spec.analyzer_id)
}

export async function runAnalyzersLocal(
  sessionId: string,
  sessionDir: string,
  overview: Record<string, unknown>,
  analyzers: WorkerAnalyzerSpec[],
  timeoutMs = DEFAULT_ANALYZER_TIMEOUT_MS,
): Promise<AnalyzerOutput> {
  const insights: AnalyzerOutput['insights'] = []
  const kpis: AnalyzerOutput['kpis'] = []
  const notes: string[] = []
  const base = {
    action: 'analyze' as const,
    session_id: sessionId,
    session_dir: sessionDir,
    overview,
  }
  for (const spec of analyzers) {
    try {
      const res = await withTimeout(
        runOne(spec, base, timeoutMs),
        timeoutMs,
        `analyzer ${spec.plugin_id}/${spec.analyzer_id}`,
      )
      insights.push(...res.insights)
      kpis.push(...res.kpis)
      notes.push(...res.notes)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      notes.push(`[${spec.plugin_id}/${spec.analyzer_id}] 分析失败（已隔离）: ${msg}`)
    }
  }
  return { insights, kpis, notes }
}
