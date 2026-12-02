// Runs a single exporter in the current thread (the open-session worker)
// against a full overview that never leaves this thread. Only the written
// path and summary are posted back.

import { importExternalModule, normalizeExporterOutput } from '../../kernel/external-loader.ts'
import { runCsvReport } from './exporter-csv-report.ts'
import { runPcapngExport } from './exporter-pcapng.ts'
import { runRedactExport } from './exporter-redact.ts'
import type { ExporterInput, ExporterOutput, WorkerExporterSpec } from './types.ts'

export const DEFAULT_EXPORT_TIMEOUT_MS = 30_000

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

function cfgMaxRows(cfg: Record<string, unknown>): number {
  return typeof cfg['max_rows'] === 'number' && Number.isFinite(cfg['max_rows']) ? Math.trunc(cfg['max_rows']) : 0
}

export async function runExportLocal(
  input: ExporterInput,
  spec: WorkerExporterSpec,
  timeoutMs = DEFAULT_EXPORT_TIMEOUT_MS,
): Promise<ExporterOutput> {
  const exportsDir = spec.exports_dir
  const cfg = spec.config ?? {}
  const run = async (): Promise<ExporterOutput> => {
    if (spec.plugin_id === 'builtin.exporter.csv-report') {
      return runCsvReport(input, {
        format: cfg['format'] === 'markdown' ? 'markdown' : 'csv',
        max_rows: cfgMaxRows(cfg),
        exportsDir,
      })
    }
    if (spec.plugin_id === 'builtin.exporter.pcapng') {
      return runPcapngExport(input, {
        redact_by_default: cfg['redact_by_default'] === true,
        default_key: typeof cfg['default_key'] === 'string' ? cfg['default_key'].trim() : '',
        exportsDir,
      })
    }
    if (spec.plugin_id === 'builtin.exporter.redact') {
      return runRedactExport(input, {
        default_key: typeof cfg['default_key'] === 'string' ? cfg['default_key'].trim() : '',
        exportsDir,
      })
    }
    const modulePath = typeof spec.module_path === 'string' ? spec.module_path : ''
    if (!modulePath) {
      throw new Error(`exporter ${spec.plugin_id}/${spec.exporter_id} has no module_path`)
    }
    const mod = await importExternalModule(modulePath, Date.now())
    if (typeof mod.exportSession !== 'function') {
      throw new Error(`external plugin ${spec.plugin_id} exports no exportSession()`)
    }
    const raw = await mod.exportSession(input)
    return normalizeExporterOutput(raw, input.out_path)
  }
  return withTimeout(run(), timeoutMs, `exporter ${spec.plugin_id}/${spec.exporter_id}`)
}
