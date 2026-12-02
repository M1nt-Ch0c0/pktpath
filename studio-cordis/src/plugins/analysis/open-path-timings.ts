export interface OpenPathTimings {
  load_session_ms: number
  sample_ids_ms: number
  sample_graphs_ms: number
  reconstruct_ms: number
  build_overview_ms: number
  json_stringify_ms: number
}

let last: OpenPathTimings | undefined
let pendingStringify = false

export function getLastOpenPathTimings(): OpenPathTimings | undefined {
  return last
}

export function recordLoadBaseTimings(partial: Omit<OpenPathTimings, 'json_stringify_ms'>): void {
  last = { ...partial, json_stringify_ms: last?.json_stringify_ms ?? 0 }
  pendingStringify = true
  // Internal diagnostic only; not shown in the UI.
  console.error(
    'pktpath-open-path-timings ' +
      `load_session_ms=${partial.load_session_ms.toFixed(1)} ` +
      `sample_ids_ms=${partial.sample_ids_ms.toFixed(1)} ` +
      `sample_graphs_ms=${partial.sample_graphs_ms.toFixed(1)} ` +
      `reconstruct_ms=${partial.reconstruct_ms.toFixed(1)} ` +
      `build_overview_ms=${partial.build_overview_ms.toFixed(1)}`,
  )
}

export function noteJsonStringifyMs(ms: number): void {
  if (!pendingStringify) return
  pendingStringify = false
  if (!last) return
  last = { ...last, json_stringify_ms: ms }
  console.error(`pktpath-open-path-timings json_stringify_ms=${ms.toFixed(1)}`)
}

export function stringifyJsonTimed(payload: unknown): string {
  const t0 = performance.now()
  const body = JSON.stringify(payload)
  noteJsonStringifyMs(performance.now() - t0)
  return body
}
