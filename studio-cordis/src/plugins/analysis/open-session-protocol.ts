// Open-protocol copy and paging constants. Persistence (slice 4) is not in this round.

export const DEFAULT_SAMPLE_PAGE_SIZE = 300
export const MAX_SAMPLE_PAGE_SIZE = 300
export const OPEN_STILL_WORKING_MS = 180_000

export type OpenStatus = 'opening' | 'ready' | 'failed'
export type InsightsStatus = 'pending' | 'ready'
export type OpenPhase =
  | 'queued'
  | 'load_session'
  | 'reconstruct'
  | 'build_overview'
  | 'analyzers'
  | 'ready'
  | 'failed'

export function openProgressMessage(opts: {
  status: OpenStatus
  phase?: OpenPhase | string
  elapsedMs: number
  error?: string
}): string {
  if (opts.status === 'failed' || opts.phase === 'failed') {
    return '没打开成'
  }
  if (opts.elapsedMs >= OPEN_STILL_WORKING_MS) {
    return '正在打开，这个会话比较大，还需要一会儿'
  }
  return '正在打开，还需要一会儿'
}
