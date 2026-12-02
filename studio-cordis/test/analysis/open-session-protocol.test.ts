import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { CordisHost } from '../../src/kernel/host.ts'
import type { SessionProvider } from '../../src/kernel/types.ts'
import { registerWave1Builtins } from '../../src/plugins/register.ts'
import { startStudioApp } from '../../src/server/app.ts'
import {
  BLOCK_END_MARKER,
  BLOCK_EVENT_BATCH,
  BLOCK_MAGIC,
  DIR_TX,
  END_DROP,
  END_TX_OK,
  EVIDENCE_DIRECT,
  KIND_OBJECT,
  KIND_STEP,
  KIND_SUMMARY,
  OBJ_SKB,
  PROD_CONTROLLER,
  PROD_KERNEL_BPF,
  STAGE_DROP,
  STAGE_ENTRY,
  STAGE_XMIT_START,
  TLV_OBJ_END_REASON,
  TLV_OBJ_SAMPLE_ID,
  TLV_STEP_DIR,
  TLV_STEP_IFINDEX,
  TLV_STEP_STAGE,
  TLV_SUM_DIR,
  TLV_SUM_IFINDEX,
  TLV_SUM_PKT_LEN,
  WIRE_MAJOR,
  WIRE_MINOR,
  WireEvent,
  createAnalysisWave1Builtins,
  encodeBlock,
  encodeEvent,
} from '../../src/plugins/analysis/index.ts'
import type { BlockHeader, Tlv } from '../../src/plugins/analysis/index.ts'
import { DEFAULT_SAMPLE_PAGE_SIZE, MAX_SAMPLE_PAGE_SIZE } from '../../src/plugins/analysis/open-session-protocol.ts'
import { handleSessionRoute } from '../../src/routes/session-routes.ts'
import { createRichSyntheticSessionDir } from './reconstruct-golden.test.ts'

async function fetchJson(url: string, init?: RequestInit): Promise<{ status: number; data: Record<string, unknown> }> {
  const res = await fetch(url, init)
  const data = (await res.json()) as Record<string, unknown>
  return { status: res.status, data }
}

test('open protocol: POST /api/sessions/open returns progress only; overview and health stay on the main thread', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pktpath-open-proto-'))
  const appDir = path.join(tmp, 'app')
  const sessionsRoot = path.join(appDir, 'sessions')
  const webDir = path.join(tmp, 'web')
  fs.mkdirSync(webDir, { recursive: true })
  fs.writeFileSync(path.join(webDir, 'index.html'), '<!doctype html><html><body>ok</body></html>')
  const { dir } = createRichSyntheticSessionDir(tmp)

  const host = new CordisHost({
    appDir,
    sessionsRoot,
    pluginsDir: path.join(appDir, 'plugins'),
    exportsDir: path.join(appDir, 'exports'),
    collectorsDir: path.join(appDir, 'collectors'),
    webDir,
  })
  registerWave1Builtins(host, createAnalysisWave1Builtins())
  await host.start()
  const app = await startStudioApp({
    host,
    listenPort: 0,
    extraRouteHandlers: [handleSessionRoute],
  })

  try {
    const t0 = Date.now()
    const opened = await fetchJson(`${app.url}/api/sessions/open`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: dir }),
    })
    const openMs = Date.now() - t0
    assert.equal(opened.status, 200, JSON.stringify(opened.data))
    assert.equal(opened.data['ok'], true)
    assert.ok(opened.data['id'] || opened.data['session_id'])
    assert.ok(!('overview' in opened.data) || opened.data['overview'] === undefined)
    assert.ok(!Array.isArray(opened.data['plugin_insights']))
    assert.ok(['opening', 'ready'].includes(String(opened.data['status'])))
    assert.equal(typeof opened.data['message'], 'string')
    assert.ok(!String(opened.data['message']).includes('下次会更快'))

    const health = await fetchJson(`${app.url}/api/health`)
    assert.equal(health.status, 200, JSON.stringify(health.data))
    assert.equal(health.data['ok'], true)

    const id = String(opened.data['id'] || opened.data['session_id'])
    const progress = await fetchJson(`${app.url}/api/session/open-progress?id=${encodeURIComponent(id)}`)
    assert.equal(progress.status, 200, JSON.stringify(progress.data))
    assert.ok(['opening', 'ready', 'failed'].includes(String(progress.data['status'])))

    const overview = await fetchJson(`${app.url}/api/session/overview?id=${encodeURIComponent(id)}&wait=true`)
    assert.equal(overview.status, 200, JSON.stringify(overview.data))
    assert.equal(overview.data['status'], 'ready')
    assert.ok(Array.isArray(overview.data['samples']))
    assert.ok((overview.data['samples'] as unknown[]).length > 0)
    assert.ok((overview.data['samples'] as unknown[]).length <= DEFAULT_SAMPLE_PAGE_SIZE)
    assert.equal(typeof overview.data['sample_aggregates'], 'object')
    assert.ok(overview.data['sample_aggregates'])
    assert.ok(!('samples' in (overview.data['sample_aggregates'] as Record<string, unknown>)))
    assert.ok(overview.data['stats'])
    assert.ok(Array.isArray(overview.data['plugin_insights']))
    assert.equal(overview.data['insights_status'], 'ready')

    const page = await fetchJson(
      `${app.url}/api/session/overview?id=${encodeURIComponent(id)}&wait=true&offset=0&limit=1`,
    )
    assert.equal(page.status, 200, JSON.stringify(page.data))
    assert.equal((page.data['samples'] as unknown[]).length, 1)
    assert.ok(Number(page.data['samples_total']) >= 1)

    const poll = await fetchJson(
      `${app.url}/api/session/overview?id=${encodeURIComponent(id)}&wait=false&offset=0&limit=1`,
    )
    assert.equal(poll.status, 200, JSON.stringify(poll.data))
    assert.equal(poll.data['status'], 'ready')

    // Opening itself must not wait for a full reconstruct on the HTTP thread.
    // Small fixtures finish fast; this only guards against a multi-second block.
    assert.ok(openMs < 5000, `open should return promptly, took ${openMs}ms`)
  } finally {
    await app.close()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})


function u8(v: number): Uint8Array {
  return Uint8Array.of(v & 0xff)
}
function u16(v: number): Uint8Array {
  const b = Buffer.alloc(2)
  b.writeUInt16LE(v & 0xffff, 0)
  return new Uint8Array(b)
}
function u32(v: number): Uint8Array {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(v >>> 0, 0)
  return new Uint8Array(b)
}
function u64(v: bigint): Uint8Array {
  const b = Buffer.alloc(8)
  b.writeBigUInt64LE(v, 0)
  return new Uint8Array(b)
}

function makeWireEvent(opts: {
  ts_ns: bigint
  seq: bigint
  kind: number
  site_dict_idx: number
  object_id: bigint
  tlvs: Tlv[]
}): Uint8Array {
  const ev = new WireEvent()
  ev.ts_ns = opts.ts_ns
  ev.seq = opts.seq
  ev.object_id = opts.object_id
  ev.kind = opts.kind
  ev.object_type = OBJ_SKB
  ev.evidence_level = EVIDENCE_DIRECT
  ev.producer_type = PROD_KERNEL_BPF
  ev.cpu = 0
  ev.site_dict_idx = opts.site_dict_idx
  ev.flags = 0
  return encodeEvent(ev, opts.tlvs)
}

function writeManySampleSession(dir: string, total: number, lateDropCount: number): { lateDropIds: string[] } {
  fs.mkdirSync(dir, { recursive: true })
  const manifest = {
    schema_version: 2,
    session_uuid: '35000000-0000-0000-0000-000000000000',
    scope: 'tc-egress',
    mode: 'oneshot',
    sample_rate: '1/1',
  }
  const dict = {
    sites: [
      { id: 1, name: 'tcp_transmit_skb', symbol: 'tcp_transmit_skb', stage: STAGE_ENTRY },
      { id: 2, name: 'dev_hard_start_xmit', symbol: 'dev_hard_start_xmit', stage: STAGE_XMIT_START },
      { id: 3, name: 'kfree_skb', symbol: 'kfree_skb', stage: STAGE_DROP },
    ],
  }
  fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2))
  fs.writeFileSync(path.join(dir, 'dict.json'), JSON.stringify(dict, null, 2))
  const baseTs = 1_732_700_000_000_000_000n
  const events: Uint8Array[] = []
  let seq = 1n
  const lateDropIds: string[] = []
  const dropFrom = total - lateDropCount + 1
  for (let i = 1; i <= total; i++) {
    const oid = BigInt(i)
    const sid = BigInt(i)
    const isDrop = i >= dropFrom
    const ts = baseTs + BigInt(i) * 10_000n
    events.push(
      makeWireEvent({
        ts_ns: ts,
        seq: seq++,
        kind: KIND_OBJECT,
        site_dict_idx: isDrop ? 3 : 1,
        object_id: oid,
        tlvs: [
          { tag: TLV_OBJ_SAMPLE_ID, val: u64(sid) },
          { tag: TLV_OBJ_END_REASON, val: u16(isDrop ? END_DROP : END_TX_OK) },
        ],
      }),
    )
    events.push(
      makeWireEvent({
        ts_ns: ts + 100n,
        seq: seq++,
        kind: KIND_SUMMARY,
        site_dict_idx: 1,
        object_id: oid,
        tlvs: [
          { tag: TLV_SUM_IFINDEX, val: u32(2) },
          { tag: TLV_SUM_DIR, val: u8(DIR_TX) },
          { tag: TLV_SUM_PKT_LEN, val: u32(1400) },
        ],
      }),
    )
    events.push(
      makeWireEvent({
        ts_ns: ts + 1_000n,
        seq: seq++,
        kind: KIND_STEP,
        site_dict_idx: 1,
        object_id: oid,
        tlvs: [
          { tag: TLV_STEP_STAGE, val: u8(STAGE_ENTRY) },
          { tag: TLV_STEP_IFINDEX, val: u32(2) },
          { tag: TLV_STEP_DIR, val: u8(DIR_TX) },
        ],
      }),
    )
    events.push(
      makeWireEvent({
        ts_ns: ts + (isDrop ? 20_000_000n : 2_000n),
        seq: seq++,
        kind: KIND_STEP,
        site_dict_idx: isDrop ? 3 : 2,
        object_id: oid,
        tlvs: [
          { tag: TLV_STEP_STAGE, val: u8(isDrop ? STAGE_DROP : STAGE_XMIT_START) },
          { tag: TLV_STEP_IFINDEX, val: u32(2) },
          { tag: TLV_STEP_DIR, val: u8(DIR_TX) },
        ],
      }),
    )
    if (isDrop) lateDropIds.push(String(i))
  }
  const sessionUuid = new Uint8Array(16)
  sessionUuid[0] = 0x35
  const hdr: BlockHeader = {
    magic: BLOCK_MAGIC,
    major: WIRE_MAJOR,
    minor: WIRE_MINOR,
    block_type: BLOCK_EVENT_BATCH,
    producer_type: PROD_KERNEL_BPF,
    block_no: 1,
    flags: 0,
    reserved: 0,
    session_uuid: sessionUuid,
    min_ts_ns: baseTs,
    max_ts_ns: baseTs + BigInt(total) * 10_000n + 20_000_000n,
  }
  const batch = encodeBlock(hdr, Buffer.concat(events))
  const end = encodeBlock(
    { ...hdr, block_type: BLOCK_END_MARKER, producer_type: PROD_CONTROLLER, block_no: 2 },
    new Uint8Array(0),
  )
  fs.writeFileSync(path.join(dir, 'events-0001.pktb'), Buffer.concat([batch, end]))
  return { lateDropIds }
}

test('open protocol: default overview and plugin input do not return the full samples list to the main thread', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pktpath-open-no-full-list-'))
  const appDir = path.join(tmp, 'app')
  const sessionsRoot = path.join(appDir, 'sessions')
  const webDir = path.join(tmp, 'web')
  fs.mkdirSync(webDir, { recursive: true })
  fs.writeFileSync(path.join(webDir, 'index.html'), '<!doctype html><html><body>ok</body></html>')
  const dir = path.join(tmp, 'session-350')
  const total = 350
  const { lateDropIds } = writeManySampleSession(dir, total, 10)

  const pluginsDir = path.join(appDir, 'plugins')
  const qtDir = path.join(pluginsDir, 'community.queue-tail')
  fs.mkdirSync(qtDir, { recursive: true })
  fs.writeFileSync(
    path.join(qtDir, 'manifest.json'),
    JSON.stringify({
      id: 'community.queue-tail',
      name: '队列尾延迟与数据覆盖分析',
      version: '0.1.0',
      entrypoint: { module: 'analyze.mjs' },
      analyzers: [{ id: 'community.queue-tail.summary', name: '外部JS队列尾延迟' }],
    }),
  )
  const exampleAnalyze = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../../plugins/examples/queue-tail-analyzer/analyze.mjs',
  )
  fs.copyFileSync(exampleAnalyze, path.join(qtDir, 'analyze.mjs'))

  const slaDir = path.join(pluginsDir, 'example.sla-auditor')
  fs.mkdirSync(slaDir, { recursive: true })
  fs.writeFileSync(
    path.join(slaDir, 'manifest.json'),
    JSON.stringify({
      id: 'example.sla-auditor',
      name: 'SLA 时延达标审计外部插件包',
      version: '2.0.0',
      entrypoint: { module: 'analyze.mjs' },
      analyzers: [{ id: 'example.sla-auditor.analyze', name: 'SLA 达标审计分析器' }],
      exporters: [{ id: 'example.sla-auditor.export-md', name: 'SLA 审计报告导出器', default_ext: '.md' }],
    }),
  )
  const exampleHook = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../../plugins/examples/hello-ext-bundle/hook.py',
  )
  fs.copyFileSync(exampleHook, path.join(slaDir, 'hook.py'))
  fs.writeFileSync(
    path.join(slaDir, 'analyze.mjs'),
    `import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export async function analyze(input) {
  const hook = path.join(path.dirname(fileURLToPath(import.meta.url)), 'hook.py')
  const req = {
    action: 'analyze',
    overview: input.overview,
    config: input.config || {},
    session_id: input.session_id,
    plugin_id: 'example.sla-auditor',
    analyzer_id: 'example.sla-auditor.analyze',
  }
  const r = spawnSync('python3', [hook], {
    input: JSON.stringify(req),
    encoding: 'utf8',
    timeout: 15000,
  })
  if (r.status !== 0) {
    throw new Error((r.stderr || r.stdout || 'hook.py failed').trim())
  }
  return JSON.parse(r.stdout)
}

export async function exportSession(input) {
  const hook = path.join(path.dirname(fileURLToPath(import.meta.url)), 'hook.py')
  const req = {
    action: 'export',
    overview: input.overview,
    config: input.config || {},
    session_id: input.session_id,
    out_path: input.out_path,
  }
  const r = spawnSync('python3', [hook], {
    input: JSON.stringify(req),
    encoding: 'utf8',
    timeout: 15000,
  })
  if (r.status !== 0) {
    throw new Error((r.stderr || r.stdout || 'hook.py failed').trim())
  }
  return JSON.parse(r.stdout)
}
`,
  )

  const host = new CordisHost({
    appDir,
    sessionsRoot,
    pluginsDir,
    exportsDir: path.join(appDir, 'exports'),
    collectorsDir: path.join(appDir, 'collectors'),
    webDir,
  })
  registerWave1Builtins(host, createAnalysisWave1Builtins())
  await host.start()
  const app = await startStudioApp({
    host,
    listenPort: 0,
    extraRouteHandlers: [handleSessionRoute],
  })

  try {
    const opened = await fetchJson(`${app.url}/api/sessions/open`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: dir }),
    })
    assert.equal(opened.status, 200, JSON.stringify(opened.data))
    const id = String(opened.data['id'] || opened.data['session_id'])

    const overview = await fetchJson(`${app.url}/api/session/overview?id=${encodeURIComponent(id)}&wait=true`)
    assert.equal(overview.status, 200, JSON.stringify(overview.data))
    assert.equal(overview.data['status'], 'ready')
    const samples = overview.data['samples'] as unknown[]
    assert.ok(Array.isArray(samples))
    assert.equal(samples.length, DEFAULT_SAMPLE_PAGE_SIZE)
    assert.equal(Number(overview.data['samples_total']), total)
    const agg = overview.data['sample_aggregates'] as Record<string, unknown>
    assert.equal(typeof agg, 'object')
    assert.ok(agg)
    assert.equal(agg['total'], total)
    assert.ok(!('samples' in agg))
    assert.ok(!('sojourn_us' in agg), 'full sojourn_us array must stay in the worker')
    assert.ok(!Array.isArray(overview.data['plugin_input_samples']))
    const pageIds = new Set(
      samples
        .filter((row) => typeof row === 'object' && row !== null && 'sample_id' in row)
        .map((row) => String((row as Record<string, unknown>)['sample_id'])),
    )
    for (const dropId of lateDropIds) {
      assert.equal(pageIds.has(dropId), false, `late drop ${dropId} must not leak onto the default first page`)
    }
    const dropIds = Array.isArray(agg['drop_sample_ids']) ? (agg['drop_sample_ids'] as unknown[]).map(String) : []
    assert.ok(dropIds.length > 0, 'aggregates must keep late DROP ids for analysis')
    for (const dropId of lateDropIds.slice(0, 8)) {
      assert.ok(dropIds.includes(dropId), `aggregate drop ids missing ${dropId}`)
    }
    const insights = Array.isArray(overview.data['plugin_insights'])
      ? (overview.data['plugin_insights'] as Array<Record<string, unknown>>)
      : []
    const insightText = insights
      .map((row) => `${row['title'] ?? ''} ${row['summary'] ?? ''} ${row['body'] ?? ''}`)
      .join('\n')
    assert.ok(/丢包|DROP/i.test(insightText), `insights should see late drops from aggregates, got: ${insightText}`)
    assert.ok(
      insightText.includes(`${total}个样本`),
      `queue-tail example plugin should see all ${total} samples in the worker, got: ${insightText}`,
    )
    assert.ok(
      insightText.includes(`共审计 ${total} 个样本`),
      `hello-ext hook.py should see all ${total} samples in the worker, got: ${insightText}`,
    )

    const sp = host.getService<SessionProvider>('session.provider')
    assert.ok(sp, 'session.provider must be registered')
    const exported = await sp.getSessionForExport(id)
    assert.ok(
      !Array.isArray(exported.overview['samples']),
      'getSessionForExport must not copy the full samples list back to the main thread',
    )
    assert.equal(Number(exported.overview['samples_total'] ?? 0), total)

    const exp = await host.runExport({
      exporter_id: 'builtin.exporter.csv-report',
      session_id: id,
    })
    assert.equal(exp.ok, true, exp.error ?? exp.summary)
    assert.match(String(exp.summary), new RegExp(`共 ${total} 条`))
    const csvLines = fs.readFileSync(exp.out_path, 'utf8').trimEnd().split('\n')
    assert.equal(csvLines.length, total + 1, `csv should keep all ${total} sample rows plus header`)

    const slaExp = await host.runExport({
      exporter_id: 'example.sla-auditor.export-md',
      session_id: id,
      out_path: path.join(appDir, 'exports', 'sla.md'),
    })
    assert.equal(slaExp.ok, true, slaExp.error ?? slaExp.summary)
    const slaMd = fs.readFileSync(slaExp.out_path, 'utf8')
    assert.ok(slaMd.includes(`总样本数: **${total}**`), `hello-ext report should keep all samples, got: ${slaMd.slice(0, 400)}`)

    const truncated = await host.runExport({
      exporter_id: 'builtin.exporter.csv-report',
      session_id: id,
      out_path: path.join(appDir, 'exports', 'truncated.csv'),
      params: { max_rows: DEFAULT_SAMPLE_PAGE_SIZE },
    })
    assert.equal(truncated.ok, true, truncated.error ?? truncated.summary)
    assert.match(
      String(truncated.summary),
      new RegExp(`其中 ${DEFAULT_SAMPLE_PAGE_SIZE} 条，共 ${total} 条`),
    )
    const truncatedLines = fs.readFileSync(truncated.out_path, 'utf8').trimEnd().split('\n')
    assert.equal(truncatedLines.length, DEFAULT_SAMPLE_PAGE_SIZE + 1)

    const oversized = await fetchJson(
      `${app.url}/api/session/overview?id=${encodeURIComponent(id)}&wait=true&offset=0&limit=10000`,
    )
    assert.equal(oversized.status, 200, JSON.stringify(oversized.data))
    assert.equal((oversized.data['samples'] as unknown[]).length, MAX_SAMPLE_PAGE_SIZE)
    assert.equal(Number(oversized.data['samples_total']), total)
  } finally {
    await app.close()
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
