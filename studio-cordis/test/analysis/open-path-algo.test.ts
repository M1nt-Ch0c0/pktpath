import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import {
  getLastOpenPathTimings,
  stringifyJsonTimed,
} from '../../src/plugins/analysis/open-path-timings.ts'
import type { ObjectNode, Relation } from '../../src/plugins/analysis/reconstruct/model.ts'
import {
  propagateSampleIds,
  reconstruct,
  relationsForSample,
  type ReconstructTimings,
} from '../../src/plugins/analysis/reconstruct/model.ts'
import { SessionStore } from '../../src/plugins/analysis/session-store.ts'
import { loadSession } from '../../src/plugins/analysis/wire/wire.ts'
import { REL_SPAN_MAP } from '../../src/plugins/analysis/wire/consts.ts'
import { createRichSyntheticSessionDir } from './reconstruct-golden.test.ts'

const REL_FORWARD = 1

function stubObject(id: bigint, sample?: bigint): ObjectNode {
  return {
    object_id: id,
    object_type: 0,
    sample_ids: sample !== undefined ? new Set([sample]) : new Set(),
    primary_sample_id: sample ?? 0n,
    object_events: [],
    steps: [],
    summaries: [],
    visits: [],
    calls: [],
    outgoing: [],
    incoming: [],
    explicit_end_reason: 0,
    effective_end_reason: 0,
    unknown_must: [],
    unknown_optional: [],
    successor_truncated: false,
    unknown_predecessors: false,
    identity_conflict: false,
    attr: {},
    first_ts_ns: 0n,
    last_ts_ns: 0n,
  }
}

function stubRel(src: bigint, dst: bigint, relType: number): Relation {
  return {
    event: {} as Relation['event'],
    op_id: 0n,
    rel_type: relType,
    rel_type_name: relType === REL_SPAN_MAP ? 'SPAN_MAP' : 'FORWARD',
    src_object_id: src,
    dst_object_id: dst,
    rel_flags: 0n,
    successor_truncated: false,
    unknown_predecessors: false,
    ts_ns: 0n,
  }
}

function attach(objects: Map<bigint, ObjectNode>, rel: Relation): void {
  objects.get(rel.src_object_id)?.outgoing.push(rel)
  objects.get(rel.dst_object_id)?.incoming.push(rel)
}

/** Previous `while (changed)` full-table scan; kept as the equivalence oracle. */
function propagateSampleIdsLegacy(s: {
  objects: Map<bigint, ObjectNode>
  relations: Relation[]
}): void {
  const minKey = (set: Set<bigint>): bigint => {
    let mn: bigint | undefined
    for (const k of set) {
      if (mn === undefined || k < mn) mn = k
    }
    return mn ?? 0n
  }
  let changed = true
  while (changed) {
    changed = false
    for (const rel of s.relations) {
      const src = s.objects.get(rel.src_object_id)
      const dst = s.objects.get(rel.dst_object_id)
      if (!src || !dst) continue
      const before = dst.sample_ids.size
      for (const k of src.sample_ids) dst.sample_ids.add(k)
      if (dst.sample_ids.size !== before) {
        if (dst.primary_sample_id === 0n) dst.primary_sample_id = minKey(dst.sample_ids)
        changed = true
      }
      if (src.sample_ids.size === 0 && dst.sample_ids.size > 0 && rel.rel_type === REL_SPAN_MAP) {
        for (const k of dst.sample_ids) src.sample_ids.add(k)
        src.primary_sample_id = minKey(src.sample_ids)
        changed = true
      }
    }
  }
}

function snapshotIds(objects: Map<bigint, ObjectNode>): Map<bigint, { ids: bigint[]; primary: bigint }> {
  const out = new Map<bigint, { ids: bigint[]; primary: bigint }>()
  for (const [oid, obj] of objects) {
    out.set(oid, { ids: [...obj.sample_ids].sort(), primary: obj.primary_sample_id })
  }
  return out
}

function cloneGraph(
  objectOrder: bigint[],
  samples: Map<bigint, bigint | undefined>,
  rels: Relation[],
): { objects: Map<bigint, ObjectNode>; object_order: bigint[]; relations: Relation[] } {
  const objects = new Map<bigint, ObjectNode>()
  for (const oid of objectOrder) objects.set(oid, stubObject(oid, samples.get(oid)))
  const relations = rels.map((r) => stubRel(r.src_object_id, r.dst_object_id, r.rel_type))
  for (const r of relations) attach(objects, r)
  return { objects, object_order: [...objectOrder], relations }
}

function makeHostPaths(tmpRoot: string) {
  return {
    appDir: path.join(tmpRoot, 'app'),
    sessionsRoot: tmpRoot,
    pluginsDir: path.join(tmpRoot, 'plugins'),
    exportsDir: path.join(tmpRoot, 'exports'),
    collectorsDir: path.join(tmpRoot, 'collectors'),
    webDir: path.join(tmpRoot, 'web'),
  }
}

test('propagateSampleIds matches the legacy scan on chains, joins, and SPAN_MAP empty-src', () => {
  const objectOrder = [1n, 2n, 3n, 4n, 5n, 6n]
  const samples = new Map<bigint, bigint | undefined>([
    [1n, 10n],
    [2n, undefined],
    [3n, undefined],
    [4n, 20n],
    [5n, undefined],
    [6n, undefined],
  ])
  const rels = [
    stubRel(1n, 2n, REL_FORWARD),
    stubRel(2n, 3n, REL_FORWARD),
    stubRel(4n, 3n, REL_FORWARD),
    stubRel(6n, 5n, REL_SPAN_MAP), // src 6 empty; dst 5 will get ids from 3 after 3→5
    stubRel(3n, 5n, REL_FORWARD),
  ]
  const legacy = cloneGraph(objectOrder, samples, rels)
  const next = cloneGraph(objectOrder, samples, rels)
  propagateSampleIdsLegacy(legacy)
  propagateSampleIds(next)
  assert.deepEqual(snapshotIds(next.objects), snapshotIds(legacy.objects))
  assert.deepEqual([...next.objects.get(6n)!.sample_ids].sort(), [10n, 20n])
  assert.equal(next.objects.get(6n)!.primary_sample_id, 10n)
})

test('relationsForSample matches a full-table filter and keeps relation order', () => {
  const objectOrder = [1n, 2n, 3n, 4n]
  const objects = new Map<bigint, ObjectNode>()
  for (const oid of objectOrder) objects.set(oid, stubObject(oid))
  const relations = [
    stubRel(1n, 2n, REL_FORWARD),
    stubRel(3n, 4n, REL_FORWARD),
    stubRel(2n, 4n, REL_FORWARD),
    stubRel(1n, 3n, REL_FORWARD),
  ]
  for (const r of relations) attach(objects, r)
  const relSeq = new Map<Relation, number>()
  relations.forEach((r, i) => relSeq.set(r, i))

  const objList = [1n, 2n]
  const sidSet = new Set(objList)
  const got = relationsForSample(objList, sidSet, objects, relSeq)
  const expect = relations.filter((r) => sidSet.has(r.src_object_id) || sidSet.has(r.dst_object_id))
  assert.deepEqual(
    got.map((r) => `${r.src_object_id}->${r.dst_object_id}`),
    expect.map((r) => `${r.src_object_id}->${r.dst_object_id}`),
  )
  // sample {1,2} includes 1→2, 2→4, 1→3 (not 3→4), in original order
  assert.deepEqual(
    got.map((r) => `${r.src_object_id}->${r.dst_object_id}`),
    ['1->2', '2->4', '1->3'],
  )
})

test('dense relation graph: worklist matches legacy sets; timings are recorded', () => {
  const n = 800
  const objectOrder: bigint[] = []
  const samples = new Map<bigint, bigint | undefined>()
  const rels: Relation[] = []
  for (let i = 1; i <= n; i++) {
    const id = BigInt(i)
    objectOrder.push(id)
    samples.set(id, i === 1 ? 99n : undefined)
    if (i > 1) rels.push(stubRel(BigInt(i - 1), id, REL_FORWARD))
  }
  // Cross edges and a SPAN_MAP empty-src tail (object 0 is not used; n+1 maps onto last)
  const tail = BigInt(n + 1)
  objectOrder.push(tail)
  samples.set(tail, undefined)
  rels.push(stubRel(tail, BigInt(n), REL_SPAN_MAP))
  for (let i = 1; i <= n; i += 17) {
    const dst = i + 50
    if (dst <= n) rels.push(stubRel(BigInt(i), BigInt(dst), REL_FORWARD))
  }

  const legacy = cloneGraph(objectOrder, samples, rels)
  const next = cloneGraph(objectOrder, samples, rels)
  const tOld0 = performance.now()
  propagateSampleIdsLegacy(legacy)
  const legacyMs = performance.now() - tOld0
  const tNew0 = performance.now()
  propagateSampleIds(next)
  const worklistMs = performance.now() - tNew0
  const legacySnap = snapshotIds(legacy.objects)
  const nextSnap = snapshotIds(next.objects)
  for (const [oid, got] of nextSnap) {
    const exp = legacySnap.get(oid)!
    assert.deepEqual(got.ids, exp.ids, `sample_ids mismatch at object ${oid}`)
  }
  assert.deepEqual([...next.objects.get(tail)!.sample_ids], [99n])
  // Dense fixture is a correctness case, not a performance gate; just keep both times finite.
  assert.ok(legacyMs >= 0 && worklistMs >= 0)

  const relSeq = new Map<Relation, number>()
  next.relations.forEach((r, i) => relSeq.set(r, i))
  const mid = [BigInt(Math.floor(n / 2)), BigInt(Math.floor(n / 2) + 1)]
  const sidSet = new Set(mid)
  const got = relationsForSample(mid, sidSet, next.objects, relSeq)
  const expect = next.relations.filter((r) => sidSet.has(r.src_object_id) || sidSet.has(r.dst_object_id))
  assert.equal(got.length, expect.length)
  assert.deepEqual(
    got.map((r) => `${r.src_object_id}->${r.dst_object_id}`),
    expect.map((r) => `${r.src_object_id}->${r.dst_object_id}`),
  )
})

test('reconstruct records sample_ids and sample_graphs timings; loadBase records all open-path buckets', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pktpath-open-path-'))
  try {
    const { dir } = createRichSyntheticSessionDir(tmp)
    const recTimings: ReconstructTimings = { sample_ids_ms: 0, sample_graphs_ms: 0 }
    const session = reconstruct(loadSession(dir), recTimings)
    assert.ok(session.sample_order.length > 0)
    assert.ok(recTimings.sample_ids_ms >= 0)
    assert.ok(recTimings.sample_graphs_ms >= 0)

    const store = new SessionStore(makeHostPaths(tmp))
    try {
      const opened = await store.openSession(dir)
      const overview = await store.getOverview(String(opened.id || opened.session_id), { wait: true })
      stringifyJsonTimed({ ok: true, ...overview })
      const t = getLastOpenPathTimings()
      assert.ok(t, 'loadBase should record open-path timings')
      for (const key of [
        'load_session_ms',
        'sample_ids_ms',
        'sample_graphs_ms',
        'reconstruct_ms',
        'build_overview_ms',
        'json_stringify_ms',
      ] as const) {
        assert.equal(typeof t[key], 'number', key)
        assert.ok(t[key] >= 0, key)
      }
    } finally {
      store.close()
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
