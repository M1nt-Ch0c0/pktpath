import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import test from 'node:test'

const workerPath = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../src/plugins/analysis/open-session-worker.ts',
)

test('importing the open-session worker as a module does not throw', async () => {
  const mod = await import(pathToFileURL(workerPath).href)
  assert.equal(typeof mod, 'object')
})

test('starting the open-session worker as a main-thread script is rejected', () => {
  const result = spawnSync(process.execPath, [workerPath], {
    encoding: 'utf8',
    timeout: 10_000,
  })
  assert.notEqual(result.status, 0)
  assert.match(
    `${result.stderr}\n${result.stdout}`,
    /open-session-worker must run as a worker thread/,
  )
})
