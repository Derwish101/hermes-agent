import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { promisify } from 'node:util'

import { afterEach, expect, it } from 'vitest'

import { readManagedDesktopState, requestManagedLocalUpdate, waitForManagedClearance, waitForManagedUpdate } from './managed-local-update'

const execute = promisify(execFile)
const roots: string[] = []
afterEach(async () => { await Promise.all(roots.splice(0).map(root => rm(root, { recursive: true, force: true }))) })

it('keeps the stock path only for an unmanaged install and refuses a broken managed adapter', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'managed-update-'))
  roots.push(root)
  await execute('git', ['init', root])
  expect(await requestManagedLocalUpdate(root)).toBeNull()
  await execute('git', ['-C', root, 'config', 'hermes.managedUpdater', 'true'])
  await expect(requestManagedLocalUpdate(root)).rejects.toThrow()
})

it('accepts only the correlated terminal worker outcome', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'managed-update-'))
  roots.push(root)
  const state = path.join(root, 'state.json')
  const request = { accepted: true as const, run_id: 'current', phase: 'queued', coalesced: false, state_file: state, deadline: Date.now() / 1000 + 60 }
  await writeFile(state, JSON.stringify({ run_id: 'other', terminal: true, ok: true }))
  await expect(waitForManagedUpdate(request, () => {})).rejects.toThrow('different request')
  await writeFile(state, JSON.stringify({ run_id: 'current', terminal: true, phase: 'verified', ok: true }))
  expect(await waitForManagedUpdate(request, () => {})).toEqual({ ok: true, message: 'verified' })
})

it('uses the independent worker without an installed Python and waits across maintenance', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'managed-update-'))
  roots.push(root)
  await execute('git', ['init', root])
  await execute('git', ['-C', root, 'config', 'hermes.managedUpdater', 'true'])
  const worker = path.join(root, 'worker.cjs')
  const stateFile = path.join(root, 'state.json')

  const source = `const fs = require('node:fs');
const state = JSON.parse(fs.readFileSync(${JSON.stringify(stateFile)}, 'utf8'));
console.log(JSON.stringify(process.argv.includes('--request') ? {accepted:true,run_id:'real-worker'} : state));`

  await writeFile(worker, source)
  await writeFile(path.join(root, '.hermes-managed-update.json'), JSON.stringify({
    schema_version: 1, install_root: root, command: [process.execPath, worker],
    files: { [worker]: createHash('sha256').update(source).digest('hex') }
  }))
  await writeFile(stateFile, JSON.stringify({ managed: true, blocked: true, phase: 'installing', run_id: 'real-worker' }))
  expect((await requestManagedLocalUpdate(root))?.run_id).toBe('real-worker')
  let waited = false

  const result = await waitForManagedClearance(root, async () => {
    waited = true
    await writeFile(stateFile, JSON.stringify({ managed: true, blocked: false, phase: 'verifying', run_id: 'real-worker' }))
  })

  expect(waited).toBe(true)
  expect(result?.phase).toBe('verifying')
  await writeFile(worker, 'throw new Error("unqualified worker executed")')
  await expect(readManagedDesktopState(root)).rejects.toThrow('changed')
})

it('leaves first-install startup available before a checkout exists', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'managed-update-'))
  roots.push(root)
  expect(await readManagedDesktopState(path.join(root, 'not-installed-yet'))).toBeNull()
})
