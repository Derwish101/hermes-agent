import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { access, readFile } from 'node:fs/promises'
import path from 'node:path'
import { promisify } from 'node:util'

const execute = promisify(execFile)

export interface ManagedUpdateRequest {
  accepted: true
  run_id: string
  phase: string
  coalesced: boolean
  state_file: string
  deadline: number
}

/** The Python adapter owns descriptor validation for both CLI and Desktop. */
export async function managedUpdateCommand(
  installRoot: string,
  invoke = execute
): Promise<[string, string] | null> {
  try {
    await access(path.join(installRoot, '.git'))
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw error
    }

    try {
      await access(path.join(installRoot, '.hermes-managed-update.json'))
    } catch (descriptorError) {
      if ((descriptorError as NodeJS.ErrnoException).code === 'ENOENT') {
        return null
      }

      throw descriptorError
    }

    throw new Error('Managed installation is missing its Git metadata')
  }

  let managed: string

  try {
    const result = await invoke('git', ['-C', installRoot, 'config', '--local', '--get', 'hermes.managedUpdater'], { timeout: 10_000 })
    managed = String(result.stdout).trim()
  } catch (error) {
    if ((error as { code?: number }).code === 1) {
      return null
    }

    throw error
  }

  if (managed !== 'true') {
    throw new Error('Cannot determine the managed update configuration')
  }

  const config = JSON.parse(await readFile(path.join(installRoot, '.hermes-managed-update.json'), 'utf8'))

  if (config.schema_version !== 1 || path.resolve(config.install_root) !== path.resolve(installRoot) ||
      !Array.isArray(config.command) || config.command.length !== 2 ||
      !config.command.every((part: unknown) => typeof part === 'string' && path.isAbsolute(part)) ||
      !config.files || !config.files[config.command[1]]) {
    throw new Error('Managed updater does not match this installation')
  }

  for (const [filename, expected] of Object.entries(config.files)) {
    if (!path.isAbsolute(filename) || createHash('sha256').update(await readFile(filename)).digest('hex') !== expected) {
      throw new Error('Managed updater files have changed; qualification is required')
    }
  }

  return config.command
}

export async function requestManagedLocalUpdate(
  installRoot: string,
  invoke = execute
): Promise<ManagedUpdateRequest | null> {
  const command = await managedUpdateCommand(installRoot, invoke)

  if (!command) {
    return null
  }

  const result = await invoke(command[0], [command[1], '--request', '--source', 'desktop', '--json'], {
    cwd: installRoot,
    timeout: 30_000
  })

  const request = JSON.parse(String(result.stdout))

  if (request.accepted !== true || typeof request.run_id !== 'string' || !request.run_id) {
    throw new Error(request.error || 'Managed updater did not acknowledge the request')
  }

  return request
}

export interface ManagedDesktopState {
  blocked: boolean
  run_id?: string
  phase: string
  terminal?: boolean
  ok?: boolean
  message?: string
  deadline?: number
}

export async function readManagedDesktopState(installRoot: string): Promise<ManagedDesktopState | null> {
  const command = await managedUpdateCommand(installRoot)

  if (!command) {
    return null
  }

  const result = await execute(command[0], [command[1], '--desktop-state'], { cwd: installRoot, timeout: 10_000 })
  const state = JSON.parse(String(result.stdout))

  if (state.managed !== true || typeof state.blocked !== 'boolean' || typeof state.phase !== 'string') {
    throw new Error('Managed updater returned no authoritative startup state')
  }

  return state
}

export async function waitForManagedClearance(
  installRoot: string,
  progress: (state: ManagedDesktopState) => Promise<void>,
  signal?: AbortSignal
): Promise<ManagedDesktopState | null> {
  while (!signal?.aborted) {
    const state = await readManagedDesktopState(installRoot)

    if (!state || !state.blocked) {
      return state
    }

    if (state.phase === 'recovery_failed') {
      throw new Error(state.message || 'Hermes update recovery requires attention')
    }

    await progress(state)
    await new Promise(resolve => setTimeout(resolve, 2000))
  }

  throw new Error('Managed update wait cancelled')
}

export async function waitForManagedUpdate(
  request: ManagedUpdateRequest,
  progress: (state: { phase: string; message?: string }) => void
): Promise<{ ok: boolean; message: string }> {
  while (Date.now() < request.deadline * 1000 + 120_000) {
    const state = JSON.parse(await readFile(request.state_file, 'utf8'))

    if (state.run_id !== request.run_id) {
      throw new Error('Update status belongs to a different request')
    }

    progress(state)

    if (state.terminal) {
      return { ok: state.ok === true, message: state.message || state.error || state.phase }
    }

    await new Promise(resolve => setTimeout(resolve, 2000))
  }

  throw new Error('Update deadline exceeded; consult the worker recovery status')
}
