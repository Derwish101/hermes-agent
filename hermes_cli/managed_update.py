"""Installation-scoped handoff to a separately supervised update worker.

The git-local opt-in survives branch changes and applies to every profile.
Once enabled, missing or invalid configuration is an error, never a stock update.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def managed_install(repo: Path) -> dict | None:
    probe = subprocess.run(
        ['git', '-C', str(repo), 'config', '--local', '--get', 'hermes.managedUpdater'],
        capture_output=True, text=True, timeout=10,
    )
    if probe.returncode == 1:
        return None
    if probe.returncode != 0 or probe.stdout.strip() != 'true':
        raise RuntimeError('Cannot determine the managed update configuration')
    path = repo / '.hermes-managed-update.json'
    config = json.loads(path.read_text())
    if config.get('schema_version') != 1 or Path(config['install_root']).resolve() != repo.resolve():
        raise RuntimeError('Managed updater does not match this installation')
    command = config.get('command')
    if not isinstance(command, list) or len(command) != 2:
        raise RuntimeError('Managed updater must name its Python interpreter and script')
    for part in command:
        if not isinstance(part, str) or not Path(part).is_absolute() or not Path(part).is_file():
            raise RuntimeError('Managed updater executable is unavailable')
    files = config.get('files')
    if not isinstance(files, dict) or command[1] not in files:
        raise RuntimeError('Managed updater is missing its qualified file manifest')
    for filename, expected in files.items():
        file = Path(filename)
        if not file.is_absolute() or hashlib.sha256(file.read_bytes()).hexdigest() != expected:
            raise RuntimeError('Managed updater files have changed; qualification is required')
    return config


def request_update(repo: Path, *, source: str, wait: bool = False) -> dict | None:
    config = managed_install(repo)
    if config is None:
        return None
    command = [*config['command'], '--request', '--source', source, '--json']
    result = subprocess.run(command, capture_output=True, text=True, timeout=30, cwd=repo)
    if result.returncode != 0:
        raise RuntimeError(result.stdout.strip() or result.stderr.strip() or 'Managed update request failed')
    request = json.loads(result.stdout)
    if request.get('accepted') is not True or not request.get('run_id'):
        raise RuntimeError('Managed updater did not acknowledge the request')
    if wait:
        print(f"Hermes update accepted: {request['run_id']}; waiting for the worker outcome.", flush=True)
        completed = subprocess.run([*config['command'], '--wait', request['run_id']], cwd=repo)
        request['exit_code'] = completed.returncode
    return request


def route_cli_update(repo: Path, args) -> bool:
    if getattr(args, 'check', False) or getattr(args, 'plan', False):
        return False
    config = managed_install(repo)
    if config is None:
        return False
    if getattr(args, 'branch', None) not in {None, 'main'} or any(
        getattr(args, name, False) for name in ('switch_branch', 'no_backup', 'force', 'force_venv')
    ):
        raise RuntimeError('This managed installation requires its qualified main update policy')
    result = request_update(repo, source='cli')
    print(f"Hermes update accepted: {result['run_id']}; waiting for the worker outcome.", flush=True)
    # Waiting inside the installed venv would itself block that venv's safe
    # replacement. Keep this terminal attached to the independent interpreter.
    command = [*config['command'], '--wait', result['run_id']]
    os.execv(command[0], command)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--source', choices=['desktop', 'cli'], default='desktop')
    parser.add_argument('action', choices=['request', 'probe'])
    args = parser.parse_args()
    try:
        result = (request_update(args.root, source=args.source) if args.action == 'request'
                  else {'managed': managed_install(args.root) is not None})
        print(json.dumps(result if result is not None else {'managed': False}))
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        print(json.dumps({'accepted': False, 'error': str(exc)}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
