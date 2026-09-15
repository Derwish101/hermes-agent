import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from hermes_cli.managed_update import managed_install, request_update, route_cli_update


def managed_repo(tmp_path):
    repo = tmp_path / 'install'; repo.mkdir()
    subprocess.run(['git', 'init', str(repo)], check=True, capture_output=True)
    subprocess.run(['git', '-C', str(repo), 'config', 'hermes.managedUpdater', 'true'], check=True)
    worker = tmp_path / 'worker.py'
    worker.write_text('import json; print(json.dumps({"accepted":True,"run_id":"real-process-request"}))\n')
    config = {'schema_version': 1, 'install_root': str(repo), 'command': [sys.executable, str(worker)],
              'files': {str(worker): hashlib.sha256(worker.read_bytes()).hexdigest()}}
    (repo / '.hermes-managed-update.json').write_text(json.dumps(config))
    return repo, worker


def test_cli_profiles_share_real_request_and_invalid_manifest_cannot_fall_back(tmp_path, monkeypatch):
    repo, worker = managed_repo(tmp_path)
    for profile in ['default', 'builder']:
        monkeypatch.setenv('HERMES_HOME', str(tmp_path / profile))
        assert request_update(repo, source='cli')['run_id'] == 'real-process-request'
    worker.write_text('raise AssertionError("unqualified worker executed")\n')
    with pytest.raises(RuntimeError, match='changed'):
        request_update(repo, source='cli')
    (repo / '.hermes-managed-update.json').unlink()
    with pytest.raises(FileNotFoundError):
        route_cli_update(repo, SimpleNamespace())


def test_readonly_remains_available_and_switch_cannot_escape_managed_route(tmp_path):
    repo, worker = managed_repo(tmp_path)
    assert route_cli_update(repo, SimpleNamespace(plan=True)) is False
    with pytest.raises(RuntimeError, match='qualified main'):
        route_cli_update(repo, SimpleNamespace(switch_branch=True))
    subprocess.run(['git', '-C', str(repo), 'config', '--unset', 'hermes.managedUpdater'], check=True)
    assert managed_install(repo) is None


def test_cli_wait_replaces_the_installed_interpreter_in_the_same_process(tmp_path):
    repo, worker = managed_repo(tmp_path)
    worker.write_text('''import json,os,pathlib,sys
if "--wait" in sys.argv:
 pathlib.Path(__file__).with_suffix(".wait.json").write_text(json.dumps({"pid":os.getpid(),"prefix":sys.prefix}))
else:
 print(json.dumps({"accepted":True,"run_id":"real-process-request"}))
''')
    descriptor = repo / '.hermes-managed-update.json'
    config = json.loads(descriptor.read_text())
    config['command'][0] = sys._base_executable
    config['files'][str(worker)] = hashlib.sha256(worker.read_bytes()).hexdigest()
    descriptor.write_text(json.dumps(config))
    before = tmp_path / 'before.json'
    code = '''import json,os,pathlib,sys
from types import SimpleNamespace
from hermes_cli.managed_update import route_cli_update
pathlib.Path(sys.argv[2]).write_text(json.dumps({"pid":os.getpid(),"prefix":sys.prefix}))
route_cli_update(pathlib.Path(sys.argv[1]), SimpleNamespace())
'''
    subprocess.run([sys.executable, '-c', code, str(repo), str(before)],
                   cwd=Path(__file__).resolve().parents[2], check=True, capture_output=True, timeout=20)
    original = json.loads(before.read_text())
    waiter = json.loads(worker.with_suffix('.wait.json').read_text())
    assert waiter['pid'] == original['pid']
    assert waiter['prefix'] != original['prefix']
