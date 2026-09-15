"""Test production defaults in a real child, without the pytest-only mode override."""
import json
import os
from pathlib import Path
import subprocess
import sys


def test_missing_or_corrupt_policy_blocks_writes_but_preserves_reads(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    policy = tmp_path / 'policy.json'
    code = '''
import json,sys
sys.path.insert(0,sys.argv[1])
from tools import recipient_action_gate as gate
print(json.dumps({'mode':gate.gate_mode(),
 'write_blocked':gate.enforce_tool_dispatch('send_message',{'to':'test@example.invalid','text':'test'},session_id='fixture') is not None,
 'read_allowed':gate.enforce_tool_dispatch('read_file',{'path':'fixture'},session_id='fixture') is None}))
'''
    env = {'PATH': os.environ['PATH'], 'HOME': str(tmp_path), 'HERMES_HOME': str(tmp_path),
           'HERMES_ACTION_GATE_POLICY': str(policy), 'PYTHONDONTWRITEBYTECODE': '1'}
    for raw in [None, '{broken', '[]', '{}', '{"mode":null}', '{"mode":""}']:
        if raw is not None:
            policy.write_text(raw)
        result = subprocess.run([sys.executable, '-B', '-c', code, str(repo)], env=env, capture_output=True, text=True, check=True)
        assert json.loads(result.stdout) == {'mode': 'enforce', 'write_blocked': True, 'read_allowed': True}
