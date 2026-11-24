"""Spawns the shared Node fake Touchque API (sdks/testing/fake-touchque-api.mjs)
for contract tests: verifies this SDK's requests are signed exactly like the
real backend expects, using a real HTTP round trip (not mocks)."""
import json
import os
import shutil
import subprocess
import time
import urllib.request
from typing import Optional

import pytest

_SCRIPT = os.path.normpath(os.path.join(os.path.dirname(__file__), '..', 'testing', 'fake-touchque-api.mjs'))


class FakeApi:
    def __init__(self, base_url: str, proc: subprocess.Popen):
        self.base_url = base_url
        self._proc = proc

    def _call(self, path: str, body: Optional[dict] = None):
        data = json.dumps(body or {}).encode('utf-8')
        req = urllib.request.Request(self.base_url + path, data=data, headers={'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read())

    def _read(self, path: str):
        with urllib.request.urlopen(self.base_url + path) as resp:
            return json.loads(resp.read())

    def reset(self):
        self._call('/__test/reset')

    def opts(self, **kwargs):
        self._call('/__test/opts', kwargs)

    def calls(self):
        """The signed API calls so far, in order (test controls excluded)."""
        return self._read('/__test/calls')

    def last_device_risk_search(self):
        """The query of the last GET /device-risk/events."""
        return self._read('/__test/last-device-risk-search')

    def last_device_risk_activity(self):
        """The body of the last POST /device-risk/activity ({} before one)."""
        return self._read('/__test/last-device-risk-activity')

    def close(self):
        self._proc.terminate()
        self._proc.wait(timeout=5)


@pytest.fixture
def fake_api():
    if not shutil.which('node'):
        pytest.skip('node is required for contract tests')
    proc = subprocess.Popen(['node', _SCRIPT], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    line = proc.stdout.readline()
    deadline = time.time() + 5
    while not line and time.time() < deadline:
        line = proc.stdout.readline()
    port = json.loads(line)['port']
    api = FakeApi(f'http://127.0.0.1:{port}', proc)
    try:
        yield api
    finally:
        api.close()
