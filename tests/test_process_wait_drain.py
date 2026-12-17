"""Regression test: Process.wait() must drain pipes so it cannot deadlock.

A bare Popen.wait() never reads stdout/stderr, so a child writing more than
the OS pipe buffer (~64 KiB) blocks forever. wait() now drains while waiting.
"""

import sys

import pytest

from wifite.config import Configuration
from wifite.util.process import Process


@pytest.fixture(autouse=True)
def _quiet_config(monkeypatch):
    # Process.__init__ reads Configuration.verbose; keep it a plain int.
    monkeypatch.setattr(Configuration, 'verbose', 0, raising=False)


def test_wait_does_not_deadlock_on_large_stdout():
    # ~200 KiB, well past the ~64 KiB pipe buffer. Old code hung here.
    code = "import sys; sys.stdout.write('x' * 200000)"
    p = Process([sys.executable, '-c', code])
    assert p.wait() == 0
    assert len(p.stdout()) == 200000


def test_wait_drains_large_stderr():
    code = "import sys; sys.stderr.write('e' * 200000)"
    p = Process([sys.executable, '-c', code])
    assert p.wait() == 0
    assert len(p.stderr()) == 200000


def test_wait_returns_nonzero_exit_code():
    p = Process([sys.executable, '-c', 'import sys; sys.exit(3)'])
    assert p.wait() == 3
