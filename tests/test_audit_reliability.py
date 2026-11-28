"""Regression coverage for capture handling and durable result storage."""

import csv
import json
import multiprocessing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from wifite.config import Configuration
from wifite.model.handshake import Handshake
from wifite.model.result import CrackResult
from wifite.model.wpa_result import CrackResultWPA
from wifite.tools.aireplay import Aireplay, WEPAttackType
from wifite.tools.airodump import Airodump
from wifite.tools.tshark import Tshark
from wifite.util.process import Process
from wifite.util.scanner import Scanner


def _save_result(path, number):
    CrackResult.cracked_file = path
    CrackResultWPA(str(number), 'test', 'capture.cap', 'key').save()


def test_corrupt_result_file_is_preserved(tmp_path, monkeypatch):
    path = tmp_path / 'results.json'
    path.write_text('invalid json')
    monkeypatch.setattr(CrackResult, 'cracked_file', str(path))

    with pytest.raises(ValueError):
        CrackResultWPA('bssid', 'test', 'capture.cap', 'key').save()
    assert path.read_text() == 'invalid json'


def test_concurrent_result_saves_keep_all_entries(tmp_path):
    path = str(tmp_path / 'results.json')
    context = multiprocessing.get_context('fork')
    processes = [context.Process(target=_save_result, args=(path, number)) for number in range(8)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(10)
        assert process.exitcode == 0
    with open(path, encoding='utf-8') as result_file:
        assert len(json.load(result_file)) == len(processes)


def test_failed_strip_preserves_existing_capture_and_destination(tmp_path):
    capture = tmp_path / 'source.cap'
    destination = tmp_path / 'output.cap'
    capture.write_bytes(b'source')
    destination.write_bytes(b'existing')
    with patch('wifite.model.handshake.Process') as process:
        process.return_value.get_output.return_value = ('', 'tshark failed')
        process.return_value.poll.return_value = 1
        with pytest.raises(RuntimeError, match='tshark failed'):
            Handshake(str(capture)).strip(outfile=str(destination))
    assert capture.read_bytes() == b'source'
    assert destination.read_bytes() == b'existing'
    assert not list(tmp_path.glob('.wifite-strip-*'))


@pytest.mark.skipif(not Process.exists('tshark'), reason='tshark is missing')
def test_strip_real_capture(tmp_path):
    source = Path(__file__).parent / 'files' / 'handshake_exists.cap'
    destination = tmp_path / 'stripped.cap'
    Handshake(str(source)).strip(outfile=str(destination))
    assert destination.stat().st_size > 0


def test_capture_cleanup_keeps_working_directory_files(tmp_path, monkeypatch):
    current = tmp_path / 'current'
    temporary = tmp_path / 'temporary'
    current.mkdir()
    temporary.mkdir()
    (current / 'replay_user.cap').write_text('user data')
    (current / 'replay_user.xor').write_text('user data')
    (temporary / 'wep-01.csv').write_text('temporary')
    (temporary / 'replay_generated.xor').write_text('temporary')
    monkeypatch.chdir(current)
    monkeypatch.setattr(Configuration, 'temp', lambda *args: str(temporary))

    Airodump.delete_airodump_temp_files('wep')

    assert (current / 'replay_user.cap').exists()
    assert (current / 'replay_user.xor').exists()
    assert list(temporary.iterdir()) == []


def test_csv_parser_streams_input():
    source = Path(__file__).parent / 'files' / 'airodump.csv'
    reader = csv.reader
    with patch('wifite.tools.airodump.csv.reader', wraps=reader) as wrapped:
        assert Airodump.get_targets_from_csv(str(source))
    assert not isinstance(wrapped.call_args.args[0], list)


def test_ssid_fields_preserve_quotes_and_ignore_hidden_values():
    output = 'aa:bb:cc:dd:ee:ff\t225465737422\n'
    output += 'aa:bb:cc:dd:ee:ff\t000000\n'
    with patch.object(Tshark, 'exists', return_value=True), patch('wifite.tools.tshark.Process') as process:
        process.return_value.stdout.return_value = output
        pairs = Tshark.bssid_essid_pairs('capture.cap', 'AA:BB:CC:DD:EE:FF')
    assert pairs == [('aa:bb:cc:dd:ee:ff', '"Test"')]


def test_both_target_filters_must_match(monkeypatch):
    scanner = Scanner.__new__(Scanner)
    scanner.target = None
    scanner.targets = [SimpleNamespace(bssid='AA:BB:CC:DD:EE:FF', essid='other')]
    monkeypatch.setattr(Configuration, 'target_bssid', 'AA:BB:CC:DD:EE:FF')
    monkeypatch.setattr(Configuration, 'target_essid', 'expected')
    assert not scanner.found_target()


def test_aireplay_retains_bounded_output(tmp_path, monkeypatch):
    output = tmp_path / 'output'
    output.write_text('x' * (Aireplay.output_history_limit * 2))
    worker = Aireplay.__new__(Aireplay)
    worker.pid = SimpleNamespace(poll=Mock(side_effect=[None, 0]))
    worker.output_file = str(output)
    worker.attack_type = WEPAttackType.fakeauth
    monkeypatch.setattr('wifite.tools.aireplay.time.sleep', lambda _: None)
    monkeypatch.setattr(Configuration, 'verbose', 0)
    worker._run_loop()
    worker.pid.poll.side_effect = None
    worker.pid.poll.return_value = 0
    assert len(worker.stdout) == Aireplay.output_history_limit
