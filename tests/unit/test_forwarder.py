"""Following alerts.json: whole lines, a saved place, and daily rotation."""

import logging
import os

import pytest

from forwarder.tail import Tail, forward_once


@pytest.fixture
def files(tmp_path):
    logs = tmp_path / "alerts"
    logs.mkdir()
    return logs / "alerts.json", tmp_path / "state" / "position"


def append(path, data):
    with path.open("ab") as handle:
        handle.write(data)


def take(tail):
    """Read everything available, saving as a successful publisher would."""
    lines = []
    for line, position in tail.read():
        lines.append(line)
        tail.save(position)
    return lines


def test_reads_whole_lines_and_resumes_where_it_saved(files):
    path, state = files
    append(path, b"one\ntwo\n")
    assert take(Tail(path, state)) == [b"one", b"two"]
    append(path, b"three\n")
    assert take(Tail(path, state)) == [b"three"]


def test_a_half_written_line_waits_for_its_end(files):
    path, state = files
    append(path, b"one\ntw")
    tail = Tail(path, state)
    assert take(tail) == [b"one"]
    append(path, b"o\n")
    assert take(tail) == [b"two"]


def test_an_oversized_line_is_skipped_and_the_next_one_read(files, caplog):
    path, state = files
    append(path, b"x" * 50 + b"\nok\n")
    assert take(Tail(path, state, max_bytes=10)) == [b"ok"]
    assert "skipped" in caplog.text


def test_an_oversized_line_still_being_written_does_not_stick(files):
    path, state = files
    append(path, b"x" * 50)
    tail = Tail(path, state, max_bytes=10)
    assert take(tail) == []
    append(path, b"x\nok\n")
    assert take(tail) == [b"ok"]


def test_a_missing_file_reads_nothing(files):
    path, state = files
    assert Tail(path, state).read() == []


def test_a_truncated_file_is_read_from_the_start(files):
    path, state = files
    append(path, b"first\nsecond\n")
    tail = Tail(path, state)
    take(tail)
    path.write_bytes(b"new\n")
    assert take(tail) == [b"new"]


def rotate(path, keep_old=True):
    """As Wazuh does: the day's file is hard-linked into a dated folder, then replaced."""
    dated = path.parent / "2026" / "Dec"
    dated.mkdir(parents=True, exist_ok=True)
    old = dated / "ossec-alerts-26.json"
    os.link(path, old)
    # Hold the inode so that the new file cannot reuse its number.
    path.unlink()
    if not keep_old:
        holder = dated / "held"
        old.rename(holder)


def test_rotation_finishes_the_old_file_first(files):
    path, state = files
    append(path, b"one\n")
    tail = Tail(path, state)
    assert take(tail) == [b"one"]
    append(path, b"two\n")
    rotate(path)
    append(path, b"three\n")
    assert take(tail) == [b"two"]
    assert take(tail) == [b"three"]
    assert take(tail) == []


def test_rotation_with_the_old_file_gone_starts_the_new_one_and_logs_a_gap(files, caplog):
    path, state = files
    append(path, b"one\n")
    tail = Tail(path, state)
    take(tail)
    rotate(path, keep_old=False)
    append(path, b"new\n")
    with caplog.at_level(logging.WARNING):
        assert take(tail) == [b"new"]
    assert "gap" in caplog.text


async def test_position_is_not_saved_when_publishing_fails(files):
    path, state = files
    append(path, b"one\ntwo\n")
    tail = Tail(path, state)
    sent = []

    async def publish(line):
        if line == b"two":
            raise ConnectionError("kafka down")
        sent.append(line)

    with pytest.raises(ConnectionError):
        await forward_once(tail, publish)
    assert sent == [b"one"]
    assert take(Tail(path, state)) == [b"two"]
