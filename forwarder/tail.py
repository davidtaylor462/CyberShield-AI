"""Follow Wazuh's alerts.json: whole lines only, a saved place, and daily rotation."""

import logging
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Position:
    inode: int
    offset: int


class Tail:
    def __init__(self, path: Path, state: Path, max_bytes: int = 900_000) -> None:
        self._path = path
        self._state = state
        self._max = max_bytes  # Kafka refuses messages near 1 MB

    def _saved(self) -> Position | None:
        try:
            inode, offset = self._state.read_text().split()
            return Position(int(inode), int(offset))
        except (OSError, ValueError):
            return None

    def save(self, position: Position) -> None:
        self._state.parent.mkdir(parents=True, exist_ok=True)
        new = self._state.with_suffix(".new")
        new.write_text(f"{position.inode} {position.offset}")
        os.replace(new, self._state)

    def _rotated(self, inode: int) -> Path | None:
        for candidate in self._path.parent.rglob("*.json"):
            try:
                if candidate != self._path and candidate.stat().st_ino == inode:
                    return candidate
            except OSError:
                continue
        return None

    def read(self, limit: int = 100) -> list[tuple[bytes, Position]]:
        """Whole lines after the saved place, each with the place that follows it."""
        try:
            current = self._path.stat()
        except OSError:
            return []
        saved = self._saved()
        if saved is None:
            return self._lines(self._path, current.st_ino, 0, limit)
        if saved.inode != current.st_ino:
            old = self._rotated(saved.inode)
            if old is not None:
                rest = self._lines(old, saved.inode, saved.offset, limit)
                if rest:
                    return rest
            else:
                log.warning("the previous alerts file is gone; there may be a gap")
            self.save(Position(current.st_ino, 0))
            return self._lines(self._path, current.st_ino, 0, limit)
        offset = saved.offset if saved.offset <= current.st_size else 0
        return self._lines(self._path, current.st_ino, offset, limit)

    def _lines(
        self, path: Path, inode: int, offset: int, limit: int
    ) -> list[tuple[bytes, Position]]:
        found: list[tuple[bytes, Position]] = []
        with path.open("rb") as handle:
            handle.seek(offset)
            skipping = self._mid_line(handle, offset)
            while len(found) < limit:
                line = handle.readline(self._max + 1)
                if not line:
                    break
                whole = line.endswith(b"\n")
                if skipping or len(line) > self._max:
                    if not skipping:
                        log.warning("skipped an alert line over %d bytes", self._max)
                    skipping = not whole
                    # Nothing to send, but the place still has to move past it.
                    if not found:
                        self.save(Position(inode, handle.tell()))
                elif whole:
                    found.append((line[:-1], Position(inode, handle.tell())))
                else:
                    break  # still being written
        return found

    @staticmethod
    def _mid_line(handle: BinaryIO, offset: int) -> bool:
        """True when the saved place is inside a line that was being skipped."""
        if offset == 0:
            return False
        handle.seek(offset - 1)
        return handle.read(1) != b"\n"


async def forward_once(tail: Tail, publish: Callable[[bytes], Awaitable[None]]) -> int:
    """Publish what is new, saving the place only after each confirmed send."""
    lines = tail.read()
    for line, position in lines:
        await publish(line)
        tail.save(position)
    return len(lines)
