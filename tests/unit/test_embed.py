"""Loading the model must never hold up an investigation."""

import asyncio
import threading

import pytest

from intelligence.memory.embed import FastEmbedder


class Model:
    def embed(self, texts):
        return iter([[1.0, 0.0]])


class Stub(FastEmbedder):
    def __init__(self, fail=False, **options):
        super().__init__("unused", **options)
        self.release, self.loads, self.fail = threading.Event(), 0, fail

    def _load(self):
        self.loads += 1
        self.release.wait(5)
        if self.fail:
            raise OSError("no model")
        return Model()


async def test_a_slow_load_does_not_hold_the_caller():
    embedder = Stub(wait=0.05)
    for _ in range(2):
        with pytest.raises(TimeoutError, match="still loading"):
            await embedder.embed("x")
    embedder.release.set()
    await asyncio.sleep(0.05)
    assert await embedder.embed("x") == [1.0, 0.0]
    assert embedder.loads == 1


async def test_a_failed_load_is_not_retried_at_once():
    embedder = Stub(fail=True, retry_after=60)
    embedder.release.set()
    results = await asyncio.gather(*(embedder.embed("x") for _ in range(3)), return_exceptions=True)
    assert [type(r) for r in results] == [OSError] * 3
    with pytest.raises(OSError):
        await embedder.embed("x")
    assert embedder.loads == 1


async def test_a_failed_load_is_retried_later():
    embedder = Stub(fail=True, retry_after=0)
    embedder.release.set()
    with pytest.raises(OSError):
        await embedder.embed("x")
    embedder.fail = False
    assert await embedder.embed("x") == [1.0, 0.0]


async def test_warming_starts_the_load_once():
    embedder = Stub()
    embedder.warm()
    embedder.warm()
    embedder.release.set()
    await embedder.embed("x")
    assert embedder.loads == 1
