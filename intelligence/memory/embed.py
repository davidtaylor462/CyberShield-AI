"""Turn text into a vector with a small model that runs in this process."""

import asyncio
import threading
import time
from concurrent.futures import Future
from pathlib import Path
from typing import Any, Protocol

MODEL = "BAAI/bge-small-en-v1.5"  # 384 dimensions, MIT licence
LOAD_WAIT = 10.0  # seconds a caller waits for the model
RETRY_AFTER = 300.0  # seconds before a failed load is tried again


class Embedder(Protocol):
    async def embed(self, text: str) -> list[float]: ...


class FastEmbedder:
    """Loads the model once, in the background. No caller waits long for it.

    The first use outside Docker downloads the model, which can take many minutes or never
    end. `offline` never downloads it.
    """

    def __init__(
        self,
        cache_dir: str,
        offline: bool = False,
        *,
        wait: float = LOAD_WAIT,
        retry_after: float = RETRY_AFTER,
    ) -> None:
        self._cache_dir = str(Path(cache_dir).expanduser())
        self._offline = offline
        self._wait, self._retry_after = wait, retry_after
        self._loading: Future[Any] | None = None
        self._failed_at = 0.0
        self._lock = asyncio.Lock()

    def _load(self) -> Any:
        from fastembed import TextEmbedding

        return TextEmbedding(MODEL, cache_dir=self._cache_dir, local_files_only=self._offline)

    def warm(self) -> Future[Any]:
        """Start loading if nothing is under way; after a failure, not again for a while."""
        loading = self._loading
        failed = loading is not None and loading.done() and loading.exception() is not None
        if loading is None or (failed and time.monotonic() - self._failed_at >= self._retry_after):
            loading = self._loading = Future()
            loading.set_running_or_notify_cancel()  # a waiter that gives up cannot cancel it
            # A daemon thread, so a hanging download does not stop the process from exiting.
            threading.Thread(target=self._finish, args=(loading,), daemon=True).start()
        return loading

    def _finish(self, loading: Future[Any]) -> None:
        try:
            loading.set_result(self._load())
        except BaseException as error:
            self._failed_at = time.monotonic()
            loading.set_exception(error)

    async def embed(self, text: str) -> list[float]:
        loading = asyncio.wrap_future(self.warm())
        done, _ = await asyncio.wait([loading], timeout=self._wait)
        if not done:
            raise TimeoutError("the embedding model is still loading")
        model = loading.result()
        async with self._lock:  # one use of the model at a time
            return await asyncio.to_thread(_vector, model, text)


def _vector(model: Any, text: str) -> list[float]:
    return [float(v) for v in next(iter(model.embed([text])))]


def default_embedder(cache_dir: str, offline: bool) -> Embedder:
    return FastEmbedder(cache_dir, offline)
