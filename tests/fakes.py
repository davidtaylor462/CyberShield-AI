"""Stand-ins used only by tests."""

import hashlib
import math
import re


class FakeEmbedder:
    """Words hashed into the model's 384 dimensions: texts sharing words are close."""

    async def embed(self, text: str) -> list[float]:
        vector = [0.0] * 384
        for word in re.findall(r"[a-z0-9]+", text.lower()):
            vector[int(hashlib.sha256(word.encode()).hexdigest(), 16) % 384] += 1.0
        length = math.sqrt(sum(v * v for v in vector)) or 1.0
        return [v / length for v in vector]


class BrokenEmbedder:
    async def embed(self, text: str) -> list[float]:
        raise OSError("model files are missing")
