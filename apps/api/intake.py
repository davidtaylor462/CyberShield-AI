"""Take Wazuh messages from Kafka and start the investigations that are due."""

import asyncio
import logging
from typing import Protocol

from aiokafka import AIOKafkaConsumer

from orchestration.intake import Intake
from orchestration.runner import Runner

log = logging.getLogger(__name__)
GROUP = "cybershield"
RETRY = 5.0
EVERY = 5.0
PRUNE_EVERY = 3600.0


class Source(Protocol):
    async def start(self) -> None: ...
    async def next(self) -> bytes: ...
    async def commit(self) -> None: ...
    async def healthy(self) -> bool: ...
    async def stop(self) -> None: ...


class KafkaSource:
    """One consumer; offsets are committed by hand, after the database."""

    def __init__(self, bootstrap: str, topic: str) -> None:
        self._bootstrap = bootstrap
        self._topic = topic
        self._consumer: AIOKafkaConsumer | None = None

    async def start(self) -> None:
        consumer = AIOKafkaConsumer(
            self._topic,
            bootstrap_servers=self._bootstrap,
            group_id=GROUP,
            enable_auto_commit=False,
            auto_offset_reset="earliest",
        )
        try:
            await consumer.start()
        except BaseException:
            await consumer.stop()
            raise
        self._consumer = consumer

    async def next(self) -> bytes:
        assert self._consumer is not None
        record = await self._consumer.getone()
        return record.value or b""

    async def commit(self) -> None:
        assert self._consumer is not None
        await self._consumer.commit()

    async def healthy(self) -> bool:
        if self._consumer is None:
            return False
        try:
            async with asyncio.timeout(2):
                await self._consumer.topics()  # asks the broker
        except Exception:
            return False
        return True

    async def stop(self) -> None:
        if self._consumer is not None:
            await self._consumer.stop()


async def consume(source: Source, intake: Intake) -> None:
    """Store every message before committing it. Failures are retried, never skipped."""
    started = False
    message: bytes | None = None
    while True:
        try:
            if not started:
                await source.start()
                started = True
            if message is None:
                message = await source.next()
            await intake.accept(message)
        except Exception as error:
            # The type only: an error's text could quote the message.
            log.warning("intake is waiting to retry (%s)", type(error).__name__)
            await asyncio.sleep(RETRY)
            continue
        message = None
        try:
            await source.commit()
        except Exception as error:
            log.warning("could not commit (%s); it may be delivered again", type(error).__name__)


async def schedule(intake: Intake, runner: Runner) -> None:
    """Start due investigations, and drop old events once an hour."""
    loop = asyncio.get_running_loop()
    pruned = None
    while True:
        try:
            for investigation_id in await intake.start_due():
                runner.start(investigation_id)
            if pruned is None or loop.time() - pruned >= PRUNE_EVERY:
                await intake.prune()
                pruned = loop.time()
        except Exception as error:
            log.warning("scheduling live alerts failed (%s)", type(error).__name__)
        await asyncio.sleep(EVERY)
