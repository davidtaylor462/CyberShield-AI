"""Publish each new line of alerts.json to Kafka: `python -m forwarder`."""

import asyncio
import logging
import os
from pathlib import Path

from aiokafka import AIOKafkaProducer

from forwarder.tail import Tail, forward_once

log = logging.getLogger("forwarder")
IDLE = 1.0
RETRY = 5.0


async def send(producer: AIOKafkaProducer, topic: str, tail: Tail) -> None:
    """Forward for as long as this producer works."""

    async def publish(line: bytes) -> None:
        await producer.send_and_wait(topic, line)

    while True:
        if not await forward_once(tail, publish):
            await asyncio.sleep(IDLE)


async def run(bootstrap: str, topic: str, tail: Tail) -> None:
    while True:
        producer = AIOKafkaProducer(bootstrap_servers=bootstrap, acks="all")
        try:
            await producer.start()
            log.info("forwarding to %s", topic)
            await send(producer, topic, tail)
        except Exception as error:
            log.warning("waiting to retry (%s)", type(error).__name__)
            await asyncio.sleep(RETRY)
        finally:
            await producer.stop()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    tail = Tail(Path(os.environ["ALERTS_FILE"]), Path(os.environ["STATE_FILE"]))
    topic = os.environ.get("INTAKE_TOPIC", "wazuh.alerts")
    asyncio.run(run(os.environ["KAFKA_BOOTSTRAP"], topic, tail))


if __name__ == "__main__":
    main()
