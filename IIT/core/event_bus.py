"""In-process pub/sub event bus."""
from __future__ import annotations

import threading
from collections import defaultdict
from typing import Any, Callable, Dict, List

Subscriber = Callable[[Any], None]


class EventBus:
    def __init__(self) -> None:
        self._subs: Dict[str, List[Subscriber]] = defaultdict(list)
        self._lock = threading.RLock()

    def subscribe(self, topic: str, fn: Subscriber) -> None:
        with self._lock:
            self._subs[topic].append(fn)

    def unsubscribe(self, topic: str, fn: Subscriber) -> None:
        with self._lock:
            self._subs[topic] = [f for f in self._subs[topic] if f is not fn]

    def publish(self, topic: str, payload: Any) -> None:
        with self._lock:
            targets = list(self._subs[topic])
        for fn in targets:
            try:
                fn(payload)
            except Exception:
                # Never let one subscriber break the bus
                pass

    def topics(self) -> List[str]:
        with self._lock:
            return list(self._subs.keys())
