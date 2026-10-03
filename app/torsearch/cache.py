import time
from collections import OrderedDict
from typing import Awaitable, Callable, Generic, Hashable, TypeVar

T = TypeVar("T")


class TTLCache(Generic[T]):
    """Holds one value produced by an async loader, reloading it after `ttl` seconds."""

    def __init__(self, loader: Callable[[], Awaitable[T]], ttl: float = 300.0, clock=time.monotonic):
        self._loader = loader
        self._ttl = ttl
        self._clock = clock
        self._value: T | None = None
        self._loaded_at: float | None = None

    async def get(self) -> T:
        now = self._clock()
        if self._loaded_at is None or now - self._loaded_at >= self._ttl:
            self._value = await self._loader()
            self._loaded_at = now
        return self._value  # type: ignore[return-value]

    def invalidate(self) -> None:
        self._loaded_at = None


class ExpiringLRU(Generic[T]):
    """Up to `maxsize` values by key, least recently used dropped first, each for `ttl` seconds."""

    def __init__(self, maxsize: int = 128, ttl: float = 300.0, clock=time.monotonic):
        self._maxsize = maxsize
        self._ttl = ttl
        self._clock = clock
        self._items: OrderedDict[Hashable, tuple[float, T]] = OrderedDict()

    def get(self, key: Hashable) -> T | None:
        item = self._items.get(key)
        if item is None:
            return None
        if self._clock() - item[0] >= self._ttl:
            del self._items[key]
            return None
        self._items.move_to_end(key)
        return item[1]

    def put(self, key: Hashable, value: T) -> None:
        self._items[key] = (self._clock(), value)
        self._items.move_to_end(key)
        while len(self._items) > self._maxsize:
            self._items.popitem(last=False)
