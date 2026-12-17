"""Host storage for opaque EDB and EMM keys in one durable RocksDB."""

from contextlib import contextmanager
import hashlib
from itertools import takewhile
import json
import os
from pathlib import Path

from rocksdict import BlockBasedOptions, Cache, Options, Rdict, ReadOptions, WriteBatch, WriteOptions


_EDB = b"B"
_EMM = b"E"
_FORMAT = b"Mprotocol_format"
_MIB = 1 << 20


class RocksBackend:
    def __init__(self, path, *, initialize):
        self.path = Path(path)
        if initialize:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        cache_mib = int(os.environ.get("DBSHIELD_ROCKS_CACHE_MIB", "128"))
        self._cache = Cache(cache_mib * _MIB)
        table = BlockBasedOptions()
        table.set_block_cache(self._cache)
        table.set_cache_index_and_filter_blocks(True)
        table.set_bloom_filter(10, False)
        options = Options(raw_mode=True)
        options.create_if_missing(initialize)
        options.set_block_based_table_factory(table)
        options.set_level_compaction_dynamic_level_bytes(True)
        options.set_write_buffer_size(128 * _MIB)
        options.set_max_write_buffer_number(4)
        options.increase_parallelism(min(4, os.cpu_count() or 1))
        self._db = Rdict(str(self.path), options)
        self._write_options = WriteOptions()
        self._write_options.sync = True
        self._db.set_write_options(self._write_options)
        self._batch = None
        self._pending = None

    def require_protocol_format(self, protocol_format, recipients, *, initialize):
        registry = json.dumps(recipients, sort_keys=True, separators=(",", ":")).encode()
        wanted = protocol_format.encode() + b":" + hashlib.sha256(registry).digest()
        current = self._db.get(_FORMAT)
        if current is None and initialize and next(iter(self._db.keys()), None) is None:
            self._db.put(_FORMAT, wanted)
        elif current != wanted:
            raise ValueError("RocksDB protocol format or key registry differs")

    def block_store(self, version_stamp):
        return _Store(self, _EDB, version_stamp)

    def emm(self):
        return _Store(self, _EMM)

    def begin_snapshot(self, *, track_pending=True):
        """Stage a batch. Callers can skip the overlay after finishing all KV reads."""
        if self._batch is not None:
            raise RuntimeError("RocksDB transaction already active")
        self._batch = WriteBatch(raw_mode=True)
        self._pending = {} if track_pending else None
        return self._batch

    def rollback_snapshot(self, token):
        if self._batch is None or token is not self._batch:
            raise ValueError("unknown or expired RocksDB transaction")
        self._batch = self._pending = None

    def release_snapshot(self, token):
        # Invalidate before durable commit so an I/O failure cannot look rolled back.
        self.rollback_snapshot(token)
        self._commit(token)

    def _commit(self, batch):
        if not batch.is_empty():
            self._db.write(batch, self._write_options)

    @contextmanager
    def _mutations(self):
        if self._batch is not None:
            yield self._batch, self._pending
        else:
            batch = WriteBatch(raw_mode=True)
            yield batch, None
            self._commit(batch)

    def _get(self, key):
        pending = self._pending
        if pending and key in pending:
            return pending[key]
        return self._db.get(key)

    def _get_many(self, keys):
        if not keys:
            return []
        pending = self._pending
        if not pending:
            return self._db.get(keys)
        missing = [key for key in keys if key not in pending]
        disk = iter(self._db.get(missing) if missing else ())
        return [pending[key] if key in pending else next(disk) for key in keys]

    def _count(self, prefix):
        read = ReadOptions()
        read.fill_cache(False)
        keys = self._db.keys(from_key=prefix, read_opt=read)
        count = sum(1 for _ in takewhile(lambda key: key.startswith(prefix), keys))
        affected = [key for key in self._pending or () if key.startswith(prefix)]
        if affected:
            count += sum((self._pending[key] is not None) - (old is not None)
                         for key, old in zip(affected, self._db.get(affected)))
        return count

    def stats(self, *, count_blocks=True):
        result = {"emm": self._count(_EMM)}
        if count_blocks:
            result["blocks"] = self._count(_EDB)
        return result

    def close(self):
        self._db.close()


class _Store:
    def __init__(self, backend, prefix, version_stamp=None):
        self.backend = backend
        self.version_stamp = version_stamp
        self._prefix = prefix

    def put(self, address, value):
        self._put(((address, value),))

    def _put(self, items, *, track=True):
        prefix = self._prefix
        with self.backend._mutations() as (batch, pending):
            put = batch.put
            before = batch.len()
            if track and pending is not None:
                for address, value in items:
                    key = prefix + address
                    put(key, value)
                    pending[key] = value
            else:
                for address, value in items:
                    put(prefix + address, value)
            written = batch.len() - before
        return written

    def put_items(self, make_items):
        return self._put(make_items())

    def put_many(self, updates):
        return self._put(updates.items())

    def put_rebuilt(self, make_items):
        # Rebuilding has finished reading. Its large batch only needs native staging.
        return self._put(make_items(), track=False)

    def get(self, address):
        return self.backend._get(self._prefix + address)

    def get_many(self, addresses):
        unique = list(dict.fromkeys(addresses))
        prefix = self._prefix
        values = self.backend._get_many([prefix + address for address in unique])
        return {address: value for address, value in zip(unique, values) if value is not None}

    def delete(self, address):
        return self.delete_many((address,)) != 0

    def _delete(self, addresses, *, track):
        prefix = self._prefix
        with self.backend._mutations() as (batch, pending):
            delete = batch.delete
            if track and pending is not None:
                for address in addresses:
                    key = prefix + address
                    delete(key)
                    pending[key] = None
            else:
                for address in addresses:
                    delete(prefix + address)

    def delete_many(self, addresses):
        existing = self.get_many(addresses)
        self._delete(existing, track=True)
        return len(existing)

    def delete_consumed(self, addresses):
        # The search already verified these keys. Rebuilding never reads them again.
        self._delete(dict.fromkeys(addresses), track=False)

    def __len__(self):
        return self.backend._count(self._prefix)
