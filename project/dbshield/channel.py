"""Development transport for the paper's Client -> Enclave session.

The client endpoint contains only an OS connection, never a bound Enclave or
Database method. Identity is bound when the Manager creates the endpoint, not
read from a request's client_id. JSON avoids unpickling untrusted requests.
This trusted-OS transport is not remote attestation or a hardware TEE.
"""
from __future__ import annotations

import json
import threading
import socket


class _JsonConnection:
    """Length-framed bytes over an inherited, already connected OS socket."""
    def __init__(self, sock):
        self.socket = sock

    def send_bytes(self, data):
        self.socket.sendall(len(data).to_bytes(4, "big") + data)

    def _read(self, count):
        chunks = bytearray()
        while len(chunks) < count:
            part = self.socket.recv(count - len(chunks))
            if not part:
                raise EOFError()
            chunks.extend(part)
        return bytes(chunks)

    def recv_bytes(self, maximum=16 * 1024 * 1024):
        size = int.from_bytes(self._read(4), "big")
        if size > maximum:
            raise ValueError("session message exceeds transport limit")
        return self._read(size)

    def close(self):
        self.socket.close()


class ClientChannel:
    def __init__(self, connection):
        self._connection = connection
        self._lock = threading.Lock()

    def call(self, operation, **payload):
        with self._lock:
            self._connection.send_bytes(json.dumps({"operation": operation, **payload}).encode())
            reply = json.loads(self._connection.recv_bytes().decode())
        if not reply["ok"]:
            # Only public exception text crosses the session.
            from .cprf_adapter import TableNotAuthorized
            from .p1p2 import P1P2Error, StaleCounterState
            kind = reply.get("kind")
            if kind == 'StaleCounterState':
                raise StaleCounterState(reply['error'])
            if kind == 'P2CommitError':
                from .p1p2 import P2CommitError
                raise P2CommitError(reply['error'],outcome_unknown=reply.get('outcome_unknown',False))
            exc = TableNotAuthorized if kind == "TableNotAuthorized" else P1P2Error
            raise exc(reply["error"])
        return reply["result"]

    def close(self):
        self._connection.close()


def create_channel(database, client_id):
    left, right = socket.socketpair()
    client_end, trusted_end = _JsonConnection(left), _JsonConnection(right)
    authorized = database.clients[client_id].authorized_table_ids()
    tables = {tid: database.tables[tid] for tid in authorized}
    threading.Thread(target=_serve, args=(trusted_end, tables, database._protocol_lock, client_id), daemon=True).start()
    return ClientChannel(client_end)


def _counter_state(host):
    from .split import _slots_to_wire
    ch = host._pt.sme_counter_host
    return {"ct_db": _slots_to_wire(ch.ct_db),
            "public_keys": {t.hex(): k.hex() for t, k in ch.recipients.public_keys.items()},
            "key_epoch": ch.recipients.key_epoch}


def _serve(connection, tables, protocol_lock, client_id):
    """Dispatch against Manager-bound authorized views, with a full shared SME.

    The public snapshot precondition is transport concurrency control, not a
    change to Algorithm 2's ciphertexts or trusted state. Compare and P1/P2 run
    under the same lock; stale submissions never enter the protocol queue.
    """
    from primitive.sme import SMESlots

    from . import p1p2
    from .cprf_adapter import TableNotAuthorized

    def authorized_world(table_id):
        tid = bytes.fromhex(table_id)
        if tid not in tables:
            raise TableNotAuthorized("table is outside this session's Manager-issued grant")
        return tables[tid]
    try:
        while True:
            raw = connection.recv_bytes(16 * 1024 * 1024)
            try:
                message = json.loads(raw.decode())
                if "client_id" in message:
                    raise ValueError("session identity is not request data")
                with protocol_lock:
                    operation = message["operation"]
                    first = next(iter(tables.values()))
                    host = first.host
                    if first.secret.sme_counter.halted:
                        raise p1p2.P2CommitError("database halted; P2 recovery is required", outcome_unknown=True)
                    if operation == "counter_state":
                        result = _counter_state(host)
                    elif operation == "insert_batch":
                        # This is a sequence of paper P1 messages followed by one P2.
                        requests = message["requests"]
                        if not requests:
                            raise ValueError("empty update batch")
                        # Authorize the entire batch before accepting its first P1.
                        worlds = [authorized_world(r['table_id']) for r in requests]
                        if 'counter_state' not in message:
                            raise ValueError("insert requires the public counter snapshot used by Client P1")
                        snapshot = _counter_state(host)
                        if message['counter_state'] != snapshot:
                            raise p1p2.StaleCounterState("counter state changed; rebuild P1 from current public state")
                        # Slot IDs are already in the verified snapshot; send only the points.
                        slot_ids = tuple(bytes.fromhex(t) for t in sorted(snapshot["ct_db"]))
                        with p1p2.p1_batch(first.enclave):
                            for request, world in zip(requests, worlds):
                                points = request["ct_shifted"]
                                if not isinstance(points, list) or len(points) != len(slot_ids):
                                    raise p1p2.P1P2Error("P1 slot count differs from the public counter snapshot")
                                req = p1p2.P1Request(seq_u=request["seq_u"], table_id=world.table_id,
                                    record=request["record"], op=request.get("op", "add"),
                                    record_id=bytes.fromhex(request["record_id"]),
                                    rho=bytes.fromhex(request["rho"]),
                                    ct_shifted=SMESlots({t: bytes.fromhex(p) for t, p in zip(slot_ids, points)}))
                                p1p2.enclave_accept_p1(world.enclave, host, req, client_id=client_id)
                            report = p1p2.enclave_p2_maintain(worlds[-1].enclave, host)
                        # Operator diagnostics (plaintext c_T/cr/SME counters)
                        # are not Client protocol responses.
                        result = {"committed": True, "updates": report.updates,
                                  "tables": [t.hex() for t in report.tables]}
                    elif operation == "query":
                        world = authorized_world(message["table_id"])
                        enclave = world.enclave
                        enclave.check_client_sequence(client_id, message["seq_u"], operation="query", advance=False)
                        token = enclave.issue_range_token(message["column"], message["lo"],
                                                          message["hi"], f=message["f"])
                        enclave.check_client_sequence(client_id, message["seq_u"], operation="query")
                        result = enclave.process_block_entries(message["column"], message["lo"],
                                                               message["hi"], host.search_pages(token))
                    elif operation == "query_plan":
                        from .query import execute
                        for tid in message['F']['sources']:
                            authorized_world(tid)
                        for query in message['queries']:
                            authorized_world(query['table_id'])
                        result = execute(tables,host,client_id,message['seq_u'],message['F'],
                                         message['predicates'],message['queries'])
                    else:
                        raise ValueError("unsupported session operation")
                connection.send_bytes(json.dumps({"ok": True, "result": result}).encode())
            except Exception as exc:
                connection.send_bytes(json.dumps({"ok": False, "kind": type(exc).__name__,
                                                   "error": str(exc),
                                                   "outcome_unknown":getattr(exc,'outcome_unknown',False)}).encode())
    except (EOFError, OSError):
        pass
    finally:
        connection.close()
