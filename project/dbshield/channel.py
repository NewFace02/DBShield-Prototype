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
            from .p1p2 import P1P2Error
            kind = reply.get("kind")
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
    threading.Thread(target=_serve, args=(trusted_end, database.tables, database._protocol_lock, client_id), daemon=True).start()
    return ClientChannel(client_end)


def _serve(connection, tables, protocol_lock, client_id):
    from . import p1p2
    from .split import _slots_from_wire, _slots_to_wire
    try:
        while True:
            raw = connection.recv_bytes(16 * 1024 * 1024)
            try:
                message = json.loads(raw.decode())
                if "client_id" in message:
                    raise ValueError("session identity is not request data")
                with protocol_lock:
                    operation = message["operation"]
                    host = next(iter(tables.values())).host
                    if operation == "counter_state":
                        ch = host._pt.sme_counter_host
                        result = {"ct_db": _slots_to_wire(ch.ct_db),
                                  "public_keys": {t.hex(): k.hex() for t, k in ch.recipients.public_keys.items()},
                                  "key_epoch": ch.recipients.key_epoch}
                    elif operation == "insert_batch":
                        # This is a sequence of paper P1 messages followed by one P2.
                        requests = message["requests"]
                        if not requests:
                            raise ValueError("empty update batch")
                        target = None
                        for request in requests:
                            world = tables[bytes.fromhex(request["table_id"])]
                            target = world.enclave
                            req = p1p2.P1Request(seq_u=request["seq_u"], table_id=world.table_id,
                                record=request["record"], op=request["op"],
                                record_id=bytes.fromhex(request["record_id"]),
                                rho=bytes.fromhex(request["rho"]),
                                ct_shifted=_slots_from_wire(request["ct_shifted"]))
                            p1p2.enclave_accept_p1(target, host, req, client_id=client_id)
                        report = p1p2.enclave_p2_maintain(target, host)
                        # Operator diagnostics (plaintext c_T/cr/SME counters)
                        # are not Client protocol responses.
                        result = {"committed": True, "updates": report.updates,
                                  "tables": [t.hex() for t in report.tables]}
                    elif operation == "query":
                        world = tables[bytes.fromhex(message["table_id"])]
                        enclave = world.enclave
                        enclave.check_client_sequence(client_id, message["seq_u"], operation="query", advance=False)
                        token = enclave.issue_range_token(message["column"], message["lo"],
                                                          message["hi"], f=message["f"])
                        enclave.check_client_sequence(client_id, message["seq_u"], operation="query")
                        with host.search_delivery(token) as (entries, payloads):
                            result = enclave.process_block_entries(message["column"], message["lo"],
                                                                   message["hi"], entries, payloads)
                    elif operation == "query_plan":
                        from .query import execute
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
