"""Checkpoint one logical database; Client credentials are separate artifacts.

This is storage support, not a new paper update/recovery protocol. Save only at
a quiescent boundary. Existing v1 per-table counter stores are never overwritten
or silently combined. The password is an administrative checkpoint credential;
do not distribute it or the Enclave checkpoint to untrusted Clients.
"""
from __future__ import annotations

import copy
import dataclasses
import json
import os
from pathlib import Path

from primitive import crypto
from . import persist
from .persist import StateCorrupted

DATABASE_MAGIC = "DBSHIELD-MULTI"
DATABASE_VERSION = 5


def _seal(path, document, passphrase, aad):
    salt = os.urandom(16)
    key = persist.derive_trusted_key(passphrase, salt)
    data = json.dumps(document, sort_keys=True).encode()
    persist._atomic_write(str(path), salt + crypto.sym_encrypt(key, data, aad=aad))


def _unseal(path, passphrase, aad):
    data = Path(path).read_bytes()
    key = persist.derive_trusted_key(passphrase, data[:16])
    try:
        return json.loads(crypto.sym_decrypt(key, data[16:], aad=aad))
    except Exception as exc:
        raise persist.StateAuthError("credential authentication failed") from exc


def save_client_credentials(path, client_id, capability, seq_u, passphrase):
    """Manager/Client backup of ONE issued k_C and its local seq, never st."""
    _seal(path, dict(client_id=client_id, capability=persist._ser_f1cap(capability), seq_u=seq_u),
          passphrase, b"DBShieldClientCredential" + client_id.encode())


def load_client_credentials(path, client_id, f1, passphrase):
    doc = _unseal(path, passphrase, b"DBShieldClientCredential" + client_id.encode())
    if doc["client_id"] != client_id:
        raise StateCorrupted("credential belongs to a different Client")
    cap = persist._de_f1cap(doc["capability"], instance_token=id(f1))
    return cap, int(doc["seq_u"])


def save_database(root, db, passphrase, *, extra=None, table_extra=None):
    root = Path(root)
    existing = root / "database.json"
    if existing.exists() and json.loads(existing.read_text(encoding="utf-8")).get("format_version") != DATABASE_VERSION:
        raise StateCorrupted("legacy per-table SME checkpoint requires explicit migration to a new directory")
    with db._protocol_lock:
        order = list(db.tables)
        first = db.tables[order[0]]
        if first.secret.pending_updates:
            raise persist.PersistError("checkpoint requires no pending P1 batch")
        # Materialize only for a requested checkpoint, never for query execution.
        if hasattr(first.host, "dump_public_state"):
            public = first.host.dump_public_state()
        else:
            public = first.public
        declared = {t.hex():{c:persist._ser_domain(d) for c,d in db.tables[t].enclave.domains.items()} for t in order}
        persist.save_lake(str(root / "state"), public, first.secret, passphrase,
                          extra={"extra": dict(extra or {}), "table_extra": dict(table_extra or {}),
                                 "domains": declared})
        credentials = {}
        for client_id, capability in db.clients.items():
            filename = client_id.encode().hex() + ".bin"
            path = root / "client_credentials" / filename
            save_client_credentials(path, client_id, capability, db._seq_holders[client_id][0], passphrase)
            credentials[client_id] = filename
        doc = dict(magic=DATABASE_MAGIC, format_version=DATABASE_VERSION,
                   table_order=[t.hex() for t in order],
                   schemas=[persist._ser_schema(db.tables[t].schema) for t in order],
                   domains=declared,
                   counter_mode=db.counter_mode, credentials=credentials)
        doc['storage_backend'] = 'postgresql' if getattr(first.host,'pg_mode',False) else 'memory'
        doc['pg_namespace'] = first.host.info.get('namespace') if doc['storage_backend']=='postgresql' else None
        persist._atomic_write(str(existing), json.dumps(doc, sort_keys=True).encode())
    return dict(tables=len(order), clients=len(credentials), table_order=doc['table_order'])


def load_database(root, passphrase, *, domains=None, remote=False, pg_dsn=None,
                  pg_namespace_prefix="ds_mc", return_extras=False):
    from dbshield.multiclient import Database, TableWorld
    from dbshield.roles import Enclave, Host
    root = Path(root)
    path = root / "database.json"
    if not path.exists():
        return (None,{}) if return_extras else None
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("magic") != DATABASE_MAGIC or doc.get("format_version") != DATABASE_VERSION:
        raise StateCorrupted("legacy database checkpoint requires explicit migration")
    if doc.get('storage_backend')=='postgresql' and not (remote and pg_dsn):
        raise StateCorrupted("PostgreSQL checkpoint requires its original remote Host/backend configuration")
    schemas = {s.table_id:s for s in (persist._de_schema(d) for d in doc["schemas"])}
    order = [bytes.fromhex(t) for t in doc['table_order']]
    if set(order) != set(schemas) or len(order) != len(schemas):
        raise StateCorrupted("schema/order mismatch")
    declared = {bytes.fromhex(t):{c:persist._de_domain(d) for c,d in ds.items()} for t,ds in doc['domains'].items()}
    if domains is not None:
        for tid in order:
            candidate = domains.get(tid) if tid in domains else domains
            if candidate != declared[tid]:
                raise StateCorrupted("domain override differs from the checkpoint")
    loaded = persist.load_lake(str(root/'state'),passphrase,domains=declared[order[0]])
    if loaded is None:
        raise StateCorrupted("database manifest has no shared state")
    if loaded.extra.get('domains') != doc['domains']:
        raise StateCorrupted("domain configuration differs from authenticated checkpoint")
    base, public = loaded.secret, loaded.public
    if schemas != base.schemas:
        raise StateCorrupted('database manifest schemas differ from authenticated Manager schemas')
    if set(base.sme_counter.secret_keys) != set(order) or set(base.uc) != set(doc['credentials']):
        raise StateCorrupted("SME slot/client roster mismatch")
    host = Host(public,f2=base.f2)
    if remote:
        from dbshield.split import RemoteHost
        namespace=doc.get('pg_namespace') if pg_dsn else None
        host = RemoteHost(public, pg_dsn=pg_dsn, pg_namespace=namespace, initialize=False)
    worlds = {}
    for tid in order:
        secret = copy.copy(base)
        secret.schema = schemas[tid]
        secret.keys = dataclasses.replace(base.keys,col_keys=dict(base.sigma[tid]))
        view = copy.copy(public);view.schema = schemas[tid]
        enclave = Enclave(secret,domains=declared[tid])
        worlds[tid] = TableWorld(schemas[tid],view,secret,enclave,host,None)
    peers = {t:w.enclave for t,w in worlds.items()}
    for world in worlds.values():
        world.enclave._table_enclaves = peers
    capabilities, sequences = {}, {}
    for client_id,filename in doc['credentials'].items():
        # Filenames are derived, never trusted as arbitrary filesystem paths.
        if filename != client_id.encode().hex()+'.bin':
            raise StateCorrupted("invalid credential filename")
        cap, seq = load_client_credentials(root/'client_credentials'/filename,client_id,base.f1,passphrase)
        if seq < base.uc[client_id]:
            raise StateCorrupted("Client sequence predates the Enclave checkpoint")
        if not set(cap.authorized_table_ids()).issubset(worlds):
            raise StateCorrupted("credential references an unknown table")
        capabilities[client_id],sequences[client_id] = cap,seq
    db = Database(worlds,base.registry,base.f1,base.f2,base.uc,capabilities,doc['counter_mode'])
    for cid,seq in sequences.items():db._seq_holders[cid][0] = seq
    from dbshield.p1p2 import check_counter_invariant
    problems = check_counter_invariant(worlds[order[0]].enclave,host)
    if problems:
        raise StateCorrupted("counter checkpoint mismatch: " + ';'.join(problems))
    extras = loaded.extra.get('table_extra',{})
    return (db,extras) if return_extras else db
