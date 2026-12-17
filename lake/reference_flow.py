"""Lake-first ingestion with the Lake row number inside DBShield ciphertext.

No record->token/object map is retained. File references live in authenticated,
encrypted Lake rows; DBShield stores their locator as an ordinary integer field.
"""
from contextlib import nullcontext
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import sys

from dbshield import identity as identity_mod, p1p2
from . import persist
from .blobstore import LocalFileBlobStore, BlobNotFound, BlobCorrupted
from .rows import ROW_COLUMN, ROW_PREFIX, reference_domains
from .schema import validate_metadata
from .sealed_file import copy_package, new_file, read_package


@dataclass(frozen=True)
class SealedAttachment:
    path: Path
    allowed_recipients: frozenset[str]


@dataclass
class _PreparedBatch:
    rows: list = field(default_factory=list)
    row_ids: list = field(default_factory=list)
    items: list = field(default_factory=list)
    written: list = field(default_factory=list)
    verified_objects: dict = field(default_factory=dict)


class ReferenceFlow:
    def _clean_record(self,ds,metadata):
        return validate_metadata(metadata,{c:d for c,d in ds.domains.items() if c!=ROW_COLUMN})

    def _authenticated_file_metadata(self, key):
        # Handles and filesystem metadata are not evidence of authentic content.
        data = self.blobs.get(key)
        return dict(plaintext_len=len(data), source_sha256=hashlib.sha256(data).hexdigest())

    def _write_sealed_file(self, ds, item, written):
        from .lake import AssociationError, ObjectAccessDenied
        with item.path.open('rb') as source:
            manifest = read_package(source)
            file = manifest['file']
            oid = bytes.fromhex(file['object_id'])
            if file['table'] != ds.name or oid.startswith(ROW_PREFIX):
                raise AssociationError('sealed file table or object identifier does not match the upload')
            if manifest['keys'].keys() - item.allowed_recipients:
                raise ObjectAccessDenied('a sealed file recipient lacks access to this table')
            key = LocalFileBlobStore.make_key(ds.dataset_id, oid, file['version'])
            self.blobs.put_ciphertext(key, source, manifest)
            written.append(key)
        return dict(object_id=file['object_id'], version=file['version'],
                    ciphertext_sha256=manifest['ciphertext_sha256'])

    def _write_files(self,ds,files,versions,written,verified_objects):
        from .lake import ObjectHandle, new_object_id, LakeError
        result = []
        for item,version in zip(files,versions):
            if isinstance(item, SealedAttachment):
                result.append(self._write_sealed_file(ds, item, written))
                continue
            if type(version) is not int or not 1 <= version < (1 << 32):
                raise LakeError('object version must be a positive integer')
            if isinstance(item,ObjectHandle):
                key=LocalFileBlobStore.make_key(ds.dataset_id,item.object_id,item.version)
                if key not in verified_objects:
                    verified_objects[key] = self._authenticated_file_metadata(key)
                result.append(dict(object_id=item.object_id.hex(),version=item.version,
                                   **verified_objects[key]))
                continue
            oid=new_object_id()
            key=LocalFileBlobStore.make_key(ds.dataset_id,oid,version)
            if self.blobs.exists(key): raise LakeError('new object identifier already exists')
            written.append(key)
            if isinstance(item,(bytes,bytearray,memoryview)):
                data=bytes(item)
                info=self.blobs.put_bytes(key,data)
                digest=hashlib.sha256(data).hexdigest()
            else:
                source=open(item,'rb') if isinstance(item,(str,os.PathLike)) else item
                context=source if source is not item else nullcontext(source)
                hasher=hashlib.sha256()
                class HashingReader:
                    def read(self,size=-1):
                        chunk=source.read(size);hasher.update(chunk);return chunk
                    def seekable(self): return source.seekable()
                    def tell(self): return source.tell()
                    def seek(self,offset,whence=0):
                        nonlocal hasher
                        position=source.seek(offset,whence)
                        hasher=hashlib.sha256()
                        return position
                with context:
                    if not source.seekable():
                        raise LakeError('input stream must be seekable; plaintext temporary files are not created')
                    info=self.blobs.put_stream(key,HashingReader())
                digest=hasher.hexdigest()
            result.append(dict(object_id=oid.hex(),version=version,
                plaintext_len=int(info['total_len']),source_sha256=digest))
        return result

    def ingest(self,dataset,metadata,files=(),*,object_versions=None,commit=True,client=None):
        records = [(metadata, list(files))]
        versions = None if object_versions is None else [list(object_versions)]
        report, = self._ingest_batches(dataset, ((records, versions),), commit, client)
        return dict(report['items'][0],dataset=dataset,c_T=report['c_T_after'],p2_updates=report['p2_updates'])

    def batch_ingest(self,dataset,records,*,commit=True,client=None):
        report, = self.ingest_batches(dataset, (records,), commit=commit, client=client)
        return report

    def ingest_batches(self,dataset,batches,*,commit=True,client=None):
        """Yield committed reports; overlap only the next Lake batch with P1/P2.

        Consume fully or close this iterator before checkpoint/stop. Closing
        waits for preparation and discards files that never reached DBShield.
        """
        return self._ingest_batches(dataset, ((records, None) for records in batches), commit, client)

    def _ingest_batches(self,dataset,batches,commit,client):
        from .lake import LakeError
        ds=self._ds(dataset)
        resolved=self._resolve_client(ds,client)
        if ds.enclave is None and commit:
            raise LakeError('external session: use commit=False and checkpoint the runtime explicitly')
        if hasattr(resolved,'authorized_table_ids'): resolved._resolve(ds.schema)
        batches=iter(batches)
        current=pending=None
        with ThreadPoolExecutor(max_workers=1,thread_name_prefix='lake-prepare') as worker:
            try:
                batch=next(batches,None)
                if batch is None:return
                current=self._prepare_ingest(ds,*batch)
                while current is not None:
                    batch=next(batches,None)
                    if batch is not None:
                        pending=worker.submit(self._prepare_ingest,ds,*batch)
                    ready,current=current,None  # Submission now owns failure handling.
                    report=self._submit_ingest(ds,resolved,ready,commit)
                    del ready
                    yield report
                    if pending is not None:
                        waiting,pending=pending,None
                        current=waiting.result()
                        del waiting
            finally:
                error=sys.exc_info()[1]
                try:
                    if current is not None:self._discard_prepared(ds, current)
                    if pending is not None and not pending.cancel():
                        self._discard_prepared(ds, pending.result())
                except BaseException as cleanup_error:
                    if error is not None:raise error from cleanup_error
                    raise

    def _discard_prepared(self,ds,prepared):
        self.rows.delete_many(ds.dataset_id, prepared.row_ids)
        for key in reversed(prepared.written):self.blobs.delete(key)

    def _prepare_ingest(self,ds,records,versions=None):
        from .lake import LakeError
        records=[(metadata,list(files)) for metadata,files in records]
        if not records: raise LakeError('batch_ingest requires at least one record')
        if versions is None:versions=[[1]*len(files) for _,files in records]
        cleaned=[self._clean_record(ds,metadata) for metadata,_ in records]
        ids=[r[ds.schema.primary_key] for r in cleaned]
        if len(ids)!=len(set(ids)): raise LakeError('duplicate primary key inside batch')
        for (_,files),ver in zip(records,versions):
            if len(files)!=len(ver): raise LakeError('object_versions length differs from files')
        prepared=_PreparedBatch()
        permissions_changed=False
        try:
            try:
                lake_rows = []
                for clean,(_,files),ver in zip(cleaned,records,versions):
                    objects=self._write_files(ds,files,ver,prepared.written,prepared.verified_objects)
                    legacy_objects = (obj for obj in objects if 'source_sha256' in obj)
                    permissions_changed |= self.file_permissions.register(ds.name,legacy_objects,persist=False)
                    lake_rows.append((objects, clean))
                prepared.row_ids = self.rows.put_many(ds.dataset_id, lake_rows)
                for (objects, clean), number in zip(lake_rows, prepared.row_ids):
                    prepared.rows.append(dict(clean,**{ROW_COLUMN:number}))
                    pk=clean[ds.schema.primary_key]
                    rk=identity_mod.record_key_of(ds.dataset_id,pk)
                    prepared.items.append(dict(record_id=pk,logical_id=identity_mod.logical_id_of(ds.dataset_id,rk).hex(),
                                               lake_row_id=number,objects=objects))
            finally:
                # Persist even on preparation failure: ownership claims must not shrink.
                # A save failure reaches cleanup below, before any P1 submission.
                if permissions_changed:self.file_permissions.save()
            return prepared
        except BaseException:
            self._discard_prepared(ds, prepared)
            raise

    def _submit_ingest(self,ds,resolved,prepared,commit):
        before=ds.enclave.counter if ds.enclave is not None else None
        submitted=False
        try:
            # Check imports at submission, after any pipeline wait. P1 still
            # starts only after this batch's files and Lake rows are encrypted.
            for key, metadata in prepared.verified_objects.items():
                if self._authenticated_file_metadata(key) != metadata:
                    raise BlobCorrupted('imported file changed during ingestion')
            submitted=True
            if hasattr(resolved,'authorized_table_ids'):
                rep=resolved.insert(ds.schema,prepared.rows)
            else:
                rep=p1p2.batch_insert(resolved,ds.host,ds.enclave,prepared.rows)
        except BaseException as exc:
            confirmed_failure=(isinstance(exc,Exception) and not getattr(exc,'outcome_unknown',False)
                               and ds.enclave is not None)
            if not submitted or confirmed_failure:self._discard_prepared(ds, prepared)
            # Unknown/remote submission outcomes retain their encrypted files.
            raise
        if commit:self._commit_dataset(ds.name)
        return dict(dataset=ds.name,records=len(prepared.items),c_T_before=before,
                    c_T_after=ds.enclave.counter if ds.enclave is not None else None,
                    p2_batches=1,p2_updates=rep.updates,blocks_written=getattr(rep,'blocks_written',None),items=prepared.items)

    def _result_item(self,ds,row):
        from .lake import AssociationError
        if ROW_COLUMN not in row: raise AssociationError('DBShield row has no Lake locator')
        number=row[ROW_COLUMN]
        stored=self.rows.read(ds.dataset_id,number)
        objects=stored['objects']
        metadata={c:v for c,v in row.items() if c!=ROW_COLUMN}
        if 'record' in stored and stored['record'] != metadata:
            raise AssociationError('Lake original record differs from DBShield row')
        rk=identity_mod.record_key_of(ds.dataset_id,metadata[ds.schema.primary_key])
        return dict(metadata=metadata,logical_id=identity_mod.logical_id_of(ds.dataset_id,rk).hex(),
                    lake_row_id=number,objects=objects)

    def query(self,dataset,column,operator,value=None,lower=None,upper=None,*,client=None):
        from .lake import LakeError
        ds=self._ds(dataset);resolved=self._resolve_client(ds,client)
        if column not in ds.schema.columns: raise LakeError('unknown query column')
        if operator.lower() in ('=','==','equal','eq'):
            rows=self._do_query(resolved,dataset,ds,column,'eq',value,None,None)
        elif operator.lower() in ('range','between'):
            rows=self._do_query(resolved,dataset,ds,column,'range',None,lower,upper)
        else: raise LakeError('unsupported query operator')
        result=[self._result_item(ds,row) for row in rows]
        return sorted(result,key=lambda r:r['metadata'][ds.schema.primary_key])

    def _locate_object(self,dataset,object_id,version,lake_row_id,client):
        from .lake import AssociationError
        ds=self._ds(dataset);resolved=self._resolve_client(ds,client)
        oid=bytes.fromhex(object_id) if isinstance(object_id,str) else object_id
        if not isinstance(oid,bytes) or len(oid)!=32: raise AssociationError('invalid object identifier')
        oid_hex = oid.hex()
        candidates=self._do_query(resolved,dataset,ds,ROW_COLUMN,'eq',lake_row_id,None,None)
        for row in candidates:
            for obj in self.rows.get(ds.dataset_id,row[ROW_COLUMN]):
                if obj['object_id']==oid_hex and (version is None or obj['version']==version):
                    return ds, resolved, oid, obj
        raise AssociationError('object is not referenced by an authorized DBShield row')

    def get_object(self,dataset,object_id,*,lake_row_id,version=None,client=None):
        from .lake import AssociationError, ObjectHandle
        ds, _, oid, found = self._locate_object(dataset, object_id, version, lake_row_id, client)
        if 'ciphertext_sha256' in found:
            raise AssociationError('download this client-encrypted object with --sealed')
        handle=ObjectHandle(oid,found['version'],b'',found['plaintext_len'],bytes.fromhex(found['source_sha256']))
        if client is not None: self._check_object_permission(ds,handle,client)
        key=LocalFileBlobStore.make_key(ds.dataset_id,oid,found['version'])
        if not self.blobs.exists(key): raise BlobNotFound('referenced encrypted file is missing')
        data=self.blobs.get(key)
        if len(data)!=found['plaintext_len'] or hashlib.sha256(data).hexdigest()!=found['source_sha256']:
            raise BlobCorrupted('file differs from its authenticated Lake reference')
        return data

    def get_sealed_object(self, dataset, object_id, output, *, lake_row_id, client):
        from .lake import AssociationError, ObjectAccessDenied
        ds, resolved, oid, ref = self._locate_object(dataset, object_id, None, lake_row_id, client)
        if 'ciphertext_sha256' not in ref:
            raise AssociationError('the referenced file uses legacy Lake encryption')
        key = LocalFileBlobStore.make_key(ds.dataset_id, oid, ref['version'])
        with self.blobs.open_ciphertext(key) as source:
            manifest = read_package(source)
            file = manifest['file']
            if (file['table'], file['object_id'], file['version'], manifest['ciphertext_sha256']) != (
                    ds.name, ref['object_id'], ref['version'], ref['ciphertext_sha256']):
                raise BlobCorrupted('sealed file differs from its authenticated Lake reference')
            user = getattr(resolved, 'client_id', None)
            if user not in manifest['keys']:
                raise ObjectAccessDenied('no file key was sealed for this recipient')
            with new_file(output) as target:
                return copy_package(source, target, dict(manifest, keys={user: manifest['keys'][user]}))

    def _object_tables(self,digest):
        return self.file_permissions.tables(digest)

    def attach_database(self,db,*,extras=None):
        from .lake import Dataset, LakeError
        rocks_path = (Path(self.root) / 'database_state' / 'rocksdb').resolve()
        for world in db.tables.values():
            if ROW_COLUMN not in world.schema.columns or reference_domains(world.enclave.domains)!=world.enclave.domains:
                raise LakeError('declare reference_schema/reference_domains BEFORE DBShield Setup; existing schemas are not mutated')
            if getattr(world.host, 'rocks_path', None) != rocks_path:
                raise LakeError('the shared DBShield Host must use the Lake database_state/rocksdb directory')
        if any(set(extra)-{'lake_flow'} for extra in (extras or {}).values()):
            raise persist.StateCorrupted('legacy association checkpoints require explicit migration')
        self._db=db
        registered={}
        for tid,w in db.tables.items():
            name=w.schema.table_name
            self.datasets[name]=Dataset(name,w.schema,dict(w.enclave.domains),w.host,w.enclave,None)
            self._generations[name]=0;registered[tid.hex()]=name
        self._write_registry()
        return dict(tables=len(registered),datasets=registered,clients=sorted(db.clients))

    def attach_session(self,client,schemas,domains):
        """Bind a real remote SDK without importing Enclave state into Lake.

        Public schemas/domains are supplied by the application. Lake persistence
        and the runtime's administrative checkpoint are separate operations.
        A failed/disconnected remote insert conservatively retains encrypted
        objects: this endpoint cannot inspect or edit the worker's pending P1s.
        """
        from .lake import Dataset, LakeError
        if self._db is not None or self.datasets:
            raise LakeError('attach_session requires an unattached Lake')
        schemas=list(schemas)
        declared = {}
        for schema in schemas:
            table_domains = domains.get(schema.table_id, domains)
            if (ROW_COLUMN not in schema.columns or reference_domains(table_domains)!=table_domains
                    or set(table_domains) != set(schema.columns)):
                raise LakeError('declare reference_schema/reference_domains before Setup')
            client._resolve(schema)
            declared[schema.table_id] = dict(table_domains)
        self.datasets={s.table_name:Dataset(s.table_name,s,declared[s.table_id],None,None,client)
                       for s in schemas}
        return dict(tables=len(self.datasets),external_session=True)

    def object_extras(self):
        return {t.hex():{'lake_flow':'row-reference-v1'} for t in self._db.tables} if self._db else {}

    def _commit_dataset(self,name):
        import os
        ds=self._ds(name)
        if ds.enclave is None:
            raise persist.PersistError('external session: checkpoint the runtime separately')
        if ds.client is None:
            from .multi_persist import save_database
            save_database(os.path.join(self.root,'database_state'),self._db,self._passphrase,
                          table_extra=self.object_extras())
            return dict(dataset=name,shared_database=True)
        gen=self._generations.get(name,0)+1
        row_count = ds.host.stats(count_blocks=False)['emm']
        persist.save_lake(self._dataset_dir(name),ds.host.dump_public_state(),ds.enclave._st,self._passphrase,
                          generation=gen,extra={'lake_flow':'row-reference-v1',
                              'storage_backend':'rocksdb','emm_rows':row_count,
                              'domains':{c:persist._ser_domain(d) for c,d in ds.domains.items()}})
        from .multi_persist import save_client_credentials
        save_client_credentials(os.path.join(self._dataset_dir(name),'client-credential.bin'),
                                'default',ds.client._k_C,ds.client.seq_u,self._passphrase)
        self._generations[name]=gen
        return dict(dataset=name,generation=gen)

    def describe(self):
        return dict(root=self.root,datasets={n:dict(ds.describe(),lake_rows=sum(1 for _ in self.rows.numbers(ds.dataset_id)))
                                             for n,ds in self.datasets.items()},blobs=self.blobs.describe(),
                    persistence=persist.describe(),lake_reference_column=ROW_COLUMN)
