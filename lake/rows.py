"""Encrypted original input records and object references, never query answers.

The caller receives a positive int64 row number BEFORE DBShield Update. The
number is ordinary input data in a declared DBShield column. BlobStore's existing
authenticated encryption protects both this reference list and the raw files.
"""
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .blobstore import LocalFileBlobStore, BlobAlreadyExists, BlobCorrupted

ROW_COLUMN = 'lake_row_id'
ROW_PREFIX = b'LAKEROW1'
MAX_ROW_ID = (1 << 63)-1


def reference_schema(schema):
    from dbshield.roles import Schema
    if ROW_COLUMN in schema.columns:
        return schema
    return Schema(schema.table_name,tuple(schema.columns)+(ROW_COLUMN,),schema.primary_key)


def reference_domains(domains):
    from dbshield.domain import AttributeDomain
    result = dict(domains)
    wanted = AttributeDomain(ROW_COLUMN,0,MAX_ROW_ID,indexed=False)
    if ROW_COLUMN in result and result[ROW_COLUMN] != wanted:
        raise ValueError('Lake reference column has a different declared domain')
    result[ROW_COLUMN] = wanted
    return result


class LakeRows:
    def __init__(self, blobs):
        self.blobs = blobs

    @staticmethod
    def key(dataset_id, row_id):
        if type(row_id) is not int or not 0 < row_id <= MAX_ROW_ID:
            raise ValueError('invalid Lake row number')
        object_id = ROW_PREFIX+row_id.to_bytes(8,'big')+bytes(16)
        return LocalFileBlobStore.make_key(dataset_id,object_id,1)

    def put(self, dataset_id, objects, *, record=None):
        document = dict(format='LakeRow1', objects=objects)
        if record is not None:
            document.update(format='LakeRow2', record=dict(record))
        data = json.dumps(document, sort_keys=True, separators=(',', ':')).encode()
        while True:
            row_id = secrets.randbelow(MAX_ROW_ID) + 1
            try:
                self.blobs.put_bytes(self.key(dataset_id, row_id), data, exclusive=True)
            except BlobAlreadyExists:
                continue
            return row_id

    def put_many(self, dataset_id, rows):
        """Sync encrypted rows concurrently and return their IDs in input order."""
        if len(rows) <= 1:
            return [self.put(dataset_id, objects, record=record) for objects, record in rows]
        writes = []
        try:
            with ThreadPoolExecutor(max_workers=8, thread_name_prefix='lake-row') as pool:
                for objects, record in rows:
                    writes.append(pool.submit(self.put, dataset_id, objects, record=record))
            return [write.result() for write in writes]
        except BaseException:
            for write in writes:
                if write.exception() is None:
                    self.delete(dataset_id, write.result())
            raise

    def read(self, dataset_id, row_id):
        document = json.loads(self.blobs.get(self.key(dataset_id,row_id)))
        fields = {'format', 'objects'}
        if document.get('format') == 'LakeRow2':
            fields.add('record')
            record = document.get('record')
            if (not isinstance(record, dict) or not record or ROW_COLUMN in record
                    or any(not isinstance(c, str) or type(v) is not int for c,v in record.items())):
                raise BlobCorrupted('invalid original Lake record')
        if set(document) != fields or document['format'] not in ('LakeRow1','LakeRow2') or not isinstance(document['objects'],list):
            raise BlobCorrupted('invalid encrypted Lake row')
        seen = set()
        for item in document['objects']:
            if set(item) != {'object_id','version','plaintext_len','source_sha256'}:
                raise BlobCorrupted('invalid object reference fields')
            oid, digest = bytes.fromhex(item['object_id']),bytes.fromhex(item['source_sha256'])
            if len(oid)!=32 or oid.startswith(ROW_PREFIX) or len(digest)!=32:
                raise BlobCorrupted('invalid object identifier/digest')
            if type(item['version']) is not int or not 1 <= item['version'] < (1 << 32) or type(item['plaintext_len']) is not int or item['plaintext_len']<0:
                raise BlobCorrupted('invalid object version/length')
            pair = item['object_id'],item['version']
            if pair in seen: raise BlobCorrupted('duplicate object reference')
            seen.add(pair)
        return document

    def get(self, dataset_id, row_id):
        return self.read(dataset_id, row_id)['objects']

    def numbers(self,dataset_id):
        for key in self.blobs.list_keys('objects/'+dataset_id.hex()+'/'):
            ds,oid,version = LocalFileBlobStore.parse_key(key)
            if ds==dataset_id and len(oid)==32 and oid.startswith(ROW_PREFIX) and oid[16:]==bytes(16) and version==1:
                number = int.from_bytes(oid[8:16],'big')
                if 0 < number <= MAX_ROW_ID: yield number

    def delete(self,dataset_id,row_id):
        return self.blobs.delete(self.key(dataset_id,row_id))


class FilePermissions:
    """Lake's existing whole-file access rule, not a DBShield row/answer map.

    Keep only source digest -> table names. Authentication prevents a Host from
    dropping an individual ownership claim by removing a Lake reference row.
    Whole-state rollback still requires an external trust anchor (not added).
    """
    def __init__(self,root,master_key,*,existing_data=False):
        from .persist import StateCorrupted
        from .blobstore import derive_file_key
        from primitive import crypto
        self.path=Path(root)/'file_permissions.bin'
        self.key=derive_file_key(master_key,b'LakeFilePermissions',b'owners',1)
        self.owners={}
        self._dirty=False
        if self.path.exists():
            try:
                doc=json.loads(crypto.sym_decrypt(self.key,self.path.read_bytes(),aad=b'LakeFilePermissions1'))
                if set(doc)!={'format','owners'} or doc['format']!='LakeFilePermissions1':raise ValueError()
                for digest,names in doc['owners'].items():
                    if len(bytes.fromhex(digest))!=32 or not isinstance(names,list) or not names or any(not isinstance(n,str) or not n for n in names):
                        raise ValueError()
                    self.owners[digest]=set(names)
            except Exception as exc:
                raise StateCorrupted('Lake file permission state failed authentication/validation') from exc
        elif existing_data:
            raise StateCorrupted('Lake file permission state is missing; refusing an empty authorization fallback')
        else:
            self.save()

    def save(self):
        from primitive import crypto
        from .persist import _atomic_write
        doc=dict(format='LakeFilePermissions1',owners={h:sorted(names) for h,names in self.owners.items()})
        _atomic_write(str(self.path),crypto.sym_encrypt(self.key,json.dumps(doc,sort_keys=True).encode(),aad=b'LakeFilePermissions1'))
        self._dirty=False

    def register(self,table,objects,*,persist=True):
        # Failed persistence stays pending across retries of the same objects.
        changed=self._dirty
        for obj in objects:
            names=self.owners.setdefault(obj['source_sha256'],set())
            if table not in names:names.add(table);changed=True
        self._dirty=changed
        if changed and persist:self.save()
        return changed

    def tables(self,digest):
        return set(self.owners.get(digest.hex(),()))
