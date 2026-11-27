"""Encrypted original input records and object references, never query answers.

The caller receives a positive int64 row number BEFORE DBShield Update. The
number is ordinary input data in a declared DBShield column. New rows are
authenticated ciphertexts in SQLite. Older rows use BlobStore.
"""
import json
import secrets
from contextlib import closing
from pathlib import Path

from primitive import crypto
from .blobstore import LocalFileBlobStore, BlobCorrupted, derive_file_key

ROW_COLUMN = 'lake_row_id'
ROW_PREFIX = b'LAKEROW1'
MAX_ROW_ID = (1 << 63)-1
_ROW_AAD = b'LakeSQLiteRow1'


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
    def __init__(self, blobs, master_key):
        self.blobs = blobs
        self.master_key = master_key
        self.path = Path(blobs.root) / 'rows.sqlite3'

    @staticmethod
    def key(dataset_id, row_id):
        if type(row_id) is not int or not 0 < row_id <= MAX_ROW_ID:
            raise ValueError('invalid Lake row number')
        object_id = ROW_PREFIX+row_id.to_bytes(8,'big')+bytes(16)
        return LocalFileBlobStore.make_key(dataset_id,object_id,1)

    def put(self, dataset_id, objects, *, record=None):
        return self.put_many(dataset_id, [(objects, record)])[0]

    def _connect(self, *, write=False):
        import sqlite3

        db = sqlite3.connect(self.path, timeout=30)
        try:
            if write:
                db.execute('PRAGMA synchronous=EXTRA')
                db.execute('CREATE TABLE IF NOT EXISTS lake_rows ('
                           'dataset BLOB NOT NULL, row_id INTEGER NOT NULL, payload BLOB NOT NULL, '
                           'PRIMARY KEY (dataset, row_id)) WITHOUT ROWID')
        except BaseException:
            db.close()
            raise
        return db

    def _row_key(self, dataset_id, row_id):
        return derive_file_key(self.master_key, dataset_id, _ROW_AAD + row_id.to_bytes(8, 'big'), 1)

    def put_many(self, dataset_id, rows):
        """Commit encrypted Lake rows together before returning their locators."""
        if not rows:
            return []
        numbers = []
        with closing(self._connect(write=True)) as db, db:
            for objects, record in rows:
                document = dict(format='LakeRow1', objects=objects)
                if record is not None:
                    document.update(format='LakeRow2', record=dict(record))
                data = json.dumps(document, sort_keys=True, separators=(',', ':')).encode()
                while True:
                    row_id = secrets.randbelow(MAX_ROW_ID) + 1
                    if self.blobs.exists(self.key(dataset_id, row_id)):
                        continue
                    sealed = crypto.sym_encrypt(self._row_key(dataset_id, row_id), data, aad=_ROW_AAD)
                    inserted = db.execute('INSERT INTO lake_rows VALUES (?, ?, ?) '
                                          'ON CONFLICT(dataset, row_id) DO NOTHING', (dataset_id, row_id, sealed))
                    if inserted.rowcount:
                        numbers.append(row_id)
                        break
        return numbers

    def read(self, dataset_id, row_id):
        key = self.key(dataset_id, row_id)
        stored = None
        if self.path.is_file():
            with closing(self._connect()) as db:
                stored = db.execute('SELECT payload FROM lake_rows WHERE dataset=? AND row_id=?',
                                    (dataset_id, row_id)).fetchone()
        if stored is None:
            data = self.blobs.get(key)
        else:
            from cryptography.exceptions import InvalidTag

            try:
                data = crypto.sym_decrypt(self._row_key(dataset_id, row_id), stored[0], aad=_ROW_AAD)
            except (InvalidTag, ValueError) as exc:
                raise BlobCorrupted('Lake row authentication failed') from exc
        document = json.loads(data)
        fields = {'format', 'objects'}
        if document.get('format') == 'LakeRow2':
            fields.add('record')
            record = document.get('record')
            if (not isinstance(record, dict) or not record or ROW_COLUMN in record
                    or any(not isinstance(c, str) or type(v) not in (int, str) for c,v in record.items())):
                raise BlobCorrupted('invalid original Lake record')
        if set(document) != fields or document['format'] not in ('LakeRow1','LakeRow2') or not isinstance(document['objects'],list):
            raise BlobCorrupted('invalid encrypted Lake row')
        seen = set()
        for item in document['objects']:
            fields = {'object_id', 'version'}
            if set(item) == fields | {'ciphertext_sha256'}:
                digest = bytes.fromhex(item['ciphertext_sha256'])
            elif set(item) == fields | {'plaintext_len', 'source_sha256'}:
                digest = bytes.fromhex(item['source_sha256'])
                if type(item['plaintext_len']) is not int or item['plaintext_len'] < 0:
                    raise BlobCorrupted('invalid object length')
            else:
                raise BlobCorrupted('invalid object reference fields')
            oid = bytes.fromhex(item['object_id'])
            if len(oid)!=32 or oid.startswith(ROW_PREFIX) or len(digest)!=32:
                raise BlobCorrupted('invalid object identifier/digest')
            if type(item['version']) is not int or not 1 <= item['version'] < (1 << 32):
                raise BlobCorrupted('invalid object version')
            pair = item['object_id'],item['version']
            if pair in seen: raise BlobCorrupted('duplicate object reference')
            seen.add(pair)
        return document

    def get(self, dataset_id, row_id):
        return self.read(dataset_id, row_id)['objects']

    def numbers(self,dataset_id):
        if self.path.is_file():
            with closing(self._connect()) as db:
                found = db.execute('SELECT row_id FROM lake_rows WHERE dataset=?', (dataset_id,)).fetchall()
            yield from (row_id for row_id, in found)
        for key in self.blobs.list_keys('objects/'+dataset_id.hex()+'/'):
            ds,oid,version = LocalFileBlobStore.parse_key(key)
            if ds==dataset_id and len(oid)==32 and oid.startswith(ROW_PREFIX) and oid[16:]==bytes(16) and version==1:
                number = int.from_bytes(oid[8:16],'big')
                if 0 < number <= MAX_ROW_ID: yield number

    def delete(self,dataset_id,row_id):
        key = self.key(dataset_id, row_id)
        return bool(self.delete_many(dataset_id, [row_id])) or self.blobs.delete(key)

    def delete_many(self, dataset_id, row_ids):
        if not row_ids or not self.path.is_file():
            return 0
        with closing(self._connect(write=True)) as db, db:
            return db.executemany('DELETE FROM lake_rows WHERE dataset=? AND row_id=?',
                                  ((dataset_id, row_id) for row_id in row_ids)).rowcount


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
