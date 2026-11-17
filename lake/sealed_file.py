"""Client-encrypted Lake attachments. Run this file directly on the user's device."""
import argparse
from contextlib import contextmanager, suppress
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import sys
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Ciphertext chunks, then canonical JSON, then (format, JSON length).
_MAGIC = b"DBSLKE01"
_TRAILER = struct.Struct(">8sI")
_CHUNK = 1 << 20
_TAG = 16
_ENCAP = 32
_WRAPPED = _ENCAP + 32 + _TAG
_MANIFEST_LIMIT = 1 << 20
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*")


class SealedFileError(ValueError):
    pass


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _hex(value, size):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{2 * size}}}", value) is not None


def _name(value):
    return isinstance(value, str) and _NAME.fullmatch(value) is not None


def _chunks(size):
    return range(max(1, (size + _CHUNK - 1) // _CHUNK))


def _ciphertext_size(manifest):
    size = manifest["file"]["size"]
    return size + _TAG * len(_chunks(size))


def read_package(source):
    """Read public framing and leave the stream at the start of the ciphertext."""
    end = source.seek(0, os.SEEK_END)
    if end < _TRAILER.size:
        raise SealedFileError("missing sealed Lake file trailer")
    source.seek(-_TRAILER.size, os.SEEK_END)
    trailer = source.read(_TRAILER.size)
    if len(trailer) != _TRAILER.size:
        raise SealedFileError("truncated sealed Lake file trailer")
    magic, length = _TRAILER.unpack(trailer)
    offset = end - _TRAILER.size - length
    if magic != _MAGIC or not 0 < length <= _MANIFEST_LIMIT or offset < _TAG:
        raise SealedFileError("invalid sealed Lake file trailer")
    source.seek(offset)
    encoded = source.read(length)
    try:
        manifest = json.loads(encoded)
    except ValueError as exc:
        raise SealedFileError("invalid sealed Lake manifest") from exc
    if not isinstance(manifest, dict) or manifest.keys() != {"file", "ciphertext_sha256", "keys"}:
        raise SealedFileError("invalid sealed Lake manifest")
    file = manifest["file"]
    if (not isinstance(file, dict)
            or file.keys() != {"table", "object_id", "version", "sender", "size"}
            or not _name(file["table"]) or not _hex(file["object_id"], 32)
            or not _hex(file["sender"], 32)
            or type(file["version"]) is not int or not 1 <= file["version"] < (1 << 32)
            or type(file["size"]) is not int or not 0 <= file["size"] <= offset):
        raise SealedFileError("invalid sealed Lake file metadata")
    keys = manifest["keys"]
    if (not _hex(manifest["ciphertext_sha256"], 32) or not isinstance(keys, dict) or not keys
            or any(not _name(user) or not _hex(key, _WRAPPED) for user, key in keys.items())
            or offset != _ciphertext_size(manifest) or encoded != _json(manifest)):
        raise SealedFileError("invalid sealed Lake file size, digest or key envelopes")
    source.seek(0)
    return manifest


def _write_manifest(target, manifest):
    encoded = _json(manifest)
    if len(encoded) > _MANIFEST_LIMIT:
        raise SealedFileError("sealed Lake manifest exceeds 1 MiB")
    target.write(encoded)
    target.write(_TRAILER.pack(_MAGIC, len(encoded)))


@contextmanager
def new_file(path):
    """Publish a fully written file once, without replacing an existing file."""
    temp = tempfile.NamedTemporaryFile(mode="wb", dir=Path(path).parent, prefix=".blob-", delete=False)
    try:
        with temp:
            yield temp
            temp.flush()
            os.fsync(temp.fileno())
        if os.name == "nt":
            os.rename(temp.name, path)
        else:
            os.link(temp.name, path)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temp.name)


def copy_package(source, target, manifest):
    """Copy only the verified ciphertext, then write the requested public manifest."""
    digest = hashlib.sha256()
    remaining = _ciphertext_size(manifest)
    while remaining:
        chunk = source.read(min(_CHUNK, remaining))
        if not chunk:
            raise SealedFileError("sealed Lake ciphertext is truncated")
        digest.update(chunk)
        target.write(chunk)
        remaining -= len(chunk)
    if digest.hexdigest() != manifest["ciphertext_sha256"]:
        raise SealedFileError("sealed Lake ciphertext digest differs")
    _write_manifest(target, manifest)
    return target.tell()


def _suite():
    from pyhpke import AEADId, CipherSuite, KDFId, KEMId
    return CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM)


def _fingerprint(public_key):
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def _file_binding(file, record_id):
    if type(record_id) is not int or not 0 <= record_id < (1 << 32):
        raise SealedFileError("record ID must be a uint32")
    # The business record ID is authenticated by the clients and stays out of the public package.
    return _json([file, record_id])


def _key_info(binding, ciphertext_digest, user):
    return b"DBShield/Lake/file-key/v1\0" + binding + bytes.fromhex(ciphertext_digest) + user.encode("ascii")


def seal_file(source, output, *, table, record_id, private_key, recipients):
    from pyhpke import KEMKey

    if not _name(table) or not recipients or any(not _name(user) for user in recipients):
        raise SealedFileError("a table and at least one valid recipient are required")
    file_key = AESGCM.generate_key(bit_length=256)
    cipher = AESGCM(file_key)
    sender = KEMKey.from_pyca_cryptography_key(private_key)
    suite = _suite()
    with Path(source).open("rb") as plaintext, new_file(output) as target:
        size = os.fstat(plaintext.fileno()).st_size
        file = dict(table=table, object_id=secrets.token_hex(32), version=1, size=size,
                    sender=_fingerprint(private_key.public_key()))
        binding = _file_binding(file, record_id)
        aad = b"DBShield/Lake/file-block/v1\0" + binding
        digest = hashlib.sha256()
        for index in _chunks(size):
            count = min(_CHUNK, size - index * _CHUNK)
            chunk = plaintext.read(count)
            if len(chunk) != count:
                raise SealedFileError("source file changed during encryption")
            nonce = index.to_bytes(12, "big")
            encrypted = cipher.encrypt(nonce, chunk, aad + nonce)
            target.write(encrypted)
            digest.update(encrypted)
        if plaintext.read(1):
            raise SealedFileError("source file changed during encryption")
        ciphertext_digest = digest.hexdigest()
        keys = {}
        for user, public_key in recipients.items():
            enc, ctx = suite.create_sender_context(
                KEMKey.from_pyca_cryptography_key(public_key),
                info=_key_info(binding, ciphertext_digest, user), sks=sender)
            keys[user] = (enc + ctx.seal(file_key)).hex()
        _write_manifest(target, dict(file=file, ciphertext_sha256=ciphertext_digest, keys=keys))
    return dict(object_id=file["object_id"], version=file["version"], sender=file["sender"])


def open_file(source, output, *, table, record_id, object_id, version, user, private_key, sender_public):
    from pyhpke import KEMKey, OpenError

    with Path(source).open("rb") as encrypted:
        manifest = read_package(encrypted)
        file = manifest["file"]
        if (file["table"], file["object_id"], file["version"]) != (table, object_id, version):
            raise SealedFileError("sealed Lake file does not match the expected object")
        if file["sender"] != _fingerprint(sender_public):
            raise SealedFileError("sealed Lake file sender differs from the pinned public key")
        if user not in manifest["keys"]:
            raise SealedFileError("no file key was sealed for this recipient")
        binding = _file_binding(file, record_id)
        wrapped = bytes.fromhex(manifest["keys"][user])
        try:
            ctx = _suite().create_recipient_context(
                wrapped[:_ENCAP], KEMKey.from_pyca_cryptography_key(private_key),
                info=_key_info(binding, manifest["ciphertext_sha256"], user),
                pks=KEMKey.from_pyca_cryptography_key(sender_public))
            cipher = AESGCM(ctx.open(wrapped[_ENCAP:]))
        except (OpenError, ValueError) as exc:
            raise SealedFileError("Lake file key authentication failed") from exc

        aad = b"DBShield/Lake/file-block/v1\0" + binding
        digest = hashlib.sha256()
        size = file["size"]
        with new_file(output) as target:
            for index in _chunks(size):
                count = min(_CHUNK, size - index * _CHUNK) + _TAG
                chunk = encrypted.read(count)
                if len(chunk) != count:
                    raise SealedFileError("sealed Lake ciphertext is truncated")
                nonce = index.to_bytes(12, "big")
                try:
                    plaintext = cipher.decrypt(nonce, chunk, aad + nonce)
                except InvalidTag as exc:
                    raise SealedFileError("Lake file block authentication failed") from exc
                digest.update(chunk)
                target.write(plaintext)
            if digest.hexdigest() != manifest["ciphertext_sha256"]:
                raise SealedFileError("sealed Lake ciphertext digest differs")


def _public(path):
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, X25519PublicKey):
        raise SealedFileError("expected an X25519 public key")
    return key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("keygen", help="save a password-protected private key and print the public PEM").add_argument(
        "private", type=Path)
    commands.add_parser("fingerprint", help="print the fingerprint of a public PEM").add_argument("public", type=Path)
    seal = commands.add_parser("seal", help="encrypt on the uploader's device")
    recover = commands.add_parser("open", help="authenticate and decrypt on the recipient's device")
    for command in (seal, recover):
        command.add_argument("input", type=Path)
        command.add_argument("output", type=Path)
        command.add_argument("--private", required=True, type=Path)
        command.add_argument("--table", required=True)
        command.add_argument("--record-id", required=True, type=int)
    seal.add_argument("--to", required=True, action="append", metavar="USER=PUBLIC_PEM")
    recover.add_argument("--user", required=True)
    recover.add_argument("--sender-public", required=True, type=Path)
    recover.add_argument("--object-id", required=True)
    recover.add_argument("--version", type=int, default=1)
    args = parser.parse_args()

    try:
        if args.command == "fingerprint":
            print(_fingerprint(_public(args.public)))
            return
        password = getpass.getpass("Local file key password: ").encode()
        if args.command == "keygen":
            if not password or password != getpass.getpass("Confirm password: ").encode():
                raise SealedFileError("password is empty or confirmation differs")
            key = X25519PrivateKey.generate()
            with new_file(args.private) as target:
                target.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.BestAvailableEncryption(password)))
            public = key.public_key()
            print(f"Public key SHA-256: {_fingerprint(public)}", file=sys.stderr)
            sys.stdout.buffer.write(public.public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
            return
        private = serialization.load_pem_private_key(args.private.read_bytes(), password)
        if not isinstance(private, X25519PrivateKey):
            raise SealedFileError("expected an X25519 private key")
        if args.command == "seal":
            recipients = {}
            for entry in args.to:
                user, sep, path = entry.partition("=")
                if not sep or not _name(user) or user in recipients:
                    raise SealedFileError("each --to must specify a distinct USER=PUBLIC_PEM")
                recipients[user] = _public(path)
            receipt = seal_file(args.input, args.output, table=args.table, record_id=args.record_id,
                                private_key=private, recipients=recipients)
            print(json.dumps(receipt))
        else:
            open_file(args.input, args.output, table=args.table, record_id=args.record_id,
                      object_id=args.object_id, version=args.version, user=args.user, private_key=private,
                      sender_public=_public(args.sender_public))
    except (ValueError, TypeError, OSError) as exc:
        parser.exit(1, f"{exc}\n")
    except ModuleNotFoundError as exc:
        if exc.name != "pyhpke":
            raise
        parser.exit(1, "install pyhpke==0.6.5 in a client Python 3.10+ environment\n")


if __name__ == "__main__":
    main()
