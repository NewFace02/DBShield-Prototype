"""Fresh identifiers for the paper's r.id, separate from business attributes.

The supported Client assigns 256 random bits once per new INSERT. The ID is
carried inside the Client/Enclave session and authenticated row ciphertext;
Host receives H3(T.id || r.id) only when the queried index reveals candidates.
No business-key lookup or retained identifier map is needed.
"""
import secrets


RECORD_ID_BYTES = 32


def validate_record_id(value):
    """Check encoding, not entropy: low-level callers must supply a fresh ID."""
    if type(value) is not bytes:
        raise TypeError("record_id must be bytes")
    if len(value) != RECORD_ID_BYTES:
        raise ValueError("record_id must contain exactly 32 bytes")
    return value


def new_record_id():
    return validate_record_id(secrets.token_bytes(RECORD_ID_BYTES))
