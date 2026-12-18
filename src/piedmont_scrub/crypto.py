import hashlib
import json
import os

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .schema import Attestation, Signed

MANIFEST = "SANITIZATION_ATTESTATION.json"


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
        f.write(raw)


def keygen(path):
    key = Ed25519PrivateKey.generate()
    pub = path.with_suffix(".pub")
    if pub == path or pub.exists():
        raise ValueError("Choose an unused PEM key pair")
    write(path, key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    write(pub, key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    return pub


def sign(model, key_path=None):
    key = (
        ser.load_pem_private_key(key_path.read_bytes(), None)
        if key_path
        else Ed25519PrivateKey.generate()
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 key")
    return Signed(
        payload=model,
        public_key=key.public_key().public_bytes_raw().hex(),
        signature=key.sign(canonical(model.model_dump())).hex(),
    ).model_dump()


def check(obj, pubkey=None):
    parsed = Signed.model_validate(obj)
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(parsed.public_key))
    if pubkey:
        expected = ser.load_pem_public_key(pubkey.read_bytes())
        if (
            not isinstance(expected, Ed25519PublicKey)
            or expected.public_bytes_raw() != key.public_bytes_raw()
        ):
            raise ValueError("Untrusted public key")
    key.verify(bytes.fromhex(parsed.signature), canonical(obj["payload"]))
    return parsed.payload


def inventory(root):
    files = {}
    for p in root.rglob("*"):
        if p.is_symlink() or not (p.is_dir() or p.is_file()):
            raise ValueError("Unsafe release entry")
        if p.is_file() and p != root / MANIFEST:
            with p.open("rb") as f:
                files[p.relative_to(root).as_posix()] = hashlib.file_digest(f, "sha256").hexdigest()
    return files


def verify(path, pubkey=None):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("Ambiguous JSON")
        return dict(pairs)

    model = check(json.loads(path.read_bytes(), object_pairs_hook=unique), pubkey)
    if isinstance(model, Attestation) and (
        path.name != MANIFEST or path.is_symlink() or inventory(path.parent) != model.files
    ):
        raise ValueError("Release inventory mismatch")
    return model.kind
