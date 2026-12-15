"""Team signing backends and a narrow offline verifier for Cosign v0.3 bundles.

The broker authenticates the caller and constructs the statement. The custodian
independently matches the authenticated statement to its expected build record.
No caller supplies a signing executable, trusted public key, or provider policy.
"""

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from .plan import matches, require, unique

PREDICATE = "https://platform-factory.github.io/build/v1"
BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"
PAYLOAD = "application/vnd.in-toto+json"
# No public Fulcio, Rekor or timestamp service. Requires independent private audit.
PRIVATE_CONFIG = {
    "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
    "rekorTlogConfig": {},
    "tsaConfig": {},
}
HEX = r"[0-9a-f]{64}"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
KMS = (
    r"gcpkms://projects/([a-z][a-z0-9-]{4,28}[a-z0-9])"
    r"/locations/[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"/keyRings/[a-zA-Z0-9_-]{1,63}/cryptoKeys/[a-zA-Z0-9_-]{1,63}"
    r"/versions/[1-9][0-9]*"
)
MAX_BUNDLE = 2 * 1024 * 1024
MAX_STATEMENT = 1024 * 1024


def validate_signing(signing, project=None):
    """Validate a complete policy. An incomplete installer forecast cannot sign."""
    require(
        isinstance(signing, dict)
        and set(signing) == {"provider", "endpoint", "keyRef", "keySHA256"}
        and signing["provider"] in ("gcp-kms", "openbao", "github-native"),
        "Unknown signing policy",
    )
    if signing["provider"] == "github-native":
        require(
            all(signing[k] is None for k in ("endpoint", "keyRef", "keySHA256")),
            "Mixed signing policies",
        )
        return signing
    endpoint = signing["endpoint"]
    require(
        isinstance(endpoint, str)
        and len(endpoint) <= 253 + len("https:///v1/sign")
        and matches(rf"https://(?:{LABEL}\.)+[a-z]{{2,63}}/v1/sign", endpoint)
        and endpoint.split("/")[2].split(".")[-1]
        not in ("internal", "localhost", "local", "localdomain"),
        "Expected a dedicated HTTPS signer endpoint",
    )
    require(
        matches(HEX, signing["keySHA256"]) and signing["keySHA256"] != "0" * 64,
        "Missing signing key fingerprint",
    )
    ref = signing["keyRef"]
    if signing["provider"] == "openbao":
        require(matches("openbao://" + LABEL, ref), "Invalid OpenBao key")
    else:
        key = (
            re.fullmatch(KMS, ref) if isinstance(ref, str) and len(ref) <= 400 else None
        )
        require(
            key and (project is None or key[1] == project),
            "Expected an explicit Cloud KMS key version in the artifact project",
        )
    return signing


def check_key(signing, public_pem):
    """Authorize exactly one P-256 SPKI public key, pinned outside the bundle."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    validate_signing(signing)
    require(
        signing["provider"] != "github-native"
        and isinstance(public_pem, bytes)
        and len(public_pem) < 4096,
        "A trusted Cosign public key is required",
    )
    key = serialization.load_pem_public_key(public_pem)
    require(
        isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1),
        "Expected ECDSA P-256",
    )
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    pem = key.public_bytes(serialization.Encoding.PEM, fmt)
    der = key.public_bytes(serialization.Encoding.DER, fmt)
    require(
        pem.rstrip() == public_pem.replace(b"\r\n", b"\n").rstrip()
        and hashlib.sha256(der).hexdigest() == signing["keySHA256"],
        "Signing key differs from the approved key",
    )
    return key


def _json(data, limit):
    require(isinstance(data, bytes) and 0 < len(data) <= limit, "Invalid evidence size")
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
        # Reject non-finite numbers (including overflow) and unpaired surrogates.
        json.dumps(obj, ensure_ascii=False, allow_nan=False).encode()
    except (ValueError, TypeError, RecursionError):
        raise ValueError("Invalid evidence JSON") from None
    require(isinstance(obj, dict), "Expected an evidence object")
    return obj


def _statement(obj):
    require(
        isinstance(obj, dict)
        and set(obj) == {"_type", "predicateType", "predicate", "subject"}
        and obj["_type"] == "https://in-toto.io/Statement/v1"
        and obj["predicateType"] == PREDICATE
        and isinstance(obj["predicate"], dict)
        and obj["predicate"]
        and isinstance(obj["subject"], list)
        and len(obj["subject"]) == 1,
        "Expected a single-subject build/v1 statement",
    )
    image = obj["subject"][0]
    require(
        isinstance(image, dict)
        and set(image) == {"name", "digest"}
        and matches(r"[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+", image["name"])
        and not {".", ".."}.intersection(image["name"].split("/"))
        and isinstance(image["digest"], dict)
        and set(image["digest"]) == {"sha256"}
        and matches(HEX, image["digest"]["sha256"])
        and image["digest"]["sha256"] != "0" * 64,
        "Expected an untagged OCI name and one manifest digest",
    )
    return obj


def _decode(value):
    require(isinstance(value, str), "Missing base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Invalid base64") from None
    require(base64.b64encode(raw).decode() == value and raw, "Non-canonical base64")
    return raw


def verify(raw, signing, public_pem):
    """Verify the single DSSE signature and return only its authenticated JSON."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    key = check_key(signing, public_pem)
    data = _json(raw, MAX_BUNDLE)
    hint = base64.b64encode(bytes.fromhex(signing["keySHA256"])).decode()
    require(
        set(data) == {"mediaType", "verificationMaterial", "dsseEnvelope"}
        and data["mediaType"] == BUNDLE
        and data["verificationMaterial"] == {"publicKey": {"hint": hint}},
        "Expected a private key-based Sigstore v0.3 bundle",
    )
    envelope = data["dsseEnvelope"]
    require(
        isinstance(envelope, dict)
        and set(envelope) == {"payload", "payloadType", "signatures"}
        and envelope["payloadType"] == PAYLOAD
        and isinstance(envelope["signatures"], list)
        and len(envelope["signatures"]) == 1
        and isinstance(envelope["signatures"][0], dict)
        and set(envelope["signatures"][0]) == {"sig"},
        "Ambiguous DSSE envelope",
    )
    body = _decode(envelope["payload"])
    signature = _decode(envelope["signatures"][0]["sig"])
    kind = PAYLOAD.encode()
    pae = b"DSSEv1 %d %s %d " % (len(kind), kind, len(body)) + body
    try:
        key.verify(signature, pae, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise ValueError("Invalid DSSE signature") from None
    return _statement(_json(body, MAX_STATEMENT))


def _file(name):
    path = Path(name)
    require(path.is_absolute() and path.is_file(), "Missing provider credential or CA")
    return str(path)


def _environment(provider, work):
    """Do not propagate caller tokens, external service URLs or CLI overrides."""
    env = {"HOME": str(work), "TMPDIR": str(work), "PATH": os.defpath}
    if provider == "openbao":
        addr = os.environ.get("BAO_ADDR", "")
        token = os.environ.get("BAO_TOKEN", "")
        origin = re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::([0-9]{1,5}))?", addr)
        require(
            origin
            and int(origin[1] or 443) in range(1, 65536)
            and token
            and not any(c.isspace() for c in token),
            "Missing dedicated HTTPS OpenBao identity",
        )
        env.update(BAO_ADDR=addr, BAO_TOKEN=token)
        if os.environ.get("BAO_CACERT"):
            ca = _file(os.environ["BAO_CACERT"])
            env.update(VAULT_CACERT=ca, SSL_CERT_FILE=ca)
    elif provider == "gcp-kms":
        # Without an explicit ADC file use the service's attached workload identity.
        if os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"):
            env["GOOGLE_APPLICATION_CREDENTIALS"] = _file(
                os.environ["GOOGLE_APPLICATION_CREDENTIALS"]
            )
    else:
        raise ValueError("Unsupported Cosign provider")
    return env


def _invoke(binary, binary_sha256, signing, work):
    path = Path(binary)
    require(
        path.is_absolute()
        and not path.is_symlink()
        and path.is_file()
        and matches(HEX, binary_sha256),
        "Pin the Cosign executable",
    )
    env = _environment(signing["provider"], work)
    with path.open("rb") as exe:
        info = os.fstat(exe.fileno())
        require(
            stat.S_ISREG(info.st_mode)
            and not info.st_mode & 0o022
            and hashlib.file_digest(exe, "sha256").hexdigest() == binary_sha256,
            "Cosign executable differs from the approved binary",
        )
        # Keep the checked inode open through exec, even during a package upgrade.
        fd = exe.fileno()
        checked = Path(f"/proc/self/fd/{fd}")
        if not checked.exists():
            # Systems without procfs execute a private copy of the checked bytes.
            checked = work / "cosign"
            exe.seek(0)
            with checked.open("xb") as private:
                shutil.copyfileobj(exe, private)
            with checked.open("rb") as private:
                require(
                    hashlib.file_digest(private, "sha256").hexdigest() == binary_sha256,
                    "Cosign changed during copy",
                )
            checked.chmod(0o500)
        subprocess.run(
            [
                str(checked),
                "attest-blob",
                "--yes",
                "--key",
                signing["keyRef"],
                "--statement",
                "statement.json",
                "--bundle",
                "bundle.json",
                "--signing-config",
                "private.json",
            ],
            cwd=work,
            env=env,
            pass_fds=(fd,),
            check=True,
            timeout=60,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def sign(statement, signing, public_pem, *, binary, binary_sha256):
    """Sign only broker-generated data. Return the bundle after checking its contents."""
    check_key(signing, public_pem)
    body = json.dumps(
        _statement(statement), separators=(",", ":"), sort_keys=True, allow_nan=False
    ).encode()
    require(_json(body, MAX_STATEMENT) == statement, "Statement did not round trip")
    try:
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            (work / "private.json").write_text(json.dumps(PRIVATE_CONFIG))
            (work / "statement.json").write_bytes(body)
            _invoke(binary, binary_sha256, signing, work)
            with (work / "bundle.json").open("rb") as output:
                raw = output.read(MAX_BUNDLE + 1)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Cosign did not produce private signing evidence") from None
    verified = verify(raw, signing, public_pem)
    require(
        json.dumps(verified, sort_keys=True) == json.dumps(statement, sort_keys=True),
        "The authenticated statement differs from the requested build",
    )
    return raw
