"""Run the real private signer on temporary Linux ARM64 loopback. See OPENBAO.md."""

import argparse
import hashlib
import io
import json
import os
import secrets
import subprocess
import tarfile
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d"
MANIFEST = "e4dcc09b7951be50edb3d2e10c9973d6577298b85460d77d3e431cb26e6db65b"
PINS = {
    "cosign": "bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334",
    "bao.tgz": "b505b07af4206fdf0e81b747fcb7e9e63f2c2b05e26ead973cce62d0ed07d0e0",
    "cryptography-51.0.1-cp311-abi3-musllinux_1_2_aarch64.whl": "4378e87a8501905bbc787de83e54bc6e443e414733a761d121f565d6627d75ac",
    "cffi-2.0.0-cp313-cp313-musllinux_1_2_aarch64.whl": "d9b29c1f0ae438d5ee9acb31cadee00a58c46cc9c0b2f9038c6b0b3470877a8c",
    "pycparser-3.0-py3-none-any.whl": "b727414169a36b7d524c1c3e31839a521725078d7b2ff038656844266160a992",
}


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def prepare(tools, tmp):
    """Put only reviewed sources, a public OCI manifest and checked tools in the tar."""
    archive = tmp / "files.tar"
    image = tmp / "image.tar"
    subprocess.run(
        ["docker", "image", "save", "--platform", "linux/arm64", "-o", image, IMAGE],
        timeout=60,
        check=True,
    )
    with tarfile.open(image) as package:
        manifest = package.extractfile("blobs/sha256/" + MANIFEST).read()
    check(hashlib.sha256(manifest).hexdigest() == MANIFEST, "Unexpected cached image")
    with tarfile.open(archive, "w") as data:

        def add(name, content, mode=0o600):
            item = tarfile.TarInfo(name)
            item.mode = mode
            item.size = len(content)
            data.addfile(item, io.BytesIO(content))

        add("manifest.json", manifest)
        add("trial.py", Path(__file__).read_bytes())
        for name in ("__init__.py", "plan.py", "bundle.py"):
            path = ROOT / "trusted_build" / name
            add("trusted_build/" + name, path.read_bytes())
        for name, expected in PINS.items():
            content = (tools / name).read_bytes()
            check(
                hashlib.sha256(content).hexdigest() == expected,
                "Checksum mismatch for " + name,
            )
            if name == "bao.tgz":
                with tarfile.open(fileobj=io.BytesIO(content)) as package:
                    check(
                        package.getmember("bao").isfile(), "Unexpected OpenBao archive"
                    )
                    add("bao", package.extractfile("bao").read(), 0o700)
            else:
                add(name, content, 0o700 if name == "cosign" else 0o600)
    return archive


def run(tools):
    init = """
        umask 077
        tar xf -
        python3 -I -B -m pip --disable-pip-version-check install -q --no-compile --no-cache-dir --target /work/deps --no-index --no-deps ./*.whl
        timeout 60 python3 -I -B -c 'import sys; sys.path[:0]=["/work","/work/deps"]; import trial; trial.exercise()'
    """
    with (
        tempfile.TemporaryDirectory() as tmp,
        prepare(tools, Path(tmp)).open("rb") as stream,
    ):
        subprocess.run(
            [
                "docker",
                "run",
                "-i",
                "--rm",
                "--pull=never",
                "--network=none",
                "--read-only",
                "--user",
                "65534:65534",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--tmpfs",
                "/work:rw,exec,nosuid,nodev,mode=1777,size=600m",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=64m",
                "-w",
                "/work",
                "-e",
                "HOME=/work",
                IMAGE,
                "sh",
                "-ec",
                init,
            ],
            stdin=stream,
            timeout=100,
            check=True,
        )


def exercise():
    """Run only in the no-network test container. Never write tokens or keys to stdout."""
    from trusted_build import bundle

    check(
        os.geteuid() == 65534
        and Path.cwd() == Path("/work")
        and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"},
        "Expected isolated test container",
    )
    addr = "https://127.0.0.1:8200"
    ca = "/work/vault-ca.pem"
    root = secrets.token_hex(32)
    admin = dict(os.environ, BAO_ADDR=addr, BAO_CACERT=ca, BAO_TOKEN=root)

    def bao(*args, body=None):
        return subprocess.check_output(
            ["/work/bao", *args],
            env=admin,
            input=body,
            text=True,
            timeout=10,
            stderr=subprocess.DEVNULL,
        ).strip()

    def public_key():
        from cryptography.hazmat.primitives import serialization

        keys = json.loads(bao("read", "-format=json", "transit/keys/trial"))["data"]
        check(keys["exportable"] is False, "Test key is exportable")
        version = str(keys["latest_version"])
        pem = keys["keys"][version]["public_key"].encode()
        key = serialization.load_pem_public_key(pem)
        der = key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cfg = {
            "provider": "openbao",
            "endpoint": "https://trial.example.org/v1/sign",
            "keyRef": "openbao://trial",
            "keySHA256": hashlib.sha256(der).hexdigest(),
        }
        return cfg, pem

    def sign(cfg, pem):
        return bundle.sign(
            statement, cfg, pem, binary="/work/cosign", binary_sha256=PINS["cosign"]
        )

    subject = {
        "name": "registry.example/candidates/trial",
        "digest": {"sha256": MANIFEST},
    }
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [subject],
        "predicateType": bundle.PREDICATE,
        "predicate": {"trialOnly": True},
    }
    server = subprocess.Popen(
        [
            "/work/bao",
            "server",
            "-dev",
            "-dev-tls",
            "-dev-no-store-token",
            "-dev-listen-address=127.0.0.1:8200",
            "-dev-tls-cert-dir=/work",
            "-dev-root-token-id=" + root,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(60):
            check(server.poll() is None, "Disposable server stopped")
            try:
                bao("status")
                break
            except subprocess.CalledProcessError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Loopback TLS unavailable")
        bao("secrets", "enable", "transit")
        bao("write", "transit/keys/trial", "type=ecdsa-p256")
        bao(
            "policy",
            "write",
            "trial",
            "-",
            body="""
            path "transit/keys/trial" { capabilities = ["read"] }
            path "transit/sign/trial" { capabilities = ["update"] }
            path "transit/sign/trial/sha2-256" { capabilities = ["update"] }
        """,
        )
        token = bao(
            "token",
            "create",
            "-no-default-policy",
            "-policy=trial",
            "-ttl=90s",
            "-field=token",
        )
        os.environ.update(BAO_ADDR=addr, BAO_CACERT=ca, BAO_TOKEN=token)
        first = public_key()
        before = sign(*first)
        bao("write", "-f", "transit/keys/trial/rotate")
        second = public_key()
        check(first != second, "Rotation did not change the trusted public key")
        try:
            sign(*first)
        except ValueError:
            pass
        else:
            raise RuntimeError("Signing under a stale pin succeeded")
        after = sign(*second)
    finally:
        server.terminate()
        server.wait(timeout=10)
        for key in ("BAO_ADDR", "BAO_CACERT", "BAO_TOKEN"):
            os.environ.pop(key, None)

    for proof, expected, wrong in [(before, first, second), (after, second, first)]:
        check(
            bundle.verify(proof, *expected) == statement,
            "Changed authenticated payload",
        )
        try:
            bundle.verify(proof, *wrong)
        except ValueError:
            pass
        else:
            raise RuntimeError("Cross-version verification succeeded")
        Path("trial.pub").write_bytes(expected[1])
        Path("bundle.json").write_bytes(proof)
        # This experiment's private configuration has no transparency log.
        subprocess.run(
            [
                "/work/cosign",
                "verify-blob-attestation",
                "--key",
                "trial.pub",
                "--bundle",
                "bundle.json",
                "--type",
                bundle.PREDICATE,
                "--insecure-ignore-tlog=true",
                "manifest.json",
            ],
            timeout=10,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    print(
        json.dumps(
            {
                "scope": "Offline Team provider adapter only. Synthetic trial predicate, no receipt.",
                "finishedUTC": datetime.now(UTC).isoformat(),
                "versions": {
                    "cosign": "3.1.6",
                    "openbao": "2.7.3",
                    "platform": "linux/arm64",
                },
                "manifest": "sha256:" + MANIFEST,
                "externalNetwork": False,
                "tls": "loopback CA",
                "provider": "openbao",
                "nonExportable": True,
                "versionsVerifiedAfterShutdown": 2,
                "staleSigningPin": "refused",
                "crossVersionVerification": "refused",
                "verifiedBy": [
                    "trusted_build.bundle",
                    "cosign verify-blob-attestation",
                ],
                "transparencyLog": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path, help="Pre-staged tools from ops/OPENBAO.md")
    os.umask(0o077)
    run(parser.parse_args().tools)
