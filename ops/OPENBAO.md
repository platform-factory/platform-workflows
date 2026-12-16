# Exercise private signing and rotation locally

The [ARM64 trial](openbao_trial.py) runs the actual [signing adapter](../trusted_build/bundle.py), Cosign and an isolated development OpenBao server. Run it from the platform-workflows repository root. It uses Python 3.11 or newer, curl and a Docker engine with native Linux ARM64 containers and support for `docker image save --platform`.

## Prepare public tools

The trial uses the [Cosign 3.1.6](https://github.com/sigstore/cosign/releases/tag/v3.1.6) and [OpenBao 2.7.3](https://github.com/openbao/openbao/releases/tag/v2.7.3) Linux ARM64 releases. Inspect the pinned hashes in the script before executing it. The script checks downloaded files against these SHA-256 values. There is no independent release signature check.

```sh
tools=$(mktemp -d)
curl -fsSL https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-arm64 -o "$tools/cosign"
curl -fsSL https://github.com/openbao/openbao/releases/download/v2.7.3/openbao_2.7.3_linux_arm64.tar.gz -o "$tools/bao.tgz"
python3 -I -m pip download --platform musllinux_1_2_aarch64 --implementation cp \
  --python-version 3.13 --abi cp313 --only-binary=:all: --dest "$tools" \
  cryptography==46.0.7 cffi==2.0.0 pycparser==3.0
docker pull --platform linux/arm64 python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d
```

## Run without external networking

```sh
python3 -I -B ops/openbao_trial.py "$tools"
```

Only the public manifest bytes, reviewed adapter sources and pinned test dependencies are streamed to Docker. Docker uses a disposable container with no external network, host mounts, published ports or real credentials. OpenBao generates a temporary CA for its TLS listener on container loopback. The trial creates a non-exportable P-256 key and gives the signer permission to read its public key and sign through Transit. A separate test administrator rotates the key. The signer must reject a stale pin. After shutdown, both the adapter and Cosign must accept each proof with the correct public key. The adapter must refuse both cross-version substitutions.

Expect a zero exit code and a JSON report with `versionsVerifiedAfterShutdown` equal to 2. Cosign warns because the test explicitly skips transparency-log verification. No public log or timestamp service is configured. Keep independent private signing and archival records in a real installation.

This test uses a real cached OCI manifest and a synthetic predicate. It creates no release receipt and establishes no hosted authority. GitHub workflow identity, the production signing service, Cloud KMS, archive retention and promotion require separate verification. Delete the temporary tools directory when finished.
