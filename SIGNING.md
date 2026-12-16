# Run the private signer and evidence archive

The administrator chooses one [installation profile](../platform-factory/installer/signing.md). Applications on GitHub Team use `publish.yml` for both `openbao` and `gcp-kms`. The separate `publish-native.yml` is for `github-native` on Enterprise Cloud. The [caller and registrar instructions](MANAGED.md#prepare-a-private-hosted-installation) cover the exact workflow permissions and approved control commit.

## Trust boundaries

| Role | Authority |
| --- | --- |
| Registrar | Approves the exact workload bindings, numeric repository IDs, artifact project, key, service address and expiry. Signs version 3 of the enrollment in the `platform-factory-managed-enrollment-v2` SSH namespace. |
| Builder and publisher | Build from the pinned recipe, verify reports and push the candidate. A separate GitHub-hosted publisher obtains a short-lived [OIDC identity](https://docs.github.com/en/actions/reference/security/oidc). It never holds a production signing key. |
| Signing service | Reads only candidates. Confirms the JWT, enrollment, protected branches, Actions attempt and immutable manifest before issuing a private [Cosign bundle](trusted_build/bundle.py). It cannot promote or authorize a release. |
| Evidence custodian | Retrieves the exact completed run and registry evidence independently. Signs the existing Ed25519 receipt only after verification. Separate the receipt key from registrar, image signer and deployer credentials. |
| Promoter | Checks the receipt, scan policy and authorization. Verifies that the approved image still has the exact manifest digest. Retain the previous verified release for rollback. |

No account should receive all roles. Review inherited access and apply the [artifact isolation plan](../platform-bootstrap/artifacts/README.md#choose-one-signing-provider) separately. The shared candidate writer receives no key permissions. Independent signer and custodian readers need GitHub App access to each selected caller and the workflow repository. Grant only read access for metadata, contents, Actions, checks and branch protection (administration read). Use a separate installation from controllers and registration workers.

## Provision the selected backend

1. For Cloud KMS, an authorized administrator supplies an enabled EC_SIGN_P256_SHA256 key version in the artifact project and independently distributes its P-256 public key. Scope the signer role to that CryptoKey. IAM operates at key scope. The exact version in `keyRef` and DER public key fingerprint are mandatory. Use workload credentials with application default discovery for the signer. Keep cloud key files out of the runner and release.
2. For OpenBao, the administrator supplies a dedicated non-exportable ECDSA P-256 Transit key. Allow only key metadata reads and signing for that one key. The [OpenBao trial](ops/OPENBAO.md) demonstrates rotation in an isolated lab. Production needs a recoverable, audited service over TLS. Use `BAO_ADDR`, `BAO_TOKEN` and optionally `BAO_CACERT` in the isolated service environment, with renewal controlled by its supervisor. Google application default credentials are still needed to read the candidate manifest.
3. For native signing, leave external settings null and skip service setup. The corresponding Enterprise workflow uses GitHub’s private attestations. The custodian needs an authenticated GitHub CLI and private registry access for `gh attestation verify oci://…`, including a Docker credential helper for the Artifact Registry host. Neither the token file nor Python’s Google authentication configures those tools.

## Install the protected policy

Use clean, immutable Linux checkouts of the approved enrolled workflow commit on the signer and custodian. Use Git, OpenSSH, Python 3.11+ and a virtual environment outside the checkout. Select the trust inputs independently of any publisher output. Authorize an exact workflow commit, registry revision, registrar key and artifact project number before preparing the file.

```sh
python3 -m pip install --only-binary=:all: -r signing-requirements.txt
python3 -m pip check
umask 077
python3 -B -m trusted_build.managed --check
test "$(git rev-parse HEAD)" = "$APPROVED_WORKFLOW_SHA"
cmp registrar.allowed_signers "$PF_REGISTRAR_SIGNERS"
REGISTRAR_SHA=$(sha256sum "$PF_REGISTRAR_SIGNERS" | cut -d' ' -f1)
jq -e --arg sha "$APPROVED_WORKFLOW_SHA" --arg number "$PROJECT_NUMBER" \
  --arg registrar "$REGISTRAR_SHA" \
  '{workflowSHA:$sha, ownerId:.github.ownerId, workflowRepositoryId:.github.repositories["platform-workflows"],
    registrarSHA256:$registrar, project:.gcp.artifactProject, projectNumber:$number, signing:.signing}' \
  "$PF_CONFIG" > "$PF_SIGNING_POLICY"
```

`PF_SIGNING_POLICY` must point to a new private file outside Git. Have the trust administrator review its exact contents before distribution. Older signed enrollment formats cannot authorize this candidate. Keep the previous release and trust materials available for historical verification. Do not reuse a native workflow grant for an external signing workflow.

Each service uses its own `PF_RUN_TOKEN_FILE` pointing to a current, owner-only GitHub App installation token outside Git. Use absolute paths. Atomically refresh the regular file before expiry. The verifier reads the token only for github.com. Configure each service's own candidate read credential. Never supply the expected build from an untrusted bundle.

## Start the independent service for Team providers

Set `PF_COSIGN` to a trusted absolute executable path and `PF_COSIGN_SHA256` to the independently reviewed 64-character release hash. The tested version is [Cosign 3.1.6](https://github.com/sigstore/cosign/releases/tag/v3.1.6). Set `PF_SIGNING_PUBLIC_KEY_FILE` to the reviewed PEM and provide that same public PEM as `PF_SIGNING_PUBLIC_KEY` in the caller's repository variables. Set `PF_SIGNING_LEDGER` to a new absolute SQLite file in a persistent, owner-only directory. Protect the filesystem and back up the ledger independently.

```sh
# Once for a new installation only
python3 -B -m trusted_build.signer init-ledger
# Operator-authorized check. Signs an unusable health probe.
python3 -B -m trusted_build.signer check
# A loopback server for integration testing
python3 -B -m trusted_build.signer serve
```

For hosted use deploy the WSGI factory `trusted_build.signer:application()` behind an approved TLS ingress with request limits, log redaction, timeouts and traffic controls. Use a single durable ledger across all requests. Disable debug logging, body capture and authorization header logging. The included loopback development server is for local tests. Monitor access to the configured key, token rotation, audit records and backup restoration.

Service startup and the explicit `check` operation each use one signing operation. Run an authorized check within 15 minutes of a readiness probe. The public `GET /v1/health` route checks recent success, the current policy, ledger, token file and public key. It triggers no remote signing operation. It cannot guarantee that an external permission has remained valid since the check. Each real request must succeed independently.

Only the pinned publisher sends `POST /v1/sign`. The service validates the GitHub JWT against the fixed issuer and the exact endpoint audience. It binds the private repository, numeric IDs, commit, push to main, run and attempt, reusable workflow path and SHA, and GitHub-hosted runner. It reconstructs the in-toto subject from protected enrollment and verifies [the registry](https://docs.cloud.google.com/artifact-registry/docs/reference/docker-api) by both run tag and manifest digest. The replay ledger reserves the token ID hash and attempt before the provider call. On an ambiguous response, inspect that record before starting a fresh approved attempt. Never recreate the ledger to retry.

The private signing configuration publishes nothing to public transparency or timestamp services. Store the protected ledger, raw proof and verified receipt independently with trusted retention times. These records provide internal audit evidence. They do not prove external transparency-log inclusion or an independently timestamped signature.

## Verify a completed run under independent custody

Obtain the `evidence-RUN_ID-ATTEMPT` artifact for the successful workflow attempt. Extract it into a new private directory. Both paths use `bundle.json`, `findings.json` and `image.spdx.json`. Select the expected JSON record independently using [the exact field contract](trusted_build/provenance.py) and an authenticated registry binding, trusted source, builder and recipe pins, reviewed report hashes and immutable manifest. Its `candidateImage` points to `pf-candidates` and `image` to `pf-approved`. Keep both names untagged. Read the digest separately. Do not copy the predicate into the expected record.

Use a separate Ed25519 receipt key in a protected, unencrypted PEM file accessible only to the custodian under this prototype. Set `ARCHIVE_ROOT` to a private directory outside Git, with durable storage and backups. Use absolute paths.

```sh
python3 -B -m trusted_build.archive \
  --policy "$PF_SIGNING_POLICY" --expected "$TRUSTED_RECORD" \
  --folder "$DOWNLOADED_EVIDENCE" --bundle "$DOWNLOADED_EVIDENCE/bundle.json" \
  --run-id "$RUN_ID" --attempt "$RUN_ATTEMPT" \
  --receipt-key "$RECEIPT_KEY" --destination "$ARCHIVE_ROOT" \
  --public-key "$PF_SIGNING_PUBLIC_KEY_FILE"
```

Omit `--public-key` for native verification. The archive verifies the exact completed attempt and the application’s successful `verify` check before issuing a receipt. It stores the bundle, statement, reports, raw manifest, run binding, external public key when used and receipt under the manifest and expected record digests. A changed record or conflicting archived file stops verification. A failed signing step leaves an ineligible candidate even if the image was already pushed.

## Recovery and provider changes

Pause new publishing, retain the archive and independently trusted historical verifier keys, and review unfinished attempts. Rotate the key with a separate administrator. Update the enrollment, fingerprint, service policy, caller pin and [federation trust](../platform-bootstrap/artifacts/README.md) together. Verify the new provider and a negative substitution test before accepting builds. Do not permit automatic fallback or overlapping issuer grants. Historical receipts can be verified against the original trusted public keys subject to the organization's revocation policy. Rebuilding from a compromised identity requires fresh approval.
