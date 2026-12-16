# Platform delivery workflows

The [registered builder](MANAGED.md) is an opt-in migration candidate for centrally
managed application builds. [Local enrollment](MANAGED.md#enroll-a-local-installation)
resolves approved workloads and their central recipes from one registry revision.
The hosted allowlist ships empty. The preview below
remains available until a separately reviewed trust cutover.

[Team signing and custody](SIGNING.md) supports Cosign with OpenBao or Cloud KMS. The separate [native workflow](.github/workflows/publish-native.yml) is an optional Enterprise Cloud configuration. Select one through signed enrollment.

## Preview publisher

[Publish Hello World](.github/workflows/publish-hello-world.yml) builds the
`platform-factory/hello-world` Dockerfile for Linux amd64, checks both HTTP endpoints
and scans the image before publishing it to Artifact Registry. Only a push to
`main` in that repository can run either job. No deployment files are edited.

## Where publication ends

The [Hello World caller](https://github.com/platform-factory/hello-world/blob/main/.github/workflows/publish.yml) skips pushes confined to `k8s/`. A documentation change outside that directory on main can still trigger a build. Publication writes an image to the shared registry. It leaves each environment’s release selection in [platform-config](https://github.com/platform-factory/platform-config/tree/main/fleet) unchanged.

A release pairs that image digest with the workload commit containing the target overlay. That commit can be newer than the source commit used for the image build. Preserve both references when reviewing a promotion.

## Connect the caller

Configure these GitHub Actions variables in `platform-factory/hello-world`.

| Variable | Value |
| --- | --- |
| `GCP_IMAGE_PROJECT` | Project ID containing the Docker repository `workloads` in `us-central1` |
| `GCP_IMAGE_PROVIDER` | `projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER` |
| `GCP_IMAGE_PUBLISHER` | `pf-image-publisher@PROJECT_ID.iam.gserviceaccount.com` |

Add a caller like this to `.github/workflows/publish.yml` in Hello World.
Replace `WORKFLOW_COMMIT` with the full reviewed commit SHA from this repository.

```yaml
name: Publish image
on:
  push:
    branches: [main]
    paths-ignore: ['k8s/**']

permissions: {}
jobs:
  publish:
    permissions:
      contents: read
      id-token: write
      attestations: write
    uses: platform-factory/platform-workflows/.github/workflows/publish-hello-world.yml@WORKFLOW_COMMIT
    with:
      project: ${{ vars.GCP_IMAGE_PROJECT }}
      provider: ${{ vars.GCP_IMAGE_PROVIDER }}
      publisher: ${{ vars.GCP_IMAGE_PUBLISHER }}
```

The run summary reports the registry digest. Downstream jobs can use
`needs.publish.outputs.image` for the full
`us-central1-docker.pkg.dev/PROJECT_ID/workloads/hello-world@sha256:…`
reference. The `digest` output includes the `sha256:` prefix. The `tag` output
combines the first 12 source commit characters with the UTC build time,
for example `a1b2c3d4e5f6-20260101T090000Z`. Promote that same digest through
the workload repository's environment overlays.

## Restrict publication

1. Require review of changes to the workflow, caller and Dockerfile on protected
   branches. Allow the caller to use this reusable workflow in GitHub Actions.
2. Grant the dedicated publisher `roles/artifactregistry.writer` on the
   `workloads` repository only. The role covers every image in that repository.
   Give this account no platform administration or Terraform state access.
3. Configure [Workload Identity Federation](https://github.com/google-github-actions/auth)
   for the GitHub Actions issuer. Grant `roles/iam.workloadIdentityUser` on the
   publisher only to the caller's mapped repository identity in a dedicated pool.
   Restrict the provider using the numeric owner and repository IDs, event, branch
   and [reusable workflow identity](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows).
   Substitute the IDs and the same SHA used by the caller in this example.

```text
assertion.repository_owner_id == 'OWNER_ID' &&
assertion.repository_id == 'HELLO_WORLD_ID' &&
assertion.event_name == 'push' &&
assertion.ref == 'refs/heads/main' &&
assertion.job_workflow_ref == 'platform-factory/platform-workflows/.github/workflows/publish-hello-world.yml@WORKFLOW_COMMIT'
```

Keep the trust policy and caller pin in sync when upgrading. The build job has
read access to the source. A separate runner verifies the archive checksum and
uses a ten-minute access token for [Docker authentication](https://docs.cloud.google.com/artifact-registry/docs/docker/authentication).
The publish job never runs the application. Neither job takes a service account key.

## Review a scan

The build runs the container with a read-only filesystem and expects `Healthy`
from `/healthz` and `Hello, World!` from `/` on port 8080. It then uses
[OSV-Scanner](https://google.github.io/osv-scanner/usage/) on the saved image.
The prototype blocks publication for scanner errors, missing Ubuntu Chisel
`libc6` inventory, unscored findings or any group score of 7.0 or above.
Lower scores raise a warning. The report covers packages detected in the
image. Check NuGet dependencies separately in the application build.

Download `hello-world-scan-*` from the run for the SPDX 2.3 inventory, JSON
findings, exit codes and archive checksum. The workflow requests 14 days of
retention for evidence and one day for the approved image archive. Rebuild
after updating the base image or resolving a finding.

Run the offline checks with Python 3, PyYAML, Bash, jq and actionlint installed.

```sh
python3 -B -m unittest discover -s tests
actionlint .github/workflows/publish-hello-world.yml
```

## Verify provenance before a release

The publisher signs the pushed manifest digest with GitHub artifact attestations. It also saves a separate bundle for 90 days. The build job still has only read access. The caller must grant `attestations: write` and the federation condition must match its reviewed workflow pin. A push can succeed before signing fails. Reject a candidate if the workflow failed, the attestation is missing, or verification fails.

Download the `hello-world-provenance-*` artifact from the successful run. Verify a digest-qualified reference with the authenticated registry client and the GitHub CLI. Use the independently approved **build** commit as `SOURCE_SHA`, even if a later commit selected the image for an overlay.

```sh
gh attestation verify "oci://$IMAGE" --repo platform-factory/hello-world \
  --signer-workflow platform-factory/platform-workflows/.github/workflows/publish-hello-world.yml \
  --signer-digest "$WORKFLOW_COMMIT" --source-digest "$SOURCE_SHA" \
  --deny-self-hosted-runners --bundle "$BUNDLE"
```

Check scan results independently. The bundle covers build provenance. Existing releases need their own evidence. This step does not enforce cluster admission or change release selection.
