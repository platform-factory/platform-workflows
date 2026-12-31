# Platform delivery workflows

These workflows build, scan, test and publish container images. Google grants short-lived upload credentials to approved workflow runs. [Releasing the image](#where-publication-ends) is a separate change in the service repository.

| Workflow | Who uses it |
| --- | --- |
| [publish-service.yml](.github/workflows/publish-service.yml) | Services approved for this workflow in platform-access, including Loki, Mimir and Grafana. [How to use it](#publish-a-service) |
| [publish-hello-world.yml](.github/workflows/publish-hello-world.yml) | [Hello World](#hello-world) only |

A signed builder for managed releases is [archived](https://github.com/platform-factory/platform-factory/blob/main/docs/production-controls.md).

## Publish a service

The starter checks your deployment files. Publishing an image requires a separate setup.

**If you fork the platform**, update the three `github.repository_owner` conditions in [publish-service.yml](.github/workflows/publish-service.yml) and the repository it reads scan exceptions from. Otherwise the jobs skip callers outside this organization. Point the caller's `uses` entry at your fork. Configure [provider trust](#restrict-publication) for your own organization, repository IDs and exact workflow commit before the first build.

1. **Prepare the build.** Supply a Dockerfile for Linux amd64 and a Bash script at `tests/image.sh`. The script receives the local image name and tag as one argument. Exit with a nonzero status if the test fails.
2. **Check the package inventory.** The scanner must identify at least one Alpine, Debian or Ubuntu system package and at least one package outside those ecosystems. An image with only one of these groups fails even if the scanner reports no vulnerabilities.
3. **Arrange publishing access.** Follow [both pull requests in platform-access](https://github.com/platform-factory/platform-access#let-a-service-publish-its-image). First add the repository name and numeric ID to `PUBLISHING` under `publish-service.yml`. Then update the grant and provider rule in `images/publish.yaml`. An administrator must [verify ownership for every registry reader](https://github.com/platform-factory/platform-management#activation) before syncing the entire `access-images` application at the merged commit.
4. **Connect the caller.** Set the [three Actions variables](#connect-the-caller) and add the workflow below, using the exact commit approved for `publish-service.yml`.

On a push to `main` that triggers the caller, three jobs run in order on separate machines. **Build** saves and scans the image. **Test** runs your script against a copy. **Publish** verifies the original archive's checksum, uploads the image under the calling repository's name and signs a record of its origin. The test can stop publication but cannot change the archive that gets uploaded.

### Findings in a packaged program

The shared workflow reads [`scan-exceptions/<service>.json`](scan-exceptions) from `main`. A missing or unreadable file grants no exceptions. An entry may [expire](#accept-a-finding-for-a-limited-time) or identify a version that already fixed a finding.

Use `fixed` only when the scanner reports the package version as `(devel)`. Supply the base image and first fixed version, for example `docker.io/grafana/grafana:9.2.4`, in place of `expires`. The Dockerfile must use a single base image pinned by version and digest. The workflow checks the registry for a matching digest and requires the same image at or above the fixed version. This exception has no expiry date.

## Hello World

[Publish Hello World](.github/workflows/publish-hello-world.yml) builds the
`platform-factory/hello-world` Dockerfile for Linux amd64, checks both HTTP endpoints
and scans the image before publishing it to Artifact Registry. Only a push to
`main` in that repository can run either job. This workflow edits no deployment files.

## Where publication ends

Both publishers return an image reference, digest and tag. Neither edits deployment files.

- **New services** release by changing the image in the workload's `values.yaml`. [Loki, Mimir and Grafana](https://github.com/platform-factory/platform-factory/blob/main/docs/adr/0041-tools-as-ordinary-services.md) use a pull request for `shared-nonprod` and another for `shared-prod`.
- **[Hello World](https://github.com/platform-factory/hello-world/blob/main/.github/workflows/publish.yml)** adds a `release-dev` job in its own repository. A deploy key stored in the `dev-release` environment lets the bot commit the new tag directly to `main` under `k8s/dev`. Staging and production use pull requests. The caller skips pushes confined to `k8s/`, so that bot commit does not trigger another build.

## Connect the caller

Configure these GitHub Actions variables in the service repository.

| Variable | Value |
| --- | --- |
| `GCP_IMAGE_PROJECT` | Project ID containing the Docker repository `workloads` in `us-central1` |
| `GCP_IMAGE_PROVIDER` | `projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER` |
| `GCP_IMAGE_PUBLISHER` | `pf-image-publisher@PROJECT_ID.iam.gserviceaccount.com` |

Add this caller to `.github/workflows/publish.yml`. Replace `WORKFLOW_COMMIT` with the full commit SHA that [platform-access](https://github.com/platform-factory/platform-access/blob/main/images/publish.yaml) allows for `publish-service.yml`. The example skips changes confined to `k8s/`. A documentation change elsewhere can trigger a build.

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
    uses: platform-factory/platform-workflows/.github/workflows/publish-service.yml@WORKFLOW_COMMIT
    with:
      project: ${{ vars.GCP_IMAGE_PROJECT }}
      provider: ${{ vars.GCP_IMAGE_PROVIDER }}
      publisher: ${{ vars.GCP_IMAGE_PUBLISHER }}
```

The run summary reports the full registry path, tag and digest. Downstream jobs can read `needs.publish.outputs.image` for the full reference pinned by digest, `digest` for the `sha256:` value or `tag` for the first 12 source commit characters and UTC build time, for example `a1b2c3d4e5f6-20260101T090000Z`. [Verify the image](#verify-provenance-before-a-release) before using it in a release.

## Restrict publication

1. Require review of changes to the workflow, caller and Dockerfile on protected
   branches. Allow the caller to use this reusable workflow in GitHub Actions.
2. Create the `workloads` repository, the dedicated publisher account, a
   dedicated [Workload Identity Federation](https://github.com/google-github-actions/auth)
   pool and its provider, `publish`, by hand. The management cluster can change the
   provider later, but it cannot create it. Give the publisher no platform
   administration or Terraform state access.
3. [Authorize each service](https://github.com/platform-factory/platform-access#let-a-service-publish-its-image) in platform-access. The publisher has `roles/artifactregistry.writer` on the `workloads` repository, covering every image in it. Each approved calling repository gets `roles/iam.workloadIdentityUser` on the publisher through its mapped identity. The [provider rule](https://github.com/platform-factory/platform-access/blob/main/images/publish.yaml) checks the GitHub owner and repository numbers, push event, branch and [reusable workflow identity](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows). Each workflow has its own approved commit and callers.

A new commit of the publish workflow needs these steps, in this order.

1. Merge the workflow change here.
2. Put the new commit in `images/publish.yaml` in platform-access and merge it.
   An administrator [checks every grant and syncs the whole images folder](https://github.com/platform-factory/platform-access#change-access) at that exact merged commit.
3. Put the same commit in every caller of that workflow.

Each caller fails to publish until its workflow commit matches the synced rule.

The build job has read access to the source. A separate runner verifies the archive checksum and
uses a ten-minute access token for [Docker authentication](https://docs.cloud.google.com/artifact-registry/docs/docker/authentication).
The publish job never runs the application. None of the jobs needs a service account key.

## Review a scan

Both workflows use [OSV-Scanner](https://google.github.io/osv-scanner/usage/) on the saved image. Scanner errors and incomplete inventory stop publication. Unscored findings and severity scores of 7.0 or higher block publication unless a reviewed exception applies. Check application dependencies separately. The report covers only what the scanner detects in the image.

| Workflow | Required inventory |
|---|---|
| `publish-service.yml` | SPDX 2.3 with more than one package, plus [both package groups](#publish-a-service) in the scan |
| `publish-hello-world.yml` | SPDX 2.3 and scan results identifying Ubuntu Chisel's `libc6` |

Download `<service>-scan-*` from the run for the inventory, findings, exit codes and archive checksum. Both workflows request 14 days of retention for evidence and one day for the approved image archive.

### Accept a finding for a limited time

Open a pull request against [`scan-exceptions.json`](scan-exceptions.json) for Hello World or [`scan-exceptions/<service>.json`](scan-exceptions) for the shared workflow. Include all four fields.

| Field | Value |
| --- | --- |
| `id` | The exact finding ID in the scan report |
| `package` | The package it was found in |
| `reason` | Why publishing is acceptable for now |
| `expires` | A date (UTC) at most 30 days away. From that day the finding blocks again. |

Both workflows read the applicable list from `main` on each build, independently of the workflow pin. Anyone who can merge here can therefore accept a finding. Review exception changes as carefully as workflow changes. Check the warnings and saved scan evidence, and remove temporary exceptions when you can deploy a fix.

Run the offline checks with Python 3, PyYAML, Bash, jq and actionlint installed.

```sh
python3 -B -m unittest discover -s tests
actionlint .github/workflows/*.yml
```

## Verify provenance before a release

The publisher signs the pushed manifest digest with GitHub artifact attestations. It also saves a separate bundle for 90 days. The build job still has only read access. The caller must grant `attestations: write` and the federation condition must match its reviewed workflow pin. A push can succeed before signing fails. Reject a candidate if the workflow failed, the attestation is missing, or verification fails.

Download the `hello-world-provenance-*` artifact from the successful run. Verify a digest-qualified reference with the authenticated registry client and the GitHub CLI. Use the independently approved **build** commit as `SOURCE_SHA`, even if a later commit put the image in an environment's `values.yaml`.

```sh
gh attestation verify "oci://$IMAGE" --repo platform-factory/hello-world \
  --signer-workflow platform-factory/platform-workflows/.github/workflows/publish-hello-world.yml \
  --signer-digest "$WORKFLOW_COMMIT" --source-digest "$SOURCE_SHA" \
  --deny-self-hosted-runners --bundle "$BUNDLE"
```

For any other service, put its name in place of `hello-world` in the artifact and in `--repo`, and name `publish-service.yml` as the signer workflow.

Check scan results independently. The bundle covers build provenance. Existing releases need their own evidence. This step does not enforce cluster admission or change release selection.
