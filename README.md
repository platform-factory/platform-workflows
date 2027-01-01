# Platform delivery workflows

These workflows build, scan, test, and publish container images. Google grants short-lived upload credentials to approved workflow runs. Releasing the image is a separate change in the service repository. For more information, see the [Scope of publication](#where-publication-ends) section of this page.

The following table shows who uses each workflow:

| Workflow | Who uses it |
| --- | --- |
| [`publish-service.yml`](.github/workflows/publish-service.yml) | Services approved for this workflow in `platform-access`, including Loki, Mimir, and Grafana. For instructions, see [Publish a service](#publish-a-service). |
| [`publish-hello-world.yml`](.github/workflows/publish-hello-world.yml) | [Hello World](#hello-world) only. |

A signed builder for managed releases is archived. For more information, see [Production controls](https://github.com/platform-factory/platform-factory/blob/main/docs/production-controls.md).

## Publish a service

The starter checks your deployment files. Publishing an image requires a separate setup.

If you fork the platform, follow these steps:

1. In [`publish-service.yml`](.github/workflows/publish-service.yml), update the three `github.repository_owner` conditions. Otherwise, the jobs skip callers outside this organization.
2. In the same file, update the repository that the workflow reads scan exceptions from.
3. In the caller, point the `uses` entry at your fork.
4. Before the first build, configure [provider trust](#restrict-publication) for your own organization, repository IDs, and exact workflow commit.

To set up publishing for a service, follow these steps:

1. In the service repository, supply a Dockerfile for Linux amd64.
2. Add a Bash script at `tests/image.sh`. The script receives the local image name and tag as one argument. It must exit with a nonzero status if the test fails.
3. Check the package inventory. The scanner must identify at least one Alpine, Debian, or Ubuntu system package and at least one package outside those ecosystems. An image with only one of these groups fails even if the scanner reports no vulnerabilities.
4. Arrange publishing access through [two pull requests in `platform-access`](https://github.com/platform-factory/platform-access#let-a-service-publish-its-image):
   1. Add the repository name and numeric ID to `PUBLISHING` under `publish-service.yml`.
   2. Update the grant and provider rule in `images/publish.yaml`.
5. Have an administrator do the following in order:
   1. [Verify ownership for every registry reader](https://github.com/platform-factory/platform-management#activation). This check must come before the sync.
   2. Sync the entire `access-images` application at the merged commit.
6. In the service repository, [set the three Actions variables and add the caller](#connect-the-caller). Use the exact commit approved for `publish-service.yml`.

On a push to `main` that triggers the caller, three jobs run on separate machines in the following order:

1. `build` saves and scans the image.
2. `test` runs your script against a copy.
3. `publish` verifies the original archive's checksum, uploads the image under the calling repository's name, and signs a record of its origin.

The `test` job can stop publication but can't change the archive that gets uploaded.

### Findings in a packaged program

The shared workflow reads `scan-exceptions/SERVICE.json` from `main` in this repository, where `SERVICE` is the service's name. A missing or unreadable file grants no exceptions. For existing files, see the [`scan-exceptions` folder](scan-exceptions).

An entry can [expire](#accept-a-finding-for-a-limited-time) or identify a version that already fixed a finding. For a fixed version, use the `fixed` field in place of `expires`. The following rules apply:

- Use `fixed` only when the scanner reports the package version as `(devel)`.
- Set `fixed` to the base image and first fixed version, for example `docker.io/grafana/grafana:9.2.4`.
- In the Dockerfile, use a single base image pinned by version and digest.

The workflow checks the registry for a matching digest and requires the same image at the fixed version or later. This exception has no expiry date.

## Hello World

The [Hello World workflow](.github/workflows/publish-hello-world.yml) builds the `platform-factory/hello-world` Dockerfile for Linux amd64, checks both HTTP endpoints, and scans the image before publishing it to Artifact Registry. Only a push to `main` in that repository can run either job. This workflow edits no deployment files.

<a name="where-publication-ends"></a>

## Scope of publication

Both publishers return an image reference, digest, and tag. Neither edits deployment files. How you release the image depends on the service:

- **New services.** To release, change the image in the workload's `values.yaml` file. Loki, Mimir, and Grafana use a pull request for `shared-nonprod` and another for `shared-prod`. For more information, see [The shared tools are ordinary services](https://github.com/platform-factory/platform-factory/blob/main/docs/adr/0041-tools-as-ordinary-services.md).
- **Hello World.** The [Hello World caller](https://github.com/platform-factory/hello-world/blob/main/.github/workflows/publish.yml) adds a `release-dev` job in its own repository. A deploy key stored in the `dev-release` environment lets the bot commit the new tag directly to `main` under `k8s/dev`. Staging and production use pull requests. The caller skips pushes confined to `k8s/`, so that bot commit doesn't trigger another build.

## Connect the caller

In the service repository, configure the GitHub Actions variables in the following table:

| Variable | Value |
| --- | --- |
| `GCP_IMAGE_PROJECT` | ID of the project that contains the Docker repository `workloads` in `us-central1` |
| `GCP_IMAGE_PROVIDER` | `projects/NUMBER/locations/global/workloadIdentityPools/POOL/providers/PROVIDER` |
| `GCP_IMAGE_PUBLISHER` | `pf-image-publisher@PROJECT_ID.iam.gserviceaccount.com` |

Replace the following:

- `NUMBER`: the number of the project that contains the workload identity pool
- `POOL`: the ID of the workload identity pool
- `PROVIDER`: the ID of the pool's provider
- `PROJECT_ID`: the value of `GCP_IMAGE_PROJECT`

Add the following caller to `.github/workflows/publish.yml`:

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

Replace `WORKFLOW_COMMIT` with the full commit SHA that the [`platform-access` publishing rule](https://github.com/platform-factory/platform-access/blob/main/images/publish.yaml) allows for `publish-service.yml`.

The example skips changes confined to `k8s/`. A documentation change elsewhere can trigger a build.

The run summary reports the full registry path, tag, and digest. Downstream jobs can read the following outputs:

- `needs.publish.outputs.image`: the full reference pinned by digest
- `needs.publish.outputs.digest`: the `sha256:` value
- `needs.publish.outputs.tag`: the first 12 characters of the source commit and the UTC build time, for example `a1b2c3d4e5f6-20260101T090000Z`

A run publishes at most one image. If a run stops before it publishes, such as on a scan finding, you can re-run it. To build again after an image is published, merge a change.

> **Caution:** Don't re-run all jobs of a run that published an image. The publisher refuses, but GitHub removes the scan evidence and bundle that the earlier attempt saved.

Before you use the image in a release, [verify its provenance](#verify-provenance-before-a-release).

## Restrict publication

To control which workflow runs can publish, follow these steps:

1. On protected branches, require review of changes to the workflow, caller, and Dockerfile.
2. In GitHub Actions, allow the caller to use this reusable workflow.
3. By hand, create the `workloads` repository, the dedicated publisher account, a dedicated [Workload Identity Federation](https://github.com/google-github-actions/auth) pool, and its provider, `publish`. The management cluster can change the provider later, but it can't create it. Give the publisher no platform administration or Terraform state access.
4. In `platform-access`, [authorize each service](https://github.com/platform-factory/platform-access#let-a-service-publish-its-image).

The publisher has the `roles/artifactregistry.writer` role on the `workloads` repository, which covers every image in it. Each approved calling repository gets the `roles/iam.workloadIdentityUser` role on the publisher through its mapped identity.

The [provider rule](https://github.com/platform-factory/platform-access/blob/main/images/publish.yaml) checks the GitHub owner and repository numbers, push event, branch, and [reusable workflow identity](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows). Each workflow has its own approved commit and callers.

To move to a new commit of the publish workflow, follow these steps in order:

1. In this repository, merge the workflow change.
2. In `platform-access`, put the new commit in `images/publish.yaml` and merge it.
3. Have an administrator [check every grant and sync the whole `images` folder](https://github.com/platform-factory/platform-access#change-access) at that exact merged commit.
4. Put the same commit in every caller of that workflow.

Each caller fails to publish until its workflow commit matches the synced rule.

The `build` job has read access to the source. A separate runner verifies the archive checksum and uses a ten-minute access token for [Docker authentication](https://docs.cloud.google.com/artifact-registry/docs/docker/authentication). The `publish` job never runs the application. None of the jobs needs a service account key.

## Review a scan

Both workflows use [OSV-Scanner](https://google.github.io/osv-scanner/usage/) on the saved image. They ignore scanner settings in the service's repository. Scanner errors and incomplete inventory stop publication. Unscored findings and severity scores of 7.0 or higher block publication unless a reviewed exception applies. Check application dependencies separately. The report covers only what the scanner detects in the image.

The following table shows the inventory that each workflow requires, in Software Package Data Exchange (SPDX) format and in the scan results:

| Workflow | Required inventory |
| --- | --- |
| `publish-service.yml` | SPDX 2.3 with more than one package, plus [both package groups](#publish-a-service) in the scan |
| `publish-hello-world.yml` | SPDX 2.3 and scan results identifying Ubuntu Chisel's `libc6` |

For the inventory, findings, exit codes, and archive checksum, download the `SERVICE-scan-*` artifact from the run. Both workflows request 14 days of retention for evidence and one day for the approved image archive.

### Accept a finding for a limited time

Open a pull request that adds an entry to the list for your workflow:

- For Hello World, use [`scan-exceptions.json`](scan-exceptions.json).
- For the shared workflow, use `SERVICE.json` in the [`scan-exceptions` folder](scan-exceptions).

Include all four fields in the following table:

| Field | Value |
| --- | --- |
| `id` | The exact finding ID in the scan report. |
| `package` | The package that contains the finding. |
| `reason` | Why publishing is acceptable for now. |
| `expires` | A date (UTC) at most 30 days away. From that day, the finding blocks again. |

Both workflows read the applicable list from `main` on each build, independently of the workflow pin. Anyone who can merge here can therefore accept a finding. Review exception changes as carefully as workflow changes. Check the warnings and saved scan evidence, and remove temporary exceptions when you can deploy a fix.

## Run the offline checks

The offline checks need Python 3, PyYAML, Bash, jq, and actionlint. From the top of this repository, run the tests and lint the workflows:

```bash
python3 -B -m unittest discover -s tests
actionlint .github/workflows/*.yml
```

## Verify provenance before a release

The publisher signs the pushed manifest digest with GitHub artifact attestations. It stores the signed record in the registry, attached to the image, so that a cluster can read it without asking GitHub. It also saves a separate bundle for 90 days. The `build` job still has only read access. The caller must grant `attestations: write`, and the federation condition must match its reviewed workflow pin.

A push can succeed before signing fails. Reject a candidate if the workflow failed, the attestation is missing, or verification fails.

Before you verify a Hello World image, follow these steps:

1. From the successful run, download the `hello-world-provenance-*` artifact.
2. Set the following shell variables:
   - `IMAGE`: the image reference pinned by digest
   - `WORKFLOW_COMMIT`: the approved commit of the publish workflow
   - `SOURCE_SHA`: the independently approved build commit, even if a later commit put the image in an environment's `values.yaml` file
   - `BUNDLE`: the path of the bundle file in the downloaded artifact

Then, verify the image with the authenticated registry client and the GitHub CLI:

```bash
gh attestation verify "oci://$IMAGE" --repo platform-factory/hello-world \
  --signer-workflow platform-factory/platform-workflows/.github/workflows/publish-hello-world.yml \
  --signer-digest "$WORKFLOW_COMMIT" --source-digest "$SOURCE_SHA" \
  --deny-self-hosted-runners --bundle "$BUNDLE"
```

For any other service, put its name in place of `hello-world` in the artifact name and in `--repo`, and name `publish-service.yml` as the signer workflow.

Check scan results independently. The bundle covers build provenance. Existing releases need their own evidence. This verification doesn't enforce cluster admission or change release selection.
