# Platform delivery workflows

These workflows build a container from its Dockerfile, test it, scan it and publish it. A signed release needs no key that anyone could copy: Google trusts the workflow itself.

| Workflow | Who uses it |
| --- | --- |
| [publish-service.yml](.github/workflows/publish-service.yml) | Any service that platform-access lists. [How to use it](#publish-a-service) |
| [publish-hello-world.yml](.github/workflows/publish-hello-world.yml) | [Hello World](#hello-world) only. It came first, and moves to the other one later. |

A signed builder for managed releases is [archived](https://github.com/platform-factory/platform-factory/blob/main/docs/production-controls.md).

## Publish a service

The image is always named after the calling repository. There is no setting for it, so a service cannot publish under another one's name. Three jobs run one after the other, each on a new machine:

1. **build** builds the Dockerfile for Linux amd64, scans the image and stops on a serious finding.
2. **test** runs the service's own `tests/image.sh`, with the image's name as its one argument. The script starts the image the way a cluster would and fails if it does not work. It has a machine to itself, so it can stop a release but cannot change what was scanned or what gets published.
3. **publish** signs in to Google, uploads the image and signs a record of where it came from. It runs no code of the service.

To add a service:

1. Give its repository a Dockerfile and a `tests/image.sh`.
2. Copy the caller [below](#connect-the-caller), with `publish-service.yml` in place of `publish-hello-world.yml`, and set the three variables.
3. Add the repository to `images/publish.yaml` in [platform-access](https://github.com/platform-factory/platform-access/tree/main/images). An administrator syncs it. Until then Google refuses the upload.

### Findings in a packaged program

Some services are a program someone else wrote, such as Grafana, with our settings added. We cannot fix a finding in it, only wait for its next version. So every service has its own list, `scan-exceptions/SERVICE.json`, and one service's exceptions never cover another. It has the same fields as [Hello World's](#accept-a-finding-for-a-limited-time), and one more choice. Instead of `expires`, an entry can say `fixed`: the image and version that fixed the problem, such as `docker.io/grafana/grafana:9.2.4`.

That is for a program whose own version the scanner cannot read. It then reports every problem the program ever had. A `fixed` entry counts only if the Dockerfile builds on that image alone, at that version or a newer one, and the registry confirms that the version and the digest there belong together. It has no end date, because an old problem stays fixed.

## Hello World

[Publish Hello World](.github/workflows/publish-hello-world.yml) builds the
`platform-factory/hello-world` Dockerfile for Linux amd64, checks both HTTP endpoints
and scans the image before publishing it to Artifact Registry. Only a push to
`main` in that repository can run either job. This workflow edits no deployment files.

## Where publication ends

The [Hello World caller](https://github.com/platform-factory/hello-world/blob/main/.github/workflows/publish.yml) skips pushes confined to `k8s/`. A documentation change outside that directory on main can still trigger a build. This workflow writes an image to the shared registry and returns its tag. The caller’s own `release-dev` job then commits that tag to `k8s/dev`, which releases it to dev. Staging and production change by pull request in the workload repository.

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
for example `a1b2c3d4e5f6-20260101T090000Z`. The caller uses
`tag` to release to dev, and promotions copy the same tag.

## Restrict publication

1. Require review of changes to the workflow, caller and Dockerfile on protected
   branches. Allow the caller to use this reusable workflow in GitHub Actions.
2. Create the `workloads` repository, the dedicated publisher account, a
   dedicated [Workload Identity Federation](https://github.com/google-github-actions/auth)
   pool and its provider, `publish`, by hand. The management cluster can change the
   provider later, but it cannot create it. Give the publisher no platform
   administration or Terraform state access.
3. Declare who may publish in [platform-access](https://github.com/platform-factory/platform-access),
   in [images/publish.yaml](https://github.com/platform-factory/platform-access/blob/main/images/publish.yaml).
   The management cluster applies that file when an administrator syncs it.
   It grants the publisher `roles/artifactregistry.writer` on the `workloads`
   repository only. The role covers every image in that repository. It grants
   `roles/iam.workloadIdentityUser` on the publisher only to the caller's mapped
   repository identity in the pool. Its provider trusts the GitHub Actions issuer,
   restricted using the numeric owner and repository IDs, event, branch
   and [reusable workflow identity](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows).
   Substitute the IDs and the same SHA used by the caller in this example.
   The check in platform-access accepts only the layout used in `images/publish.yaml`.

```text
assertion.repository_owner_id=='OWNER_ID'
&& assertion.repository_id=='HELLO_WORLD_ID'
&& assertion.ref=='refs/heads/main'
&& assertion.event_name=='push'
&& assertion.job_workflow_ref=='platform-factory/platform-workflows/.github/workflows/publish-hello-world.yml@WORKFLOW_COMMIT'
```

A new commit of the publish workflow needs these steps, in this order.

1. Merge the workflow change here.
2. Put the new commit in `images/publish.yaml` in platform-access and merge it.
   An administrator then syncs the Argo CD application `access-images` on the
   management cluster at that exact merged platform-access commit.
   [Change access](https://github.com/platform-factory/platform-access#change-access) has the commands.
3. Put the same workflow commit in the calling workflow.

Publishing fails between steps 2 and 3, while the rule and the caller differ.

The build job has read access to the source. A separate runner verifies the archive checksum and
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

### Accept a finding for a limited time

A serious finding with no fix would otherwise stop every release. Add an entry to [`scan-exceptions.json`](scan-exceptions.json) by pull request:

| Field | Value |
| --- | --- |
| `id` | The exact finding ID in the scan report |
| `package` | The package it was found in |
| `reason` | Why publishing is acceptable for now |
| `expires` | A date (UTC) at most 30 days away. From that day the finding blocks again. |

The workflow reads this list from `main` when it builds, so a new entry needs no new workflow pin or trust policy change. Anyone who can merge to `main` here can therefore accept a finding: review an entry as carefully as the workflow. Every active exception appears as a warning on the run, and the list is saved with the scan evidence. Remove an entry once a fixed base image is available.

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
