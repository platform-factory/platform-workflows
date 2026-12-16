# Managed build and verification

The [candidate workflow](.github/workflows/publish.yml) accepts **no caller inputs**.
An independently reviewed installation carries a snapshot of the registration ledger
in [registrations.json](registrations.json). It ships empty. The synthetic
[example](examples/registrations.json) illustrates the old local row format. Hosted
enrollment requires the signed installation below. In a private installation
use the G01 resolver output and separately authenticated numeric owner and project
metadata. Check for duplicate or renamed repositories and compare the active mapping
before each import. A successful push has no deployment authority.

## Enroll a local installation

Use [enroll.py](trusted_build/enroll.py) in a reviewed checkout. Collect a JSON
array of `registry.ownership.resolve` results from the trusted registry reader
at one immutable revision. Each result needs a ready ledger entry and current
private repository readback. For an offline rehearsal the reader may use
explicitly synthetic host observations. Supply the expected organization,
numeric owner ID, artifact project, project number and registry pin separately
from those records. Keep all of them outside the application checkout.

In a new private installation directory, generate the local index with the
following command from the platform-workflows checkout.

```sh
python3 -B -m trusted_build.enroll "$INSTALL/bindings.json" \
  --organization "$ORG" --owner-id "$OWNER_ID" \
  --project "$ARTIFACT_PROJECT" --number "$PROJECT_NUMBER" \
  --registry-revision "$REGISTRY_SHA" > "$INSTALL/registrations.json"
```

The output uses the standard registration fields with a `local-only` scope.
Review all rows before using this index. It cannot authorize publishing. The
hosted reader rejects the local scope even if the file is accidentally copied
to the workflow repository. Keep the hosted allowlist empty until a separate
review of the actual registration, caller, reusable workflow and federation
pins. The managed workflow uses the verified application owner.

For each application, pass its independently resolved binding and reviewed
commits to the local reader. The context path must be new.

```python
from trusted_build.enroll import resolve_local

recipe, inputs = resolve_local(
    installation / "registrations.json", binding, owner_id=owner_id,
    source=application_checkout, revision=application_sha,
    workflow_revision=workflow_sha, context=installation / binding["name"],
)
```

The reader checks owner, workload, repository identity, profile and registry pin.
It selects the installing organization's workflow path and verifies the central
recipe and source files at the application commit. The operator supplies the
trusted workflow revision from the companion manifest. Preparing these inputs
does not run Docker, publish an image, issue a signature or prove hosted access.

## Prepare a private hosted installation

Select the [private signing provider](../platform-factory/installer/signing.md) in your installation profile. GitHub Team is the minimum plan for the private OpenBao and Cloud KMS paths. Both use the same application caller. The optional native path requires GitHub Enterprise Cloud. Follow the [signer and custody guide](SIGNING.md) for key separation, evidence checks and rollback.

These are installation data and caller settings for a **separately reviewed hosted revision**. Keep the shipped candidate and local-only index unchanged. Neither a checkout nor an organization variable grants publishing rights.

1. Configure protected branches and independent platform approvals. Share the private reusable workflow within the adopter organization. The [caller token](https://docs.github.com/en/actions/concepts/security/compromised-runners) is confined to the calling repository. Install a separate GitHub App on the single private `platform-workflows` repository with read-only Contents and Metadata. Give it no write or administration permissions. Never reuse the registration or Argo CD identity.
2. From the trusted registry reader, collect the complete approved results of `registry.ownership.resolve` at one revision into an array. Check the live numeric IDs, repository owners and artifact project independently. Use reviewed values for the variables below, including `VALID_FROM` and `EXPIRES` in UTC `YYYY-MM-DDTHH:MM:SSZ` format. The command writes a candidate file outside the release.
3. Have the independent registrar check every row and sign the exact bytes with a dedicated key in its own custody. Place the registrar's independently authenticated public key in `registrar.allowed_signers` under the principal `pf-registrar`. The trust administrator reviews that key separately. Never sign local or synthetic registration data.
4. Review and commit just the three installation files in the adopter's control repository. Run `--check` from that commit before enrollment. The check requires OpenSSH with `ssh-keygen -Y verify`. A missing, edited, unapproved, inactive or mixed-owner index stops the build and publication. The shipped empty index can pass repository validation but cannot publish.
5. Compare the resulting full commit against the expected source and the independently configured [federation condition](https://github.com/platform-factory/platform-bootstrap/tree/main/artifacts). Bind the numeric application repository ID, numeric owner ID, owner login and the exact workflow path and SHA. A changed registration requires a new control revision, caller pin and federation review. Never authorize both revisions during migration.

```sh
jq -e '.signing' "$PF_CONFIG" > "$INSTALL/signing.json"
python3 -B -m trusted_build.managed "$INSTALL/bindings.json" --signing "$INSTALL/signing.json" \
  --organization "$ORG" --owner-id "$OWNER_ID" --workflow-id "$WORKFLOW_REPOSITORY_ID" \
  --project "$ARTIFACT_PROJECT" --number "$PROJECT_NUMBER" --registry-revision "$REGISTRY_SHA" \
  --valid-from "$VALID_FROM" --expires "$EXPIRES" > "$INSTALL/registrations.json"

# On the registrar's trusted machine, after review
ssh-keygen -Y sign -n platform-factory-managed-enrollment-v2 \
  -f "$REGISTRAR_KEY" "$INSTALL/registrations.json"

# On the installer, using only the independently verified public key
printf 'pf-registrar %s\n' "$(cat "$REGISTRAR_PUBLIC_KEY")" > "$INSTALL/registrar.allowed_signers"
# Place registrations.json, registrations.json.sig and registrar.allowed_signers
# in the private control repository and verify its reviewed commit.
python3 -B -m trusted_build.managed --check
```

### Connect each approved caller

In each approved caller's protected configuration, define `PF_WORKFLOW_REPOSITORY_ID` as the numeric control repository ID, `PF_WORKFLOW_SHA` as the reviewed commit and `PF_WORKFLOW_APP_CLIENT_ID` as the dedicated App's client ID. Bind the encrypted Actions secret `PF_WORKFLOW_APP_PRIVATE_KEY` only to repositories trusted with that read capability. Restrict who can run workflows that use it. Protect and rotate the App key independently. Do not place it in the installer file or runner logs.

Replace both placeholders below with literal values. The [pinned App action](https://github.com/actions/create-github-app-token/tree/f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc) requests a short-lived, single-repository read token in each job. Both jobs verify the numeric control repository and owner before checkout. GitHub run-attempt metadata must match the private application repository, owner, event, head SHA and reusable workflow pin. Variables supply consistency checks. The protected revision, signed enrollment and independent cloud federation condition remain the trust boundary.

```yaml
name: Managed candidate
on:
  push:
    branches: [main]
    paths-ignore: ['k8s/**']
permissions: {}
jobs:
  publish:
    permissions:
      actions: read
      contents: read
      id-token: write
    uses: OWNER/platform-workflows/.github/workflows/publish.yml@FULL_COMMIT
    secrets:
      PF_WORKFLOW_APP_PRIVATE_KEY: ${{ secrets.PF_WORKFLOW_APP_PRIVATE_KEY }}
```

For both Team providers, add the verified signing public key PEM as the caller variable `PF_SIGNING_PUBLIC_KEY`. The registrar pins its fingerprint in the enrollment. The workflow will only contact the approved HTTPS endpoint. No KMS credentials, Transit token or receipt key belong in Actions.

For the explicit `github-native` enrollment only, change the caller to `publish-native.yml` at the same reviewed commit and add `attestations: write` to that job. This uses [private GitHub attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations). Update the exact workflow path in the federation condition. Switching providers requires new enrollment and review. A missing provider or failed signature blocks publication.

## Source contract

The [matrix](recipes/build-v1.json) must match the reviewed registry release byte for
byte. Every recipe pins all base images by digest. The version in workload.yaml
selects a compatible major or minor version. The central recipe selects the patch.

| Language | Quoted version | Profiles | Inputs |
|---|---|---|---|
| .NET | "10" | http | src/Api.csproj and files below src/ |
| Python | "3.13" | http | Self-contained server.py accepting --host 0.0.0.0 |
| Python | "3.13" | worker, job, cronjob | Self-contained main.py |

The selector reads regular Git blobs at the exact checkout, rejecting symbolic links,
profile mismatches, duplicate fields and recipe substitutions. Files outside the
selected context, including local Dockerfiles and .dockerignore, cannot select a
different recipe. HTTP requires a successful /healthz response on port 8080. Worker
startup and bounded successful batch completion use separate checks. Keep domain
application tests as required checks on the reviewed source. Monitor patch changes
in the central recipes. Use pinned dependencies and review dependency resolution
separately. Image package inventory alone cannot establish complete language coverage.

## Verify the handoff

1. Resolve this workflow's exact SHA from the run attempt. The caller needs
   actions read, contents read and ID token write. Only native signing needs attestations write. Compare its
   full pin and the provider condition with the independent cutover plan in
   platform-bootstrap/artifacts. The reusable workflow source must be readable by
   the hosted runner. Verify this separately for private installations.
2. The read-only job builds for linux/amd64, smoke-tests and saves one archive.
   OSV-Scanner 2.7.1 and SPDX 2.3 reports must cover the observed runtime. The
   stricter publication check rejects incomplete, unscored or 7.0-and-higher
   results. Keep it active through E03. Verify enterprise permission for online
   vulnerability queries before enabling hosted runs.
3. A fresh publisher downloads that immutable archive by artifact ID and verifies
   its checksum and reports. It never checks out the application. Only this job
   requests federation. It signs the **registry manifest** and an authenticated
   [custom predicate](trusted_build/publish.py) containing the source, workflow,
   recipe, resolved patch, base digests, scan, inventory and archive digests.
   An incomplete run is ineligible even if a push completed.
4. Use [archive.archive](trusted_build/archive.py) under independent custody to
   verify the selected provider proof and retain the matching raw reports, statement,
   bundle and signed receipt on a protected filesystem. Select the expected fields
   using the current registry binding, trusted build and workflow pins, and raw
   report hashes. Require a successful, authenticated run readback. The protected
   archive must outlive all active and rollback uses. Remove runner access, check
   retrieval and monitor expiry separately. Ninety-day workflow artifacts are
   only transfer copies. Retention, redundancy and actual key custody need
   enterprise verification.
5. A separate promoter verifies the signed receipt against the expected scope,
   current scan, policy and approvals, then checks byte-identical manifest and
   approved destination readback with `approved_manifest`. Admission must verify
   the same receipt independently. Keep the overlay revision and review separate
   from the build source. The archive checksum cannot identify a registry image.

## Local checks

```sh
python3 -m pip install --only-binary=:all: -r signing-requirements.txt
python3 -m pip check
python3 -B -m unittest discover -s tests
actionlint .github/workflows/*.yml
```

Use Python 3.11+, Git, jq, Docker and sibling checkouts of platform-domains,
hello-world and template-dotnet-webapi. Select the host architecture for a **local**
trial. The publisher refuses non-amd64 builds. The pair exercise also requires a
verified OSV-Scanner 2.7.1 executable and pre-populated offline Ubuntu and NuGet databases.
Provide unused output paths for archives. No registry is contacted for publication.

```sh
python3 -B -m trusted_build.trial "$TMPDIR/pf-smoke" --architecture arm64
PYTHONPATH=../platform-domains python3 -B -m trusted_build.pairs \
  "$TMPDIR/pf-pairs" /path/to/osv-scanner --architecture arm64
python3 -B -m trusted_build.review_pairs "$TMPDIR/pf-proof" --collect "$TMPDIR/pf-pairs"
python3 -B -m trusted_build.review_pairs "$TMPDIR/pf-proof"
```

The local B04 pair exercise models the historical fleet test policy by assigning its synthetic builder pin. That fixture uses a test-only record marked `synthetic-b04` which the hosted publisher refuses.

The first exercise builds .NET and Python without a repository Dockerfile. A
successful smoke check alone gives no scan result. The second builds distinct
current and rollback .NET releases for two synthetic G01 registrations, saves
the Git bundles, runs OSV offline, verifies the manifest bytes, and checks a
restart and rollback by loading and health-checking the selected archives.
The private key is ephemeral. Test receipts use a separate trust domain. These
are local OCI and process checks. They grant no registration, IAM or release
rights. Never use the public key carried with a test packet for managed trust.


## Scan coverage

The hosted path checks the image inventory and, for the central .NET recipe, the
actual final application layer's Api.deps.json. Its package list becomes a CycloneDX
input for a second OSV scan. The aggregate findings include that list and the
normalized supplemental result. A missing or inconsistent result is ineligible.
The separate SPDX file describes the scanner's **image** inventory. Neither result
proves coverage of build-only dependencies, hidden assemblies, unknown ecosystems,
outdated databases or vulnerabilities without matching advisories. Check the
runtime and SDK base identities separately. The Python example is self-contained
and the image scanner observes Debian and available PyPI metadata. A passing
HTTP smoke test does not change publication eligibility.

## Repair on fix availability

Use [Queue](trusted_build/remediate.py) from a protected installation. Its SQLite
file contains operational inventory. Persist it outside checkouts and restrict its
directory to the service identity. Keep the authenticated feed, historical job
authorization, build runner, artifact verifier and release approval separate.

* On observed deployment, call `register` with the active G01 binding, independent
  artifact key, expected identity and the matching signed receipt and raw scan.
  This indexes base digests, runtime patch and discovered package URLs, and
  rechecks known fixes as a new deployment arrives. Use `retire` to remove the
  active target. Retained job and notification records have a separate lifecycle.
* Send fresh advisory events or replay the authoritative feed with
  [advisory](trusted_build/advisory.py). Omit replacement while monitoring a
  finding without a fix. Supply the approved replacement digest for a platform
  patch, or the desired version for a dependency change. There is no severity,
  release approval, exception or deadline filter. Record reviewed major changes
  with `major: true`. An unchanged source and fix reuse an existing job across
  deployments. The deployment links preserve each prior digest and advisory.
* A protected trigger must sign `authorization(job, expires)` using a separate
  Ed25519 key for an exact reviewed historical checkout. The trusted worker passes
  that authorization, trusted time, job identity, independent custodian public key
  and expected pins to `dispatch`. Pins include the builder, recipe, registration
  revision, candidate location and approved image. Only a current
  affected target and a matching unexpired authorization can proceed. The lease
  allows another attempt after an interrupted worker. Keep worker outputs keyed
  by job and attempt and retry failed validation only on reviewed replacement inputs.
* The [local worker](trusted_build/repair.py) builds the exact registered revision
  in isolation. For a NuGet package in the supported .NET starter it proposes a
  direct version update or pin, builds and probes the changed revision, validates
  the shipped package, runs the same image and dependency scan gates and emits
  a local patch and PR description after success. The trial requires an offline
  scanner and populated databases. Unsupported
  changes and failed checks remain open. Send owner notifications from `events`
  using the job ID and attempt as an idempotency key. Stream the resulting evidence
  to independent custody. Never send raw source or diagnostic output to responders.
* After the worker exits, the protected adapter supplies the signed custody
  receipt and the exact scan and inventory bytes. Dispatch verifies them against
  the historical job and stores the corrected source and hashes. The local
  trial creates an ephemeral test receipt. Production requires independent
  attestation verification and archival. Pass the protected queue event to
  `eligibility.deploy(..., repair=event)` before promotion. A proposal requires
  an independent peer from the owning team on the precise release, even in a
  development environment that otherwise permits automatic rollout. Closure
  rechecks the receipt, corrected source, current scan and running replicas
  independently per environment. No hosted historical trigger has been
  enabled. Do not broaden the existing push-only OIDC provider.

For a disposable rehearsal, use the two **synthetic** signed pair bundles from the
previous section. The earlier patch baselines and advisories are simulated. The
source checkouts, central Docker builds and HTTP probes run locally. The sample
does not publish the correction or modify an external repository.

```sh
python3 -B -m trusted_build.repair_trial "$TMPDIR/pf-proof" "$TMPDIR/pf-fixes" /path/to/osv-scanner --architecture arm64
python3 -B -m trusted_build.advisory "$TMPDIR/pf-fixes/work.db" < examples/advisories.json
```
