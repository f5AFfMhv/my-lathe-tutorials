# Supply Chain Security: trusting the image before it runs

> [!RECALL]
> In Part 4 you delivered the cache password to `api` as a mounted file instead of an environment variable. Without scrolling back — name two distinct ways an env-var secret leaks that a read-only volume mount does not, and which `kubectl` command would expose the env-var version.

Every control in Parts 1–4 assumed you'd already decided the image was worth running. This domain attacks that assumption. The container you `kubectl apply` is the end of a long chain — a base image someone else built, packages pulled from registries you don't control, layers added by a CI pipeline — and any link can carry a known CVE or an outright backdoor. **Supply Chain Security** is 20% of the exam, tied for the largest, and it's the one that moves security *left* of the cluster: shrink what's in the image, prove where it came from, scan it for known holes, and check the manifests before the API server ever sees them.

Four moves. You'll shrink a bloated image to a minimal base so there's less to exploit. You'll allow-list registries with the **`ImagePolicyWebhook`** admission controller so the cluster refuses images from anywhere else. You'll scan images for CVEs with **Trivy** and gate on severity. And you'll run static analysis over your manifests to catch misconfigurations before they ship.

By the end of this part, you'll have a multi-stage Dockerfile that produces a distroless `api` image with no shell and no package manager, a Trivy scan that exits non-zero on `HIGH`/`CRITICAL` findings, a control plane configured to reject any image outside an approved registry, and a `trivy config` pass over the `payments` manifests.

## What you'll build

The supply-chain hardening for the `payments` application. You'll rebuild the `api` service from a fat base image down to distroless and prove the attack surface shrank, scan both the old and new images with Trivy to see the CVE count drop, wire `ImagePolicyWebhook` into the API server so only images from `registry.payments.internal` are admitted, and run static analysis over the YAML you've written across this series. Same `payments` namespace; this time the focus is what's *inside* and *upstream of* the containers.

## Prerequisites

- The cluster and `payments` namespace from Parts [1](part-01.md)–[4](part-04.md).
- **`docker` (or another OCI builder)** to build images locally, and **node access** again for the `ImagePolicyWebhook` move (it edits the apiserver static pod, exactly like Parts 2 and 3).
- **Trivy installed locally.** `brew install trivy`, `apt-get install trivy`, or the install script from the [Trivy repo](https://github.com/aquasecurity/trivy). Check with `trivy --version`.
- **Kubernetes v1.34** (pinned). `ImagePolicyWebhook` is a long-stable admission controller; nothing here is version-fragile, but confirm with `kubectl version`.

> [!HEADS-UP]
> `ImagePolicyWebhook` is the highest-risk edit in this part, and it has a failure mode the others don't. It calls an *external* webhook for every image decision, and its `defaultAllow` setting decides what happens when that webhook is unreachable. Set `defaultAllow: false` with a misconfigured or down webhook and **the API server rejects every new pod cluster-wide**, including system pods — you can lock yourself out of your own cluster. Always have a node shell open to revert the manifest, and understand `defaultAllow` before you flip it.

## Move 1: shrink the image, shrink the target

The most effective supply-chain control is also the simplest: ship less. A `node:20` or `python:3.12` base image carries a full Linux userland — a shell, a package manager, `curl`, dozens of libraries — almost none of which your application needs, all of which an attacker who lands RCE can use. Minimizing the base image removes both CVEs (fewer packages, fewer known vulnerabilities) and post-exploitation tooling (no shell to spawn, no `apt` to pull a payload).

Three rungs on the ladder, smallest attack surface last:

- **Slim/minimal tags** (`debian:bookworm-slim`, `alpine`) — strip docs and extras, keep a package manager.
- **Distroless** (`gcr.io/distroless/*`) — just your app and its runtime dependencies. **No shell, no package manager, no `apt`/`apk`.** An attacker who gets RCE can't `sh -c` because there's no `sh`.
- **`scratch`** — literally empty; only a fully static binary and nothing else.

The standard pattern is a **multi-stage build**: a fat builder stage compiles/installs, then you copy *only the artifact* into a minimal final stage. Here's the `api` service rebuilt that way — a Go binary on distroless:

```dockerfile
# Stage 1: build with the full toolchain
FROM golang:1.24 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /api ./cmd/api

# Stage 2: ship only the binary on a distroless, non-root base
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /api /api
USER nonroot
ENTRYPOINT ["/api"]
```

The final image has no shell, no package manager, and runs as a non-root user — which also happens to satisfy the `restricted` PSA standard from Part 3 out of the box. Prove the surface shrank by trying to get a shell, the thing an attacker would reach for first:

```bash
docker build -t registry.payments.internal/api:1.0 .
docker run --rm -it registry.payments.internal/api:1.0 sh   # -> no such file; there is no shell
```

> [!ASIDE]
> "Distroless" is Google's term for images that contain your application and its runtime dependencies but *not* a Linux distribution's package manager or shell. The name is a little grand — there's still libc and CA certificates in there — but the security property is real: `kubectl exec` into a distroless pod and you'll find there's nothing to exec *into*. That's a feature, and it's why debugging distroless pods uses ephemeral debug containers instead.

## Move 2: allow-list registries with ImagePolicyWebhook

Minimizing your *own* images doesn't stop someone from deploying `attacker/cryptominer:latest` from Docker Hub. You want the cluster to refuse any image that doesn't come from an approved registry. The curriculum's named tool for this is the **`ImagePolicyWebhook`** admission controller, which per the [admission controllers reference](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/) calls an external webhook to approve or deny every pod's images.

It's wired in via two apiserver flags. First enable the plugin, then point it at a config file:

```yaml
    - --enable-admission-plugins=ImagePolicyWebhook
    - --admission-control-config-file=/etc/kubernetes/admission/admission-config.yaml
```

The config file is an `AdmissionConfiguration` that hands `ImagePolicyWebhook` its settings:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: ImagePolicyWebhook
  configuration:
    imagePolicy:
      kubeConfigFile: /etc/kubernetes/admission/webhook-kubeconfig.yaml
      allowTTL: 50
      denyTTL: 50
      retryBackoff: 500
      defaultAllow: false
```

Each field carries weight. `kubeConfigFile` points at a kubeconfig telling the apiserver *where the webhook lives and how to authenticate to it*. `allowTTL`/`denyTTL` cache decisions (in seconds) so the webhook isn't called for every identical image. `retryBackoff` is the retry delay in milliseconds. And `defaultAllow` is the one that matters most:

> [!HEADS-UP]
> `defaultAllow: true` means "if the webhook is unreachable, admit the pod" — fail-open, safe for availability but useless for security, since an attacker just needs the webhook to be down. `defaultAllow: false` is fail-closed — secure, but if the webhook is misconfigured *nothing* schedules, including system workloads. The exam likes `defaultAllow` because the "right" value depends on what the task asks for. Read whether it wants security (false) or availability (true), and don't assume.

When a pod is created, the apiserver sends the webhook an `ImageReview` describing the images; the webhook replies with an `ImageReviewStatus` of allowed or not. Your webhook's logic is where the registry allow-list lives — "approve if the image starts with `registry.payments.internal/`, else deny."

> [!NOTE]
> `ImagePolicyWebhook` is the *curriculum-named* tool, but in practice the same registry allow-list is often done with the policy engines from Part 4 — a Kyverno `ClusterPolicy` or a Gatekeeper constraint matching `image` against an allowed-prefix pattern, with no external webhook server to run. If a task says "use ImagePolicyWebhook," wire up the admission controller; if it just says "only allow images from registry X," a Kyverno policy is faster and has fewer moving parts. Know both paths.

```mermaid
flowchart LR
  A["kubectl apply pod"] --> API["kube-apiserver"]
  API -->|ImageReview| WH["ImagePolicyWebhook<br/>server"]
  WH -->|"image from<br/>registry.payments.internal?"| D{decision}
  D -->|allowed| ADMIT["pod scheduled"]
  D -->|denied| REJECT["pod rejected"]
  WH -.->|webhook unreachable| DA{"defaultAllow?"}
  DA -.->|true| ADMIT
  DA -.->|false| REJECT
```

The dashed path is the one that locks you out: when the webhook can't be reached, `defaultAllow` alone decides every admission.

## Move 3: scan for CVEs with Trivy

A minimal image still ships *some* packages, and packages have known vulnerabilities. **Trivy** (Aqua Security) scans an image against vulnerability databases and reports CVEs by severity. The base command is `trivy image <name>`; the exam-relevant form gates on what matters and is suitable as a CI/CD pipeline check:

```bash
trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
  registry.payments.internal/api:1.0
```

Each flag earns its place ([Trivy docs](https://trivy.dev/latest/docs/target/container_image/)): `--severity HIGH,CRITICAL` filters out the noise of low-severity findings, `--ignore-unfixed` drops vulnerabilities with no available fix (you can't act on them anyway), and `--exit-code 1` makes Trivy **return non-zero when matching vulnerabilities are found** — by default Trivy exits 0 even on findings, so without this flag a pipeline "passes" no matter what. That exit code is the whole point of using it as a gate.

Run it against the fat base image and the distroless rebuild to *see* the minimization pay off:

```bash
trivy image --severity HIGH,CRITICAL golang:1.24            # dozens of findings
trivy image --severity HIGH,CRITICAL \
  gcr.io/distroless/static-debian12:nonroot                 # a handful, often zero
```

The distroless image's count is a fraction of the builder's — that's Move 1 and Move 3 reinforcing each other: less in the image means less for Trivy to find.

> [!TIP]
> Trivy isn't only for images. `trivy fs .` scans a project directory (source dependencies, lockfiles), and `trivy image --scanners misconfig` or `trivy config` (Move 4) scans configuration. On the exam, "scan this image and report only critical issues" is a `trivy image --severity CRITICAL` task; know the `--format json` and `--output` flags too, since a task may ask you to write the report to a file.

## Move 4: static analysis of your manifests

The last sub-competency is catching insecure *configuration* before it deploys — the YAML equivalent of a linter. Trivy doubles as a misconfiguration scanner: `trivy config <dir>` reads Kubernetes manifests, Dockerfiles, and Terraform and flags insecure settings (a privileged container, a missing `runAsNonRoot`, a `:latest` tag, no resource limits). Run it over the manifests you've built across this series:

```bash
trivy config --severity HIGH,CRITICAL ./payments-manifests/
```

It reports findings keyed to built-in policy IDs, each with the offending file, line, and a remediation. This is the same shift-left idea as `kube-bench` from Part 1 — automated checks against a best-practice ruleset — but aimed at *your manifests* before `apply`, where `kube-bench` audited the *running cluster's* control plane.

You've seen the `trivy image` and `trivy config` forms. Now apply the pattern one step further: write a single command that scans your `./payments-manifests/` directory, reports **only** `CRITICAL` misconfigurations, and **exits non-zero** if any are found — the exact gate you'd drop into a pre-merge CI step. (You have all three flags from the commands above; combine them.) Then run the Checkpoint.

> [!DESIGN-NOTE]
> **Why scan in three places — registry, image, manifest?**
>
> They catch different failures at different times. `trivy config` on manifests catches *your* mistakes pre-deploy (a forgotten `readOnlyRootFilesystem`). `trivy image` catches *upstream* mistakes — a CVE in a dependency you didn't write and can't see by reading YAML. `ImagePolicyWebhook` catches *provenance* failures — a correct, clean image from a registry you don't trust. No single scan covers all three: a manifest can be perfectly configured while pulling a backdoored image from an approved registry, or a clean image can be deployed with a wide-open securityContext. The exam tests each independently because in production they fail independently. Defense in depth means all three, and that's the last time I'll invoke the phrase — by now you've built the layers; you don't need me to keep naming them.

## Checkpoint

> [!PREDICT]
> You're about to (a) try to open a shell in the distroless `api` image, (b) scan it with Trivy gating on HIGH/CRITICAL, and (c) compare its CVE count to the `golang:1.24` builder. Before you run them: will `docker run ... sh` succeed or fail, and which image will Trivy report *more* vulnerabilities in — and why?

**Run this to verify your work so far:**

```bash
# No shell in distroless — expect: error, no such file
docker run --rm -it registry.payments.internal/api:1.0 sh 2>&1 | head -1

# CVE gate on the slim image — expect: few/zero HIGH+CRITICAL, exit code shown
trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
  gcr.io/distroless/static-debian12:nonroot; echo "exit: $?"

# The fat builder for contrast — expect: many more findings
trivy image --severity HIGH,CRITICAL golang:1.24 | tail -3

# Manifest static analysis — expect: a findings table or "no misconfigurations"
trivy config --severity HIGH,CRITICAL ./payments-manifests/ | tail -5

# ImagePolicyWebhook is enabled on the apiserver
grep -- '--enable-admission-plugins' /etc/kubernetes/manifests/kube-apiserver.yaml
```

Expected output:

```
docker: Error response ... exec: "sh": executable file not found in $PATH
<a small or empty HIGH/CRITICAL table>
exit: 0        # (or 1 if any HIGH/CRITICAL remain)
Total: 40 (HIGH: 33, CRITICAL: 7)
<misconfig findings or a clean result>
    - --enable-admission-plugins=...,ImagePolicyWebhook
```

**Likely errors:**

- If `trivy image` reports `0` findings on *everything* including the builder, your vulnerability database may not have downloaded — run with `--debug`, and ensure Trivy could reach its DB (first run downloads it; on the exam the DB is pre-cached).
- If every new pod cluster-wide is suddenly rejected after Move 2, your webhook is unreachable and `defaultAllow: false` is failing closed. On the node, comment out `--admission-control-config-file` / remove `ImagePolicyWebhook` from `--enable-admission-plugins` to recover, then fix the `kubeConfigFile` path.
- If `--exit-code 1` returns `0` despite visible findings, you likely filtered them all with `--ignore-unfixed` (they had no fix) — that's correct behavior, not a bug; the gate only fails on *actionable* vulnerabilities.
- If `trivy config` reports nothing on manifests you know are imperfect, check you pointed it at the directory of YAML files, not a single file, and that `--severity` isn't filtering out everything (drop the filter to see all levels).

## What's next

You've secured the supply chain: minimal images, trusted provenance, CVE gates, and static analysis — security shifted left of `kubectl apply`. But every control so far is *preventive*. They assume you can stop the bad thing from happening. The final domain — **Monitoring, Logging, and Runtime Security** (20%) — assumes prevention failed and something is already running inside a container that shouldn't be. Part 6 covers detecting malicious behavior at runtime with **Falco**, enforcing **container immutability** so a compromised container can't be modified, and turning on the **Kubernetes audit log** so you can answer "who did what, when" after an incident. That's where you stop preventing and start *watching*.

Before you move on: in two sentences, explain why a perfectly clean `trivy config` result on your manifests still doesn't mean the deployed workload is safe — name the supply-chain failure that manifest scanning structurally cannot catch. Write the answer you'd give a teammate who thinks passing the manifest linter means they're done.

## Exercises

1. **Drop a rung.** Take the distroless `api` image and rebuild it on `scratch`, ensuring the Go binary is fully static (`CGO_ENABLED=0`). Scan both with Trivy and compare findings — then explain the one thing `scratch` loses that `distroless` keeps (hint: TLS to external services).
2. **Write the allow-list logic.** Stand up a minimal `ImagePolicyWebhook` backend (a tiny HTTP server returning `ImageReviewStatus`) that approves images prefixed `registry.payments.internal/` and denies everything else. Wire it in, then confirm a `nginx:1.27` (Docker Hub) pod is rejected while your `api:1.0` admits.
3. **Same goal, Kyverno.** Implement the identical registry allow-list as a Kyverno `ClusterPolicy` matching `spec.containers[*].image`. Confirm it rejects a Docker Hub image, and note how much less infrastructure it needed than the webhook in exercise 2.
4. **Pin by digest.** Change the `api` pod to reference its image by digest (`registry.payments.internal/api@sha256:...`) instead of a tag. Explain in one line why digest pinning defends against a tag being repointed at a malicious image after you approved it.
5. **Gate a pipeline.** Write a shell script that builds the image, runs `trivy image --severity HIGH,CRITICAL --exit-code 1`, and only proceeds to `kubectl apply` if Trivy passes. This is the supply-chain gate in miniature — prove it blocks a deliberately vulnerable base image.

## Sources

1. [Admission Controllers Reference — Kubernetes Documentation](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/) — the `ImagePolicyWebhook` controller: the `--enable-admission-plugins` and `--admission-control-config-file` flags, the `AdmissionConfiguration` structure, and the `kubeConfigFile`/`allowTTL`/`denyTTL`/`defaultAllow` fields and their fail-open/fail-closed behavior.
2. [Trivy — Aqua Security (GitHub)](https://github.com/aquasecurity/trivy) — the scanner used for image CVE detection, filesystem scanning, and misconfiguration analysis across the supply-chain domain.
3. [Scanning Container Images — Trivy Documentation](https://trivy.dev/latest/docs/target/container_image/) — the `trivy image` command, scanner selection, and the `--severity`, `--ignore-unfixed`, and `--exit-code` flags that turn a scan into a pass/fail gate.
