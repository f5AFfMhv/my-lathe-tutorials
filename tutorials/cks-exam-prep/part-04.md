# Minimize Microservice Vulnerabilities: hostile-pod containment

> [!RECALL]
> In Part 3 you set `seccompProfile: RuntimeDefault` on a pod and then found `Seccomp:	0` when a teammate added `privileged: true`. Without looking back — why does a privileged container silently ignore every seccomp and AppArmor profile you attach, and what does that tell you about the order in which to reason about these controls?

The last three parts hardened the cluster *around* the workload. This domain assumes the workload itself is the threat — a microservice with a remote-code-execution bug, a dependency someone slipped a backdoor into, a tenant you don't fully trust — and asks: when that pod is compromised, how much damage can it do? At 20% of the exam, **Minimize Microservice Vulnerabilities** is tied for the largest domain, and it's the one that pulls together every primitive so far into a single posture: run as nobody, hold no extra privilege, carry no secret you don't need, and — for the genuinely untrusted code — don't even share the host kernel.

Four moves do the work. You'll harden a pod's `securityContext` past what `restricted` forces. You'll enforce organization-specific rules with a policy engine (**OPA Gatekeeper** or **Kyverno**) that PSA can't express. You'll handle **Secrets** so they don't leak through env vars or sit unencrypted in etcd. And you'll run an untrusted workload in a **gVisor** sandbox so a kernel exploit hits a userspace kernel instead of the real one.

By the end of this part, you'll have an `api` pod locked to a read-only root filesystem running as a fixed non-root UID with all capabilities dropped, a Kyverno policy that *rejects* any pod in `payments` lacking a read-only root filesystem, a Redis password delivered to `api` as a mounted file rather than an environment variable, and a `gvisor` RuntimeClass wired up for sandboxed pods.

## What you'll build

The final hardened form of the `payments` workloads. The `api` pod gets a full defensive `securityContext`; a Kyverno `ClusterPolicy` backstops the namespace with a rule PSA's `restricted` standard doesn't cover; a `Secret` holding the cache password reaches `api` through a read-only volume mount; and a `RuntimeClass` named `gvisor` is ready for any workload you don't trust on the shared kernel. Same `payments` namespace, same `web`/`api`/`cache` cast from Part 1.

## Prerequisites

- The cluster and hardened `payments` namespace from Parts [1](part-01.md)–[3](part-03.md), including the `restricted` Pod Security Admission label from Part 3.
- **Kubernetes v1.34** (pinned). `securityContext`, `Secret`, and `RuntimeClass` are all long-stable here. Confirm with `kubectl version`.
- For the policy-engine move: ability to `kubectl apply` a controller's install manifest (Kyverno or Gatekeeper) into the cluster.
- For the sandbox move: **this is the one part that needs software the default cluster lacks.** gVisor's `runsc` runtime and its containerd shim must be installed on the node, which a stock `kind` node does *not* have. You can create the `RuntimeClass` object regardless; actually scheduling a pod onto it requires the runtime present. See the heads-up in Move 4.

> [!HEADS-UP]
> Several controls in this domain *interact* with the Part 3 PSA `restricted` label, and the interaction bites. Because `payments` already enforces `restricted`, every pod you create here must already satisfy it (non-root, no privilege escalation, all caps dropped, a seccomp profile) or admission rejects it before any of this part's policies even run. That's intentional layering — but if a pod is rejected, read the message carefully: a PSA rejection and a Kyverno rejection look different and point at different fixes.

## Move 1: a securityContext that assumes the worst

Part 3's `restricted` standard forced four things: non-root, no privilege escalation, dropped capabilities, a seccomp profile. A real hardening task goes further, and the [securityContext docs](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) give you the fields. The two that earn the most and aren't required by `restricted`:

- **`readOnlyRootFilesystem: true`** — the container can't write to its own image filesystem. An attacker who lands RCE can't drop a binary, modify a config, or persist. Anything that genuinely needs to write gets a narrow `emptyDir` mount.
- **`runAsUser` / `runAsGroup`** — pin the exact UID/GID rather than just "not root." `runAsNonRoot: true` only asserts the UID isn't 0; pinning `runAsUser: 10001` makes the identity explicit and predictable for file ownership.

Here's the fully-worked hardened `api` pod — it satisfies `restricted` *and* adds the read-only root filesystem with a writable `emptyDir` for the one path nginx needs:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: api
  namespace: payments
  labels:
    app: api
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    fsGroup: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: api
    image: nginxinc/nginx-unprivileged:1.27
    ports:
    - containerPort: 8080
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    volumeMounts:
    - name: tmp
      mountPath: /tmp
  volumes:
  - name: tmp
    emptyDir: {}
```

Two precedence facts matter here, and they mirror the pod-vs-container pattern you've now seen three times (seccomp, AppArmor, token automount). Pod-level `securityContext` (`runAsUser`, `fsGroup`, `seccompProfile`) applies to every container; container-level settings (`readOnlyRootFilesystem`, `capabilities`, `allowPrivilegeEscalation`) override the pod for that container. And one hard rule the docs call out explicitly:

> [!HEADS-UP]
> `allowPrivilegeEscalation` is **forced to `true`** — no matter what you write — if the container runs as `privileged` or holds the `CAP_SYS_ADMIN` capability. You cannot set it `false` and keep either of those. If a "set allowPrivilegeEscalation: false" task seems to silently not take, check whether something else in the spec is requesting privilege; the field isn't broken, it's being overridden by a stronger request.

Apply it and confirm the root filesystem is genuinely read-only:

```bash
kubectl -n payments delete pod api --ignore-not-found
kubectl -n payments apply -f api-hardened.yaml
kubectl -n payments exec api -- touch /etc/test 2>&1     # -> Read-only file system
kubectl -n payments exec api -- touch /tmp/ok            # -> succeeds (emptyDir is writable)
kubectl -n payments exec api -- id                       # -> uid=10001 gid=10001
```

## Move 2: policy engines, where PSA runs out of road

Pod Security Admission enforces three fixed standards and nothing else. It cannot say "every image must come from `registry.internal.example`," "every pod must declare resource limits," or "every namespace must carry an `owner` label." For organization-specific rules you reach for a general policy engine, and the curriculum names **Open Policy Agent (OPA)**. Two dominate, and you should know how each is shaped because a task may hand you either:

| | **OPA Gatekeeper** | **Kyverno** |
|---|---|---|
| Policy language | Rego (a dedicated language) | Kubernetes-style YAML |
| Resources | `ConstraintTemplate` (the rule) + `Constraint` (an instance) | `ClusterPolicy` / `Policy` (rule + match in one) |
| Enforcement | Validating admission webhook + audit controller | Admission webhook (validate, mutate, generate) + background audit |

Both install as a controller that registers an admission webhook, so a violating pod is rejected at creation. The practical split: Gatekeeper's Rego is more expressive but a real learning cost; Kyverno's policies read like the YAML you already write ([comparison](https://nirmata.com/2025/02/07/kubernetes-policy-comparison-kyverno-vs-opa-gatekeeper/)). We'll use Kyverno for the worked example because the policy is legible without learning Rego; the Gatekeeper shape follows.

Our rule: PSA's `restricted` doesn't require `readOnlyRootFilesystem`, so make it mandatory for `payments`. Install Kyverno, then apply a `ClusterPolicy`:

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-ro-rootfs
spec:
  validationFailureAction: Enforce
  rules:
  - name: check-ro-rootfs
    match:
      any:
      - resources:
          kinds: ["Pod"]
          namespaces: ["payments"]
    validate:
      message: "Every container must set readOnlyRootFilesystem: true"
      pattern:
        spec:
          containers:
          - securityContext:
              readOnlyRootFilesystem: true
```

`validationFailureAction: Enforce` rejects violators (the alternative, `Audit`, only reports — the same enforce/audit split you saw in PSA). The `pattern` is an overlay Kyverno matches against the incoming pod: every container must have that field set true. The equivalent in Gatekeeper would be a `ConstraintTemplate` carrying a Rego rule that inspects `input.review.object.spec.containers[_].securityContext.readOnlyRootFilesystem`, plus a `Constraint` that scopes it to the `payments` namespace.

Test it with a pod that's `restricted`-compliant but writes to its root filesystem — PSA lets it through, Kyverno stops it:

```bash
kubectl -n payments run writer --image=nginxinc/nginx-unprivileged:1.27 \
  --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"writer","image":"nginxinc/nginx-unprivileged:1.27","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}'
# -> rejected by Kyverno: "Every container must set readOnlyRootFilesystem: true"
```

> [!DESIGN-NOTE]
> **When PSA, when a policy engine?**
>
> They're not competitors; they're layers. PSA is built-in, zero-dependency, and covers the universal pod-hardening baseline — turn it on first, always. A policy engine is for the rules *your organization* invents: registry allow-lists, mandatory labels, required resource limits, naming conventions. Reaching for Gatekeeper/Kyverno to enforce "no privileged pods" is overkill — PSA already does that for free. Reaching for PSA to enforce "images must be signed" is impossible — it has no such knob. The exam tests whether you know which tool the task actually calls for. If the requirement is one of the three Pod Security Standards, it's a PSA label; if it's anything else about admission, it's a policy engine.

## Move 3: Secrets that don't leak

A `Secret` is barely more protected than a ConfigMap out of the box, and the [Secrets docs](https://kubernetes.io/docs/concepts/configuration/secret/) are blunt about it: Secrets are **stored unencrypted in etcd by default**, and the base64 in a manifest is *encoding, not encryption* — anyone with API or etcd access reads them in plaintext. Three habits close the common gaps.

**First, mount as a volume, not an environment variable.** The docs recommend volumes because env vars leak: they show up in `kubectl describe pod`, in application logs that dump the environment on crash, in child-process inspection (`/proc/<pid>/environ`), and in crash reporters. A file under a read-only mount does none of that. Create the cache password and mount it into `api`:

```bash
kubectl -n payments create secret generic cache-auth \
  --from-literal=password='S3cr3t-redis-pw'
```

```yaml
    # in the api container:
    volumeMounts:
    - name: cache-auth
      mountPath: /etc/cache
      readOnly: true
  volumes:
  - name: cache-auth
    secret:
      secretName: cache-auth
```

The password is now a file at `/etc/cache/password`, never an env var. Contrast the tempting-but-leaky version you should recognize and avoid:

```yaml
    # AVOID — ends up in `describe`, logs, and /proc/<pid>/environ
    env:
    - name: CACHE_PASSWORD
      valueFrom:
        secretKeyRef:
          name: cache-auth
          key: password
```

**Second, lock down who can read it.** This is the Part 2 RBAC skill applied to Secrets: a Role granting `get`/`list` on `secrets` is effectively read access to those credentials. Audit it with `kubectl auth can-i get secrets --as=...`. **Third, encrypt at rest.** Secrets sitting in etcd in plaintext is a CIS finding; you fix it with an `EncryptionConfiguration` file passed to the API server via `--encryption-provider-config`, which encrypts `secrets` resources before they're written to etcd.

> [!NOTE]
> Full encryption-at-rest setup (writing the `EncryptionConfiguration`, mounting it into the apiserver static pod, then `kubectl get secrets -o json | kubectl replace -f -` to rewrite existing secrets through the new provider) is its own task type. The load-bearing facts: the config lives on the control-plane node, it's wired in with `--encryption-provider-config=<path>`, providers are tried *in order* for decryption, and prefer `aescbc`/`kms` over the `identity` provider (which is no encryption). Confirm a key is in place before claiming secrets are encrypted — `identity` first in the provider list means plaintext.

## Move 4: gVisor — don't share the kernel with code you don't trust

Every control so far still runs the container on the **host's kernel**. A kernel exploit from inside the container — a privilege-escalation CVE in a syscall — escapes straight to the node. For genuinely untrusted workloads (multi-tenant, user-submitted code), the answer is a sandboxed runtime: **gVisor** (`runsc`) intercepts syscalls in a userspace kernel, and **Kata Containers** runs each pod in a lightweight VM. Either way the container no longer talks directly to the host kernel.

Kubernetes selects the runtime per pod through **RuntimeClass**. Per the [RuntimeClass docs](https://kubernetes.io/docs/concepts/containers/runtime-class/), you create a cluster-scoped object whose `handler` names a CRI runtime configured on the node, then pods opt in with `spec.runtimeClassName`:

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
```

A pod then requests it — and this is the one new field; the rest of the spec is the hardened pod you already know how to write:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: untrusted
  namespace: payments
spec:
  runtimeClassName: gvisor
  containers:
  - name: untrusted
    image: nginxinc/nginx-unprivileged:1.27
    # ... plus the restricted-compliant securityContext from Move 1
```

The proof that gVisor is actually intercepting: inside a `runsc` pod, the kernel is synthetic. `kubectl exec untrusted -- dmesg` prints gVisor's startup banner rather than the host's kernel log, and `uname` reports a gVisor version string — neither of which a normal container shows. That difference is how you verify the sandbox is live, not just configured.

> [!HEADS-UP]
> `handler: runsc` only works if the gVisor containerd shim (`containerd-shim-runsc-v1`) and `runsc` binary are installed on the node and registered in containerd's config — a stock `kind`/`minikube` node has neither. The `RuntimeClass` object applies fine, but a pod referencing it lands in `Failed`/`ContainerCreating` with a runtime error until the binaries are present. On the exam the runtime is pre-installed and your job is to *wire it up* (create the RuntimeClass, set `runtimeClassName`); don't burn time trying to install gVisor. Practice the install once locally so you understand the failure mode, then practice the wiring repeatedly.

> [!NOTE]
> The domain also lists **pod-to-pod encryption via mTLS**. In practice that's delivered by a service mesh (Istio, Linkerd) or a CNI with built-in mTLS (Cilium), where sidecars or the data plane transparently encrypt traffic between pods and verify identities with certificates. It's broad enough to be its own study track; for the exam, know that mTLS gives you *encryption plus mutual identity* on the wire — a complement to the NetworkPolicy from Part 1, which controls *who may connect* but not whether the connection is encrypted.

## Checkpoint

> [!PREDICT]
> You're about to (a) write to the hardened `api` pod's root filesystem, (b) create a `restricted`-compliant pod that lacks `readOnlyRootFilesystem`, and (c) read the cache password from inside `api`. Before you run them: the pod in (b) passes PSA's `restricted` check — so what rejects it, and what would the error message name?

**Run this to verify your work so far:**

```bash
# Read-only root fs — expect: Read-only file system, then success on /tmp
kubectl -n payments exec api -- touch /etc/test 2>&1
kubectl -n payments exec api -- touch /tmp/ok && echo "tmp writable"

# Kyverno rejects a no-RO-rootfs pod that PSA would have allowed
kubectl -n payments run writer --image=nginxinc/nginx-unprivileged:1.27 \
  --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"writer","image":"nginxinc/nginx-unprivileged:1.27","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' 2>&1

# Secret reaches api as a file, not an env var
kubectl -n payments exec api -- cat /etc/cache/password && echo
kubectl -n payments exec api -- printenv | grep -i CACHE_PASSWORD || echo "not in env (good)"

# RuntimeClass exists
kubectl get runtimeclass gvisor
```

Expected output:

```
touch: /etc/test: Read-only file system
tmp writable
Error from server: admission webhook "validate.kyverno.svc-fail" denied the request: ... Every container must set readOnlyRootFilesystem: true
S3cr3t-redis-pw
not in env (good)
NAME     HANDLER   AGE
gvisor   runsc     ...
```

**Likely errors:**

- If the hardened `api` pod won't start at all, it's probably being rejected by the Part 3 `restricted` PSA label *and* this part's Kyverno policy — read which one. A PSA rejection says `violates PodSecurity "restricted:v1.34"`; a Kyverno rejection names the `validate.kyverno.svc` webhook.
- If `touch /etc/test` *succeeds*, `readOnlyRootFilesystem: true` is at the wrong level — it's a **container**-level field, not pod-level. Putting it under `spec.securityContext` does nothing.
- If the `writer` pod is *created*, Kyverno isn't enforcing — check the controller pods are running (`kubectl -n kyverno get pods`) and the policy's `validationFailureAction` is `Enforce`, not `Audit`.
- If a `gvisor` pod stays `ContainerCreating` with a runtime error, that's the expected missing-`runsc` situation from the heads-up, not a YAML mistake — the `RuntimeClass` is correct; the node lacks the runtime.

## What's next

You've contained the running pod from every angle: minimal privilege, organization policy at admission, secrets that don't leak, and a sandbox for code you don't trust. But containment assumes you trusted the *image* enough to run it in the first place. The next domain — **Supply Chain Security** (20%) — attacks that assumption: how do you know the image isn't already backdoored? Part 5 covers minimizing image footprint, allow-listing registries with the `ImagePolicyWebhook` admission controller, scanning images for CVEs with **Trivy**, and static analysis of your manifests before they ever reach the cluster. That's where security shifts left of `kubectl apply`.

Before you move on: in two sentences, explain why you'd reach for Kyverno/Gatekeeper to enforce "images must come from our registry" but reach for Pod Security Admission to enforce "no privileged containers" — name what each tool can and cannot express. Write the answer you'd give a colleague about to install Gatekeeper to block privileged pods.

## Exercises

1. **Find the writable path.** The hardened `api` pod has a read-only root with one `emptyDir` at `/tmp`. Determine every directory `nginx-unprivileged` actually needs to write to at runtime, add the minimal set of `emptyDir` mounts, and confirm the server starts cleanly. (Hint: cache and pid paths.)
2. **Translate the policy to Gatekeeper.** Rewrite the `require-ro-rootfs` Kyverno policy as an OPA Gatekeeper `ConstraintTemplate` (Rego) plus a `Constraint` scoped to `payments`. Apply both and confirm the same `writer` pod is rejected — then note which was faster to author and why.
3. **Prove the env-var leak.** Create a pod that consumes `cache-auth` as an environment variable, then show the password appearing in `kubectl describe pod` output and in `/proc/1/environ`. Delete it and re-mount the secret as a volume to show the difference.
4. **Encrypt secrets at rest.** Write an `EncryptionConfiguration` using the `aescbc` provider, wire it into the apiserver with `--encryption-provider-config`, then rewrite existing secrets (`kubectl get secrets -A -o json | kubectl replace -f -`) and confirm with `etcdctl` (or the docs' verification) that `cache-auth` is no longer plaintext in etcd.
5. **Sandbox a workload.** If you can install gVisor locally, register the `runsc` handler in containerd, create the `gvisor` RuntimeClass, and run a pod with `runtimeClassName: gvisor`. Verify the sandbox is live by diffing `uname -r` and `dmesg` against a normal pod.

## Sources

1. [Configure a Security Context for a Pod or Container — Kubernetes Documentation](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) — the `securityContext` fields (runAsUser, readOnlyRootFilesystem, capabilities, allowPrivilegeEscalation), pod-vs-container precedence, and the privileged/CAP_SYS_ADMIN override of allowPrivilegeEscalation.
2. [Secrets — Kubernetes Documentation](https://kubernetes.io/docs/concepts/configuration/secret/) — that Secrets are unencrypted in etcd by default, base64 is not encryption, the env-var-vs-volume leak guidance, immutable secrets, and the pointer to encryption at rest.
3. [Runtime Class — Kubernetes Documentation](https://kubernetes.io/docs/concepts/containers/runtime-class/) — the `RuntimeClass` object, the `handler` field, `spec.runtimeClassName`, and its use with sandboxed runtimes like gVisor (runsc) and Kata.
4. [Kubernetes Policy Comparison: Kyverno vs. OPA/Gatekeeper — Nirmata](https://nirmata.com/2025/02/07/kubernetes-policy-comparison-kyverno-vs-opa-gatekeeper/) — the architectural contrast (ConstraintTemplate+Constraint with Rego vs ClusterPolicy YAML) used to choose between the two engines.
