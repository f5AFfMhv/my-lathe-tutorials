# The CKS, end to end: the exam map and your first locked-down namespace

The CKS gives you two hours, a real Linux terminal, and a set of live Kubernetes clusters that are deliberately misconfigured. There is no multiple choice. You either make the cluster do the secure thing or you don't, and the grader checks the cluster state, not your explanation. Every task is a small act of hardening under a clock.

That format rewards a specific kind of preparation. Knowing *that* NetworkPolicies isolate pods earns you zero points; typing a correct `default-deny` policy and an `allow` rule that lets exactly the right traffic through, in ninety seconds, without a syntax error, earns you the task. The gap between those two is muscle memory, and muscle memory is the thing this series is built to give you.

You already hold the CKA — that's a hard prerequisite for sitting the CKS, and it means we can skip the kubectl fundamentals and spend our time on the security surface instead. This first part does two jobs. It lays out the *whole* exam — all six domains, their weights, the toolchain, and the rules of the room — so you have the complete map before you drill any single area. Then it takes one domain, **Cluster Setup**, and works it hands-on, so by the end you've actually shipped a piece of the exam rather than just read about it.

By the end of this part, you'll have a deliberately exposed `payments` namespace locked down with a default-deny NetworkPolicy and a single surgical allow rule, plus a CIS benchmark scan of your control plane from `kube-bench` — and a clear picture of where those two skills sit in the larger exam.

## What you'll build

A three-service `payments` namespace — a `web` frontend, an `api`, and a `cache` (Redis) — that starts wide open, where every pod can reach every other pod and the outside world. You'll close it down to exactly the traffic the application needs using `NetworkPolicy`, verify the isolation with a real connection test, then run `kube-bench` against your control plane to see how a grader-style CIS audit reads a cluster. The `payments` namespace is our controlling example for this part and the network-policy parts that follow.

## Prerequisites

- An active **CKA** (required to register for the CKS) and working `kubectl` fluency — context switching, `-n`, `-o yaml`, `--dry-run=client`.
- A local cluster you can break safely. Use **`kind`** or **`minikube`** with a CNI that enforces NetworkPolicy — the default kind CNI does **not** enforce policies, so install Calico or start kind with a custom CNI (covered in the setup section). A managed cluster works too if you have one to burn.
- **Kubernetes v1.34** — the version the current CKS is based on, per the [official exam page](https://training.linuxfoundation.org/certification/certified-kubernetes-security-specialist/). Check yours with `kubectl version`.
- Comfort reading YAML and editing it in `vim` (the exam terminal gives you `vim`/`nano`; pick one and know it).

> [!HEADS-UP]
> The single most common reason a NetworkPolicy "doesn't work" is that the cluster's CNI doesn't enforce policies at all. A `NetworkPolicy` object applied to a cluster without an enforcing network plugin is silently accepted and does *nothing* — `kubectl get netpol` shows it, traffic ignores it. Confirm your CNI enforces policy *before* you trust any test. We'll set that up below.

## The exam, in one screen

The CKS is a 2-hour, performance-based exam delivered through PSI's proctored remote-desktop environment: a Linux desktop with a terminal and a single Firefox window. You work on several clusters and switch between them with the `kubectl config use-context` command each task hands you. It is scored against six domains with fixed weights:

| Domain | Weight | What it's really testing | Tooling you must know |
|---|---|---|---|
| **Cluster Setup** | 15% | Lock down the environment: network policy, CIS review, Ingress TLS, node metadata, GUI exposure | `NetworkPolicy`, `kube-bench`, Ingress, TLS secrets |
| **Cluster Hardening** | 15% | Protect the API server and identities | RBAC, ServiceAccounts, anonymous-auth, version upgrades |
| **System Hardening** | 10% | Shrink the host and kernel attack surface | seccomp, AppArmor, Pod Security Admission, OS minimization |
| **Minimize Microservice Vulnerabilities** | 20% | Isolate and constrain workloads | SecurityContext, Pod Security Admission, OPA/Gatekeeper or Kyverno, secrets, gVisor/Kata, mTLS |
| **Supply Chain Security** | 20% | Trust what you run | image footprint, registry allow-listing, `ImagePolicyWebhook`, static analysis, `Trivy` |
| **Monitoring, Logging & Runtime Security** | 20% | Detect and constrain at runtime | `Falco`, audit logging, immutable containers, behavioral analytics |

Those weights are exact and current — they come straight from the [Linux Foundation's CKS page](https://training.linuxfoundation.org/certification/certified-kubernetes-security-specialist/), which lists Cluster Setup and Cluster Hardening at 15% each and System Hardening at 10%.

> [!HEADS-UP]
> If you're studying from a guide written before 2024, double-check the weights against the source above. The older curriculum had **Cluster Setup at 10%** and **System Hardening at 15%** — those two swapped. Several popular blog posts and GitHub study repos still show the old numbers. It won't change *what* you learn, but it changes where the points are.

The three 20% domains — microservice vulnerabilities, supply chain, and runtime security — are where 60% of your score lives. We'll get there. But the exam is laid out roughly along an attacker's path into a cluster, and so is this series: secure the perimeter and control plane first (Cluster Setup, Cluster Hardening), then the host (System Hardening), then the workloads (Microservice Vulnerabilities, Supply Chain), then assume something got in and watch for it (Runtime Security).

### The rules of the room

Two facts about the exam environment change how you should prepare, and both are easy to get wrong from hearsay:

**You get the docs — exactly one tab of them.** During the exam you may keep open a single browser tab on `kubernetes.io/docs` (and its subdomains), `kubernetes.io/blog`, and `github.com/kubernetes`, per the [Linux Foundation's allowed-resources policy](https://docs.linuxfoundation.org/tc-docs/certification/certification-resources-allowed). No Google, no Stack Overflow, no personal notes, no second tab. This is a load-bearing constraint: your prep is not "memorize every flag," it's "find the right page on kubernetes.io in under thirty seconds." Practice *with* the docs open the same way you'll sit the exam.

**Time is the real adversary.** Two hours, typically 15–20 weighted tasks. You cannot afford to hand-write a NetworkPolicy from scratch when the docs have one you can copy and edit. Knowing *which* doc page carries a copyable example for each domain is itself an exam skill.

> [!UNVERIFIED]
> The passing score for the CKS is widely cited as **67%**, but the official exam page above does not state a threshold — it only says you receive graded results. Treat 67% as the commonly-reported target, and confirm the current pass mark in the [exam handbook / candidate FAQ](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks) when you book, since these terms change.

With the map in hand, let's earn points in the first domain.

## Setting up a cluster that actually enforces policy

Before any NetworkPolicy means anything, you need a CNI that enforces it. If you're on `kind`, the built-in `kindnet` CNI does not — create the cluster with default CNI disabled and install Calico, which does.

Create the cluster with networking turned off so we can supply our own:

```bash
cat <<'EOF' | kind create cluster --name cks --config=-
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: "192.168.0.0/16"
EOF
```

Then install Calico and wait for it to come up:

```bash
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml
kubectl -n kube-system rollout status daemonset/calico-node --timeout=120s
```

> [!NOTE]
> If you're on `minikube`, `minikube start --cni=calico` does the same thing in one command. On a managed cluster, check your provider's NetworkPolicy support — GKE, EKS, and AKS each gate it behind a flag or an add-on. The exam clusters always have an enforcing CNI; this step is only so your *practice* matches.

## A namespace with no walls

Here's our starting point: three services that trust each other and the whole world. This is the "obviously wrong" version — we deploy it intact first so you can watch the isolation take hold.

Create the namespace and the three workloads. This is the one fully-worked block in this part; copy it as-is:

```bash
kubectl create namespace payments

kubectl -n payments run cache --image=redis:7 --labels="app=cache" --port=6379
kubectl -n payments run api   --image=nginx:1.27 --labels="app=api" --port=80
kubectl -n payments run web   --image=nginx:1.27 --labels="app=web" --port=80
```

Right now every pod can reach every other pod, in this namespace and every other namespace, because **pods are non-isolated by default**. Per the [Kubernetes NetworkPolicy docs](https://kubernetes.io/docs/concepts/services-networking/network-policies/), a pod accepts all inbound and all outbound traffic until a policy that selects it says otherwise. Prove it — open a shell in `web` and reach the cache directly:

```bash
kubectl -n payments exec web -- sh -c \
  'apt-get update >/dev/null 2>&1; apt-get install -y netcat-openbsd >/dev/null 2>&1; nc -zv cache 6379'
```

You'll see the connection succeed. The `web` frontend has no business talking to the Redis cache directly — only `api` should — but nothing stops it. That's the hole we close.

> [!ASIDE]
> "Network policy" is a slightly grand name for what is, under the hood, a set of `iptables` (or eBPF) rules your CNI compiles and installs on each node. The API object is declarative; the enforcement is plumbing. Knowing that helps when a policy "doesn't apply" — the object is fine, the question is whether anything translated it into rules.

## Default-deny: shut the door, then cut keys

The correct shape for locking down a namespace is always the same two-step: deny everything, then allow back exactly what the app needs. Start with the deny. Save this as `deny-all.yaml`:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: payments
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
```

Three details carry the whole behavior. `podSelector: {}` is an *empty* selector, which matches **every pod in the namespace** — not "no pods," which is the intuitive misread. Listing `Ingress` and `Egress` in `policyTypes` with **no accompanying `ingress:` or `egress:` rules** means "isolate these directions and allow nothing." A NetworkPolicy is allow-list only: the mere existence of a rule selecting a pod flips it to isolated, and from then on only explicitly-allowed traffic passes.

Apply it and re-run the connection test:

```bash
kubectl apply -f deny-all.yaml
kubectl -n payments exec web -- nc -zv -w 3 cache 6379
```

This time the connection hangs and times out. Good — but notice we've now broken *everything*, including DNS, because egress is denied too. That's the trapdoor in the next step.

> [!HEADS-UP]
> The moment you add a default-deny **egress** policy, pods can no longer resolve DNS, because DNS to `kube-dns`/CoreDNS in `kube-system` is itself egress traffic. Connections then fail with name-resolution errors that *look* like the wrong thing — you'll chase a typo'd service name for ten minutes. Any default-deny-egress lockdown needs an explicit allow for DNS (UDP and TCP port 53) to the `kube-system` namespace. Forgetting it is one of the most common self-inflicted wounds, on the exam and in production.

## One surgical allow rule

Now cut exactly the keys the app needs. The real rule is: `api` may reach `cache` on 6379, and every pod needs DNS. Here's the ingress side — let the cache accept connections, but only from `api`. Save as `allow-api-to-cache.yaml`:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-api-to-cache
  namespace: payments
spec:
  podSelector:
    matchLabels:
      app: cache
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api
      ports:
        - protocol: TCP
          port: 6379
```

Read it as a sentence: *for pods labeled `app=cache`, on ingress, allow traffic from pods labeled `app=api` to TCP 6379.* Because policies are **additive**, this layers on top of the default-deny — the deny isolates, the allow pokes one precise hole. Order of application doesn't matter; the union of all matching policies decides what passes.

There's a subtlety here worth pinning down, because the exam loves it. This `from` block has the `podSelector` and `ports` as a *single* list entry. Watch what a stray `-` does:

```yaml
# WRONG — this allows app=api on ANY port, OR ANY pod on port 6379
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api
        - podSelector: {}        # <-- a second source: "all pods"
      ports:
        - port: 6379
```

The indentation looks almost identical, but that second `- podSelector: {}` is a separate element in the `from` list, and elements in a `from` list are **OR'd together**. You've just allowed every pod in the namespace to reach the cache. The rule for `from`/`to`: items in the *same* list element combine with AND (this namespace *and* this pod label); items in *separate* list elements combine with OR. The [NetworkPolicy docs spell this out](https://kubernetes.io/docs/concepts/services-networking/network-policies/) with the namespaceSelector-plus-podSelector example — read it until the AND/OR distinction is automatic, because a grader will hand you a task whose entire point is that distinction.

Now the egress side. You've seen the shape of an ingress allow: a `podSelector` for who it applies to, `policyTypes`, then a `from` with selectors and `ports`. Egress is the mirror image — it uses `to` instead of `from`. Write the policy that lets the `api` pod do two things: reach the `cache` on TCP 6379, and resolve DNS against `kube-system` on port 53 (both UDP and TCP). Use the same structure you just saw, swapping `ingress`/`from` for `egress`/`to`, and select the `kube-system` namespace with a `namespaceSelector` matching its `kubernetes.io/metadata.name: kube-system` label. Write it as `allow-api-egress.yaml`, then run the Checkpoint below to verify it.

> [!TIP]
> Every namespace automatically carries the immutable label `kubernetes.io/metadata.name: <namespace-name>`. That's the reliable way to select a namespace in a policy without adding labels yourself — and it's the exact trick that makes a DNS-egress allow rule fit in a few lines.

## Auditing the control plane with kube-bench

NetworkPolicy hardens the workload layer. The Cluster Setup domain also expects you to **review Kubernetes components against the CIS Benchmark**, and the tool for that is [`kube-bench`](https://github.com/aquasecurity/kube-bench), which "checks whether Kubernetes is deployed securely by running the checks documented in the CIS Kubernetes Benchmark." It reads your control-plane config files and flags settings that violate the benchmark.

The exam-friendly way to run it is as a one-shot Job in the cluster, so it inspects the real node config. Apply the upstream job manifest and read the logs:

```bash
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
kubectl wait --for=condition=complete job/kube-bench --timeout=120s
kubectl logs -f job/kube-bench
```

The output is a list of `[PASS]`, `[WARN]`, `[FAIL]`, and `[INFO]` lines keyed to CIS control numbers, each with a remediation note. A typical `[FAIL]` looks like:

```
[FAIL] 1.2.5 Ensure that the --kubelet-certificate-authority argument is set as appropriate
```

followed by the exact remediation — edit `/etc/kubernetes/manifests/kube-apiserver.yaml` and add the flag. That manifest-edit loop (find the FAIL, open the static pod manifest, add or fix the flag, watch the apiserver restart) is the exact motion a Cluster Setup CIS task tests.

> [!NOTE]
> There isn't a one-to-one mapping between Kubernetes releases and CIS Benchmark releases — `kube-bench` auto-detects your version and picks the closest benchmark, per its [documentation](https://github.com/aquasecurity/kube-bench). If a task pins a specific benchmark, you can force it with `kube-bench run --benchmark cis-1.x`. Don't assume the version; let the tool report which benchmark it ran.

> [!DESIGN-NOTE]
> **Why CIS findings are `WARN`/`FAIL`, not auto-fixed.**
>
> `kube-bench` only *reports*; it never changes your cluster. That's deliberate, and it mirrors how the exam thinks about hardening. Many CIS controls are trade-offs, not absolutes — `--anonymous-auth=false` on the kubelet is almost always right, but some controls (like restrictive audit policies or disabling certain admission plugins) can break a cluster that depends on them. The benchmark's job is to surface the setting and its rationale; *your* job, as the security specialist, is to decide and apply. On the exam, a CIS task will tell you which finding to remediate, but the underlying skill is reading a `[FAIL]` line, understanding the risk it names, and knowing the manifest flag that closes it.

## Checkpoint

> [!PREDICT]
> You're about to run two tests against the `payments` namespace with all three policies applied (default-deny, allow-api-to-cache, and your allow-api-egress). One is `api → cache` on 6379; the other is `web → cache` on 6379. Before you run them: which succeeds, which fails, and *why* does the `web` one fail — is it ingress on `cache`, egress on `web`, or both?

**Run this to verify your work so far:**

```bash
# Should SUCCEED: api is allowed to reach cache
kubectl -n payments exec api -- sh -c \
  'command -v nc >/dev/null || (apt-get update >/dev/null 2>&1; apt-get install -y netcat-openbsd >/dev/null 2>&1); nc -zv -w 3 cache 6379'

# Should FAIL (time out): web has no allow rule
kubectl -n payments exec web -- nc -zv -w 3 cache 6379

# kube-bench job ran and produced a report
kubectl logs job/kube-bench | grep -E '^\[(PASS|FAIL|WARN)\]' | head -n 5
```

Expected output:

```
# api → cache
Connection to cache 6379 port [tcp/*] succeeded!

# web → cache
nc: connect to cache (… ) port 6379 (tcp) timed out: Operation now in progress

# kube-bench
[INFO] 1 Master Node Security Configuration
[PASS] 1.1.1 Ensure that the API server pod specification file permissions ...
[FAIL] 1.2.5 Ensure that the --kubelet-certificate-authority argument is set ...
...
```

**Likely errors:**

- If the `api → cache` test *also* times out, your `allow-api-egress.yaml` is probably missing or its DNS allow is wrong — without DNS egress, `api` can't resolve the name `cache` even though the cache ingress rule is correct. Check that egress allows UDP **and** TCP 53 to `kube-system`.
- If the `web → cache` test *succeeds* when it should fail, either the default-deny policy isn't applied (`kubectl -n payments get netpol` should list `default-deny-all`) or your CNI isn't enforcing policy at all — re-check the Calico install from the setup section.
- If `nc: getaddrinfo` / name-resolution errors appear instead of a timeout, that's DNS being blocked, not the connection — the same missing-DNS-egress trapdoor from earlier.
- If `kubectl wait job/kube-bench` reports `error: timed out`, the job image may still be pulling; re-run `kubectl logs job/kube-bench` after a few seconds.

## What's next

You've closed the workload perimeter and audited the control plane's configuration — the outer two layers of Cluster Setup. But a cluster's softest target is usually its own front door: the **API server** and the identities that talk to it. The next part moves into **Cluster Hardening** — turning off anonymous API access, building least-privilege RBAC roles that a grader can verify with `kubectl auth can-i`, and disabling the default ServiceAccount token that every pod otherwise gets handed for free. That's where you'll see how a single over-broad `RoleBinding` quietly undoes everything we did today.

Before you move on: in two sentences, explain why a `default-deny-all` policy with `policyTypes: [Ingress, Egress]` and no rules breaks DNS, and why that's a feature of the model rather than a bug. Write the answer you'd give a colleague who just got burned by it — the point is to be able to *reconstruct* the egress-isolation rule, not just recognize it.

## Exercises

1. **Cross-namespace allow.** Create a second namespace `monitoring` with a pod labeled `app=prometheus`. Write an ingress policy on `payments`'s `api` pod that allows scraping on TCP 80 *only* from `app=prometheus` pods in the `monitoring` namespace — using a single `from` element that combines `namespaceSelector` AND `podSelector`. Verify that a pod in `payments` labeled differently cannot reach `api`.
2. **Egress to a CIDR, not a pod.** The `api` needs to call an external payment processor at a fixed IP range. Add an egress rule allowing TCP 443 to `203.0.113.0/24` using an `ipBlock`, with an `except` carving out `203.0.113.5/32`. Confirm the `except` actually blocks that one address.
3. **Read a kube-bench FAIL to a fix.** Pick one `[FAIL]` from your `kube-bench` output that targets `kube-apiserver`. Open `/etc/kubernetes/manifests/kube-apiserver.yaml`, apply the remediation the report prints, and watch the API server pod restart (`kubectl -n kube-system get pod -l component=kube-apiserver -w`). Re-run kube-bench and confirm the line flipped to `[PASS]`.
4. **Force a benchmark version.** Run `kube-bench run --benchmark cis-1.9 --targets master` (or whichever version your notes pin) and diff the control numbers against the auto-detected run. Note one control that changed between versions.
5. **Prove the CNI gap.** On a fresh `kind` cluster created *without* disabling the default CNI, apply your `default-deny-all` policy and re-run the `web → cache` test. Observe that the connection succeeds anyway — then explain in one sentence why `kubectl get netpol` showing the object is not evidence the policy is enforced.

## Sources

1. [Certified Kubernetes Security Specialist (CKS) — Linux Foundation](https://training.linuxfoundation.org/certification/certified-kubernetes-security-specialist/) — the authoritative source for the six domains, their exact weights, the Kubernetes version (v1.34), exam duration, and validity period.
2. [Resources Allowed: All LF Certification Programs](https://docs.linuxfoundation.org/tc-docs/certification/certification-resources-allowed) — defines exactly which documentation you may keep open during the exam (one tab: kubernetes.io/docs, kubernetes.io/blog, github.com/kubernetes).
3. [FAQ: CKA, CKAD & CKS — Linux Foundation](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks) — the candidate-facing FAQ to confirm current pass score, retake, and environment terms when you book.
4. [Network Policies — Kubernetes Documentation](https://kubernetes.io/docs/concepts/services-networking/network-policies/) — the canonical reference for NetworkPolicy fields, the non-isolated-by-default behavior, default-deny patterns, and the AND/OR semantics of `from`/`to` selectors.
5. [kube-bench — Aqua Security](https://github.com/aquasecurity/kube-bench) — the CIS Kubernetes Benchmark scanner used in the Cluster Setup domain, including how it auto-detects the benchmark version and how to run it as a Job.
