# Cluster Hardening: the API server, RBAC, and the tokens you forgot you handed out

> [!RECALL]
> Before we open the API server's front door: in Part 1 you wrote a `default-deny-all` NetworkPolicy with `policyTypes: [Ingress, Egress]` and no rules. Without looking back — why did that one object break DNS for every pod in the `payments` namespace, and what direction of traffic did you have to explicitly allow to fix it?

Part 1 closed the workload perimeter — pods in `payments` can now only talk to what they're allowed to. But a NetworkPolicy doesn't protect the most valuable target in the cluster, the one every pod can reach by default: the API server at `https://kubernetes.default.svc`. Get a foothold in one pod, find a mounted token with broad permissions, and the network lockdown is irrelevant — you're now talking to the control plane as a trusted identity.

This is the **Cluster Hardening** domain, 15% of the exam, and it's where the highest-leverage mistakes live. A single over-broad `ClusterRoleBinding` undoes every other control on this list. The work splits into four moves: stop the API server from trusting anonymous callers, give every identity the *least* privilege that lets it work, stop handing pods a credential they never asked for, and keep the whole thing patched.

By the end of this part, you'll have disabled anonymous API access on a kubeadm control plane using the v1.34 `AuthenticationConfiguration` file, built a least-privilege Role for the `payments` namespace and proven its limits with `kubectl auth can-i --as`, shut off automatic token mounting for a ServiceAccount, and walked the exact `kubeadm upgrade` sequence the exam expects you to perform under time pressure.

## What you'll build

A hardened control plane for the cluster running our `payments` namespace. You'll create a `payments-deployer` ServiceAccount that can manage Deployments in `payments` and *nothing else* — no secrets, no other namespaces, no cluster scope — and you'll verify those boundaries the way a grader does, with impersonation checks. Then you'll lock the API server's anonymous endpoints down to just the health probes, and rehearse a one-minor-version cluster upgrade. The `payments` namespace and its `web`/`api`/`cache` workloads from Part 1 carry straight over.

## Prerequisites

- Everything from [Part 1](part-01.md): the `kind` (or kubeadm) cluster with an enforcing CNI, and the `payments` namespace with its three workloads.
- **Root access to a control-plane node.** Two of the four moves here edit `/etc/kubernetes/manifests/kube-apiserver.yaml` and add an authentication config file. On `kind`, that means `docker exec -it cks-control-plane bash`; on the exam, the task drops you onto the node via `ssh`.
- **Kubernetes v1.34** — the pinned exam version. The anonymous-authentication config file we use went stable in exactly this release, so the behavior below is version-specific. Confirm with `kubectl version`.
- Working knowledge of `kubectl auth can-i` (CKA territory) — we lean on it hard.

> [!HEADS-UP]
> Editing `/etc/kubernetes/manifests/kube-apiserver.yaml` restarts the API server. For 20–60 seconds, `kubectl` will return `The connection to the server ... was refused`. That's expected. But if you write a malformed flag or point at a config file that doesn't exist, the static pod will *crash-loop* and the API server won't come back at all — and now you can't use `kubectl` to debug it. Always have a second terminal on the node so you can read `crictl logs` or `docker logs` of the apiserver container. This is the single most dangerous edit in the exam; treat it that way.

## Move 1: stop trusting anonymous callers

By default, `kube-apiserver` runs with anonymous requests **enabled** whenever the authorization mode is anything other than `AlwaysAllow` — which, on any RBAC cluster, it always is. Per the [authentication docs](https://kubernetes.io/docs/reference/access-authn-authz/authentication/), an unauthenticated request that isn't rejected by another authenticator is assigned the username `system:anonymous` and the group `system:unauthenticated`. On a well-configured cluster that's harmless on its own — RBAC grants those identities almost nothing — but it's a CIS finding and an exam task, and a careless `ClusterRoleBinding` to `system:unauthenticated` turns it into a full cluster compromise.

The blunt instrument is the flag. In `/etc/kubernetes/manifests/kube-apiserver.yaml`, under the apiserver container's `command`:

```yaml
    - --anonymous-auth=false
```

That works, but it kills anonymous access to *everything*, including the unauthenticated `/healthz`, `/livez`, and `/readyz` probes that load balancers and the kubelet use for health checks. The better answer — and the one that's new and exam-relevant in v1.34 — is the `AuthenticationConfiguration` file, which reached `stable` in this release. It lets you keep anonymous access alive for exactly the health endpoints and nowhere else.

Create `/etc/kubernetes/authentication-config.yaml` on the control-plane node:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
anonymous:
  enabled: true
  conditions:
    - path: /livez
    - path: /readyz
    - path: /healthz
```

Read it literally: anonymous requests are allowed, but **only** to those three paths. Every other endpoint rejects `system:anonymous` regardless of what RBAC says. Then wire it into the apiserver manifest — point at the file and mount it into the static pod:

```yaml
    - --authentication-config=/etc/kubernetes/authentication-config.yaml
```

> [!HEADS-UP]
> You **cannot** set both `--anonymous-auth` and `--authentication-config` at the same time — the API server refuses to start and the static pod crash-loops. If the manifest already has `--anonymous-auth=...` (kubeadm doesn't add it by default, but a previous task might have), delete that line when you add `--authentication-config`. This either/or rule is exactly the kind of detail a task is built around.

Because `kube-apiserver` runs as a static pod, the file you reference must be visible *inside* the container. Add a `volume` and a `volumeMount` to the manifest the same way the existing `k8s-certs` mounts work — name the seam: in the `volumeMounts` list of the apiserver container, and the `volumes` list at the pod level:

```yaml
    # under the apiserver container's volumeMounts:
    - name: auth-config
      mountPath: /etc/kubernetes/authentication-config.yaml
      readOnly: true
```
```yaml
    # under spec.volumes:
    - name: auth-config
      hostPath:
        path: /etc/kubernetes/authentication-config.yaml
        type: File
```

Save the manifest. The kubelet notices the change and recreates the apiserver pod within a few seconds. Verify anonymous access is now scoped — an anonymous call to a real endpoint should be forbidden, while a health probe still answers:

```bash
kubectl get --raw='/api' --as=system:anonymous   # expect: forbidden
kubectl get --raw='/healthz' --as=system:anonymous   # expect: ok
```

## Move 2: least privilege, and how a grader checks it

RBAC is the heart of this domain, and the exam tests it the way it actually matters: can this specific identity do this specific thing, and *only* that thing? Four objects do all the work, and the [RBAC docs](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) are the page you'll keep open during the exam:

- **`Role`** — a set of permissions *within one namespace*.
- **`ClusterRole`** — permissions that are either cluster-scoped or reusable across namespaces.
- **`RoleBinding`** — grants a Role (or a ClusterRole) to subjects *in one namespace*.
- **`ClusterRoleBinding`** — grants a ClusterRole to subjects *cluster-wide*. This is the dangerous one.

Our task: the `payments` team needs an identity that can deploy and manage Deployments in the `payments` namespace, and touch nothing else. Start with the ServiceAccount and a tightly-scoped Role. The imperative commands are faster than YAML under the clock, and you should drill them until they're automatic:

```bash
kubectl -n payments create serviceaccount payments-deployer

kubectl -n payments create role deployer \
  --verb=get,list,watch,create,update,patch,delete \
  --resource=deployments.apps

kubectl -n payments create rolebinding deployer-binding \
  --role=deployer \
  --serviceaccount=payments:payments-deployer
```

Note `deployments.apps` — Deployments live in the `apps` API group, not the core group, and `--resource=deployments.apps` is how you pin the group on the command line. Getting the API group wrong is a silent failure: the Role applies to a resource that doesn't match, and `can-i` returns `no` even though the YAML looks right.

Here's the wrong version that's tempting under time pressure. You need the deployer to also read pods (to check rollout status), so you reach for the built-in `edit` ClusterRole and bind it cluster-wide:

```bash
# WRONG — solves "read pods" by granting edit on EVERY namespace
kubectl create clusterrolebinding deployer-edit \
  --clusterrole=edit --serviceaccount=payments:payments-deployer
```

That one line hands `payments-deployer` write access to every workload in every namespace, including `kube-system`. You've answered a question about the `payments` namespace by giving away the cluster. The fix is to keep it namespaced — bind the built-in `edit` ClusterRole with a *RoleBinding*, which scopes those permissions to just `payments`:

```bash
kubectl -n payments create rolebinding deployer-edit \
  --clusterrole=edit --serviceaccount=payments:payments-deployer
```

> [!NOTE]
> A `RoleBinding` can reference a `ClusterRole` — and this is the idiomatic way to reuse a common permission set (like `view` or `edit`) inside a single namespace without redefining it. The binding's namespace, not the role's scope, decides where the permissions apply. A `ClusterRoleBinding` to the same ClusterRole would apply it everywhere.

Now verify it the way the grader will — by impersonating the ServiceAccount with `--as`. The impersonation format for a ServiceAccount is exactly `system:serviceaccount:<namespace>:<name>`:

```bash
# Should be YES — the deployer can manage deployments in payments
kubectl auth can-i create deployments.apps \
  --as=system:serviceaccount:payments:payments-deployer -n payments

# Should be NO — no access to secrets
kubectl auth can-i get secrets \
  --as=system:serviceaccount:payments:payments-deployer -n payments

# Should be NO — no reach into other namespaces
kubectl auth can-i create deployments.apps \
  --as=system:serviceaccount:payments:payments-deployer -n kube-system
```

> [!TIP]
> `kubectl auth can-i --list --as=system:serviceaccount:payments:payments-deployer -n payments` dumps the *complete* effective permission set for an identity in one shot. It's faster than probing verbs one at a time, and on a "what can this SA do?" task it's the first command to reach for.

```mermaid
flowchart LR
  SA["ServiceAccount<br/>payments-deployer"] -->|RoleBinding<br/>deployer-binding| R["Role: deployer<br/>(deployments.apps)"]
  SA -->|RoleBinding<br/>deployer-edit| CR["ClusterRole: edit"]
  R -.scoped to.-> NS["namespace: payments"]
  CR -.scoped to.-> NS
  CR -.->|a ClusterRoleBinding<br/>would reach| ALL["ALL namespaces"]
  style ALL stroke:#c00,stroke-dasharray: 5 5
```

The diagram is the whole lesson: the *same* `edit` ClusterRole is safe or catastrophic depending on which kind of binding points at it. A RoleBinding keeps it inside `payments`; a ClusterRoleBinding (the dashed red path) would let it reach everything.

> [!DESIGN-NOTE]
> **Why RBAC refuses to let you grant what you don't have.**
>
> RBAC has a built-in privilege-escalation guard: you cannot create a Role with permissions you don't already hold yourself, and you cannot bind a role granting more than your own access — unless you explicitly have the `escalate` and `bind` verbs on roles. This is why a compromised low-privilege ServiceAccount can't simply mint itself a god-mode Role. It also explains a confusing exam moment: if you're operating as a restricted user and `create role` fails with a forbidden error mentioning escalation, that's the guard working, not a typo. The grader's cluster-admin context bypasses it; a scoped identity does not.

## Move 3: stop handing out tokens nobody asked for

Every namespace has a `default` ServiceAccount, and — this is the part people miss — **if a pod doesn't name a ServiceAccount, it gets `default` automatically**, with that SA's API token mounted into the container at `/var/run/secrets/kubernetes.io/serviceaccount/token`. Per the [ServiceAccount task docs](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/), Kubernetes sets `spec.serviceAccountName` to `default` for you. So every one of our Part 1 pods — `web`, `api`, `cache` — is currently carrying a live API credential it has no reason to use. A Redis cache does not need to talk to the Kubernetes API.

> [!ASIDE]
> The token at that path is a real, signed JWT. From inside any pod that mounts it, `cat /var/run/secrets/kubernetes.io/serviceaccount/token` gives an attacker a starting identity to probe the API with. The `default` SA usually can't do much — but "usually" is doing a lot of work, and the point of hardening is to remove the credential entirely rather than bet on RBAC catching everything.

You turn this off with `automountServiceAccountToken: false`. It can be set in two places, and the precedence matters: on the **ServiceAccount** (applies to every pod using it) or on the **Pod spec** (applies to that one pod). When both set a value, **the Pod spec wins**. Disable it cluster-conservatively by patching the `default` SA in `payments` so nothing in that namespace auto-mounts a token unless it opts back in:

```bash
kubectl -n payments patch serviceaccount default \
  -p '{"automountServiceAccountToken": false}'
```

Existing pods keep their mount until recreated, so recreate one and confirm the token is gone. You've seen the pattern; now apply it. Delete and recreate the `cache` pod (it never needed the token), then check that the serviceaccount path is no longer mounted — the command below should return *nothing*:

```bash
kubectl -n payments delete pod cache
kubectl -n payments run cache --image=redis:7 --labels="app=cache" --port=6379
kubectl -n payments exec cache -- ls /var/run/secrets/kubernetes.io/serviceaccount/ 2>&1
```

For a workload that *does* need the API (like a controller), the right pattern is the inverse: leave the namespace default off, give the workload its own named ServiceAccount with a scoped Role, and set `automountServiceAccountToken: true` on that pod or SA explicitly. Deny by default, grant on purpose — the same shape as the NetworkPolicy work in Part 1.

> [!NOTE]
> Since v1.22, tokens are no longer long-lived Secrets auto-created for each ServiceAccount. They're short-lived, audience-bound tokens delivered through a projected volume via the [TokenRequest API](https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/token-request-v1/), and they're invalidated when the pod is deleted. You can still create a long-lived token Secret by hand, but on the exam, prefer `kubectl create token <sa>` for a bound token over manufacturing a Secret — it's the current, recommended path.

## Move 4: keep it patched

The last sub-competency is the least glamorous and the most likely to be skipped in study: keeping the cluster version current. The [kubeadm upgrade docs](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-upgrade/) define the procedure, and two rules carry most of the weight.

First, **you upgrade one minor version at a time** — skipping minors (say 1.32 → 1.34 directly) is unsupported. To reach v1.34 from v1.32 you go 1.32 → 1.33 → 1.34. Second, the order is fixed: upgrade `kubeadm` itself first, then the control plane, then drain and upgrade each node. Here's the control-plane sequence to land on our pinned v1.34 (patch version `x`):

```bash
# 1. Upgrade the kubeadm binary first, on the control-plane node
sudo apt-mark unhold kubeadm
sudo apt-get update && sudo apt-get install -y kubeadm='1.34.x-*'
sudo apt-mark hold kubeadm

# 2. See what the upgrade will do
sudo kubeadm upgrade plan

# 3. Apply it (first control-plane node only)
sudo kubeadm upgrade apply v1.34.x
```

Then, for each node — control plane and workers — drain it, upgrade the kubelet and kubectl, and bring it back:

```bash
kubectl drain <node> --ignore-daemonsets   # from a machine with cluster access
# on the node itself:
sudo apt-mark unhold kubelet kubectl
sudo apt-get update && sudo apt-get install -y kubelet='1.34.x-*' kubectl='1.34.x-*'
sudo apt-mark hold kubelet kubectl
sudo systemctl daemon-reload && sudo systemctl restart kubelet
# back on the cluster-access machine:
kubectl uncordon <node>
```

On *additional* control-plane nodes and on workers you run `sudo kubeadm upgrade node` instead of `kubeadm upgrade apply` — `apply` is only for the first control-plane node. `kubeadm upgrade` also renews the control-plane certificates automatically unless you pass `--certificate-renewal=false`.

> [!HEADS-UP]
> `--ignore-daemonsets` is not optional on a real drain — DaemonSet pods (your CNI, kube-proxy, log shippers) can't be rescheduled elsewhere, so `kubectl drain` refuses to proceed without it. Forgetting the flag is the classic reason a drain "hangs" with an error about unmanaged pods. If a drain still refuses, `--delete-emptydir-data` and `--force` handle the next two objections, in that order — but understand what each one discards before you reach for it.

## Checkpoint

> [!PREDICT]
> You're about to run three impersonation checks against `payments-deployer` and one anonymous probe. Before you run them: after Move 2, can `payments-deployer` create a Deployment in `kube-system`? And after Move 1, what does an anonymous request to `/api` return — `ok`, `forbidden`, or a connection error?

**Run this to verify your work so far:**

```bash
# RBAC scoping — expect: yes, no, no
kubectl auth can-i create deployments.apps \
  --as=system:serviceaccount:payments:payments-deployer -n payments
kubectl auth can-i get secrets \
  --as=system:serviceaccount:payments:payments-deployer -n payments
kubectl auth can-i create deployments.apps \
  --as=system:serviceaccount:payments:payments-deployer -n kube-system

# Token automount disabled — expect: empty / "No such file or directory"
kubectl -n payments exec cache -- ls /var/run/secrets/kubernetes.io/serviceaccount/ 2>&1

# Anonymous scoped to health only — expect: forbidden, then ok
kubectl get --raw='/api' --as=system:anonymous 2>&1
kubectl get --raw='/healthz' --as=system:anonymous 2>&1
```

Expected output:

```
yes
no
no
ls: cannot access '/var/run/secrets/kubernetes.io/serviceaccount/': No such file or directory
Error from server (Forbidden): ... cannot get path "/api"
ok
```

**Likely errors:**

- If `can-i create deployments.apps ... -n payments` returns `no`, your Role probably names `deployments` without the group. Recreate it with `--resource=deployments.apps` — the `apps` group is required, and the bare `deployments` matches nothing in RBAC's resolution.
- If the `kube-system` check returns `yes`, you bound the role with a `ClusterRoleBinding` instead of a namespaced `RoleBinding` — delete the ClusterRoleBinding and rebind with `kubectl -n payments create rolebinding`.
- If `kubectl` returns `connection refused` on *every* command after Move 1, the apiserver static pod is crash-looping. On the node, read its logs (`crictl ps -a` then `crictl logs <id>`, or `docker logs`); the usual cause is both `--anonymous-auth` and `--authentication-config` being set, or a `hostPath` mount pointing at a file that isn't there.
- If the `cache` token path still lists `token ca.crt namespace`, you patched the SA but didn't recreate the pod — the mount is fixed at pod creation, so the old pod keeps its token until replaced.

## What's next

You've hardened the control plane and the identities that talk to it. The next layer down is the **host and the kernel** the workloads actually run on — the **System Hardening** domain (10%). Part 3 moves to the node: constraining what syscalls a container may make with **seccomp** profiles, confining processes with **AppArmor**, and using **Pod Security Admission** to enforce the `restricted` standard at the namespace level so a pod can't request `privileged: true` in the first place. That's where you stop trusting that a container *will* behave and start making misbehavior impossible.

Before you move on: in two sentences, explain why binding the built-in `edit` ClusterRole with a `RoleBinding` is safe but binding it with a `ClusterRoleBinding` is not — name what actually changes between the two. Write the answer you'd give a teammate who's about to "just grant edit" to fix a permissions ticket.

## Exercises

1. **Audit a real binding.** Run `kubectl get clusterrolebindings -o wide` and find every binding whose subject is `system:unauthenticated`, `system:anonymous`, or the group `system:authenticated`. For each, explain in one line what it grants — these are the bindings that turn "anonymous auth is on" from harmless into dangerous.
2. **Build a read-only auditor.** Create a `payments-auditor` ServiceAccount that can `get`/`list`/`watch` pods, deployments, and configmaps in `payments` but cannot read secrets and cannot write anything. Prove all six boundaries with `kubectl auth can-i ... --as`, then confirm the whole permission set with `--list`.
3. **Scope anonymous to one more endpoint.** Extend the `AuthenticationConfiguration` so anonymous requests can also reach `/version` (some tooling probes it), but still nothing else. Verify `/version` answers anonymously while `/api` stays forbidden.
4. **Token on purpose.** Give a new `metrics-reader` ServiceAccount its own pod that *does* mount a token (set `automountServiceAccountToken: true` on the pod even though the namespace default is off), and confirm the token path is present. This is the "deny by default, grant explicitly" pattern in the SA layer.
5. **Dry-run an upgrade.** On your kind/kubeadm cluster, run `sudo kubeadm upgrade plan` and read its output: which components would change, and what does it say about the target version? You don't have to apply it — the skill being tested is reading the plan and knowing the one-minor-version rule.

## Sources

1. [Authenticating — Kubernetes Documentation](https://kubernetes.io/docs/reference/access-authn-authz/authentication/) — defines anonymous request behavior (`system:anonymous`/`system:unauthenticated`), the `--anonymous-auth` default, and the `AuthenticationConfiguration` file that reached stable in v1.34 for per-endpoint anonymous control.
2. [Using RBAC Authorization — Kubernetes Documentation](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) — the canonical reference for Role/ClusterRole/RoleBinding/ClusterRoleBinding fields, imperative `kubectl create role` commands, the privilege-escalation guard, and how a RoleBinding can reference a ClusterRole.
3. [Configure Service Accounts for Pods — Kubernetes Documentation](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/) — covers `automountServiceAccountToken` precedence (Pod spec over ServiceAccount), the automatic `default` SA assignment, and the modern projected-volume/TokenRequest token delivery.
4. [Upgrading kubeadm clusters — Kubernetes Documentation](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-upgrade/) — the exact upgrade sequence (kubeadm first, `upgrade plan`/`apply`, drain, kubelet/kubectl, uncordon), the one-minor-version rule, and `kubeadm upgrade node` for additional nodes.
5. [TokenRequest API — Kubernetes Documentation](https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/token-request-v1/) — the API behind bound, short-lived ServiceAccount tokens that replaced long-lived token Secrets.
