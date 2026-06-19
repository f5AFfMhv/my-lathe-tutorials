# System Hardening: seccomp, AppArmor, and the namespace that refuses bad pods

> [!RECALL]
> In Part 2 you turned off automatic token mounting on the `default` ServiceAccount in `payments`. Without scrolling back — when a value for `automountServiceAccountToken` is set on *both* the ServiceAccount and the Pod spec, which one wins, and why does an already-running pod keep its token even after you patch the SA?

Everything so far has trusted the container to behave once it's running. The NetworkPolicy decides who it can talk to; RBAC decides what its token can do. Neither stops the process *inside* the container from calling `mount`, loading a kernel module, or writing to a path it has no business touching. That's the job of the host: shrink what a container is even *capable* of doing, so that a compromise has nowhere to go.

This is **System Hardening**, 10% of the exam — the smallest domain by weight, but the one that leans hardest on Linux primitives that aren't Kubernetes-specific. Three tools carry it: **seccomp** filters which syscalls a process may make, **AppArmor** confines what files and capabilities a process may use, and **Pod Security Admission** enforces, at the namespace boundary, that pods can't ask for dangerous things in the first place. The first two are kernel features Kubernetes merely *wires up*; the third is pure Kubernetes.

By the end of this part, you'll have run the `api` pod under the container runtime's default seccomp profile, confined it with a custom AppArmor profile that denies all file writes, and flipped the `payments` namespace to enforce the `restricted` Pod Security Standard — then watched it reject the very nginx pods you've been running since Part 1, because they run as root.

## What you'll build

A hardened version of the `payments` workloads from Parts 1 and 2. You'll add a `securityContext` to the `api` pod that pins `seccompProfile: RuntimeDefault`, load an AppArmor profile named `k8s-deny-write` onto the node and attach it, and label the `payments` namespace so that any pod violating the `restricted` standard is refused at admission time. The contrast is the lesson: the same `nginx:1.27` pod that ran fine in Part 1 will now be rejected, and you'll see exactly which fields you must add to make it acceptable.

## Prerequisites

- The cluster and `payments` namespace from [Part 1](part-01.md) and [Part 2](part-02.md).
- **Node access**, again. seccomp `Localhost` profiles and *all* AppArmor profiles are files that live on the node and must be present before a pod references them. On `kind`: `docker exec -it cks-control-plane bash`. On the exam: `ssh` to the node the task names.
- **A node with AppArmor enabled.** This is the Linux distribution's call — Debian/Ubuntu ship it on by default, and `kind` nodes (Debian-based) have it. Check with `aa-status` or `cat /sys/kernel/security/apparmor/profiles`. On a node where AppArmor isn't loaded, the kubelet rejects any pod that references a Localhost profile.
- **Kubernetes v1.34** (pinned). The `appArmorProfile` securityContext field is stable as of v1.31, and Pod Security Admission has been stable since v1.25 — both are firmly available here. Confirm with `kubectl version`.

> [!HEADS-UP]
> seccomp and AppArmor confine a container *only if the node and runtime support them*, and they fail in opposite, confusing ways. A missing seccomp `Localhost` file makes the pod fail to start with a clear error. A pod that requests `privileged: true`, by contrast, **silently ignores any seccomp profile** — privileged containers always run `Unconfined`. So "I applied a seccomp profile" and "the container is actually confined" are two different claims; verify the second, never assume it from the first.

## Move 1: seccomp — cut the syscall surface

Seccomp ("secure computing mode") is a kernel facility that filters the system calls a process may make. A container with no seccomp profile can call every syscall the kernel exposes — hundreds of them, including obscure ones that are pure attack surface. Kubernetes attaches profiles through the `seccompProfile` field inside a `securityContext`, and per the [seccomp tutorial](https://kubernetes.io/docs/tutorials/security/seccomp/) there are three `type` values:

- **`RuntimeDefault`** — the container runtime's own curated profile (containerd and CRI-O both ship a sane one that blocks the dangerous syscalls and allows the rest). This is the right default for almost everything.
- **`Localhost`** — a custom profile file you've placed on the node, named with `localhostProfile`.
- **`Unconfined`** — no filtering. The implicit default when you specify nothing (unless the kubelet is started with `seccompDefault` on).

The exam's most common seccomp task is simply: "make this pod use the runtime default." Here's the obvious-but-wrong instinct — set it and assume you're done — versus what actually confines the container. Recreate the `api` pod with a pod-level seccomp profile:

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
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: api
    image: nginx:1.27
    ports:
    - containerPort: 80
```

`seccompProfile` can sit at the **pod level** (applies to every container) or the **container level** (overrides the pod for that one container) — the same pod-vs-container precedence you saw for `automountServiceAccountToken` in Part 2. Apply it, then verify the profile is *actually* in force rather than trusting the YAML:

```bash
kubectl -n payments delete pod api --ignore-not-found
kubectl -n payments apply -f api-seccomp.yaml
kubectl -n payments exec api -- grep Seccomp /proc/1/status
```

`/proc/1/status` reports the seccomp mode of PID 1 in the container: `Seccomp:	2` means a filter is loaded (mode 2 = filter mode), `Seccomp:	0` means unconfined. That number is your proof.

For a custom profile, the `Localhost` type points at a JSON file under the kubelet's seccomp root, `/var/lib/kubelet/seccomp/`. A profile at `/var/lib/kubelet/seccomp/profiles/audit.json` is referenced as:

```yaml
    seccompProfile:
      type: Localhost
      localhostProfile: profiles/audit.json
```

Note the path is *relative* to `/var/lib/kubelet/seccomp/` — you write `profiles/audit.json`, never the absolute path. Getting that wrong is the usual reason a `Localhost` pod won't start.

> [!ASIDE]
> A seccomp profile JSON has a `defaultAction` (commonly `SCMP_ACT_ERRNO` — deny by default) and a `syscalls` list of explicitly-allowed names with `SCMP_ACT_ALLOW`. You won't hand-author one under exam time; you'll be given the file or told to use `RuntimeDefault`. Know the *shape* so you can read one, not write one from scratch.

## Move 2: AppArmor — confine what the process can touch

Where seccomp filters syscalls, AppArmor confines a process's access to files, capabilities, and other resources through a loaded profile. As of recent Kubernetes — and this is a change worth pinning down — you attach it through the **`appArmorProfile`** field in `securityContext`, *not* the old `container.apparmor.security.beta.kubernetes.io/<container>` annotation. Per the [AppArmor tutorial](https://kubernetes.io/docs/tutorials/security/apparmor/), the `appArmorProfile` field reached **stable in v1.31**, so on our v1.34 cluster the field is the correct, current way and the annotation is deprecated.

> [!HEADS-UP]
> Plenty of study material — and a lot of muscle memory from older exams — still teaches the `container.apparmor.security.beta.kubernetes.io/<name>: localhost/<profile>` annotation. On v1.34 the `appArmorProfile` securityContext field is the right answer. The annotation still works for backward compatibility, but if a task says "use the securityContext field," reaching for the annotation costs you the task. Know both exist; default to the field.

AppArmor has the same three `type` values as seccomp (`RuntimeDefault`, `Localhost`, `Unconfined`) plus `localhostProfile` for the custom case. But there's a hard prerequisite: **the profile must be loaded into the kernel on the node first**, with `apparmor_parser`. A pod that references an unloaded profile is rejected by the kubelet with `apparmor profile not found`.

On the node, load a profile that denies all file writes. This is the one fully-worked node-side block:

```bash
sudo apparmor_parser -q <<'EOF'
#include <tunables/global>

profile k8s-deny-write flags=(attach_disconnected) {
  #include <abstractions/base>
  file,
  deny /** w,
}
EOF
```

Confirm it loaded: `sudo aa-status | grep k8s-deny-write`. Now attach it to a fresh `api` pod via the field. You've seen the `securityContext` shape from the seccomp step; this is the same idea, one field over. Add an `appArmorProfile` at the container level that references the loaded profile by name:

```yaml
    securityContext:
      appArmorProfile:
        type: Localhost
        localhostProfile: k8s-deny-write
```

The `localhostProfile` value is the **profile name** as `apparmor_parser` registered it (`k8s-deny-write`) — not a file path, which trips people who pattern-match it against the seccomp `Localhost` path syntax. Apply the pod, then prove the confinement is live two ways — read the enforced profile, then try a write that should now fail:

```bash
kubectl -n payments exec api -- cat /proc/1/attr/current      # -> k8s-deny-write (enforce)
kubectl -n payments exec api -- touch /tmp/x                   # -> Permission denied
```

The first command is the canonical AppArmor verification: `/proc/1/attr/current` reports the profile confining PID 1. If it says `unconfined`, the profile didn't attach.

```mermaid
flowchart LR
  subgraph Container["api container (PID 1)"]
    P["nginx process"]
  end
  P -->|syscall| SC{"seccomp filter<br/>RuntimeDefault"}
  SC -->|allowed syscalls| K["Linux kernel"]
  SC -.->|blocked syscall| X1["EPERM"]
  P -->|file / capability access| AA{"AppArmor<br/>k8s-deny-write"}
  AA -->|reads| FS["filesystem"]
  AA -.->|writes| X2["Permission denied"]
```

The diagram shows why you want both: seccomp and AppArmor sit on *different* paths out of the process. seccomp gates the syscall interface; AppArmor gates what those syscalls are allowed to reach. A profile on one does nothing for the other — defense in depth means stacking them, not choosing.

## Move 3: Pod Security Admission — refuse bad pods at the door

seccomp and AppArmor harden a pod you've already decided to run. **Pod Security Admission (PSA)** is the gate that decides whether a pod is allowed to run at all, based on what it *requests*. It's a built-in admission controller, stable since v1.25, and it's the official replacement for the removed **PodSecurityPolicy** — PSP was deprecated in v1.21 and removed in v1.25, so on any modern cluster PSA is the only built-in answer. This is a frequent exam trap: if a task or your memory reaches for `PodSecurityPolicy`, it no longer exists.

PSA enforces the three [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/):

- **`privileged`** — no restrictions. For trusted infrastructure workloads.
- **`baseline`** — blocks known privilege escalations: no `privileged: true`, no host namespaces (`hostNetwork`/`hostPID`/`hostIPC`), no hostPath volumes, a restricted capability set.
- **`restricted`** — baseline *plus* current hardening best practice: containers must set `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, drop **all** capabilities (`capabilities.drop: ["ALL"]`), and set a non-`Unconfined` `seccompProfile` (`RuntimeDefault` or `Localhost`).

You apply a standard by labeling the **namespace**, in three independent modes per the [PSA docs](https://kubernetes.io/docs/concepts/security/pod-security-admission/):

- **`enforce`** — violating pods are *rejected*.
- **`audit`** — violating pods are allowed but recorded in the audit log.
- **`warn`** — violating pods are allowed but the user gets a warning.

The label format is `pod-security.kubernetes.io/<MODE>: <LEVEL>`, with an optional `pod-security.kubernetes.io/<MODE>-version: <version>` to pin the standard to a Kubernetes version so an upgrade can't silently tighten the rules under you. Label `payments` to enforce `restricted`, pinned to our version, and warn on the same standard so you get a readable message:

```bash
kubectl label namespace payments \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.34 \
  pod-security.kubernetes.io/warn=restricted
```

Now the payoff. Try to recreate the *original* Part 1 nginx pod — no securityContext, runs as root:

```bash
kubectl -n payments run probe --image=nginx:1.27
```

It's **rejected** at admission, with a message naming every violated control: `runAsNonRoot != true`, `allowPrivilegeEscalation != false`, `unrestricted capabilities`, `seccompProfile`. That message is a gift — it's the exact checklist of fields you must add. Here's the version that satisfies `restricted`:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: probe
  namespace: payments
  labels:
    app: probe
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: probe
    image: nginxinc/nginx-unprivileged:1.27
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
```

Note the image swap to `nginx-unprivileged` — stock `nginx:1.27` insists on binding port 80 as root and won't satisfy `runAsNonRoot`. That's the real lesson of `restricted`: it's not just YAML fields, it forces you to run images that were *built* to run unprivileged.

> [!DESIGN-NOTE]
> **Why a namespace label, and not a per-pod setting?**
>
> PSA deliberately operates at the namespace boundary, not the pod, because the threat it addresses is a workload *author* who either doesn't know or doesn't care about hardening. If the control lived on the pod, the person writing an insecure pod would simply omit it. By putting enforcement on the namespace — owned by a platform/security team, not the app team — the policy holds regardless of what the pod spec asks for. It's the same principle as RBAC's privilege-escalation guard from Part 2: the security boundary has to be owned by someone other than the party it constrains. PSA's three modes exist so you can *roll this out safely*: turn on `warn` and `audit` first to discover what would break, fix the workloads, then switch `enforce` on once the warnings are gone.

> [!TIP]
> To find what *would* break before you enforce, label the namespace with `warn` and `audit` only, then redeploy your workloads and read the warnings. On the exam this is faster than reasoning about each pod: let the admission controller tell you which fields are missing.

## Checkpoint

> [!PREDICT]
> You're about to (a) check the seccomp mode of the hardened `api` pod, (b) attempt a write inside the AppArmor-confined pod, and (c) try to create a plain root nginx pod in the now-`restricted` `payments` namespace. Before you run them: what number does `/proc/1/status` show for a confined seccomp pod, and will the plain nginx pod be *rejected* or merely *warned*?

**Run this to verify your work so far:**

```bash
# seccomp active — expect: Seccomp:\t2
kubectl -n payments exec api -- grep Seccomp /proc/1/status

# AppArmor confinement — expect: k8s-deny-write (enforce), then Permission denied
kubectl -n payments exec api -- cat /proc/1/attr/current
kubectl -n payments exec api -- touch /tmp/x 2>&1

# PSA enforce — expect: Error, pod rejected, listing restricted violations
kubectl -n payments run probe-root --image=nginx:1.27 2>&1

# The compliant pod — expect: pod/probe created
kubectl -n payments apply -f probe-restricted.yaml
```

Expected output:

```
Seccomp:	2
k8s-deny-write (enforce)
touch: /tmp/x: Permission denied
Error from server (Forbidden): pods "probe-root" is forbidden: violates PodSecurity "restricted:v1.34": ...runAsNonRoot... allowPrivilegeEscalation... unrestricted capabilities... seccompProfile...
pod/probe created
```

**Likely errors:**

- If `grep Seccomp /proc/1/status` shows `Seccomp:	0`, the profile didn't take. The usual cause is the pod requesting `privileged: true` somewhere (privileged always runs `Unconfined`), or you applied the YAML to a pod that was already running — delete and recreate.
- If `/proc/1/attr/current` shows `unconfined`, the AppArmor profile didn't attach. Confirm it's loaded on the node (`sudo aa-status | grep k8s-deny-write`) and that `localhostProfile` is the **profile name**, not a path. If the *pod* won't start at all with `apparmor profile not found`, the profile isn't loaded on the node the pod scheduled to.
- If the plain `nginx:1.27` pod is *created* instead of rejected, the namespace label is wrong — check `kubectl get ns payments --show-labels` for `pod-security.kubernetes.io/enforce=restricted`. A typo in the label key (it's `enforce`, not `enforced`) silently does nothing.
- If your compliant `probe` pod is *also* rejected, you likely kept the stock `nginx:1.27` image — it can't satisfy `runAsNonRoot`. Use an image built to run unprivileged.

## What's next

You've now hardened all three layers from the outside in: the network perimeter (Part 1), the control plane and identities (Part 2), and the host and kernel (this part). Next we move up into the workloads themselves and the biggest single block of the exam: **Minimize Microservice Vulnerabilities** (20%). Part 4 goes deep on `securityContext` beyond what `restricted` forces, isolating workloads with policy engines like **OPA/Gatekeeper** and **Kyverno**, managing **Secrets** so they don't leak into env vars and logs, and running untrusted code in **gVisor/Kata** sandboxes. That's where "harden the pod" becomes "assume the pod is hostile and contain it anyway."

Before you move on: in two sentences, explain why Pod Security Admission is enforced with a *namespace* label rather than a pod field — and what attack that placement defends against that a pod-level setting could not. Write the answer you'd give a developer annoyed that their pod got rejected.

## Exercises

1. **Prove the privileged bypass.** Create a pod with `securityContext.privileged: true` and a `seccompProfile: RuntimeDefault`, then check `/proc/1/status`. Confirm `Seccomp:	0` — the privileged flag silently voided your profile — and write one sentence on why that makes `privileged: true` so dangerous.
2. **A surgical seccomp profile.** Write a `Localhost` seccomp JSON with `defaultAction: SCMP_ACT_ERRNO` that allows only the syscalls a trivial container needs, place it under `/var/lib/kubelet/seccomp/`, attach it, and find the first syscall the container is denied. (Start from the docs' audit profile.)
3. **AppArmor that allows one path.** Modify `k8s-deny-write` into `k8s-allow-tmp` that denies all writes *except* under `/tmp`. Reload it with `apparmor_parser -r`, attach it, and verify `touch /tmp/ok` succeeds while `touch /etc/ok` fails.
4. **Stage a PSA rollout.** On a new namespace, apply `warn=restricted` and `audit=restricted` *without* `enforce`. Deploy a deliberately non-compliant pod, capture the warning text, fix exactly the fields it names, then add `enforce=restricted` and confirm the fixed pod still admits.
5. **Pin the version, then bump it.** Set `enforce-version=v1.33` on a namespace, observe a pod admits, then change it to `v1.34` (or `latest`) and re-test. Explain in one line why pinning the version protects you during a cluster upgrade.

## Sources

1. [Restrict a Container's Syscalls with seccomp — Kubernetes Documentation](https://kubernetes.io/docs/tutorials/security/seccomp/) — the `seccompProfile` field, its `RuntimeDefault`/`Localhost`/`Unconfined` types, the `/var/lib/kubelet/seccomp/` profile root, and the privileged-container caveat.
2. [Restrict a Container's Access to Resources with AppArmor — Kubernetes Documentation](https://kubernetes.io/docs/tutorials/security/apparmor/) — the `appArmorProfile` securityContext field (stable in v1.31), loading profiles with `apparmor_parser`, and verifying confinement via `/proc/1/attr/current`.
3. [Pod Security Admission — Kubernetes Documentation](https://kubernetes.io/docs/concepts/security/pod-security-admission/) — the built-in admission controller (stable v1.25, replaces PSP), the three modes, and the exact `pod-security.kubernetes.io/<mode>` namespace labels.
4. [Pod Security Standards — Kubernetes Documentation](https://kubernetes.io/docs/concepts/security/pod-security-standards/) — the privileged/baseline/restricted levels and the precise field requirements of `restricted` (runAsNonRoot, allowPrivilegeEscalation, drop ALL capabilities, seccompProfile).
