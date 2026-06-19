# Monitoring, Logging & Runtime Security: assume they got in

> [!RECALL]
> In Part 5 you set `defaultAllow: false` on the `ImagePolicyWebhook`. Without scrolling back — what happens to pod admission across the *entire* cluster when that webhook becomes unreachable, and why is fail-closed the secure-but-dangerous choice the exam keeps probing?

Everything across Parts 1–5 was preventive. NetworkPolicy, RBAC, seccomp, PSA, minimal images, registry allow-lists — all of it tries to stop the bad thing from happening. This final domain starts from the opposite premise: prevention failed, and something is *already running* inside a container that shouldn't be. At 20% of the exam — tied for the largest — **Monitoring, Logging, and Runtime Security** is about seeing it, recording it, and limiting what it can do once it's there.

Three moves. You'll detect malicious behavior as it happens with **Falco**, watching syscalls for things like a shell spawning inside a container. You'll enforce **container immutability** so a compromised container can't be modified to persist. And you'll turn on the **Kubernetes audit log** so that after an incident you can answer "who did what, when" — the question every post-mortem opens with.

By the end of this part, you'll have Falco running as a DaemonSet with a custom rule that fires when a shell is executed in any `payments` pod, the `api` workload locked to an immutable runtime, and the API server writing a targeted audit log that records every access to Secrets in `payments` at full request-response detail.

## What you'll build

The detection and forensics layer for the `payments` application. Falco watches the nodes and alerts on a shell-in-container event — which, given the distroless images from Part 5, should essentially never happen legitimately. The `api` pod's immutability is verified end to end. And a scoped audit policy captures Secret access in `payments` while staying quiet about the routine noise that would otherwise bury the signal. Same `payments` namespace; this time you're the one watching it.

## Prerequisites

- The cluster and hardened `payments` namespace from Parts [1](part-01.md)–[5](part-05.md).
- **Node access** for the audit-log move (it edits the apiserver static pod, like Parts 2, 3, and 5) and to install Falco's kernel driver.
- **Falco installed** as a DaemonSet — via its Helm chart or the install docs from the [Falco repo](https://github.com/falcosecurity/falco). Falco needs an eBPF probe or a kernel module to see syscalls; on most distros the modern eBPF driver works without building anything.
- **Kubernetes v1.34** (pinned). The audit API (`audit.k8s.io/v1`) and all flags below are long-stable. Confirm with `kubectl version`.

> [!HEADS-UP]
> Audit logging fails in a way that's easy to misdiagnose. `--audit-policy-file` and `--audit-log-path` reference files and directories that must exist *and be mounted into the apiserver static pod* via `hostPath`. If the log path's directory doesn't exist, or the volume mount is missing, the apiserver either won't start or silently writes nothing — and "no audit events" looks identical to "audit working, nothing matched." Create the directory on the node first, mount it, and confirm events actually land before trusting an empty log.

## Move 1: Falco — catch it at the syscall

**Falco** is a runtime security engine: it runs as a DaemonSet (one agent per node), taps into the kernel via an **eBPF probe or kernel module**, and evaluates every syscall against a set of rules. When a rule matches — a shell spawning in a container, a write to `/etc`, an outbound connection to a known-bad address, a sensitive file read — Falco emits an alert. It's the tool the curriculum names for "behavioral analytics of syscall and file activity," and it can also consume the Kubernetes audit log as a second event source.

A Falco rule has five core fields, per the [Falco rules docs](https://falco.org/docs/concepts/rules/basic-elements/): `rule` (a unique name), `desc` (what it detects), `condition` (a filter expression over event fields), `output` (the alert message, with `%`-interpolated fields), and `priority` (one of eight levels: `EMERGENCY`, `ALERT`, `CRITICAL`, `ERROR`, `WARNING`, `NOTICE`, `INFORMATIONAL`, `DEBUG`). Reusable sub-expressions are **macros**; named collections of values are **lists**.

The canonical detection — and a frequent exam task — is "a shell was started inside a container." Here's the rule, the one fully-worked Falco block:

```yaml
- rule: Shell in payments container
  desc: Detect a shell executing inside any payments pod
  condition: >
    spawned_process and container
    and proc.name in (bash, sh, zsh, ash)
    and k8s.ns.name = "payments"
  output: >
    Shell spawned in payments container
    (user=%user.name container=%container.name pod=%k8s.pod.name
     shell=%proc.name cmdline=%proc.cmdline)
  priority: WARNING
  tags: [shell, payments, mitre_execution]
```

Read the `condition`: a process was spawned (`spawned_process` is a built-in macro for the exec syscalls), inside a container, the process name is a known shell, and the pod's namespace is `payments`. The `output` interpolates runtime fields so the alert names *which* pod and *what* command — useless detection tells you something happened; good detection tells you where to look.

Custom rules go in a rules file that Falco loads *after* the defaults, so your rules can extend or override the community set. The conventional place is `/etc/falco/falco_rules.local.yaml`, and `falco.yaml` lists rules files in load order under `rules_file`. Drop the rule in, reload Falco, then trip it deliberately:

```bash
# Trigger the rule — exec a shell into a payments pod (use one that has a shell)
kubectl -n payments exec api -- sh -c 'echo test' 2>/dev/null || true
# Read Falco's alerts
kubectl -n falco logs -l app.kubernetes.io/name=falco | grep "Shell spawned in payments"
```

> [!ASIDE]
> Notice how Move 1 leans on Part 5. Your `api` image is distroless — it has *no shell*. So a "shell spawned in payments container" alert isn't a tuning headache producing false positives; it's a near-certain indicator of compromise, because nothing legitimate in that pod can start a shell. Minimal images don't just shrink the attack surface — they make runtime detection *sharper*, because legitimate behavior is narrower and anomalies stand out.

> [!DESIGN-NOTE]
> **Why detect syscalls when you've already locked everything down?**
>
> Every preventive control has an escape hatch you didn't anticipate: a zero-day in the container runtime, a misconfiguration that slipped past review, an over-permissioned ServiceAccount someone added "temporarily." Prevention is necessarily incomplete — you can only block the attacks you thought of. Runtime detection is the assumption that *something* will get through, and the goal shifts from "stop it" to "see it fast enough to respond." This is why the exam weights detection at 20% equal to the prevention domains: a security posture that's all prevention and no detection is blind the moment prevention fails. Falco is the eyes.

## Move 2: container immutability

A compromised container is most dangerous when the attacker can *change* it — drop a binary, rewrite a config, install a package, modify the entrypoint for persistence. **Immutability** removes that capability: the container can run, but it cannot be altered at runtime. You've already built most of this in earlier parts; this move names it as a goal and verifies it.

Three properties make a container immutable, and you've met all three:

- **`readOnlyRootFilesystem: true`** (Part 4) — the image filesystem can't be written. No dropped binaries, no modified configs.
- **`allowPrivilegeEscalation: false` + dropped capabilities** (Parts 3–4) — no escalating to root to remount the filesystem writable.
- **A minimal/distroless image** (Part 5) — no package manager or shell to install or execute anything new in the first place.

The `api` pod from Part 4 already has the first two. Verify immutability holds the way an attacker would test it — try to modify the running container and confirm every avenue is closed:

```bash
kubectl -n payments exec api -- touch /usr/local/bin/payload 2>&1   # -> Read-only file system
kubectl -n payments exec api -- touch /etc/cron.d/backdoor 2>&1      # -> Read-only file system
kubectl -n payments exec api -- id                                  # -> uid=10001 (not root, can't remount)
```

For paths the app *legitimately* writes, you grant exactly those with `emptyDir` mounts (the `/tmp` mount from Part 4) — immutable everywhere except the narrow, declared exceptions. That's the same deny-by-default shape as the NetworkPolicy in Part 1 and the RBAC in Part 2: lock it all down, then open precisely what's needed.

> [!TIP]
> Pair immutability with a Falco rule that detects *attempts* to violate it. A rule on `open_write and fd.name startswith /usr` fires when something tries to write into a binary directory — even if `readOnlyRootFilesystem` already blocked it, the *attempt* is the signal that the container is compromised. Prevention stops the write; detection tells you someone tried.

## Move 3: the audit log — answer "who did what"

When an incident happens, the first question is always "what did they touch, and how did they get in?" The **Kubernetes audit log** is the record that answers it. Per the [audit docs](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), the `kube-apiserver` generates a chronological log of every request, filtered and shaped by an **audit policy** you write.

A policy assigns each request an *audit level* — how much to record:

- **`None`** — don't log matching events at all.
- **`Metadata`** — who, when, what resource, what verb — but no bodies.
- **`Request`** — metadata plus the request body.
- **`RequestResponse`** — metadata plus both request *and* response bodies (the most detail, and the most volume).

Requests pass through *stages* (`RequestReceived`, `ResponseStarted`, `ResponseComplete`, `Panic`), and you typically omit `RequestReceived` to halve the log. The policy is `audit.k8s.io/v1`, `kind: Policy`, and rules are evaluated top-down — **first match wins**, so order your specific rules before the catch-all. Here's a scoped policy: capture full detail on Secret access in `payments`, metadata on everything else, and drop the noisiest read traffic:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
  - "RequestReceived"
rules:
  # Full detail on who reads/writes secrets in payments
  - level: RequestResponse
    namespaces: ["payments"]
    resources:
    - group: ""
      resources: ["secrets"]
  # Don't log routine watch/list noise from the system
  - level: None
    users: ["system:kube-scheduler", "system:kube-controller-manager"]
  # Everything else: metadata only
  - level: Metadata
```

Wire it into the apiserver with the policy flag and the log backend flags:

```yaml
    - --audit-policy-file=/etc/kubernetes/audit-policy.yaml
    - --audit-log-path=/var/log/kubernetes/audit/audit.log
    - --audit-log-maxage=30
    - --audit-log-maxbackup=10
    - --audit-log-maxsize=100
```

`--audit-log-maxage` is days of retention, `--audit-log-maxbackup` is how many rotated files to keep, and `--audit-log-maxsize` is the megabyte threshold that triggers rotation. As with every static-pod edit since Part 2, the policy file and the log *directory* must be mounted into the apiserver pod via `hostPath` — the policy as a `File`, the log dir as `DirectoryOrCreate`.

You've now wired four different files into the apiserver static pod across this series (auth config, admission config, and now audit policy + log dir). The pattern is identical every time: a `volumeMount` in the container, a matching `volume` at pod level. Add the two `hostPath` volumes for the audit policy file and the log directory yourself — you have the exact shape from Part 5's admission-config mount — then run the Checkpoint.

After the apiserver restarts, generate an auditable event and read it back:

```bash
kubectl -n payments get secret cache-auth -o yaml >/dev/null
sudo grep '"resource":"secrets"' /var/log/kubernetes/audit/audit.log | tail -1
```

Each line is a JSON audit event naming the user, verb, resource, and — for the `payments` secrets rule — the full request and response.

```mermaid
flowchart LR
  REQ["API request<br/>(get secret in payments)"] --> POL{audit policy<br/>first match}
  POL -->|"payments + secrets"| RR["level: RequestResponse"]
  POL -->|"scheduler/controller"| NONE["level: None<br/>(dropped)"]
  POL -->|"anything else"| META["level: Metadata"]
  RR --> LOG["audit.log<br/>(JSONlines)"]
  META --> LOG
```

The diagram is the policy's whole logic: every request falls through the rules top-down until one matches, and that rule's level decides how much lands in the log. Put the specific, high-value rules first; the broad `Metadata` catch-all last.

## Checkpoint

> [!PREDICT]
> You're about to (a) try to write into the `api` container's `/usr` directory, (b) exec a shell into a payments pod and check Falco, and (c) read a Secret in `payments` and grep the audit log. Before you run them: will the audit log capture the Secret *read* at full `RequestResponse` detail or just metadata — and which audit rule decides that?

**Run this to verify your work so far:**

```bash
# Immutability — expect: Read-only file system on both
kubectl -n payments exec api -- touch /usr/local/bin/payload 2>&1
kubectl -n payments exec api -- touch /etc/backdoor 2>&1

# Falco fires on shell-in-container — expect: an alert line
kubectl -n payments exec api -- sh -c 'echo hi' 2>/dev/null || true
kubectl -n falco logs -l app.kubernetes.io/name=falco | grep -i "shell spawned in payments" | tail -1

# Audit log captures secret access in payments — expect: a JSON line with RequestResponse
kubectl -n payments get secret cache-auth -o yaml >/dev/null
sudo grep '"resource":"secrets"' /var/log/kubernetes/audit/audit.log | grep payments | tail -1
```

Expected output:

```
touch: /usr/local/bin/payload: Read-only file system
touch: /etc/backdoor: Read-only file system
<timestamp> Notice Shell spawned in payments container (user=... pod=api shell=sh cmdline=sh -c echo hi)
{"kind":"Event",...,"level":"RequestResponse",...,"objectRef":{"resource":"secrets","namespace":"payments",...
```

**Likely errors:**

- If the audit log file is empty or `grep` finds nothing, the apiserver isn't writing it — almost always a missing `hostPath` mount or a log *directory* that doesn't exist on the node. Create `/var/log/kubernetes/audit/` first, confirm both `volumeMounts` and `volumes` entries exist, and check the apiserver pod actually restarted.
- If the secret read shows `level:"Metadata"` instead of `RequestResponse`, your `payments`/`secrets` rule is *below* the catch-all `Metadata` rule — audit policy is first-match-wins, so move the specific rule up.
- If Falco produces no alert, confirm the agent is running on the node the pod scheduled to (`kubectl -n falco get pods -o wide`), that the driver loaded (`kubectl -n falco logs ...` should show the eBPF probe or module attached), and that your custom rule file is listed in `falco.yaml`'s `rules_file` *and* the YAML parsed without error.
- If the apiserver won't come back after the edit, the usual cause is a malformed flag or a `hostPath` pointing at a path that doesn't exist — read the container logs on the node (`crictl logs`), exactly as in Part 2.

## What's next

That completes all six domains — the perimeter, the control plane, the host, the workload, the supply chain, and now the runtime. You've hardened the `payments` namespace from a wide-open three-service app into one that denies traffic by default, runs as nobody, refuses untrusted images, and screams when a shell appears where none should exist. The exam asks you to do exactly this, fifteen-plus times, against the clock.

So the real next step isn't another part — it's reps. Build a deliberately broken cluster and fix it under two hours. Take each Checkpoint in this series, delete the solution, and redo it from a blank terminal with only the one allowed docs tab open. Time yourself writing a default-deny NetworkPolicy, a least-privilege Role, a `restricted` namespace label, an `ImagePolicyWebhook` config, an audit policy — until each is muscle memory rather than recall. The knowledge in these six parts is necessary; the *speed* is what the two-hour clock actually grades. Go break a cluster, then make it safe.

Before you finish: in three sentences, walk the path of a single attacker from "found an RCE in the `web` pod" to "blocked or detected" through the controls you built — naming which part stops them at the network, which at the identity, which at the host, and which *sees* them if they slip through. If you can narrate that chain without notes, you understand the CKS; if you stumble at a layer, that's the part to drill next.

## Exercises

1. **A file-integrity rule.** Write a Falco rule that fires when any process writes below `/etc`, `/usr/bin`, or `/usr/sbin` inside a container (use a `list` of the directories and the `open_write` condition). Trigger it from a pod that *isn't* read-only, and confirm the alert names the file and the pod.
2. **Audit a specific user.** Extend the audit policy to log every action by the `payments-deployer` ServiceAccount from Part 2 at `Request` level, while keeping everything else at `Metadata`. Perform an action as that SA (`--as`) and find it in the log.
3. **Detect the privileged-pod attempt.** Add a Falco rule (or use the built-in one) that alerts when a pod requests `privileged: true`. Try to create such a pod — note that PSA from Part 3 *rejects* it at admission while Falco would catch it at runtime if it slipped through, and explain why having both matters.
4. **Tune out a false positive.** The shell-in-container rule will fire on legitimate debugging. Add an `exceptions` entry (or refine the `condition`) so it ignores a specific known-good debug container image but still fires on everything else. This is the real day-job of runtime security: signal without noise.
5. **Full incident replay.** Combine all three moves: from a `web` pod, exec a shell (Falco alerts), try to write a backdoor (immutability blocks it), then read a Secret (audit log records it). Produce the three pieces of evidence — alert line, read-only error, audit entry — that a responder would use to reconstruct the attack.

## Sources

1. [Auditing — Kubernetes Documentation](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) — the audit policy structure (`audit.k8s.io/v1`, levels None/Metadata/Request/RequestResponse, stages), the apiserver flags (`--audit-policy-file`, `--audit-log-path`, `--audit-log-max*`), and the hostPath mounts a static-pod control plane needs.
2. [Falco — Cloud Native Runtime Security (GitHub)](https://github.com/falcosecurity/falco) — the runtime detection engine: DaemonSet deployment, eBPF/kernel-module syscall capture, and consumption of the Kubernetes audit log as an event source.
3. [Falco Rules: Basic Elements — Falco Documentation](https://falco.org/docs/concepts/rules/basic-elements/) — the exact rule fields (`rule`, `desc`, `condition`, `output`, `priority`), the eight priority levels, and macros/lists for reusable conditions.
