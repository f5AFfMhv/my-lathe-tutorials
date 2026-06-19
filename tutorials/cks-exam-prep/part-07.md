# Exam day: what's required, what's forbidden, and every link in one place

> [!RECALL]
> Across this whole series you've been told to practice *with the docs open the way the exam allows*. Without scrolling back to Part 1 — exactly how many browser tabs do you get during the CKS, and which domains may that tab point at? If you can't name them, that's the first thing to fix below.

You've built the technical posture across Parts 1–6: the perimeter, the control plane, the host, the workload, the supply chain, and the runtime. None of it matters if you lose the exam to logistics — a webcam that won't focus, an ID that's expired, ten minutes burned because you didn't know the copy-paste shortcut, or a context you forgot to switch. The CKS is a *performance* exam under a hard two-hour clock, and the environment has rules that are easy to get wrong from hearsay.

This final part is the reference you read the week before, and again the morning of. It collects the exam mechanics, the room and ID requirements, the things that will disqualify you, the terminal habits that buy back time, and — as you asked — every authoritative link from the whole series in one place. No new Kubernetes here; this is the part that makes the previous six count.

By the end of this part, you'll know exactly what to have ready, what to clear out of the room, how the terminal behaves, and where to go for the canonical word on anything that's changed since this was written.

## What you'll build

A go/no-go readiness checklist for exam day, grounded in the official Linux Foundation requirements. You'll confirm your hardware, ID, and environment meet the rules; internalize the handful of interface quirks that trip people up; and have a single consolidated link list so you never have to hunt for the source of truth. Treat the Checkpoint at the end as your pre-flight: if every line passes, you're cleared to book.

## Prerequisites

- The five prerequisites the certification itself imposes: an **active CKA** (required to sit the CKS), and a working grasp of Parts 1–6.
- This part cites the official **candidate-facing docs**, which are the only thing that overrides anything written here. Exam terms change; when this part and the live docs disagree, **the docs win** — the links are in the last section for exactly that reason.

> [!HEADS-UP]
> Everything in this part is a *load-bearing logistics claim* — the kind that costs you the exam if it's stale. The numbers and rules below were confirmed against the official Linux Foundation candidate docs (linked at the end), but these terms are revised without notice. Re-read the **Candidate Handbook** and **Important Instructions** pages in the final section *before you book and again the night before*. Don't trust this part — or any third-party guide — over those.

## The exam at a glance

The hard facts, from the [official exam page](https://training.linuxfoundation.org/certification/certified-kubernetes-security-specialist/) and the [candidate FAQ](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks):

| Fact | Value |
|---|---|
| Format | Performance-based, **15–20 tasks** on real clusters via command line |
| Duration | **2 hours** |
| Passing score | **67%** |
| Kubernetes version | **v1.34** (the version this series targets) |
| Prerequisite | An **active CKA** certification |
| Validity | **2 years** |
| Retake | **One free retake** included with the registration |
| Proctoring | Remote, via **PSI Bridge** |
| Simulator | **Killer.sh** — **2 sessions** per registration, **36 hours** of access each |

> [!NOTE]
> That 67% is the resolution of the `[!UNVERIFIED]` flag back in Part 1 — at the time I couldn't find the threshold on the exam landing page and told you to confirm it. The candidate FAQ states it plainly: **"a score of 67% or above must be earned to pass."** Flagging it then and confirming it now is the discipline working as intended — a number you'll plan around shouldn't be asserted from memory.

**Use the Killer.sh simulator — it is the single highest-yield prep resource.** Your registration includes two sessions, each live for 36 hours from activation. The simulator is deliberately *harder* than the real exam and uses the same PSI interface, so it doubles as both a difficulty calibration and an interface rehearsal. Don't burn a session early; save them for the final two weeks when you can act on what they expose.

## What you must have ready

**A government-issued photo ID.** Per the FAQ, it must be a *valid, unexpired, original physical* government document showing your **name, photo, and signature** — passport, driver's license, national ID card, or green card. A photocopy or a digital image is not accepted, and a name mismatch against your registration will stop you at check-in.

**Hardware and connection:**

- **Exactly one monitor.** Dual monitors are not supported — disconnect the second one entirely, don't just turn it off.
- A working **webcam** and **microphone** (the proctor uses both throughout).
- A reliable internet connection. A screen of **15" or larger at 1080p** is recommended.
- The **PSI Secure Browser**, which downloads at exam launch — install and test it *before* exam day, not at the start of your two hours.

## What the room must look like

The proctor inspects your space before you start and watches the whole time. The environment rules from the FAQ:

- A **clutter-free work area** and **clear walls** — no notes, no posters with text, nothing pinned up.
- A **private, well-lit space** with **no excessive noise** and no other people.
- You must **stay within the camera frame** for the entire exam. Leaving frame can void the session.

## What is forbidden

This is the list that disqualifies people. From the [Important Instructions](https://docs.linuxfoundation.org/tc-docs/certification/important-instructions-cks) and FAQ:

- **No second monitor**, no notes (paper or digital), no headphones/earbuds, no phone.
- **No other people** in the room and no leaving the camera frame.
- **No virtual machines** as your exam host, and **no rebooting the base node** of the exam environment.
- **No nested SSH** — you connect to designated hosts from the base node; don't SSH onward from there.
- **One browser tab** for docs only, on the allowed domains (next section). A second tab or any other site is misconduct.
- Sessions are **recorded and reviewed**; there is zero tolerance for misconduct.

## The one thing you're allowed to look up

You get a **single browser tab**, and per the [Resources Allowed policy](https://docs.linuxfoundation.org/tc-docs/certification/certification-resources-allowed) it may point only at:

- `kubernetes.io/docs` (and its subdomains)
- `kubernetes.io/blog`
- `github.com/kubernetes`

No Google, no Stack Overflow, no personal notes, no second tab. The exam skill this builds is **navigating kubernetes.io fast** — which is why every part of this series cited the exact doc page for each task. The night before, practice finding these cold, because you'll want them under the clock: the NetworkPolicy page (Part 1), the RBAC page (Part 2), the seccomp/AppArmor/Pod Security pages (Part 3), securityContext and Secrets (Part 4), admission controllers (Part 5), and the audit page (Part 6). They're all in the consolidated list at the end.

## Terminal habits that buy back time

The interface has quirks that waste minutes if they surprise you, and habits that save them. From the Important Instructions:

- **`k` is pre-aliased to `kubectl`**, with Bash autocompletion already on. Use `k`, not `kubectl` — over 15–20 tasks the keystrokes add up.
- **Copy/paste in the terminal is `Ctrl+Shift+C` / `Ctrl+Shift+V`** (plain `Ctrl+C`/`Ctrl+V` work in other apps). Getting this wrong mid-task is a classic time sink.
- **The `INSERT` key is disabled** — use `i` to enter vi insert mode.
- Use **`Ctrl+Alt+W`**, not `Ctrl+W` (which would close the browser tab).
- Pre-installed on the SSH hosts: `k` (with autocompletion), **`yq`**, `curl`, `wget`, and `man` pages.

> [!UNVERIFIED]
> The exact pre-installed toolset can change between exam revisions. `k`/autocompletion, `yq`, `curl`, `wget`, and `man` are confirmed on the current Important Instructions page; older write-ups also mention `tmux`, `jq`, and editors like `vim`/`nano`, but I could not confirm those for the v1.34 exam. Don't *depend* on a tool being present — confirm what's there in your Killer.sh sessions, and check the Important Instructions page before exam day.

Three habits worth drilling until they're automatic, all reinforced across this series:

1. **Read and switch the context first.** Every task hands you a `kubectl config use-context <name>` line. Run it before you touch anything — solving a task on the wrong cluster scores zero. This is the most common avoidable mistake.
2. **Copy YAML from the docs, then edit.** Don't hand-write a NetworkPolicy or a Role from scratch — open the doc page, copy the example, adapt it. That's why this series taught you *which* page carries a copyable example for each task type.
3. **Flag and move on.** With 15–20 tasks in 120 minutes you have roughly 5–7 minutes each. If one fights you, note it, skip it, and come back — a hard 4%-weighted task isn't worth sinking 20 minutes you could spend on three easy ones.

> [!DESIGN-NOTE]
> **Why the exam is built this way — and what that means for your prep.**
>
> A performance exam on real clusters with the docs open is deliberately *not* a memory test. It can't be gamed by memorizing flags, because the flags are a tab away; it can only be passed by someone who can *do the work* fluently. That reframes every Checkpoint in Parts 1–6: their job was never to test recall, it was to build the speed that the two-hour clock actually grades. The reason this part insists on Killer.sh, context-switching, and copy-from-docs is the same reason the series used a single running `payments` example — fluency comes from repetition on a concrete artifact, not from re-reading concepts. If you can clear every Checkpoint in this series from a blank terminal in a few minutes each, with only the allowed docs tab, you are ready. That's the whole test.

## Checkpoint

This part has no cluster to run against — your pre-flight is a self-check. Go down the list; every line should be a confident "yes" before you book.

> [!PREDICT]
> Before you read the list: name the three things most likely to disqualify a *technically prepared* candidate on exam day. If your answer isn't roughly "wrong/expired ID, a second monitor or notes in the room, and solving tasks on the wrong context," re-read the forbidden and room sections above.

**Readiness check — confirm each before registering:**

```
[ ] I hold an active CKA (required to sit the CKS).
[ ] I have a valid, unexpired, physical government photo ID whose name matches my registration.
[ ] My workspace has exactly one monitor connected, clear walls, and is private.
[ ] Webcam and microphone work; I've tested the PSI Secure Browser ahead of time.
[ ] I know the docs rule: one tab, kubernetes.io/docs + /blog + github.com/kubernetes only.
[ ] I know the terminal shortcuts: k alias, Ctrl+Shift+C/V, i for insert, no INSERT key.
[ ] I reflexively run `kubectl config use-context` before starting any task.
[ ] I've used (or scheduled) both Killer.sh sessions in my final two weeks.
[ ] I can clear every Checkpoint in Parts 1–6 from a blank terminal, docs-tab only, in a few minutes each.
```

**Common readiness gaps:**

- If the ID line is shaky, check the *expiry date today* — a license that lapses before your exam date is the most common check-in failure, and it's fixable now, not at the proctor's screen.
- If the context-switch habit isn't automatic, drill it: every Killer.sh task starts with one, and forgetting it is the difference between full marks and zero on a task you actually solved.
- If you can't yet clear the Checkpoints unaided, you're not done studying — go back to the domain whose Checkpoint stalls you. The exam weights tell you where to spend that time: the three 20% domains (Parts 4, 5, 6) are 60% of the score.

## What's next

There's no Part 8 — the next step is the one you can't read your way through. Book the exam, use your Killer.sh sessions hard in the final stretch, and sit it. You've built the full picture across seven parts: you can lock down a namespace's network, scope an identity to least privilege, harden the host and kernel, contain a hostile workload, vet the supply chain, and detect a breach in progress — and now you know the room rules that let you prove it. The CKS isn't asking whether you *know* Kubernetes security; it's asking whether you can *do* it, fast, under pressure. You've done all of it once already, on the `payments` namespace. Do it again on the clock.

Before you close this: in three sentences, write your own exam-day plan — the order you'll work the tasks, your per-task time budget, and the one habit (context switch, copy-from-docs, flag-and-move-on) you most need to make automatic. Putting it in words now is how it survives contact with the two-hour clock.

## Exercises

These are exam-readiness drills, not Kubernetes tasks:

1. **Time a Checkpoint cold.** Pick the Part 2 RBAC Checkpoint. From a blank terminal with only the docs tab, build the `payments-deployer` and pass all three `can-i` checks. Time it. Repeat until it's under five minutes.
2. **Doc-navigation sprint.** Set a 60-second timer and, from `kubernetes.io/docs`, find: the default-deny NetworkPolicy YAML, the imperative `kubectl create role` syntax, and the seccomp `localhostProfile` path. If you can't hit all three in time, bookmark the search terms in your head.
3. **Run the forbidden-items walk-through.** Stand in your actual exam room and inventory it against the forbidden list. Remove the second monitor, clear the walls, stow your phone. Do this once now so exam morning is a repeat, not a scramble.
4. **Burn a Killer.sh session deliberately.** Schedule your first simulator session for a two-hour block you can fully commit. Treat it as the real thing — one monitor, clear room, no notes — and record which task types cost you the most time.
5. **Write your context-switch reflex.** For every Killer.sh task, type the `use-context` line first, every time, even when you think you're already there. Make it muscle memory before it costs you a solved task.

## Sources

Primary exam logistics (the authoritative, change-controlled pages — re-check these before booking):

1. [Certified Kubernetes Security Specialist (CKS) — Linux Foundation](https://training.linuxfoundation.org/certification/certified-kubernetes-security-specialist/) — domains and weights, Kubernetes version (v1.34), duration, validity, and retake.
2. [FAQ: CKA, CKAD & CKS — Linux Foundation](https://docs.linuxfoundation.org/tc-docs/certification/faq-cka-ckad-cks) — passing score (67%), ID requirements, system/environment rules, and the Killer.sh simulator terms.
3. [Important Instructions: CKS — Linux Foundation](https://docs.linuxfoundation.org/tc-docs/certification/important-instructions-cks) — the exam interface, terminal tools and shortcuts, and the forbidden-action list.
4. [Resources Allowed — Linux Foundation](https://docs.linuxfoundation.org/tc-docs/certification/certification-resources-allowed) — the single-tab docs rule and the exact allowed domains.

The allowed-domain doc pages, by domain (the only references you may open during the exam — drill these):

5. [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) — Part 1, Cluster Setup.
6. [kube-bench (CIS Benchmark scanner)](https://github.com/aquasecurity/kube-bench) — Part 1, Cluster Setup.
7. [Authenticating](https://kubernetes.io/docs/reference/access-authn-authz/authentication/) — Part 2, anonymous auth and `AuthenticationConfiguration`.
8. [Using RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) — Part 2, Cluster Hardening.
9. [Configure Service Accounts for Pods](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/) — Part 2, token automounting.
10. [Upgrading kubeadm clusters](https://kubernetes.io/docs/tasks/administer-cluster/kubeadm/kubeadm-upgrade/) — Part 2, version upgrades.
11. [Restrict syscalls with seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/) — Part 3, System Hardening.
12. [Restrict access with AppArmor](https://kubernetes.io/docs/tutorials/security/apparmor/) — Part 3, System Hardening.
13. [Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/) — Part 3, namespace enforcement.
14. [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) — Part 3, the restricted/baseline/privileged levels.
15. [Configure a Security Context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) — Part 4, securityContext fields.
16. [Secrets](https://kubernetes.io/docs/concepts/configuration/secret/) — Part 4, secret handling and encryption at rest.
17. [Runtime Class](https://kubernetes.io/docs/concepts/containers/runtime-class/) — Part 4, gVisor/Kata sandboxing.
18. [Admission Controllers Reference](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/) — Part 5, ImagePolicyWebhook.
19. [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) — Part 6, the audit log.

Tools you must know by name (these sites are *not* allowed during the exam — learn them in practice):

20. [Trivy](https://github.com/aquasecurity/trivy) and [image scanning docs](https://trivy.dev/latest/docs/target/container_image/) — Part 5, CVE and config scanning.
21. [Falco](https://github.com/falcosecurity/falco) and [rule basics](https://falco.org/docs/concepts/rules/basic-elements/) — Part 6, runtime detection.
22. [Kyverno vs OPA/Gatekeeper comparison](https://nirmata.com/2025/02/07/kubernetes-policy-comparison-kyverno-vs-opa-gatekeeper/) — Part 4, policy engines.
