# ARTEX Helm chart

Deploys ARTEX on Kubernetes: the panel (web UI, API, agent engine), PostgreSQL, and
`artex-runner` with the **Kubernetes sandbox backend**. Every agent command runs in
a per-task worker pod behind a per-task egress-proxy pod. The runner creates them
through the Kubernetes API. No Docker socket is mounted anywhere.

## Requirements

- Kubernetes 1.31 or later, and the right to install cluster-scoped
  ValidatingAdmissionPolicies: they confine the runner (see
  [Runner confinement](#runner-confinement)). Without the API the chart refuses
  to render unless `sandbox.admissionPolicy.unsafeDisable=true`.
- **Images from the first ARTEX release that contains the Kubernetes backend**
  (or built from this repository). Runner images up to 0.7.1 have no kubernetes
  backend and crash-loop, so the chart refuses to render until `images.tag` (or a
  tag or digest per sandbox image) is set.
- **A CNI that enforces NetworkPolicy**, such as k3s/k3d (embedded kube-router),
  Calico, Cilium or Antrea. Without enforcement tasks fail closed: the runner
  probes every task's network before its first command (see
  [Network readiness](#network-readiness)).
- Cluster DNS reachable as pods on port 53 selected by `sandbox.dns.*`.
  **Not supported:** NodeLocal DNSCache (pods resolve through 169.254.20.10,
  which the proxy may not reach) and DNS on another port (OpenShift's 5353).
- A StorageClass for the data and sandbox volumes. See [Storage](#storage).
- Node settings the runner cannot enforce through the pod API:
  - kubelet `podPidsLimit` (`--pod-max-pids`): pods have no PID limit field, so a
    fork bomb in a worker is bounded only by the node.
  - the sandbox volume has no per-task quota: one task can fill it.
  - `/tmp` in the worker is a memory `emptyDir` without `noexec`.

## Quick start

```sh
helm install artex deploy/helm/artex -n artex --create-namespace \
  --set images.tag=<release with the Kubernetes backend> \
  --set-json 'sandbox.clusterCIDRs=["10.42.0.0/16","10.43.0.0/16","192.168.1.0/24"]' \
  --set-file secrets.anthropicApiKey=./anthropic.key

kubectl -n artex port-forward svc/artex-panel 8787:8787
kubectl -n artex logs deploy/artex-panel -c artex | grep "Setup token"   # first start only
```

Open http://127.0.0.1:8787/setup and set the admin password with the setup token.

To try it on a local k3d cluster with images built from this checkout, run
`scripts/k3d-e2e.sh`. It creates the cluster, builds and imports the images,
installs the chart, runs `helm test` and the live sandbox test suite, and deletes
the cluster afterwards (`KEEP=1` keeps it).

### GitOps and `helm template`

Generated secrets are read back with Helm's `lookup`, which returns nothing under
`helm template`, Argo CD or Flux: every render would produce a new runner token
and database password. Create the Secret yourself and set
`secrets.existingSecret`. Offline rendering also does not know the cluster's
APIs: pass `--api-versions admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy`
(or the equivalent in your tool), or the chart refuses to render.

### Uninstall

The runner's per-task objects are not Helm objects. Delete them first:

```sh
kubectl -n <task namespace> delete pods,services,networkpolicies -l artex.managed_by=artex-runner
helm uninstall artex -n artex
```

The `data`, `sandbox`, `keys` and task data claims are kept
(`helm.sh/resource-policy: keep`), and so is a task namespace the chart created:
delete them yourself to remove the data.

## What gets deployed

| Object | Purpose |
|---|---|
| `Deployment/<release>-panel` | ARTEX panel. Starts as root and drops every agent process to uid/gid 10001 itself; its startup self-test refuses to run if that isolation fails. Capabilities `CHOWN DAC_OVERRIDE FOWNER SETUID SETGID KILL` only (ownership of the shared run directories, the uid drop, killing agent process groups), `allowPrivilegeEscalation: false`, read-only root filesystem (writable: the volumes and an `emptyDir` `/tmp`, mode 1777), no service-account token. |
| `Deployment/<release>-runner` | `artex-runner` with `ARTEX_RUNNER_BACKEND=kubernetes`. Root only for `CAP_CHOWN` (per-task directories are handed to uid 10001), read-only root filesystem. |
| `Role/<release>-runner` | In the task namespace: pods (get/list/create/delete), pods/exec, services, networkpolicies. No secrets, no cluster-wide access. |
| `ServiceAccount/<release>-task` | Identity of task pods. Its token is never mounted. |
| `ValidatingAdmissionPolicy` × 4 | What the runner's service account may create. See [Runner confinement](#runner-confinement). |
| `StatefulSet/<release>-postgres` | Bundled PostgreSQL 16 with SCRAM auth (`postgres.enabled=false` for an external database). |
| `NetworkPolicy` × 4 | Default-deny for runner-managed pods; runner, database and panel ingress and egress. See [Network policies](#network-policies). |
| `Secret/<release>-secrets` | Runner token and database password (generated once and kept across upgrades), plus LLM keys. |
| PVCs | `data` and `keys` (panel only), `sandbox` (`tasks/` and `egress-audit/` only: panel, runner, task pods). |

With `sandbox.taskNamespace.name` set, the chart also creates that namespace with
Pod Security `restricted`, a default-deny NetworkPolicy for all its pods, a
`ResourceQuota` (pods = 2 × `sandbox.maxTasks`, CPU and memory limits), a
`LimitRange`, and the task data claim. Uninstall keeps the namespace and that
claim.

### Per task (created by the runner)

| Object | Spec |
|---|---|
| `NetworkPolicy/artex-w-<hash>` | Worker: no ingress. Egress only to its own proxy on 3128/1080. |
| `NetworkPolicy/artex-p-<hash>` | Proxy: ingress only from its own worker. Egress to cluster DNS, `0.0.0.0/0` minus the built-in deny list (RFC1918, CGNAT, loopback, link-local, metadata, multicast) plus `sandbox.proxyDeniedCIDRs`, plus the task's scope CIDRs minus `sandbox.clusterCIDRs` and the API server. |
| `Service/artex-p-<hash>` | Stable ClusterIP for the proxy. The worker uses the IP, never DNS. |
| `Pod/artex-p-<hash>-<gen>` | `artex-egress-proxy`: the task's domain/CIDR allowlist, with an audit log at `egress-audit/<task>/egress.jsonl` on the sandbox volume. |
| `Pod/artex-w-<hash>-<gen>` | `artex-worker`: uid/gid 10001, `runAsNonRoot`, read-only root filesystem, all capabilities dropped, no privilege escalation, `seccomp: RuntimeDefault`, no service-account token, no service links, `dnsPolicy: None`. Mounts only `tasks/<task>` at `/workspace` plus in-memory `/tmp` and `$HOME`. Limits: 2 CPU, 2Gi memory, 1Gi ephemeral storage (configurable). |

All carry exactly three labels: `artex.managed_by=artex-runner`,
`artex.task_hash=<hash>` and `artex.component` (`worker` or `egress-proxy`).
Policies are created **before** pods and deleted **after** them. `<hash>` is the
first 32 hex characters of the SHA-256 of the task ID (task IDs may contain
characters Kubernetes names reject); the real ID is in the `artex.task`
annotation. Pod names end in a random 6-hex generation, new for every pod.

Commands run through `pods/exec` as
`env -i -C <workdir> <request env> <base env> artex-exec-wrap <timeout> -- <argv>`.
The base environment (proxy variables, `PATH`, `HOME`) comes last so it wins. Each
command gets a clean environment, its own process group, and a SIGTERM → 5 s →
SIGKILL timeout. Kill scans `/proc` for uid 10001; if that fails, the worker pod
is deleted and the workspace survives.

## Cluster CIDRs

`sandbox.clusterCIDRs` lists the cluster's own address ranges, which no task scope
may open (they become `except` entries in the proxy policy and the proxy's own
deny list). Without it, scope CIDRs that overlap private, loopback or link-local
ranges are dropped, so internal targets cannot be tested. Set all of:

- the **pod** CIDR(s) and the **service** CIDR(s), IPv4 and IPv6;
- the **node** CIDR(s). This is mandatory: with only pods and services listed, a
  scope such as `172.16.0.0/12` opens the kubelet (10250) and every other node port;
- on managed clusters (EKS, GKE, AKS, ...) the **API server endpoint addresses**,
  which may be public and outside the node range:

  ```sh
  kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes \
    -o jsonpath='{range .items[*].endpoints[*]}{.addresses[*]}{"\n"}{end}'
  ```

The schema refuses `/0` and IPv4-mapped IPv6 (`::ffff:`) entries.

## Runner confinement

The runner's Role lets it create pods, services and policies and exec into pods
in the task namespace. If the runner were compromised, that would reach the
chart's Secret, the panel's volumes and every pod there. Admission policies
(Kubernetes 1.31+, checked live by `scripts/k3d-admission-check.sh`) limit
every request of the runner's service account to the objects the backend
builds:

- **Names and labels.** Pods are `artex-<w|p>-<hash>-<gen>`, services
  `artex-p-<hash>`, policies `artex-<w|p>-<hash>`; exec, delete and update work
  only on those names. Labels are exactly the three above, matching the name, so
  a task pod never joins another Service's endpoints or another NetworkPolicy.
- **Pods.** One container, no init or ephemeral containers; the worker or proxy
  image under its own container name; the task service account without its
  token; uid/gid 10001 and `runAsNonRoot` at pod level, no container override
  to another user or to root; `RuntimeDefault` seccomp, no AppArmor, SELinux or
  Windows overrides, no `fsGroup`, supplemental groups or sysctls;
  `allowPrivilegeEscalation: false`, read-only root filesystem, capabilities
  drop `ALL` and add none, not privileged; no host namespaces, ports or block
  devices; no environment from Secrets or other objects; no `nodeName`,
  `nodeSelector`, priority class, other scheduler, tolerations beyond the
  default not-ready/unreachable ones, or affinity other than the runner's node
  pin; the configured RuntimeClass; no liveness or startup probes or lifecycle
  hooks and no probe host (kubelet would run them from the node); CPU and memory
  limits within the worker's (or proxy's), and the worker's ephemeral-storage
  limit at most 1Gi (the proxy sets none, so its ephemeral storage is not
  checked); the backend's DNS policy; no
  `hostUsers`, pull secrets, hostname, subdomain, owner references or finalizers.
  Volumes: the sandbox claim, mounted only at `/workspace` with `tasks/<task>`
  (worker) or `/audit` with `egress-audit/<task>` (proxy), and the worker's
  memory `emptyDir`s of at most 512Mi: `tmp` at `/tmp`, `home` at `/home/exec`
  and `pycache-<workspace|tmp|home>` under `/usr/local/lib/artex-pycache/`, so
  no writable volume covers the read-only root filesystem elsewhere.
- **Services.** ClusterIP on 3128/1080 TCP, selecting exactly the task's proxy.
- **NetworkPolicies.** Exactly the backend's shapes: a policy selects only its
  own pod and covers ingress and egress; the worker reaches only its proxy on
  3128/1080 and accepts nothing; the proxy accepts only its worker and reaches
  the DNS pods on 53 and address blocks. Its `0.0.0.0/0` block must except every
  built-in denied range, `sandbox.proxyDeniedCIDRs`, and the IPv4 entries of
  `sandbox.clusterCIDRs` and `networkPolicy.apiServerCIDRs`. A scope block may
  not lie inside a cluster or metadata range and must except any it contains;
  without `sandbox.clusterCIDRs` it may not overlap a private range at all.

The sandbox claim holds only `tasks/` and `egress-audit/` (the runner's init
container keeps both real, root-owned directories). Kubelet resolves a sub path
inside its volume, so a symlink planted there by a compromised runner reaches at
most other tasks' workspaces and audit logs, never panel data, the CA or keys.

What admission cannot stop: a compromised runner still reads and writes every
task's workspace and audit log, runs any command in task pods, deletes them, and
can write scope blocks for its own tasks that open any range outside the cluster
and metadata never-list: private ranges outside the cluster, CGNAT, multicast,
`::/0`, 6to4 and NAT64 (`64:ff9b::/96`, which reaches any IPv4 address).
`sandbox.proxyDeniedCIDRs` applies only to the proxy's `0.0.0.0/0` block, not
to scope blocks.

`sandbox.taskNamespace.name` (recommended on shared clusters) adds a namespace
with Pod Security `restricted`, a default-deny policy and a quota, so task pods
share nothing with the release. The sandbox volume must then be `ReadWriteMany`,
and the task namespace needs its own claim on the same storage: a pre-created
PersistentVolume (`sandbox.taskNamespace.data.volumeName`, for example a second PV
on the same NFS export or CephFS path) or an existing claim (`data.existingClaim`).

## Network policies

Task pods are isolated by the runner's own per-task policies, whatever
`networkPolicy.enabled` says. With it on (default), the chart also renders:

- default-deny for every `artex.managed_by=artex-runner` pod (release namespace);
- runner: ingress from the panel only; egress to cluster DNS and the API server
  on 443/6443 (`networkPolicy.apiServerCIDRs`, also passed to the runner with
  `sandbox.clusterCIDRs`, which it then requires: the `kubernetes` Service
  ClusterIP and its EndpointSlice addresses; empty allows those ports anywhere).
  The runner talks to nothing else: exec into task pods goes through the API server;
- database: ingress from the panel only, no egress;
- panel: ingress on 8787 from `networkPolicy.panelIngressFrom` (any source when
  empty) and the `helm test` pod; the recording proxy port only from
  `networkPolicy.recordingProxyFrom` (none when empty, `kubectl port-forward`
  still works). Egress: cluster DNS, the database, the runner, and `0.0.0.0/0`
  except `169.254.0.0/16`, `100.100.100.200/32` and `168.63.129.16/32` (cloud
  metadata), for the LLM APIs and, with `sandbox.mode=off`, the targets. IPv6
  egress is not allowed. On Cilium, `ipBlock` does not match in-cluster pods:
  an external database inside the cluster needs an extra policy.

## Storage

`persistence.data` (panel data) and `persistence.keys` are mounted by the panel
only. `persistence.sandbox` holds `tasks/` and `egress-audit/`: the panel and the
runner mount both, task pods their own sub-directories.

- `persistence.sandbox.accessMode: ReadWriteOnce` (default) works with any block or
  local-path storage. The panel is scheduled on the runner's node, and the runner
  pins every task pod to that node (`nodeAffinity` on `metadata.name`). Use it for
  single-node clusters and k3d.
- `ReadWriteMany` (NFS, CephFS, Longhorn RWX, EFS, Azure Files, ...) lets task pods
  schedule anywhere. Required with `sandbox.taskNamespace`.

`ReadWriteOncePod` is rejected: several pods must mount the volume.

## Configuration

| Value | Default | |
|---|---|---|
| `images.tag` | `""` | Tag for all four images. Required for the sandbox images (see Requirements). |
| `images.*.repository` / `tag` / `digest` | `ghcr.io/baarai/artex*` | `artex`, `runner`, `worker`, `egressProxy`. A `sha256:` digest pins the image; the runner then creates task pods from the digest reference. |
| `images.pullPolicy` | `IfNotPresent` | `Never` for side-loaded images. PostgreSQL has its own `postgres.pullPolicy`. |
| `secrets.existingSecret` | `""` | Your own Secret with `ARTEX_RUNNER_TOKEN`, `POSTGRES_PASSWORD`, optionally `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `ARTEX_SECRET_KEY`. Required for GitOps. |
| `secrets.anthropicApiKey` / `openaiApiKey` | `""` | Prefer `--set-file` or `existingSecret` over the command line. |
| `panel.env` | `{}` | Plain settings (`ARTEX_LLM_MODEL`, ...). The schema refuses secret-like names (`*_KEY`, `*_TOKEN`, `*_PASSWORD`, `*_SECRET`), `PG*`, and names the chart owns (`ARTEX_PG_*`, `ARTEX_RUNNER_*`, `ARTEX_KUBE_*`, `ARTEX_SANDBOX`, `ARTEX_ALLOW_UNISOLATED`, ...). |
| `sandbox.mode` | `required` | `off` runs agents inside the panel container. Not recommended. |
| `sandbox.clusterCIDRs` | `[]` | See [Cluster CIDRs](#cluster-cidrs). |
| `sandbox.taskNamespace.*` | off | See [Runner confinement](#runner-confinement). `quota.limitsCpu` / `limitsMemory` size the quota for `sandbox.maxTasks` (default 8). |
| `sandbox.admissionPolicy.unsafeDisable` | `false` | Install without the admission policies. Leaves a compromised runner free to create any pod in the task namespace. |
| `sandbox.runtimeClassName` | `""` | Run task pods under gVisor or Kata for kernel isolation. |
| `sandbox.worker.cpuLimit` / `memoryLimit` | `2` / `2Gi` | |
| `sandbox.podReadyTimeout` | `2m` | Image pull, scheduling and policy programming must finish within it. |
| `sandbox.proxyDeniedCIDRs` | `[]` | IPv4 ranges added to the built-in deny list (it sits inside the `0.0.0.0/0` ipBlock). |
| `sandbox.dns.namespace` / `podLabels` | `kube-system` / `k8s-app: kube-dns` | Cluster DNS the proxy, runner and panel may query. |
| `persistence.sandbox.accessMode` | `ReadWriteOnce` | See [Storage](#storage). |
| `postgres.enabled` | `true` | `false` plus `postgres.external.*` for a managed database. |
| `networkPolicy.*` | on | See [Network policies](#network-policies). |
| `ingress.*` | disabled | Set `ingress.tls`: without it logins travel in clear text. |

`values.schema.json` validates every value and refuses unknown keys.

## Network readiness

A pod becomes Ready before the CNI has programmed NetworkPolicy for its new IP
(seconds on k3s). After it creates or replaces a task's pods, the runner runs four
probes before the first command:

- worker → proxy (TCP to the proxy ClusterIP);
- proxy → cluster DNS (`getent hosts kubernetes.default.svc`);
- worker deny: the API server and `1.1.1.1:443` must be unreachable;
- proxy deny: the API server must be unreachable.

If a probe does not pass within `sandbox.podReadyTimeout`, setup fails with
`network path ... not in effect`, the task's objects are removed, and no command
runs. That usually means the CNI does not enforce NetworkPolicy, or the DNS pods
do not match `sandbox.dns.*`.

## Troubleshooting

- **`agent isolation self-test failed: Bash can create files in /app/data`**
  (issue #620). The volume root was created world-writable, as local-path and many
  other provisioners do. The chart's `volume-permissions` init container resets
  `/app/data` to `root:root 0755` and `/app/keys` to `0700` before the panel starts.
  The panel itself must run as root with the capabilities above. With
  `runAsNonRoot`, or with `fsGroup` set on the panel, the self-test fails by design.
- **Runner health returns 409.** The runner cannot list pods. Check the Role
  binding and `kubectl -n <ns> logs deploy/<release>-runner`.
- **`denied request: ValidatingAdmissionPolicy ...`** in the runner log: a task
  pod did not match the policy, usually because the images in the runner's
  environment differ from `images.*`.
- **Task pods stay Pending.** With `ReadWriteOnce`, the node the runner runs on
  needs capacity for the task pods. In a task namespace, check the quota.

## Limitations

- One panel and one runner (single-writer data, in-memory task state in the
  runner, which re-adopts existing task pods by label after a restart).
- Commands of one task run concurrently in one worker and share Kill.
- The opt-in DNS egress guard (`docker-compose.egress.yml`) has no Kubernetes
  equivalent. Agent egress is governed by the per-task proxies and their
  NetworkPolicies.
