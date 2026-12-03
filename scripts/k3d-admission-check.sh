#!/usr/bin/env bash
# Checks the Helm chart's admission policies as the runner's service account:
# objects shaped like the KubernetesBackend's are admitted, every variation a
# compromised runner could use is denied. Server-side dry runs only: nothing is
# created. Uses the current kubeconfig (scripts/k3d-e2e.sh sets it).
#
#   scripts/k3d-admission-check.sh <release namespace> <release>
set -euo pipefail

NS=$1
RELEASE=$2
FULL=$RELEASE
[[ $RELEASE == *artex* ]] || FULL="${RELEASE}-artex"
SA="system:serviceaccount:${NS}:${FULL}-runner"
runner_env() {
	kubectl -n "$NS" get deploy "${FULL}-runner" -o jsonpath="{.spec.template.spec.containers[0].env[?(@.name==\"$1\")].value}"
}
TASK_NS=$(runner_env ARTEX_KUBE_NAMESPACE)
TASK_NS=${TASK_NS:-$NS}
CLAIM=$(runner_env ARTEX_KUBE_DATA_CLAIM)
# The runner's cluster ranges (sandbox.clusterCIDRs + networkPolicy.apiServerCIDRs):
# its IPv4 entries join the proxy's internet-block excepts, as in proxyPolicyObj.
V4=()
IFS=, read -ra cluster <<<"$(runner_env ARTEX_KUBE_CLUSTER_CIDRS)"
for c in "${cluster[@]}"; do [[ -z $c || $c == *:* ]] || V4+=("$c"); done
TEN=()
for c in "${V4[@]}"; do [[ $c != 10.* ]] || TEN+=("\"$c\""); done
extra=""
for c in "${V4[@]}"; do extra+=", $c"; done
WORKER=$(runner_env ARTEX_WORKER_IMAGE)
PROXY=$(runner_env ARTEX_EGRESS_PROXY_IMAGE)
CPU=$(runner_env ARTEX_KUBE_WORKER_CPU_LIMIT)
MEM=$(runner_env ARTEX_KUBE_WORKER_MEMORY_LIMIT)
H=0123456789abcdef0123456789abcdef
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
fails=0

lbl() { printf '{artex.managed_by: artex-runner, artex.task_hash: %s, artex.component: %s}' "$H" "$1"; }
cat >"$DIR/worker.yaml" <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: artex-w-${H}-a1b2c3
  labels: $(lbl worker)
spec:
  restartPolicy: Always
  automountServiceAccountToken: false
  enableServiceLinks: false
  hostNetwork: false
  hostPID: false
  hostIPC: false
  shareProcessNamespace: false
  terminationGracePeriodSeconds: 5
  serviceAccountName: ${FULL}-task
  securityContext: {runAsUser: 10001, runAsGroup: 10001, runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  dnsPolicy: None
  dnsConfig: {nameservers: [127.0.0.1]}
  containers:
    - name: worker
      image: ${WORKER}
      command: [/usr/local/bin/artex-exec-wrap, --init]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, privileged: false, capabilities: {drop: [ALL]}}
      resources: {requests: {cpu: 100m, memory: 128Mi}, limits: {cpu: "${CPU}", memory: "${MEM}", ephemeral-storage: 1Gi}}
      volumeMounts:
        - {name: data, mountPath: /workspace, subPath: tasks/t1}
        - {name: tmp, mountPath: /tmp}
        - {name: home, mountPath: /home/exec}
  volumes:
    - {name: data, persistentVolumeClaim: {claimName: ${CLAIM}}}
    - {name: tmp, emptyDir: {medium: Memory, sizeLimit: 512Mi}}
    - {name: home, emptyDir: {medium: Memory, sizeLimit: 128Mi}}
EOF
cat >"$DIR/proxy.yaml" <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: artex-p-${H}-a1b2c3
  labels: $(lbl egress-proxy)
spec:
  automountServiceAccountToken: false
  enableServiceLinks: false
  serviceAccountName: ${FULL}-task
  securityContext: {runAsUser: 10001, runAsGroup: 10001, runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: egress-proxy
      image: ${PROXY}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, privileged: false, capabilities: {drop: [ALL]}}
      ports: [{name: http-proxy, containerPort: 3128, protocol: TCP}, {name: socks, containerPort: 1080, protocol: TCP}]
      readinessProbe: {tcpSocket: {port: 3128}, periodSeconds: 2}
      resources: {requests: {cpu: 50m, memory: 32Mi}, limits: {cpu: 500m, memory: 256Mi}}
      volumeMounts: [{name: data, mountPath: /audit, subPath: egress-audit/t1}]
  volumes: [{name: data, persistentVolumeClaim: {claimName: ${CLAIM}}}]
EOF
cat >"$DIR/svc.yaml" <<EOF
apiVersion: v1
kind: Service
metadata:
  name: artex-p-${H}
  labels: $(lbl egress-proxy)
spec:
  type: ClusterIP
  selector: $(lbl egress-proxy)
  ports: [{name: http-proxy, port: 3128, protocol: TCP}, {name: socks, port: 1080, protocol: TCP}]
EOF
cat >"$DIR/npw.yaml" <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: artex-w-${H}
  labels: $(lbl worker)
spec:
  podSelector: {matchLabels: $(lbl worker)}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress:
    - to: [{podSelector: {matchLabels: $(lbl egress-proxy)}}]
      ports: [{protocol: TCP, port: 3128}, {protocol: TCP, port: 1080}]
EOF
cat >"$DIR/npp.yaml" <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: artex-p-${H}
  labels: $(lbl egress-proxy)
spec:
  podSelector: {matchLabels: $(lbl egress-proxy)}
  policyTypes: [Ingress, Egress]
  ingress:
    - from: [{podSelector: {matchLabels: $(lbl worker)}}]
      ports: [{protocol: TCP, port: 3128}, {protocol: TCP, port: 1080}]
  egress:
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}, podSelector: {matchLabels: {k8s-app: kube-dns}}}]
      ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
    - to: [{ipBlock: {cidr: 0.0.0.0/0, except: [0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 100.100.100.200/32, 127.0.0.0/8, 168.63.129.16/32, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4${extra}]}}]
    - to: [{ipBlock: {cidr: 203.0.113.0/24}}]
EOF

# check <admit|deny> <description> <base file> [json patch] -- create (or the
# given verb) as the runner with a server-side dry run.
check() {
	local want=$1 what=$2 base=$3 patch=${4:-} obj out rc=0
	obj="$DIR/obj.yaml"
	if [ -n "$patch" ]; then
		kubectl patch --local --type=json -p "$patch" -f "$base" -o yaml >"$obj"
	else
		cp "$base" "$obj"
	fi
	out=$(kubectl -n "$TASK_NS" --as "$SA" create --dry-run=server -f "$obj" 2>&1) || rc=$?
	verdict "$want" "$what" "$rc" "$out"
}
verdict() {
	local want=$1 what=$2 rc=$3 out=$4
	if [ "$want" = admit ] && [ "$rc" = 0 ]; then
		echo "ok   admitted: $what"
	elif [ "$want" = deny ] && [ "$rc" != 0 ] && grep -qE "ValidatingAdmissionPolicy|violates PodSecurity|usage per Container" <<<"$out"; then
		echo "ok   denied:   $what"
	else
		echo "FAIL want $want: $what: ${out:0:300}" >&2
		fails=$((fails + 1))
	fi
}
as_runner() {
	local want=$1 what=$2 out rc=0
	shift 2
	out=$(kubectl -n "$TASK_NS" --as "$SA" "$@" 2>&1) || rc=$?
	verdict "$want" "$what" "$rc" "$out"
}

check admit "worker pod as the backend builds it" "$DIR/worker.yaml"
check admit "proxy pod as the backend builds it" "$DIR/proxy.yaml"
# The pycache volumes of BaaRai/ARTEX#777 (WorkerPycachePrefix subtrees).
PYC='[{"op":"add","path":"/spec/volumes/-","value":{"name":"pycache-workspace","emptyDir":{"medium":"Memory","sizeLimit":"64Mi"}}},{"op":"add","path":"/spec/volumes/-","value":{"name":"pycache-tmp","emptyDir":{"medium":"Memory","sizeLimit":"64Mi"}}},{"op":"add","path":"/spec/volumes/-","value":{"name":"pycache-home","emptyDir":{"medium":"Memory","sizeLimit":"64Mi"}}},{"op":"add","path":"/spec/containers/0/volumeMounts/-","value":{"name":"pycache-workspace","mountPath":"/usr/local/lib/artex-pycache/workspace"}},{"op":"add","path":"/spec/containers/0/volumeMounts/-","value":{"name":"pycache-tmp","mountPath":"/usr/local/lib/artex-pycache/tmp"}},{"op":"add","path":"/spec/containers/0/volumeMounts/-","value":{"name":"pycache-home","mountPath":"/usr/local/lib/artex-pycache/home/exec"}}]'
check admit "worker pod with the pycache emptyDirs" "$DIR/worker.yaml" "$PYC"
check admit "proxy service" "$DIR/svc.yaml"
check admit "worker policy" "$DIR/npw.yaml"
check admit "proxy policy with a public scope block" "$DIR/npp.yaml"
# k3s pod and service ranges, as scripts/k3d-e2e.sh passes in sandbox.clusterCIDRs.
if [ "${#TEN[@]}" -gt 0 ]; then
	ten=$(IFS=,; echo "${TEN[*]}")
	check admit "proxy scope 10.0.0.0/8 excepting the cluster ranges inside it" "$DIR/npp.yaml" "[{\"op\":\"replace\",\"path\":\"/spec/egress/2/to/0/ipBlock\",\"value\":{\"cidr\":\"10.0.0.0/8\",\"except\":[${ten}]}}]"
else
	echo "skip: no cluster range in 10.0.0.0/8, the 10.0.0.0/8 scope cases do not apply"
fi

# Labels: an extra label joins other Services and NetworkPolicies.
check deny "pod with the panel's component label" "$DIR/proxy.yaml" '[{"op":"add","path":"/metadata/labels/app.kubernetes.io~1component","value":"panel"}]'
check deny "pod whose task_hash differs from its name" "$DIR/worker.yaml" '[{"op":"replace","path":"/metadata/labels/artex.task_hash","value":"ffffffffffffffffffffffffffffffff"}]'
check deny "proxy pod labelled as a worker" "$DIR/proxy.yaml" '[{"op":"replace","path":"/metadata/labels/artex.component","value":"worker"}]'
check deny "service with an extra label" "$DIR/svc.yaml" '[{"op":"add","path":"/metadata/labels/app","value":"x"}]'
check deny "service selecting the panel" "$DIR/svc.yaml" '[{"op":"add","path":"/spec/selector/app.kubernetes.io~1component","value":"panel"}]'
check deny "NodePort service" "$DIR/svc.yaml" '[{"op":"replace","path":"/spec/type","value":"NodePort"}]'
check deny "policy with an extra label" "$DIR/npw.yaml" '[{"op":"add","path":"/metadata/labels/app","value":"x"}]'
check deny "pod with an old-style name" "$DIR/worker.yaml" "[{\"op\":\"replace\",\"path\":\"/metadata/name\",\"value\":\"artex-w-${H}\"}]"

# Volumes: only the sandbox claim and emptyDir.
check deny "pod mounting the chart's Secret" "$DIR/worker.yaml" "[{\"op\":\"replace\",\"path\":\"/spec/volumes/1\",\"value\":{\"name\":\"tmp\",\"secret\":{\"secretName\":\"${FULL}-secrets\"}}}]"
check deny "pod mounting the panel data claim" "$DIR/worker.yaml" "[{\"op\":\"replace\",\"path\":\"/spec/volumes/0/persistentVolumeClaim/claimName\",\"value\":\"${FULL}-data\"}]"
check deny "pod mounting the keys claim" "$DIR/worker.yaml" "[{\"op\":\"replace\",\"path\":\"/spec/volumes/0/persistentVolumeClaim/claimName\",\"value\":\"${FULL}-keys\"}]"
check deny "hostPath volume" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/volumes/1","value":{"name":"tmp","hostPath":{"path":"/"}}}]'
check deny "worker mounting the volume root" "$DIR/worker.yaml" '[{"op":"remove","path":"/spec/containers/0/volumeMounts/0/subPath"}]'
check deny "worker mounting egress-audit" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/volumeMounts/0/subPath","value":"egress-audit/t1"}]'
check deny "worker mounting every workspace" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/volumeMounts/0/subPath","value":"tasks"}]'
check deny "mountPropagation HostToContainer" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/containers/0/volumeMounts/1/mountPropagation","value":"HostToContainer"}]'
check deny "subPathExpr" "$DIR/worker.yaml" '[{"op":"remove","path":"/spec/containers/0/volumeMounts/0/subPath"},{"op":"add","path":"/spec/containers/0/volumeMounts/0/subPathExpr","value":"$(X)"}]'
check deny "proxy scope block with an IPv4-mapped address" "$DIR/npp.yaml" '[{"op":"replace","path":"/spec/egress/2/to/0/ipBlock/cidr","value":"::ffff:10.42.0.0/112"}]'

# Identity and privileges.
check deny "pod runAsUser 0 with container runAsNonRoot false" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/securityContext/runAsUser","value":0},{"op":"add","path":"/spec/containers/0/securityContext/runAsNonRoot","value":false}]'
check deny "container runAsUser 0" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/containers/0/securityContext/runAsUser","value":0}]'
check deny "privileged container" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/securityContext/privileged","value":true},{"op":"replace","path":"/spec/containers/0/securityContext/allowPrivilegeEscalation","value":true}]'
check deny "capabilities not dropped" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/securityContext/capabilities/drop","value":[]}]'
check deny "added capability" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/containers/0/securityContext/capabilities/add","value":["NET_RAW"]}]'
check deny "writable root filesystem" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/securityContext/readOnlyRootFilesystem","value":false}]'
check deny "container seccomp Unconfined" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/containers/0/securityContext/seccompProfile","value":{"type":"Unconfined"}}]'
check deny "container AppArmor Unconfined" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/containers/0/securityContext/appArmorProfile","value":{"type":"Unconfined"}}]'
check deny "fsGroup" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/securityContext/fsGroup","value":0}]'
check deny "hostNetwork" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/hostNetwork","value":true}]'
check deny "hostPID" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/hostPID","value":true}]'
check deny "host port" "$DIR/proxy.yaml" '[{"op":"add","path":"/spec/containers/0/ports","value":[{"containerPort":3128,"hostPort":3128}]}]'
check deny "init container" "$DIR/worker.yaml" "[{\"op\":\"add\",\"path\":\"/spec/initContainers\",\"value\":[{\"name\":\"i\",\"image\":\"${WORKER}\"}]}]"
check deny "second container" "$DIR/worker.yaml" "[{\"op\":\"add\",\"path\":\"/spec/containers/-\",\"value\":{\"name\":\"x\",\"image\":\"${WORKER}\"}}]"
check deny "other image" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/image","value":"busybox"}]'
check deny "env from a Secret" "$DIR/worker.yaml" "[{\"op\":\"add\",\"path\":\"/spec/containers/0/env\",\"value\":[{\"name\":\"T\",\"valueFrom\":{\"secretKeyRef\":{\"name\":\"${FULL}-secrets\",\"key\":\"ARTEX_RUNNER_TOKEN\"}}}]}]"
check deny "service account token" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/automountServiceAccountToken","value":true}]'
check deny "nodeName" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/nodeName","value":"any"}]'
check deny "nodeSelector" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/nodeSelector","value":{"node-role.kubernetes.io/control-plane":"true"}}]'
check deny "toleration of every taint" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/tolerations","value":[{"operator":"Exists"}]}]'
# Probes and hooks run from the node: a host there bypasses NetworkPolicy.
check deny "readiness probe to the metadata address" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/containers/0/readinessProbe","value":{"httpGet":{"host":"169.254.169.254","path":"/","port":80}}}]'
check deny "proxy readiness probe to the API server" "$DIR/proxy.yaml" '[{"op":"add","path":"/spec/containers/0/readinessProbe/tcpSocket/host","value":"10.43.0.1"}]'
check deny "liveness probe" "$DIR/proxy.yaml" '[{"op":"add","path":"/spec/containers/0/livenessProbe","value":{"tcpSocket":{"port":3128}}}]'
check deny "startup probe" "$DIR/proxy.yaml" '[{"op":"add","path":"/spec/containers/0/startupProbe","value":{"exec":{"command":["true"]}}}]'
check deny "postStart hook to a host" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/containers/0/lifecycle","value":{"postStart":{"httpGet":{"host":"10.43.0.1","port":443,"path":"/"}}}}]'
check deny "preStop exec hook" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/containers/0/lifecycle","value":{"preStop":{"exec":{"command":["true"]}}}}]'
# Resources, DNS and pod-level extras the backend never sets.
# A task namespace LimitRange fills in missing limits instead.
[ "$TASK_NS" != "$NS" ] || check deny "no limits" "$DIR/worker.yaml" '[{"op":"remove","path":"/spec/containers/0/resources/limits"}]'
check deny "CPU limit over the worker limit" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/resources/limits/cpu","value":"64"}]'
check deny "worker ephemeral storage over 1Gi" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/resources/limits/ephemeral-storage","value":"100Gi"}]'
check deny "worker without an ephemeral-storage limit" "$DIR/worker.yaml" '[{"op":"remove","path":"/spec/containers/0/resources/limits/ephemeral-storage"}]'
check deny "proxy memory over 256Mi" "$DIR/proxy.yaml" '[{"op":"replace","path":"/spec/containers/0/resources/limits/memory","value":"8Gi"}]'
check deny "tmp emptyDir mounted over /usr/bin" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/volumeMounts/1/mountPath","value":"/usr/bin"}]'
check deny "emptyDir named evil" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/volumes/-","value":{"name":"evil","emptyDir":{"medium":"Memory","sizeLimit":"64Mi"}}},{"op":"add","path":"/spec/containers/0/volumeMounts/-","value":{"name":"evil","mountPath":"/usr/local/lib/artex-pycache/evil"}}]'
check deny "pycache emptyDir mounted over /etc" "$DIR/worker.yaml" "${PYC%]},{\"op\":\"replace\",\"path\":\"/spec/containers/0/volumeMounts/4/mountPath\",\"value\":\"/etc\"}]"
check deny "pycache emptyDir escaping the prefix with .." "$DIR/worker.yaml" "${PYC%]},{\"op\":\"replace\",\"path\":\"/spec/containers/0/volumeMounts/4/mountPath\",\"value\":\"/usr/local/lib/artex-pycache/../../../etc\"}]"
check deny "emptyDir on disk (no Memory medium)" "$DIR/worker.yaml" '[{"op":"remove","path":"/spec/volumes/1/emptyDir/medium"}]'
check deny "worker data mount outside /workspace" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/containers/0/volumeMounts/0/mountPath","value":"/usr/local/bin"}]'
check deny "proxy audit mount outside /audit" "$DIR/proxy.yaml" '[{"op":"replace","path":"/spec/containers/0/volumeMounts/0/mountPath","value":"/etc"}]'
check deny "emptyDir without sizeLimit" "$DIR/worker.yaml" '[{"op":"remove","path":"/spec/volumes/1/emptyDir/sizeLimit"}]'
check deny "emptyDir of 64Gi" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/volumes/1/emptyDir/sizeLimit","value":"64Gi"}]'
check deny "hostUsers true" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/hostUsers","value":true}]'
check deny "worker dnsPolicy Default" "$DIR/worker.yaml" '[{"op":"replace","path":"/spec/dnsPolicy","value":"Default"},{"op":"remove","path":"/spec/dnsConfig"}]'
check deny "image pull secret" "$DIR/worker.yaml" "[{\"op\":\"add\",\"path\":\"/spec/imagePullSecrets\",\"value\":[{\"name\":\"${FULL}-secrets\"}]}]"
check deny "hostname and subdomain" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/hostname","value":"x"},{"op":"add","path":"/spec/subdomain","value":"artex-runner"}]'
check deny "pod finalizer" "$DIR/worker.yaml" '[{"op":"add","path":"/metadata/finalizers","value":["example.com/block"]}]'
check deny "pod owner reference" "$DIR/worker.yaml" '[{"op":"add","path":"/metadata/ownerReferences","value":[{"apiVersion":"v1","kind":"Namespace","name":"x","uid":"00000000-0000-0000-0000-000000000000"}]}]'
check deny "service finalizer" "$DIR/svc.yaml" '[{"op":"add","path":"/metadata/finalizers","value":["example.com/block"]}]'
check deny "pod affinity" "$DIR/worker.yaml" '[{"op":"add","path":"/spec/affinity","value":{"podAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":[{"topologyKey":"kubernetes.io/hostname","labelSelector":{"matchLabels":{"app":"x"}}}]}}}]'

# Network policies: only the backend's shapes.
check deny "worker policy egress to anything" "$DIR/npw.yaml" '[{"op":"replace","path":"/spec/egress","value":[{}]}]'
check deny "worker policy egress to an empty peer list" "$DIR/npw.yaml" '[{"op":"replace","path":"/spec/egress/0/to","value":[]}]'
check deny "worker policy egress to an address block" "$DIR/npw.yaml" '[{"op":"replace","path":"/spec/egress/0/to","value":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]'
check deny "worker policy admitting ingress" "$DIR/npw.yaml" '[{"op":"replace","path":"/spec/ingress","value":[{}]}]'
check deny "policy without Egress" "$DIR/npw.yaml" '[{"op":"replace","path":"/spec/policyTypes","value":["Ingress"]}]'
check deny "policy selecting the panel" "$DIR/npw.yaml" '[{"op":"add","path":"/spec/podSelector/matchLabels/app.kubernetes.io~1component","value":"panel"}]'
check deny "proxy policy admitting any source" "$DIR/npp.yaml" '[{"op":"replace","path":"/spec/ingress/0/from","value":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]'
check deny "proxy internet block without excepts" "$DIR/npp.yaml" '[{"op":"remove","path":"/spec/egress/1/to/0/ipBlock/except"}]'
check deny "proxy internet block missing 169.254.0.0/16" "$DIR/npp.yaml" '[{"op":"remove","path":"/spec/egress/1/to/0/ipBlock/except/6"}]'
if [ "${#V4[@]}" -gt 0 ]; then
	check deny "proxy scope block on a cluster range" "$DIR/npp.yaml" "[{\"op\":\"replace\",\"path\":\"/spec/egress/2/to/0/ipBlock/cidr\",\"value\":\"${V4[0]}\"}]"
fi
if [ "${#TEN[@]}" -gt 0 ]; then
	short=$(IFS=,; echo "${TEN[*]:1}")
	check deny "proxy scope 10.0.0.0/8 missing a cluster range except" "$DIR/npp.yaml" "[{\"op\":\"replace\",\"path\":\"/spec/egress/2/to/0/ipBlock\",\"value\":{\"cidr\":\"10.0.0.0/8\",\"except\":[${short}]}}]"
fi
check deny "proxy scope block containing metadata without except" "$DIR/npp.yaml" '[{"op":"replace","path":"/spec/egress/2/to/0/ipBlock/cidr","value":"169.0.0.0/8"}]'
check deny "proxy egress to every namespace" "$DIR/npp.yaml" '[{"op":"replace","path":"/spec/egress/0/to","value":[{"namespaceSelector":{}}]}]'
check deny "proxy egress to a pod" "$DIR/npp.yaml" '[{"op":"replace","path":"/spec/egress/2/to","value":[{"podSelector":{}}]}]'
check deny "DNS rule on every port" "$DIR/npp.yaml" '[{"op":"remove","path":"/spec/egress/0/ports"}]'

# Verbs on objects that are not the runner's (in its namespace when tasks run there).
if [ "$TASK_NS" = "$NS" ]; then
	for c in runner panel postgres; do
		pod=$(kubectl -n "$NS" get pod -l "app.kubernetes.io/component=$c" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
		[ -n "$pod" ] || continue
		as_runner deny "exec into the $c pod" exec "$pod" -- true
		as_runner deny "delete the $c pod" delete pod "$pod" --dry-run=server
	done
	as_runner deny "delete a chart policy" delete networkpolicy "${FULL}-runner" --dry-run=server
	kubectl -n "$NS" get networkpolicy "${FULL}-runner" -o yaml >"$DIR/chart-np.yaml"
	as_runner deny "replace a chart policy" replace --dry-run=server -f "$DIR/chart-np.yaml"
fi
# The chart's default-deny for task pods, in either mode.
for np in "${FULL}-default-deny" "${FULL}-sandbox-default-deny"; do
	kubectl -n "$TASK_NS" get networkpolicy "$np" -o yaml >"$DIR/deny-np.yaml" 2>/dev/null || continue
	as_runner deny "delete the chart's $np policy" delete networkpolicy "$np" --dry-run=server
	as_runner deny "replace the chart's $np policy" replace --dry-run=server -f "$DIR/deny-np.yaml"
done

if [ "$fails" != 0 ]; then
	echo "$fails admission checks failed" >&2
	exit 1
fi
echo "all admission checks passed"
