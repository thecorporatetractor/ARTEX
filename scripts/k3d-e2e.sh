#!/usr/bin/env bash
# End-to-end test of the Helm chart and the Kubernetes sandbox backend on a local
# k3d cluster.
#
#   scripts/k3d-e2e.sh            create cluster, build + import images, install, test
#   SKIP_BUILD=1 scripts/k3d-e2e.sh   reuse images already built locally
#   KEEP=1 scripts/k3d-e2e.sh         leave a cluster this script created running
#   RUNNER_ONLY=1 scripts/k3d-e2e.sh  sandbox only (panel.replicas=0): builds the three
#                                     small sandbox images, skips the panel checks (CI)
#   ADMISSION_ONLY=1 scripts/k3d-e2e.sh  install and run only the admission checks
#
# Optional: ANTHROPIC_API_KEY is passed to the chart Secret (never echoed).
# ARTEX_E2E_INTERNET=1 also tests allowed egress to example.com.
# K3S_IMAGE=rancher/k3s:v1.31.x-k3s1 picks the k3s version (1.31+ for the runner's
# admission policies).
# The script uses its own kubeconfig file and never changes your current context.
# A cluster that already existed is reused and never deleted.
# Requires: docker, k3d, kubectl, helm, go.
set -euo pipefail

CLUSTER=${CLUSTER:-artex-e2e}
NS=${NS:-artex}
RELEASE=${RELEASE:-artex}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGES=(artex-runner:local artex-worker:local artex-egress-proxy:local)
[ "${RUNNER_ONLY:-0}" = "1" ] || IMAGES+=(artex:local)
KUBECONFIG=$(mktemp)
export KUBECONFIG
created=0

log() { printf '\n==> %s\n' "$*"; }

cleanup() {
	if [ "$created" = 1 ] && [ "${KEEP:-0}" != "1" ]; then
		log "deleting cluster ${CLUSTER} (KEEP=1 keeps it)"
		k3d cluster delete "$CLUSTER" >/dev/null 2>&1 || true
	fi
	rm -f "$KUBECONFIG"
}
trap cleanup EXIT

if ! k3d cluster get "$CLUSTER" >/dev/null 2>&1; then
	log "creating k3d cluster ${CLUSTER}"
	created=1
	# k3s enforces NetworkPolicy with its embedded controller; traefik is not needed.
	k3d cluster create "$CLUSTER" --servers 1 --agents 0 --wait --timeout 180s \
		--kubeconfig-update-default=false --kubeconfig-switch-context=false \
		${K3S_IMAGE:+--image "$K3S_IMAGE"} --k3s-arg "--disable=traefik@server:0"
fi
k3d kubeconfig get "$CLUSTER" >"$KUBECONFIG"
kubectl version | grep -i server

if [ "${SKIP_BUILD:-0}" != "1" ]; then
	log "building images"
	docker build -t artex-runner:local -f "$ROOT/Dockerfile.runner" "$ROOT"
	docker build -t artex-worker:local -f "$ROOT/Dockerfile.worker" "$ROOT"
	docker build -t artex-egress-proxy:local -f "$ROOT/Dockerfile.egress-proxy" "$ROOT"
	if [ "${RUNNER_ONLY:-0}" != "1" ]; then
		docker build -t artex:local -f "$ROOT/Dockerfile" "$ROOT"
	fi
fi

log "importing images into ${CLUSTER}"
k3d image import -c "$CLUSTER" "${IMAGES[@]}"

log "installing chart"
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
# k3s pods and services, plus the docker network the k3d nodes (and the API
# server endpoint) live on.
node_cidrs=$(docker network inspect "k3d-${CLUSTER}" -f '{{range .IPAM.Config}}{{.Subnet}},{{end}}')
api_ips=$(kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes \
	-o jsonpath='{range .items[*].endpoints[*]}{.addresses[0]}/32,{end}')
api_svc=$(kubectl get svc -n default kubernetes -o jsonpath='{.spec.clusterIP}')/32
echo "node CIDRs: ${node_cidrs%,}  API server: ${api_ips}${api_svc}"
set_args=(--set images.pullPolicy=Never
	--set "sandbox.clusterCIDRs={10.42.0.0/16,10.43.0.0/16,${node_cidrs%,}}"
	--set "networkPolicy.apiServerCIDRs={${api_ips}${api_svc}}"
	--set images.artex.repository=artex --set images.artex.tag=local
	--set images.runner.repository=artex-runner --set images.runner.tag=local
	--set images.worker.repository=artex-worker --set images.worker.tag=local
	--set images.egressProxy.repository=artex-egress-proxy --set images.egressProxy.tag=local)
if [ "${RUNNER_ONLY:-0}" = "1" ]; then
	# No panel: the keys volume never binds (WaitForFirstConsumer), so wait on the
	# workloads instead of helm --wait.
	helm upgrade --install "$RELEASE" "$ROOT/deploy/helm/artex" -n "$NS" \
		"${set_args[@]}" --set panel.replicas=0
	kubectl -n "$NS" rollout status deploy/"$RELEASE"-runner --timeout=300s
	kubectl -n "$NS" rollout status sts/"$RELEASE"-postgres --timeout=300s
elif [ -n "${ANTHROPIC_API_KEY:-}" ]; then
	# Through a values file on a pipe, so the key never appears in the process list.
	helm upgrade --install "$RELEASE" "$ROOT/deploy/helm/artex" -n "$NS" \
		"${set_args[@]}" -f <(printf 'secrets:\n  anthropicApiKey: %s\n' "$ANTHROPIC_API_KEY") --wait --timeout 10m
else
	helm upgrade --install "$RELEASE" "$ROOT/deploy/helm/artex" -n "$NS" \
		"${set_args[@]}" --wait --timeout 10m
fi

log "checking the runner's admission policies"
bash "$ROOT/scripts/k3d-admission-check.sh" "$NS" "$RELEASE"
[ "${ADMISSION_ONLY:-0}" != "1" ] || exit 0

if [ "${RUNNER_ONLY:-0}" != "1" ]; then
	log "helm test"
	helm test "$RELEASE" -n "$NS" --logs

	log "checking panel isolation self-test"
	# Read the log first: with pipefail, grep -q exiting early can fail the pipe.
	panel_log=$(kubectl -n "$NS" logs deploy/"$RELEASE"-panel)
	if ! grep -q "\[isolation\] self-test passed" <<<"$panel_log"; then
		tail -40 <<<"$panel_log"
		echo "panel did not start with agent isolation" >&2
		exit 1
	fi
fi

TOKEN=$(kubectl -n "$NS" get secret "$RELEASE"-secrets -o jsonpath='{.data.ARTEX_RUNNER_TOKEN}' | base64 -d)

log "running sandbox e2e tests"
(
	cd "$ROOT"
	ARTEX_SANDBOX_KUBE_E2E=1 \
	ARTEX_RUNNER_TOKEN="$TOKEN" \
	ARTEX_E2E_RUNNER_SVC="${RELEASE}-runner" \
	ARTEX_E2E_NAMESPACE="$NS" \
	go test ./sandbox -run TestKubeSandboxE2E -count=1 -v -timeout 20m
)
log "e2e passed"
